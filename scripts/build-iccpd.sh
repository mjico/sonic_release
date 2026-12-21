#!/bin/bash
# 静态编译 SONiC iccpd / mclagdctl 到隔离目录（默认 /opt/iccpd-dev），供 M-LAG 实验注入 docker-sonic-vs 容器
# docker-sonic-vs 镜像自带 mclagsyncd，但不含 iccpd；静态链接后不依赖容器内 glibc/libnl 版本
# 用法：
#   bash scripts/build-iccpd.sh               # 首次完整构建（安装编译依赖 + autogen + configure + make install）
#   bash scripts/build-iccpd.sh --fast        # 改 C/H 代码或补丁后的秒级增量编译
#   bash scripts/build-iccpd.sh --clean       # 清理编译缓存目录
#   bash scripts/build-iccpd.sh --verbose     # 开启 V=1 打印完整 gcc 编译与链接命令
#   bash scripts/build-iccpd.sh --print-cmd   # 仅打印完整编译命令序列，便于人工复现查错
#   bash scripts/build-iccpd.sh --shell       # 进入构建目录交互式 bash 手动单步执行 make

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly guided="${_WB_GUIDED:-}"
# shellcheck source=load-lab-env.sh
source "$SCRIPT_DIR/load-lab-env.sh"

SRC_ORIGIN="$REPO_ROOT/$ICCPD_SRC_SUBDIR"
SRC="$ICCPD_BUILD_DIR"
PREFIX="$ICCPD_PREFIX"
MODE="full"
VERBOSE=0
PRINT_CMD=0
OPEN_SHELL=0

for arg in "$@"; do
  case "$arg" in
    --fast|fast) MODE="--fast" ;;
    --clean|clean) MODE="--clean" ;;
    --full|full) MODE="full" ;;
    --verbose|-v|V=1) VERBOSE=1 ;;
    --print-cmd|--dry-run) PRINT_CMD=1 ;;
    --shell) OPEN_SHELL=1 ;;
    *) echo "未知参数: $arg" >&2; exit 2 ;;
  esac
done


# libtool 链接时只有 -all-static 才会把 -static 传给 gcc；configure 阶段不能带它
STATIC_MAKE_ARGS=(LDFLAGS=-all-static LIBS=-lm)
if ((VERBOSE == 1)); then
  STATIC_MAKE_ARGS+=(V=1)
fi

if ((PRINT_CMD == 1)); then
  cat <<EOF
# 1. 源码目录: $SRC_ORIGIN -> 构建缓存: $SRC -> 产物安装目录: $PREFIX
cd "$SRC"
bash ./autogen.sh && ./configure --prefix="$PREFIX" --disable-silent-rules
make -j\$(nproc) ${STATIC_MAKE_ARGS[*]} && make install ${STATIC_MAKE_ARGS[*]}

# 2. 单步定位编译报错（直接在构建缓存目录跑 make V=1）：
cd "$SRC" && make -j\$(nproc) LDFLAGS=-all-static LIBS=-lm V=1
EOF
  exit 0
fi

if ((OPEN_SHELL == 1)); then
  mkdir -p "$SRC"
  echo ">>> 进入 iccpd 构建目录: $SRC"
  echo ">>> 可直接执行: make -j\$(nproc) LDFLAGS=-all-static LIBS=-lm V=1"
  cd "$SRC"
  exec bash -i
fi

check_guided_deps() {
  local missing=() pkg
  for pkg in gcc make autoconf automake libtoolize pkg-config file patch; do
    command -v "$pkg" >/dev/null || missing+=("$pkg")
  done
  pkg-config --exists libnl-3.0 libnl-genl-3.0 libnl-route-3.0 || missing+=("libnl3 开发包")
  if ((${#missing[@]})); then
    echo "FAIL: 缺少宿主编译依赖 ${missing[*]}，请按顶部组件管理指引手动安装。" >&2
    exit 2
  fi
}

install_build_deps() {
  local missing=()
  if command -v dpkg >/dev/null 2>&1; then
    for pkg in gcc make autoconf automake libtool pkg-config file libnl-3-dev libnl-genl-3-dev libnl-route-3-dev; do
      dpkg -s "$pkg" >/dev/null 2>&1 || missing+=("$pkg")
    done
    if ((${#missing[@]})); then
      echo "安装缺失的编译依赖: ${missing[*]}"
      apt-get update -qq
      apt-get install -y "${missing[@]}"
    fi
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y gcc make autoconf automake libtool pkgconf-pkg-config file libnl3-devel glibc-static
  else
    echo "WARN: 未识别的包管理器，请确保已手动安装 autoconf/automake/libtool/libnl3 开发包与静态库。"
  fi
}

# 仓库内没有 sonic-buildimage 源码时，只稀疏克隆 src/iccpd
fetch_sources() {
  [[ -f "$SRC_ORIGIN/configure.ac" ]] && return 0
  if [[ -n "$guided" ]]; then
    echo "FAIL: 缺少 iccpd 源码，请先到顶部组件管理准备 SONiC Buildimage。" >&2
    exit 2
  fi
  bash "$SCRIPT_DIR/fetch-sources.sh" iccpd
}

if [[ "$MODE" == "--clean" || "$MODE" == "clean" ]]; then
  if [[ -z "$SRC" || "$SRC" == "/" || "$SRC" == "$REPO_ROOT" ]]; then
    echo "CLEAN_FAIL: 非法构建目录 '$SRC'"
    exit 1
  fi
  rm -rf "$SRC"
  echo "==== [CLEAN_OK] 已清理编译缓存 $SRC ===="
  exit 0
fi

normalize_lf() {
  local dir="$1"
  find "$dir" -type f \( -name '*.c' -o -name '*.h' -o -name '*.am' -o -name '*.ac' -o -name '*.in' -o -name '*.sh' \) \
    -exec sed -i 's/\r$//' {} +
}

detect_strip_level() {
  local patch_file="$1"
  if grep -qE '^(\+\+\+|---) [ab]/src/iccpd/' "$patch_file" 2>/dev/null; then
    echo 3
  else
    echo 1
  fi
}

apply_patches() {
  local target_dir="$1"
  local p strip tmp_patch
  tmp_patch="$(mktemp)"
  for p in "$REPO_ROOT"/patches/iccpd-*.patch; do
    [[ -f "$p" ]] || continue
    tr -d '\r' < "$p" > "$tmp_patch"
    strip="$(detect_strip_level "$tmp_patch")"
    if patch -d "$target_dir" -p"$strip" -R --dry-run -s < "$tmp_patch" >/dev/null 2>&1; then
      echo "跳过已包含补丁 $(basename "$p")"
      continue
    fi
    echo "应用补丁 $(basename "$p") (-p$strip)"
    if ! patch -d "$target_dir" -p"$strip" --forward < "$tmp_patch"; then
      rm -f "$tmp_patch"
      echo "PATCH_FAIL: 补丁 $(basename "$p") 应用冲突，已中止编译"
      exit 1
    fi
  done
  rm -f "$tmp_patch"
}

sync_sources() {
  mkdir -p "$SRC"
  tar -C "$SRC_ORIGIN" --exclude .git -cf - . | tar -C "$SRC" -xf -
  normalize_lf "$SRC"
  apply_patches "$SRC"
}

fetch_sources
if [[ -n "$guided" ]]; then
  check_guided_deps
fi

need_full=1
if [[ "$MODE" == "--fast" && -f "$SRC/Makefile" ]]; then
  STAGE="$(mktemp -d)"
  trap 'rm -rf "${STAGE:-}"' EXIT
  (cd "$SRC_ORIGIN" && find . -path './.git' -prune -o -type f \
    \( -name '*.c' -o -name '*.h' -o -name '*.am' -o -name '*.ac' -o -name '*.in' -o -name '*.sh' \) -print0 \
    | tar --null -T - -cf -) | tar -C "$STAGE" -xf -
  normalize_lf "$STAGE"
  apply_patches "$STAGE"

  reconf=0
  while IFS= read -r -d '' f; do
    rel="${f#"$STAGE/"}"
    if [[ ! -f "$SRC/$rel" ]] || ! cmp -s "$f" "$SRC/$rel"; then
      reconf=1
      break
    fi
  done < <(find "$STAGE" -type f \( -name '*.am' -o -name '*.ac' \) -print0)

  if ((reconf == 0)); then
    need_full=0
    changed=0
    echo "==== [FAST INCREMENTAL BUILD] 同步变更源码与补丁到 $SRC ===="
    while IFS= read -r -d '' f; do
      rel="${f#"$STAGE/"}"
      mkdir -p "$(dirname "$SRC/$rel")"
      if [[ ! -f "$SRC/$rel" ]] || ! cmp -s "$f" "$SRC/$rel"; then
        cp -p "$f" "$SRC/$rel"
        touch "$SRC/$rel"
        changed=$((changed + 1))
        echo "  更新: $rel"
      fi
    done < <(find "$STAGE" -type f \( -name '*.c' -o -name '*.h' \) -print0)
    echo "  共更新 $changed 个 C/H 文件"
    rm -rf "$STAGE"
    STAGE=""
    cd "$SRC"
  else
    echo "==== 检测到 Makefile.am / configure.ac 变更，自动转为完整构建 ===="
    rm -rf "$STAGE"
    STAGE=""
  fi
fi

if ((need_full == 1)); then
  echo "==== [FULL BUILD] 准备编译依赖并全量静态构建到 $PREFIX ===="
  if [[ -z "$guided" ]]; then
    install_build_deps
  fi
  rm -rf "$SRC"
  sync_sources
  cd "$SRC"
  bash ./autogen.sh
  ./configure --prefix="$PREFIX" --disable-silent-rules
fi

make -j"$(nproc)" "${STATIC_MAKE_ARGS[@]}"
make install "${STATIC_MAKE_ARGS[@]}"

for bin in iccpd mclagdctl; do
  info="$(file -b "$PREFIX/bin/$bin")"
  if [[ "$info" != *"statically linked"* && "$info" != *"static-pie linked"* ]]; then
    echo "BUILD_FAIL: $PREFIX/bin/$bin 不是静态链接 ($info)"
    exit 1
  fi
done

echo "==== BUILD_OK ===="
ls -lh "$PREFIX/bin/iccpd" "$PREFIX/bin/mclagdctl"
file "$PREFIX/bin/iccpd"
echo ""
echo "M-LAG 实验（scripts/mclag_vs_lab.py setup）会自动把这两个文件拷进 Leaf1 / Leaf2 容器的 /usr/bin/。"
