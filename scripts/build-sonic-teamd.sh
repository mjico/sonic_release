#!/bin/bash
# ==============================================================================
# 编译容器版 SONiC teamd / libteam（基于 Debian 1.31-1 + 17 个 SONiC 官方补丁）
# 产物安装至 /opt/sonic-dev/teamd/usr/{bin,lib/x86_64-linux-gnu}，供 docker-sonic-vs 热更或镜像打包。
# 注：宿主机实验 A 的 src/libteam 与 /opt/libteam-dev 保持独立，互不覆盖。
#
# 用法：
#   sudo bash scripts/build-sonic-teamd.sh              # 完整重配并编译
#   sudo bash scripts/build-sonic-teamd.sh --fast       # 增量同步变更 .c/.h 秒级编译
#   sudo bash scripts/build-sonic-teamd.sh --clean      # 清理 /root/src/sonic-libteam 构建缓存
#   sudo bash scripts/build-sonic-teamd.sh --verbose    # 开启 V=1 打印完整 gcc 编译与链接命令
#   sudo bash scripts/build-sonic-teamd.sh --print-cmd  # 仅回显完整执行命令，便于手动复现查错
#   sudo bash scripts/build-sonic-teamd.sh --shell      # 进入 SDK 编译容器并定位到构建目录手动排错
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly guided="${_WB_GUIDED:-}"
# shellcheck source=load-lab-env.sh
source "$SCRIPT_DIR/load-lab-env.sh"

SDK_IMAGE="${SONIC_VS_SDK_IMAGE:-sonic-vs-sdk:bookworm}"
SRC_ORIGIN="${SONIC_TEAMD_SRC_DIR:-$REPO_ROOT/ref-src/sonic-libteam}"
BUILD_DIR="${SONIC_TEAMD_BUILD_DIR:-/root/src/sonic-libteam}"
STAGE_DIR="${SONIC_TEAMD_STAGE_DIR:-/opt/sonic-dev/teamd}"

MODE="full"
VERBOSE=0
PRINT_CMD=0
OPEN_SHELL=0

for arg in "$@"; do
  case "$arg" in
    --fast|fast) MODE="fast" ;;
    --clean|clean) MODE="clean" ;;
    --full|full) MODE="full" ;;
    --verbose|-v|V=1) VERBOSE=1 ;;
    --print-cmd|--dry-run) PRINT_CMD=1 ;;
    --shell) OPEN_SHELL=1 ;;
    -h|--help)
      sed -n '2,15p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "未知参数: $arg" >&2
      exit 2
      ;;
  esac
done

V_ARG=""
[[ "$VERBOSE" -eq 1 ]] && V_ARG="V=1"

if [[ "$PRINT_CMD" -eq 1 ]]; then
  cat <<EOF
# 1. 确保同源 SDK 编译镜像与 ref-src/sonic-libteam 源码基线就绪
sudo bash $SCRIPT_DIR/setup-sonic-vs-sdk.sh

# 2. 在 SDK 容器内编译容器版 teamd (mode=$MODE)
docker run --rm --network host \\
  -v /root/src:/root/src -v /opt:/opt -v "$REPO_ROOT":"$REPO_ROOT" \\
  -w "$BUILD_DIR" "$SDK_IMAGE" -c \\
  "./autogen.sh && ./configure --prefix=/usr --libdir=/lib/x86_64-linux-gnu --sysconfdir=/etc --localstatedir=/var --enable-zmq=no && make -j\$(nproc) $V_ARG && make DESTDIR=$STAGE_DIR install"

# 3. 如遇编译报错，可一键进入交互式编译目录单步执行 make V=1 定位错误：
sudo bash $SCRIPT_DIR/build-app.sh teamd --shell
EOF
  exit 0
fi

if [[ "$MODE" == "clean" ]]; then
  echo "==== [CLEAN] 清理容器版 teamd 构建缓存: $BUILD_DIR ===="
  rm -rf "$BUILD_DIR"
  echo "==== CLEAN_OK ===="
  exit 0
fi

if [[ -n "$guided" ]]; then
  if [[ ! -f "$SRC_ORIGIN/configure.ac" || ! -f "$SRC_ORIGIN/teamd/teamd_runner_lacp.c" ]]; then
    echo "FAIL: 缺少容器版 libteam 源码，请先到顶部组件管理准备。" >&2
    exit 2
  fi
  if ! docker image inspect "$SDK_IMAGE" >/dev/null 2>&1; then
    echo "FAIL: SDK 镜像 $SDK_IMAGE 未就绪，请先到顶部组件管理准备。" >&2
    exit 2
  fi
else
  bash "$SCRIPT_DIR/setup-sonic-vs-sdk.sh"
fi

if [[ "$OPEN_SHELL" -eq 1 ]]; then
  mkdir -p "$BUILD_DIR" "$STAGE_DIR"
  echo ">>> 进入 SONiC teamd 编译容器 ($SDK_IMAGE)，当前目录: $BUILD_DIR"
  echo ">>> 可直接执行: make -j\$(nproc) V=1"
  exec docker run --pull=never --rm -it --network host \
    -v /root/src:/root/src -v /opt:/opt -v "$REPO_ROOT":"$REPO_ROOT" \
    -w "$BUILD_DIR" "$SDK_IMAGE"
fi

apply_teamd_patches() {
  local target_dir="$1"
  find "$target_dir" -type f \( -name '*.c' -o -name '*.h' -o -name '*.am' -o -name '*.ac' -o -name '*.in' -o -name '*.sh' \) \
    -exec sed -i 's/\r$//' {} +

  shopt -s nullglob
  local patches=("$REPO_ROOT"/patches/teamd-*.patch)
  shopt -u nullglob
  for p in "${patches[@]}"; do
    local pname
    pname="$(basename "$p")"
    if tr -d '\r' < "$p" | patch -d "$target_dir" -p1 -R --dry-run -s >/dev/null 2>&1; then
      echo "补丁 $pname 已包含在源码中，跳过重复应用"
      continue
    fi
    echo "应用补丁 $pname (-p1)"
    if ! tr -d '\r' < "$p" | patch -d "$target_dir" -p1 --forward; then
      echo "FAIL: 补丁 $pname 与源码存在冲突，请检查后重试。" >&2
      exit 3
    fi
  done
}

mkdir -p /root/src "$STAGE_DIR"

NEED_FULL=1
if [[ "$MODE" == "fast" && -f "$BUILD_DIR/Makefile" ]]; then
  NEED_FULL=0
  STAGE_TMP="$(mktemp -d)"
  trap 'rm -rf "$STAGE_TMP"' EXIT
  tar -C "$SRC_ORIGIN" --exclude .git -cf - . | tar -C "$STAGE_TMP" -xf -
  apply_teamd_patches "$STAGE_TMP"

  while IFS= read -r -d '' rel; do
    if [[ ! -f "$BUILD_DIR/$rel" ]] || ! cmp -s "$STAGE_TMP/$rel" "$BUILD_DIR/$rel"; then
      echo "检测到构建描述文件变更 ($rel)，自动切换为完整重配构建..."
      NEED_FULL=1
      break
    fi
  done < <(cd "$STAGE_TMP" && find . -type f \( -name '*.am' -o -name '*.ac' -o -name '*.in' \) -print0)

  if [[ "$NEED_FULL" -eq 0 ]]; then
    echo "==== [FAST INCREMENTAL BUILD] 同步变更源码与补丁到 $BUILD_DIR ===="
    changed=0
    while IFS= read -r -d '' rel; do
      if [[ ! -f "$BUILD_DIR/$rel" ]] || ! cmp -s "$STAGE_TMP/$rel" "$BUILD_DIR/$rel"; then
        mkdir -p "$(dirname "$BUILD_DIR/$rel")"
        cp -p "$STAGE_TMP/$rel" "$BUILD_DIR/$rel"
        echo "  更新: ${rel#./}"
        changed=$((changed + 1))
      fi
    done < <(cd "$STAGE_TMP" && find . -type f \( -name '*.c' -o -name '*.h' \) -print0)
    echo "  共更新 ${changed} 个 C/H 文件"
  fi
  rm -rf "$STAGE_TMP"
  trap - EXIT
fi

if [[ "$NEED_FULL" -eq 1 ]]; then
  echo "==== [FULL BUILD] 同步容器版 libteam 源码到 $BUILD_DIR ===="
  rm -rf "$BUILD_DIR"
  mkdir -p "$BUILD_DIR"
  tar -C "$SRC_ORIGIN" --exclude .git -cf - . | tar -C "$BUILD_DIR" -xf -
  apply_teamd_patches "$BUILD_DIR"
fi

echo "[CMD] docker run --rm -v /root/src:/root/src -v /opt:/opt -w $BUILD_DIR $SDK_IMAGE -c 'make -j$(nproc) $V_ARG && make DESTDIR=$STAGE_DIR install'"
docker run --pull=never --rm --network host \
  -v /root/src:/root/src -v /opt:/opt -v "$REPO_ROOT":"$REPO_ROOT" \
  -w "$BUILD_DIR" "$SDK_IMAGE" -c "
    set -euo pipefail
    if [[ '$NEED_FULL' -eq 1 ]]; then
      ./autogen.sh
      ./configure --prefix=/usr --libdir=/lib/x86_64-linux-gnu --sysconfdir=/etc --localstatedir=/var --disable-silent-rules
    fi
    make -j\$(nproc) $V_ARG
    rm -rf '$STAGE_DIR'
    mkdir -p '$STAGE_DIR'
    make DESTDIR='$STAGE_DIR' install
  "

echo "==== BUILD_OK ===="
ls -lh "$STAGE_DIR/usr/bin/teamd" "$STAGE_DIR/usr/bin/teamdctl" "$STAGE_DIR/lib/x86_64-linux-gnu"/libteam*.so*
