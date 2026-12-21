#!/bin/bash
# ==============================================================================
# 编译 SONiC SWSS 核心组件（mclagsyncd / orchagent）
# 共享同源构建缓存目录 /root/src/sonic-swss，在 sonic-vs-sdk:bookworm (Debian 12) 内编译，
# 确保生成的二进制与 docker-sonic-vs:latest 容器内动态库 100% ABI 兼容。
#
# 用法：
#   sudo bash scripts/build-swss-app.sh mclagsyncd [--fast|--clean|--verbose|--print-cmd|--shell]
#   sudo bash scripts/build-swss-app.sh orchagent  [--fast|--clean|--verbose|--print-cmd|--shell]
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly guided="${_WB_GUIDED:-}"
# shellcheck source=load-lab-env.sh
source "$SCRIPT_DIR/load-lab-env.sh"

TARGET="${1:-}"
if [[ "$TARGET" != "mclagsyncd" && "$TARGET" != "orchagent" ]]; then
  echo "用法: bash scripts/build-swss-app.sh <mclagsyncd|orchagent> [--fast|--clean|--verbose|--print-cmd|--shell]" >&2
  exit 2
fi
shift || true

SDK_IMAGE="${SONIC_VS_SDK_IMAGE:-sonic-vs-sdk:bookworm}"
SRC_ORIGIN="${SONIC_SWSS_SRC_DIR:-$REPO_ROOT/src/sonic-swss}"
BUILD_DIR="${SONIC_SWSS_BUILD_DIR:-/root/src/sonic-swss}"
STAGE_DIR="/opt/sonic-dev/$TARGET"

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
      sed -n '2,11p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "未知参数: $arg" >&2
      exit 2
      ;;
  esac
done

# C++ 重模板组件（尤其是 orchagent 单进程 cc1plus 峰值可达 700~900MB）必须按可用内存限制并发度，防止 WSL 7GB 内存爆 Swap 假死
calc_safe_cxx_jobs() {
  if [[ -n "${MAKE_JOBS:-}" ]]; then
    echo "$MAKE_JOBS"
    return
  fi
  local cores mem_mb mem_cap
  cores="$(nproc 2>/dev/null || echo 2)"
  mem_mb="$(awk '/MemTotal:/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 4096)"
  mem_cap=$(( mem_mb / 1200 ))
  (( mem_cap < 1 )) && mem_cap=1
  (( cores < mem_cap )) && echo "$cores" || echo "$mem_cap"
}
JOBS="$(calc_safe_cxx_jobs)"
SWSS_CXXFLAGS="${SWSS_CXXFLAGS:--O2 -g0}"

V_ARG=""
[[ "$VERBOSE" -eq 1 ]] && V_ARG="V=1"

if [[ "$PRINT_CMD" -eq 1 ]]; then
  cat <<EOF
# 1. 确保同源编译 SDK 镜像就绪
sudo bash $SCRIPT_DIR/setup-sonic-vs-sdk.sh

# 2. 在 SDK 容器内编译 $TARGET (子目录构建缓存: $BUILD_DIR/$TARGET, 内存安全并发度: -j$JOBS)
docker run --rm --network host \\
  -v /root/src:/root/src -v /opt:/opt -v "$REPO_ROOT":"$REPO_ROOT" \\
  -w "$BUILD_DIR" "$SDK_IMAGE" -c \\
  "make -C $TARGET -j$JOBS $V_ARG && make -C $TARGET DESTDIR=$STAGE_DIR install"

# 3. 如遇 C++ 编译报错，可进入交互式编译容器直接定位到 $BUILD_DIR/$TARGET 单步排错：
sudo bash $SCRIPT_DIR/build-app.sh $TARGET --shell
EOF
  exit 0
fi

if [[ "$MODE" == "clean" ]]; then
  echo "==== [CLEAN] 清理 $TARGET 构建产物 ($BUILD_DIR/$TARGET) ===="
  if [[ -d "$BUILD_DIR/$TARGET" ]] && docker image inspect "$SDK_IMAGE" >/dev/null 2>&1; then
    docker run --pull=never --rm -v /root/src:/root/src -w "$BUILD_DIR" "$SDK_IMAGE" -c "make -C $TARGET clean || true"
  else
    rm -rf "$BUILD_DIR/$TARGET"/*.o "$BUILD_DIR/$TARGET/.deps"
  fi
  echo "==== CLEAN_OK ===="
  exit 0
fi

if [[ -z "$guided" ]]; then
  bash "$SCRIPT_DIR/setup-sonic-vs-sdk.sh"
fi
if [[ ! -f "$SRC_ORIGIN/configure.ac" || ! -d "$SRC_ORIGIN/$TARGET" ]]; then
  echo "FAIL: 未找到 sonic-swss 源码 ($SRC_ORIGIN/$TARGET)，请先到顶部组件管理准备。" >&2
  exit 2
fi

if [[ -n "$guided" ]]; then
  if ! docker image inspect "$SDK_IMAGE" >/dev/null 2>&1; then
    echo "FAIL: SDK 镜像 $SDK_IMAGE 未就绪，请先到顶部组件管理准备。" >&2
    exit 2
  fi
fi

if [[ "$OPEN_SHELL" -eq 1 ]]; then
  mkdir -p "$BUILD_DIR/$TARGET" "$STAGE_DIR"
  echo ">>> 进入 SONiC SWSS ($TARGET) 编译容器 ($SDK_IMAGE)，当前目录: $BUILD_DIR/$TARGET"
  echo ">>> 可直接执行: make -j\$(nproc) V=1"
  exec docker run --pull=never --rm -it --network host \
    -v /root/src:/root/src -v /opt:/opt -v "$REPO_ROOT":"$REPO_ROOT" \
    -w "$BUILD_DIR/$TARGET" "$SDK_IMAGE"
fi

apply_swss_patches() {
  local target_dir="$1"
  find "$target_dir" -type f \( -name '*.c' -o -name '*.cpp' -o -name '*.h' -o -name '*.hpp' -o -name '*.am' -o -name '*.ac' -o -name '*.in' -o -name '*.sh' \) \
    -exec sed -i 's/\r$//' {} +

  shopt -s nullglob
  local patches=("$REPO_ROOT"/patches/swss-*.patch "$REPO_ROOT"/patches/"${TARGET}"-*.patch)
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

NEED_CONFIGURE=1
if [[ -f "$BUILD_DIR/Makefile" && -f "$BUILD_DIR/$TARGET/Makefile" ]]; then
  NEED_CONFIGURE=0
  STAGE_TMP="$(mktemp -d)"
  trap 'rm -rf "$STAGE_TMP"' EXIT
  tar -C "$SRC_ORIGIN" --exclude .git --exclude tests --exclude crates -cf - . | tar -C "$STAGE_TMP" -xf -
  apply_swss_patches "$STAGE_TMP"

  while IFS= read -r -d '' rel; do
    if [[ ! -f "$BUILD_DIR/$rel" ]] || ! cmp -s "$STAGE_TMP/$rel" "$BUILD_DIR/$rel"; then
      echo "检测到 autotools 文件变更 ($rel)，自动重新 configure..."
      NEED_CONFIGURE=1
      break
    fi
  done < <(cd "$STAGE_TMP" && find . -maxdepth 3 -type f \( -name '*.am' -o -name '*.ac' \) -print0)

  if [[ "$NEED_CONFIGURE" -eq 0 ]]; then
    echo "==== [SYNC] 同步 sonic-swss 变更源码与补丁到 $BUILD_DIR ===="
    changed=0
    while IFS= read -r -d '' rel; do
      if [[ ! -f "$BUILD_DIR/$rel" ]] || ! cmp -s "$STAGE_TMP/$rel" "$BUILD_DIR/$rel"; then
        mkdir -p "$(dirname "$BUILD_DIR/$rel")"
        cp -p "$STAGE_TMP/$rel" "$BUILD_DIR/$rel"
        echo "  更新: ${rel#./}"
        changed=$((changed + 1))
      fi
    done < <(cd "$STAGE_TMP" && find . -type f \( -name '*.c' -o -name '*.cpp' -o -name '*.h' -o -name '*.hpp' -o -name '*.lua' \) -print0)
    echo "  共同步更新 ${changed} 个源码文件"
    if [[ "$MODE" == "full" ]]; then
      echo "==== [FULL REBUILD] 清理 $TARGET 旧目标文件并全量重编该组件 ===="
      docker run --pull=never --rm -v /root/src:/root/src -w "$BUILD_DIR" "$SDK_IMAGE" -c "make -C $TARGET clean >/dev/null 2>&1 || true"
    else
      echo "==== [FAST INCREMENTAL BUILD] 仅增量编译变更目标文件 ($TARGET) ===="
    fi
  fi
  rm -rf "$STAGE_TMP"
  trap - EXIT
fi

if [[ "$NEED_CONFIGURE" -eq 1 ]]; then
  echo "==== [INIT & CONFIGURE] 初始化 sonic-swss 构建树 ($BUILD_DIR) ===="
  rm -rf "$BUILD_DIR"
  mkdir -p "$BUILD_DIR"
  tar -C "$SRC_ORIGIN" --exclude .git --exclude crates -cf - . | tar -C "$BUILD_DIR" -xf -
  apply_swss_patches "$BUILD_DIR"
fi

echo "[CMD] docker run --rm -v /root/src:/root/src -v /opt:/opt -w $BUILD_DIR $SDK_IMAGE -c 'make -C $TARGET -j$JOBS $V_ARG && make -C $TARGET DESTDIR=$STAGE_DIR install'"
docker run --pull=never --rm --network host --memory=4g \
  -v /root/src:/root/src -v /opt:/opt -v "$REPO_ROOT":"$REPO_ROOT" \
  -w "$BUILD_DIR" "$SDK_IMAGE" -c "
    set -euo pipefail
    if [[ '$NEED_CONFIGURE' -eq 1 ]]; then
      ./autogen.sh
      ./configure --prefix=/usr --sysconfdir=/etc --localstatedir=/var
    fi
    if [[ '$TARGET' == 'orchagent' ]]; then
      make -C orchagent -j$JOBS SUBDIRS='' CXXFLAGS='$SWSS_CXXFLAGS' $V_ARG
      rm -rf '$STAGE_DIR'
      mkdir -p '$STAGE_DIR'
      make -C orchagent SUBDIRS='' CXXFLAGS='$SWSS_CXXFLAGS' DESTDIR='$STAGE_DIR' install
    else
      make -C '$TARGET' -j$JOBS CXXFLAGS='$SWSS_CXXFLAGS' $V_ARG
      rm -rf '$STAGE_DIR'
      mkdir -p '$STAGE_DIR'
      make -C '$TARGET' CXXFLAGS='$SWSS_CXXFLAGS' DESTDIR='$STAGE_DIR' install
    fi
  "

echo "==== BUILD_OK ===="
ls -lh "$STAGE_DIR/usr/bin/"*
