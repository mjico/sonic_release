#!/bin/bash
# ==============================================================================
# 准备 SONiC VS 同源编译 SDK 镜像 (sonic-vs-sdk:bookworm) 与源码基线
#
# 设计目的：
#   docker-sonic-vs:latest 内部为 Debian 12 (bookworm, glibc 2.36)，已内置
#   libswsscommon.so.0 / libsairedis.so.0 / libsaimeta.so.0 / libsaimetadata.so.0 /
#   libdashapi.so / libteam.so.5 等运行时动态库，但裁掉了编译器与头文件。
#   本脚本基于 docker-sonic-vs:latest 构建同源 SDK 镜像 sonic-vs-sdk:bookworm，
#   使 teamd / mclagsyncd / orchagent 编译产物与运行容器 尽量保持 ABI 兼容。
#
# 用法：
#   sudo bash scripts/setup-sonic-vs-sdk.sh             # 按需准备源码基线与 SDK 镜像（已存在则秒级跳过）
#   sudo bash scripts/setup-sonic-vs-sdk.sh --rebuild   # 强制重建 sonic-vs-sdk:bookworm 镜像
#   sudo bash scripts/setup-sonic-vs-sdk.sh --print-cmd # 仅打印构建步骤命令，方便人工核查
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=load-lab-env.sh
source "$SCRIPT_DIR/load-lab-env.sh"

BASE_IMAGE="${MCLAG_VS_IMAGE:-docker-sonic-vs:latest}"
SDK_IMAGE="${SONIC_VS_SDK_IMAGE:-sonic-vs-sdk:bookworm}"
DEBIAN_MIRROR="${SONIC_DEBIAN_MIRROR:-https://mirrors.aliyun.com}"
SAI_COMMIT="5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1"

REBUILD=0
PRINT_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --rebuild) REBUILD=1 ;;
    --print-cmd|--dry-run) PRINT_ONLY=1 ;;
    -h|--help)
      sed -n '2,16p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
  esac
done

if [[ "$PRINT_ONLY" -eq 1 ]]; then
  cat <<EOF
# [步骤 1] 准备容器版 SONiC libteam 1.31 + 17 个 SONiC 补丁基线 (ref-src/sonic-libteam)
sudo bash $SCRIPT_DIR/setup-sonic-vs-sdk.sh

# [步骤 2] 查看或强制重建同源编译 SDK 镜像 ($SDK_IMAGE, 基于 $BASE_IMAGE)
sudo bash $SCRIPT_DIR/setup-sonic-vs-sdk.sh --rebuild

# [步骤 3] 进入交互式 SDK 编译容器手动敲 make 排错
docker run --rm -it --network host \\
  -v /root/src:/root/src -v /opt:/opt -v "$REPO_ROOT":"$REPO_ROOT" \\
  "$SDK_IMAGE"
EOF
  exit 0
fi

ensure_sonic_libteam_repo() {
  local dst="$REPO_ROOT/ref-src/sonic-libteam"
  if [[ -f "$dst/configure.ac" ]] && git -c safe.directory='*' -C "$dst" rev-parse --verify HEAD >/dev/null 2>&1; then
    echo "[SDK] 容器版 libteam 源码基线已就绪: $dst ($(git -c safe.directory='*' -C "$dst" rev-parse --short HEAD))"
    return 0
  fi

  echo "==== [SDK 1/3] 初始化容器版 SONiC libteam 1.31 + 官方补丁基线 ($dst) ===="
  local tmp
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' RETURN

  curl -fsSL "$DEBIAN_MIRROR/debian/pool/main/libt/libteam/libteam_1.31.orig.tar.xz" | tar -C "$tmp" -xJf -
  curl -fsSL "$DEBIAN_MIRROR/debian/pool/main/libt/libteam/libteam_1.31-1.debian.tar.xz" | tar -C "$tmp/libteam-1.31" -xJf -

  if [[ -f "$tmp/libteam-1.31/debian/patches/series" ]]; then
    while IFS= read -r dp; do
      dp="${dp%$'\r'}"
      [[ -z "$dp" || "$dp" == \#* ]] && continue
      patch -d "$tmp/libteam-1.31" -p1 -s < "$tmp/libteam-1.31/debian/patches/$dp"
    done < "$tmp/libteam-1.31/debian/patches/series"
  fi

  local patch_dir="$REPO_ROOT/ref-src/sonic-buildimage/src/libteam/patch"
  if [[ -f "$patch_dir/series" ]]; then
    while IFS= read -r sp; do
      sp="${sp%$'\r'}"
      [[ -z "$sp" || "$sp" == \#* ]] && continue
      tr -d '\r' < "$patch_dir/$sp" | patch -d "$tmp/libteam-1.31" -p1 --forward -s
    done < "$patch_dir/series"
  fi

  rm -rf "$dst"
  mkdir -p "$(dirname "$dst")"
  mv "$tmp/libteam-1.31" "$dst"
  git -c safe.directory='*' init -q "$dst"
  git -c safe.directory='*' -C "$dst" config user.name "SONiC Workbench"
  git -c safe.directory='*' -C "$dst" config user.email "workbench@local"
  git -c safe.directory='*' -C "$dst" config core.autocrlf false
  git -c safe.directory='*' -C "$dst" add -A
  git -c safe.directory='*' -C "$dst" commit -q -m "SONiC libteam 1.31-1 + SONiC patches baseline"
  echo "[SDK] 已生成容器版 libteam 基线仓库: $dst"
}

ensure_sai_headers_repo() {
  local sai_dir="$REPO_ROOT/ref-src/SAI"
  if [[ -f "$sai_dir/inc/sai.h" ]]; then
    echo "[SDK] SAI v1.19 头文件仓库已就绪: $sai_dir"
    return 0
  fi
  echo "==== [SDK 2/3] 拉取 SAI 头文件仓库 ($SAI_COMMIT) -> $sai_dir ===="
  rm -rf "$sai_dir"
  mkdir -p "$sai_dir"
  git -c safe.directory='*' init -q "$sai_dir"
  git -c safe.directory='*' -C "$sai_dir" remote add origin https://github.com/opencomputeproject/SAI.git
  git -c safe.directory='*' -C "$sai_dir" fetch --depth 1 origin "$SAI_COMMIT"
  git -c safe.directory='*' -C "$sai_dir" checkout -q FETCH_HEAD
}

bash "$SCRIPT_DIR/fetch-sources.sh" sdk
ensure_sonic_libteam_repo
ensure_sai_headers_repo

if [[ "$REBUILD" -eq 0 ]] && docker image inspect "$SDK_IMAGE" >/dev/null 2>&1; then
  echo "[SDK] 同源编译镜像 $SDK_IMAGE 已就绪（加 --rebuild 可强制重建）"
  exit 0
fi

if ! docker image inspect "$BASE_IMAGE" >/dev/null 2>&1; then
  echo "FAIL: 未找到基底镜像 $BASE_IMAGE，请先加载 docker-sonic-vs 镜像。" >&2
  exit 2
fi

echo "==== [SDK 3/3] 基于 $BASE_IMAGE 构建同源编译环境 $SDK_IMAGE ===="
CTR_NAME="sonic-vs-sdk-build-$$"
docker rm -f "$CTR_NAME" >/dev/null 2>&1 || true
trap 'docker rm -f "$CTR_NAME" >/dev/null 2>&1 || true' EXIT

mkdir -p /var/cache/sonic-sdk-apt
docker run -d --name "$CTR_NAME" --network host \
  -v "$REPO_ROOT:/workspace:ro" \
  -v /var/cache/sonic-sdk-apt:/var/cache/apt/archives \
  --entrypoint /bin/sleep "$BASE_IMAGE" 3600 >/dev/null

docker exec -i "$CTR_NAME" bash -s "$DEBIAN_MIRROR" <<'EOS'
set -euo pipefail
MIRROR="$1"
export DEBIAN_FRONTEND=noninteractive

rm -f /etc/apt/sources.list.d/debian.sources /etc/apt/apt.conf.d/docker-clean
echo 'APT::Keep-Downloaded-Packages "true";' >/etc/apt/apt.conf.d/99keep-debs
cat >/etc/apt/sources.list <<EOF
deb ${MIRROR}/debian/ bookworm main contrib non-free-firmware
deb ${MIRROR}/debian/ bookworm-updates main contrib non-free-firmware
deb ${MIRROR}/debian/ bookworm-backports main contrib non-free-firmware
deb ${MIRROR}/debian-security/ bookworm-security main contrib non-free-firmware
EOF

echo "[SDK] apt-get update & 安装 Debian 12 编译工具链与开发头文件..."
apt-get update -qq
apt-get install -y --no-install-recommends \
  build-essential gcc g++ make autoconf automake libtool pkg-config \
  git patch file binutils ca-certificates \
  libhiredis-dev libjansson-dev libdaemon-dev libdbus-1-dev \
  libprotobuf-dev protobuf-compiler libjemalloc-dev nlohmann-json3-dev \
  libboost1.83-dev libyaml-cpp-dev uuid-dev doxygen perl libxml-simple-perl aspell aspell-en

echo "[SDK] 解包 libnl-3 开发头文件（保持 SONiC 3.7.0-0.2+b1sonic1 运行库不被降级）..."
nl_tmp="$(mktemp -d)"
chmod 0777 "$nl_tmp"
(
  cd "$nl_tmp"
  apt-get download -qq libnl-3-dev libnl-genl-3-dev libnl-route-3-dev libnl-nf-3-dev libnl-cli-3-dev
  for deb in ./*.deb; do
    sub="$(mktemp -d)"
    (cd "$sub" && ar x "$nl_tmp/$(basename "$deb")" && tar --keep-directory-symlink -xf data.tar.* -C /)
    rm -rf "$sub"
  done
)
rm -rf "$nl_tmp"

echo "[SDK] 安装与 docker-sonic-vs:latest 同基线 (88889bcb) 的 libswsscommon 头文件 (/usr/include/swss)..."
SWSS_COMMON_DIR="/workspace/ref-src/sonic-swss-common-vs"
[ -d "$SWSS_COMMON_DIR/common" ] || SWSS_COMMON_DIR="/workspace/ref-src/sonic-swss-common"
rm -rf /usr/include/swss
mkdir -p /usr/include/swss/c-api
cp -f "$SWSS_COMMON_DIR"/common/*.h /usr/include/swss/
if compgen -G "$SWSS_COMMON_DIR/common/c-api/*.h" >/dev/null; then
  cp -f "$SWSS_COMMON_DIR"/common/c-api/*.h /usr/include/swss/c-api/
fi
python3 "$SWSS_COMMON_DIR"/gen_cfg_schema.py -o /usr/include/swss/cfg_schema.h
find /usr/include/swss -type f -name '*.h' -exec sed -i 's/\r$//' {} +

echo "[SDK] 生成 SAI 元数据头文件并安装 /usr/include/sai ..."
sai_work="$(mktemp -d)"
tar -C /workspace/ref-src/SAI --exclude .git -cf - . | tar -C "$sai_work" -xf -
find "$sai_work" -type f \( -name '*.h' -o -name '*.c' -o -name '*.pl' -o -name '*.pm' -o -name '*.sh' -o -name 'Makefile' -o -name 'Doxyfile*' \) \
  -exec sed -i 's/\r$//' {} +
chmod +x "$sai_work"/meta/*.sh "$sai_work"/meta/*.pl 2>/dev/null || true
make -C "$sai_work/meta" BINS="doxygen perl" saiattrversion.h saimetadatasize.h saimetadata.h

mkdir -p /usr/include/sai
cp -f "$sai_work"/inc/*.h /usr/include/sai/
cp -f "$sai_work"/experimental/*.h /usr/include/sai/
if compgen -G "$sai_work/custom/*.h" >/dev/null; then
  cp -f "$sai_work"/custom/*.h /usr/include/sai/
fi
cp -f "$sai_work"/meta/sai*.h /usr/include/sai/
cp -f /workspace/src/sonic-sairedis/lib/sairedis.h /usr/include/sai/
cp -f /workspace/src/sonic-sairedis/meta/*.h /usr/include/sai/
find /usr/include/sai -type f -name '*.h' -exec sed -i 's/\r$//' {} +
rm -rf "$sai_work"

echo "[SDK] 建立 SONiC 动态库编译期符号链接..."
libdir="/lib/x86_64-linux-gnu"
ln -sf libswsscommon.so.0 "$libdir/libswsscommon.so"
ln -sf libsairedis.so.0   "$libdir/libsairedis.so"
ln -sf libsaimeta.so.0    "$libdir/libsaimeta.so"
ln -sf libsaimetadata.so.0 "$libdir/libsaimetadata.so"
ln -sf libteam.so.5       "$libdir/libteam.so"
ln -sf libteamdctl.so.0   "$libdir/libteamdctl.so"
ln -sf libyang.so.3       "$libdir/libyang.so"
ln -sf libzmq.so.5        "$libdir/libzmq.so"
ldconfig

rm -rf /var/lib/apt/lists/*
EOS

echo "[SDK] 提交同源编译镜像 $SDK_IMAGE ..."
docker commit \
  --change 'ENTRYPOINT ["/bin/bash"]' \
  --change 'CMD ["-l"]' \
  --change 'LABEL sonic.workbench.role="sdk-builder"' \
  "$CTR_NAME" "$SDK_IMAGE" >/dev/null

docker rm -f "$CTR_NAME" >/dev/null 2>&1 || true
trap - EXIT
echo "==== SDK_READY: $SDK_IMAGE ===="
