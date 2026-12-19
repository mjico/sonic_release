#!/bin/bash
# 编译私有版本 teamd / libteam 到隔离目录（默认 /opt/libteam-dev），绝不覆盖系统 /usr/bin/teamd
# 用法：
#   bash scripts/build-teamd.sh          # 首次完整构建（含安装编译依赖 + autogen + configure + make install）
#   bash scripts/build-teamd.sh --fast   # 日常改 C/H 代码后的秒级增量编译（保留编译缓存，仅同步源码重编）

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=load-lab-env.sh
source "$SCRIPT_DIR/load-lab-env.sh"

SRC_ORIGIN="$REPO_ROOT/$LIBTEAM_SRC_SUBDIR"
SRC="$LIBTEAM_BUILD_DIR"
PREFIX="$LIBTEAM_PREFIX"
STAMP="sonic-lab-$(date +%Y%m%d)"
MODE="${1:-full}"

if [[ ! -f "$SRC_ORIGIN/configure.ac" ]]; then
  bash "$SCRIPT_DIR/fetch-sources.sh" host
fi

killall teamd 2>/dev/null || true

install_build_deps() {
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq
    apt-get install -y \
      gcc make autoconf automake libtool pkg-config \
      libjansson-dev libdaemon-dev libdbus-1-dev \
      libnl-3-dev libnl-genl-3-dev libnl-cli-3-dev libnl-route-3-dev
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y \
      gcc make autoconf automake libtool pkgconf-pkg-config \
      jansson-devel libdaemon-devel dbus-devel libnl3-devel
  else
    echo "WARN: 未识别的包管理器，请确保已手动安装 autoconf/automake/libtool/jansson/libdaemon/dbus/libnl3 开发包。"
  fi
}

sync_sources() {
  mkdir -p "$SRC"
  tar -C "$SRC_ORIGIN" --exclude .git -cf - . | tar -C "$SRC" -xf -
  # 若全新克隆环境中子模块尚未打入 [MY-LACP] 示例补丁，自动从仓库 patches/ 应用
  if [[ -f "$REPO_ROOT/patches/libteam-my-lacp.patch" ]] && ! grep -q '\[MY-LACP\]' "$SRC/teamd/teamd_runner_lacp.c" 2>/dev/null; then
    patch -d "$SRC" -p1 < "$REPO_ROOT/patches/libteam-my-lacp.patch" || true
  fi
  find "$SRC" -type f \( -name '*.c' -o -name '*.h' -o -name '*.am' -o -name '*.ac' -o -name '*.in' -o -name '*.sh' \) \
    -exec sed -i 's/\r$//' {} +
}

if [[ "$MODE" == "--fast" && -f "$SRC/Makefile" ]]; then
  echo "==== [FAST INCREMENTAL BUILD] 仅同步变更的 .c/.h 源码到 $SRC ===="
  (cd "$SRC_ORIGIN" && find . -path './.git' -prune -o -type f \( -name '*.c' -o -name '*.h' \) -print0 | tar --null -T - -cf -) \
    | tar -C "$SRC" -xf -
  # 仅对含 CRLF 的文件执行原地去回车，保留未修改文件的 mtime 以实现真正的单文件增量编译
  while IFS= read -r -d '' f; do
    if grep -q $'\r' "$f" 2>/dev/null; then
      sed -i 's/\r$//' "$f"
    fi
  done < <(find "$SRC" -type f \( -name '*.c' -o -name '*.h' \) -print0)
  cd "$SRC"
else
  echo "==== [FULL BUILD] 准备编译依赖并全量构建到 $PREFIX ===="
  install_build_deps
  rm -rf "$SRC"
  sync_sources
  cd "$SRC"
  # 注入可见编译时间戳标记，便于与发行版自带二进制区分
  sed -i "s/This program is not intended to be run as root./This program is not intended to be run as root. [$STAMP]/" teamd/teamd.c
  ./autogen.sh
  ./configure --prefix="$PREFIX" --disable-silent-rules
fi

make -j"$(nproc)"
make install

echo "==== BUILD_OK ($STAMP) ===="
if [[ -x /usr/bin/teamd ]]; then
  echo "system : $(/usr/bin/teamd --version 2>&1 | head -n 1)"
fi
echo "private: $PREFIX/bin/teamd ($("$PREFIX/bin/teamd" --version 2>&1 | head -n 1))"
ldd "$PREFIX/bin/teamd" | grep libteam || true
echo ""
echo "提示：lab.env 中默认 USE_CUSTOM_TEAMD=auto，实验台与实验脚本会自动优先使用 $PREFIX/bin/teamd。"
echo "若在当前交互终端手动运行 teamd，可执行："
echo "  export PATH=$PREFIX/bin:\$PATH"
echo "  export LD_LIBRARY_PATH=$PREFIX/lib:\${LD_LIBRARY_PATH:-}"
