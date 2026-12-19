#!/bin/bash
# 为 Windows WSL2 编译开启了 CONFIG_NET_TEAM / LACP 的自定义内核
# 原生 Linux 发行版自带 team.ko 模块，无需运行此脚本。

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=load-lab-env.sh
source "$SCRIPT_DIR/load-lab-env.sh"

if ! is_wsl_env; then
  echo "[SKIP] 检测到当前为原生 Linux 环境 ($(uname -r))，发行版内核通常已自带 team 模块，无需编译 WSL2 内核。"
  echo "       直接执行: modprobe team && lsmod | grep team 验证即可。"
  exit 0
fi

# 自动解析输出路径（探测当前 Windows 登录用户目录，不再硬编码用户名）
if [[ "$WSL_KERNEL_OUT" == "auto" ]]; then
  if command -v cmd.exe >/dev/null 2>&1 && command -v wslpath >/dev/null 2>&1; then
    WIN_PROFILE="$(cmd.exe /c "echo %USERPROFILE%" 2>/dev/null | tr -d '\r\n')"
    WSL_PROFILE="$(wslpath -u "$WIN_PROFILE")"
    OUT_BZIMAGE="$WSL_PROFILE/wsl-kernel/bzImage-team"
    WIN_BZIMAGE="${WIN_PROFILE}\\wsl-kernel\\bzImage-team"
  else
    echo "FAIL: 无法自动探测 Windows 用户目录，请在 lab.env 中显式设置 WSL_KERNEL_OUT=/mnt/c/Users/<用户名>/wsl-kernel/bzImage-team"
    exit 1
  fi
else
  OUT_BZIMAGE="$WSL_KERNEL_OUT"
  WIN_BZIMAGE="$(wslpath -w "$OUT_BZIMAGE" 2>/dev/null || echo "$OUT_BZIMAGE")"
fi

if command -v apt-get >/dev/null 2>&1; then
  apt-get update -qq
  apt-get install -y build-essential flex bison dwarves libssl-dev libelf-dev bc python3 git pahole cpio
fi

# 若内核源码目录不存在，按当前 WSL 内核版本自动浅克隆微软官方仓库
if [[ ! -d "$WSL_KERNEL_SRC_DIR/.git" ]]; then
  if [[ "$WSL_KERNEL_TAG" == "auto" ]]; then
    KVER="$(uname -r | sed -E 's/-microsoft.*//')"
    TAG="linux-msft-wsl-${KVER}"
  else
    TAG="$WSL_KERNEL_TAG"
  fi
  echo "==== 正在拉取 WSL2-Linux-Kernel ($TAG) 到 $WSL_KERNEL_SRC_DIR ===="
  mkdir -p "$(dirname "$WSL_KERNEL_SRC_DIR")"
  if ! git clone --depth 1 --branch "$TAG" https://github.com/microsoft/WSL2-Linux-Kernel.git "$WSL_KERNEL_SRC_DIR"; then
    echo "WARN: 未找到精确 Tag $TAG，回退克隆默认主分支 linux-msft-wsl-6.6.y ..."
    git clone --depth 1 --branch linux-msft-wsl-6.6.y https://github.com/microsoft/WSL2-Linux-Kernel.git "$WSL_KERNEL_SRC_DIR"
  fi
fi

cd "$WSL_KERNEL_SRC_DIR"
CFG=Microsoft/config-wsl
./scripts/config --file "$CFG" --enable CONFIG_NET_TEAM
./scripts/config --file "$CFG" --enable CONFIG_NET_TEAM_MODE_BROADCAST
./scripts/config --file "$CFG" --enable CONFIG_NET_TEAM_MODE_ROUNDROBIN
./scripts/config --file "$CFG" --enable CONFIG_NET_TEAM_MODE_RANDOM
./scripts/config --file "$CFG" --enable CONFIG_NET_TEAM_MODE_ACTIVEBACKUP
./scripts/config --file "$CFG" --enable CONFIG_NET_TEAM_MODE_LOADBALANCE
./scripts/config --file "$CFG" --enable CONFIG_NET_TEAM_MODE_LACP

make olddefconfig KCONFIG_CONFIG="$CFG"
echo "=== NET_TEAM after olddefconfig ==="
grep NET_TEAM "$CFG"
if ! grep -q '^CONFIG_NET_TEAM=y' "$CFG" || ! grep -q '^CONFIG_NET_TEAM_MODE_LACP=y' "$CFG"; then
  echo "KERNEL_BUILD_FAIL: CONFIG_NET_TEAM / CONFIG_NET_TEAM_MODE_LACP 未成功开启"
  exit 1
fi

make -j"$(nproc)" KCONFIG_CONFIG="$CFG"
install -D -m 644 arch/x86/boot/bzImage "$OUT_BZIMAGE"
ls -lh "$OUT_BZIMAGE"

WIN_BZIMAGE_ESCAPED="${WIN_BZIMAGE//\\/\\\\}"
echo ""
echo "==================== KERNEL_BUILD_OK ===================="
echo "请将以下两行写入 Windows 的 %USERPROFILE%\\.wslconfig 文件中："
echo ""
echo "[wsl2]"
echo "kernel=${WIN_BZIMAGE_ESCAPED}"
echo ""
echo "然后在 Windows PowerShell 执行 'wsl --shutdown' 再重新进入 WSL 即可生效！"
echo "========================================================="
