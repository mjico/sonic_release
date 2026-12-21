#!/bin/bash
# 为 Windows WSL2 编译内建 TEAM 和 LOADBALANCE 的自定义内核
# 原生 Linux 发行版自带 team.ko 模块，无需运行此脚本。

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=load-lab-env.sh
source "$SCRIPT_DIR/load-lab-env.sh"

if ! is_wsl_env; then
  echo "[SKIP] 检测到当前为原生 Linux 环境 ($(uname -r))，发行版内核通常已自带 team 模块，无需编译 WSL2 内核。"
  echo "       执行 python3 -B \"$SCRIPT_DIR/team_kernel.py\" 检查 TEAM 和 LOADBALANCE。"
  exit 0
fi

# 自动解析输出路径（探测当前 Windows 登录用户目录，不再硬编码用户名）
if [[ "$WSL_KERNEL_OUT" == "auto" ]]; then
  # sudo 的 secure_path 通常不包含 Windows 目录；保留原有 PATH，不整体继承用户环境。
  if command -v wslpath >/dev/null 2>&1 &&
     CMD_EXE="$(command -v cmd.exe || wslpath -u 'C:\Windows\System32\cmd.exe' 2>/dev/null)" &&
     [[ -x "$CMD_EXE" ]] &&
     WIN_PROFILE="$("$CMD_EXE" /d /c 'echo %USERPROFILE%' 2>/dev/null | tr -d '\r\n')" &&
     [[ "$WIN_PROFILE" == [a-zA-Z]:\\* ]] &&
     WSL_PROFILE="$(wslpath -u "$WIN_PROFILE" 2>/dev/null)" &&
     [[ "$WSL_PROFILE" == /* ]]; then
    OUT_BZIMAGE="$WSL_PROFILE/wsl-kernel/bzImage-team"
    WIN_BZIMAGE="${WIN_PROFILE}\\wsl-kernel\\bzImage-team"
  else
    echo "FAIL: WSL_KERNEL_OUT=auto，无法读取或转换 Windows 用户目录。请检查 WSL 互操作和 wslpath。" >&2
    echo "也可在 $REPO_ROOT/lab.env 中只保留一项：WSL_KERNEL_OUT=/mnt/c/Users/<Windows用户名>/wsl-kernel/bzImage-team" >&2
    exit 1
  fi
else
  OUT_BZIMAGE="$WSL_KERNEL_OUT"
  WIN_BZIMAGE="$(wslpath -w "$OUT_BZIMAGE" 2>/dev/null || true)"
fi

# 在安装、下载和编译前试写同目录的临时文件，不截断已有内核。
output_error() {
  echo "FAIL: WSL_KERNEL_OUT=$OUT_BZIMAGE：$1。" >&2
  echo "请检查 Windows 盘挂载、wslpath 和写权限；在 $REPO_ROOT/lab.env 指定文件路径，例如 WSL_KERNEL_OUT=/mnt/c/Users/<Windows用户名>/wsl-kernel/bzImage-team" >&2
  exit 1
}
[[ "$OUT_BZIMAGE" == /* && "$OUT_BZIMAGE" != */ && "$WIN_BZIMAGE" == [a-zA-Z]:\\* ]] ||
  output_error "需要能转换为 Windows 盘符路径的绝对文件名"
if [[ -L "$OUT_BZIMAGE" || ( -e "$OUT_BZIMAGE" && ( ! -f "$OUT_BZIMAGE" || ! -w "$OUT_BZIMAGE" ) ) ]]; then
  output_error "目标是链接、目录或不可写的文件"
fi
out_dir="$(dirname -- "$OUT_BZIMAGE")"
mkdir -p -- "$out_dir" || output_error "无法创建输出目录"
probe="$(mktemp -- "$out_dir/.bzImage-team.XXXXXXXX")" || output_error "无法写入输出目录"
rm -f -- "$probe" || output_error "无法删除试写文件 $probe"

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

make olddefconfig KCONFIG_CONFIG="$CFG"
echo "=== NET_TEAM after olddefconfig ==="
grep NET_TEAM "$CFG" || true
echo "LACP 由用户态 teamd 实现，内核使用 TEAM 的 loadbalance 模式。"
missing=()
for option in CONFIG_NET_TEAM CONFIG_NET_TEAM_MODE_LOADBALANCE; do
  if ! grep -Fxq "$option=y" "$CFG"; then
    missing+=("$option=y")
  fi
done
if ((${#missing[@]})); then
  {
    echo "KERNEL_BUILD_FAIL: $PWD/$CFG 缺少内建配置：${missing[*]}（仅安装 bzImage，不能用 =m）。"
    echo "1. 检查源码是否支持 TEAM 和 LOADBALANCE："
    printf "   sudo grep -E '(menu)?config NET_TEAM(_MODE_LOADBALANCE)?$' %q\n" "$PWD/drivers/net/team/Kconfig"
    echo "2. 若缺少定义，在 $REPO_ROOT/lab.env 将 WSL_KERNEL_SRC_DIR 指向新的空目录，选择支持 TEAM 的 WSL_KERNEL_TAG。"
    echo "   若定义齐全，检查 $PWD/$CFG 中 CONFIG_NET、CONFIG_NETDEVICES 是否为 y。"
    printf '3. 修正后重试：sudo bash %q\n' "$REPO_ROOT/scripts/build-wsl-kernel.sh"
  } >&2
  exit 1
fi

make -j"$(nproc)" KCONFIG_CONFIG="$CFG"
install -T -m 644 arch/x86/boot/bzImage "$OUT_BZIMAGE"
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
