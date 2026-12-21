#!/bin/bash
# ==============================================================================
# 跨平台一键环境体检与依赖初始化脚本（支持 Native Linux 与 Windows WSL2）
#
# 用法：
#   sudo bash scripts/setup-env.sh           # 默认 --check，可能加载模块或临时探测接口
#   sudo bash scripts/setup-env.sh --install-base # 仅启动工作台所需环境，不取源码或镜像
#   sudo bash scripts/setup-env.sh --install # 安装系统依赖包 + 启动 rsyslog + 复检
# ==============================================================================

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=load-lab-env.sh
source "$SCRIPT_DIR/load-lab-env.sh"

ACTION="${1:---check}"

C_GREEN="\033[32m"
C_YELLOW="\033[33m"
C_RED="\033[31m"
C_CYAN="\033[36m"
C_RESET="\033[0m"

PASS_CNT=0
WARN_CNT=0
FAIL_CNT=0

ok()   { echo -e "  ${C_GREEN}[OK]${C_RESET}   $*"; PASS_CNT=$((PASS_CNT + 1)); }
warn() { echo -e "  ${C_YELLOW}[WARN]${C_RESET} $*"; WARN_CNT=$((WARN_CNT + 1)); }
fail() { echo -e "  ${C_RED}[FAIL]${C_RESET} $*"; FAIL_CNT=$((FAIL_CNT + 1)); }
info() { echo -e "${C_CYAN}==> $*${C_RESET}"; }

detect_distro() {
  if [[ -f /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    echo "${PRETTY_NAME:-${NAME:-Linux}}"
  else
    uname -srm
  fi
}

check_kernel_team_support() {
  # 1) 检查 /proc/config.gz (WSL2 常见)
  if [[ -r /proc/config.gz ]] && zcat /proc/config.gz 2>/dev/null | grep -qE '^CONFIG_NET_TEAM=(y|m)'; then
    return 0
  fi
  # 2) 检查 /boot/config-$(uname -r) (原生 Ubuntu/Debian/RHEL 常见)
  if [[ -r "/boot/config-$(uname -r)" ]] && grep -qE '^CONFIG_NET_TEAM=(y|m)' "/boot/config-$(uname -r)" 2>/dev/null; then
    return 0
  fi
  # 3) 尝试 modprobe team
  if modprobe team 2>/dev/null; then
    if [[ -d /sys/module/team ]]; then
      return 0
    fi
  fi
  # 4) 兜底实测（需 root）：创建并立即删除临时探测接口（注意 Linux IFNAMSIZ 上限 15 字符）
  if [[ "$(id -u)" -eq 0 ]]; then
    local probe_if="tmprb$(($$ % 10000))"
    if ip link add "$probe_if" type team >/dev/null 2>&1; then
      ip link del "$probe_if" >/dev/null 2>&1 || true
      return 0
    fi
  fi
  return 1
}

do_install() {
  if [[ "$(id -u)" -ne 0 ]]; then
    echo -e "${C_RED}错误：--install 需要 root 权限，请使用 sudo bash scripts/setup-env.sh --install${C_RESET}"
    exit 1
  fi

  info "1/3 安装系统运行时与二次开发编译依赖..."
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y \
      iproute2 iputils-ping iputils-arping libteam-utils tcpdump frr rsyslog python3 curl git ca-certificates \
      patch rsync gcc make autoconf automake libtool pkg-config \
      libjansson-dev libdaemon-dev libdbus-1-dev \
      libnl-3-dev libnl-genl-3-dev libnl-cli-3-dev libnl-route-3-dev
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y \
      iproute iputils teamd tcpdump frr rsyslog python3 curl git ca-certificates \
      patch rsync gcc make autoconf automake libtool pkgconf-pkg-config \
      jansson-devel libdaemon-devel dbus-devel libnl3-devel
  else
    warn "未识别包管理器 (非 apt/dnf)，请参照 README.md 手动安装依赖包。"
  fi

  info "2/3 按需加载 Linux 网络内核模块 (team / 8021q / bridge / vxlan / vrf)..."
  for mod in team team_mode_lacp 8021q bridge bonding dummy tun vxlan vrf; do
    modprobe "$mod" 2>/dev/null || true
  done
  # docker0 依赖 bridge 模块：开机未加载时 docker.service 会直接失败；sonic-vs 的端口 tap 依赖 tun
  if [[ -d /etc/modules-load.d ]]; then
    printf '%s\n' "# SONiC lab: docker0 needs bridge; sonic-vs needs tun/dummy; M-LAG servers use 8021q/bonding" \
      bridge 8021q bonding dummy tun > /etc/modules-load.d/sonic-lab.conf
  fi

  info "3/3 确保系统日志守护进程运行..."
  if command -v systemctl >/dev/null 2>&1 && [[ "$(ps -p 1 -o comm= 2>/dev/null)" == "systemd" ]]; then
    systemctl enable --now rsyslog 2>/dev/null || true
  elif command -v service >/dev/null 2>&1; then
    service rsyslog start 2>/dev/null || true
  fi
  echo ""
}

if [[ "$ACTION" == "--install-base" ]]; then
  [[ "$(id -u)" == 0 ]] || { echo "请使用 sudo 运行基础安装"; exit 1; }
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update && apt-get install -y python3 iproute2 iputils-ping curl git ca-certificates kmod || exit 1
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y python3 iproute iputils curl git ca-certificates kmod || exit 1
  else
    echo "请手动安装 Python 3.10+、iproute2、ping、curl、git、CA 证书和 kmod"
    exit 1
  fi
  python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else "需要 Python 3.10+")' || exit 1
  echo "基础工具就绪。请运行 sudo python3 -B scripts/wsl-syslog-web.py --host 127.0.0.1，进入顶部「第三方组件管理」。"
  exit 0
elif [[ "$ACTION" == "--install" ]]; then
  do_install
elif [[ "$ACTION" != "--check" ]]; then
  echo "用法: sudo bash $0 [--check | --install-base | --install]"
  exit 1
fi

echo "======================================================================"
echo " SONiC 协议栈实验与二次开发平台 — 环境诊断报告"
echo "======================================================================"

# 1. 平台与权限
info "1. 操作系统与运行平台"
if is_wsl_env; then
  PLAT="Windows WSL2 (${WSL_DISTRO_NAME:-Linux})"
else
  PLAT="Native Linux"
fi
ok "平台类型: $PLAT | 发行版: $(detect_distro) | 内核: $(uname -r)"
if [[ "$(id -u)" -eq 0 ]]; then
  ok "当前用户: root (具备操作 ip netns / teamd / tcpdump 权限)"
else
  warn "当前用户为 $(whoami) (非 root)；启动实验台或跑拓扑脚本时请加 sudo"
fi
if [[ -f "$REPO_ROOT/lab.env" ]]; then
  ok "配置文件: 已加载自定义 $REPO_ROOT/lab.env"
else
  ok "配置文件: 使用默认模板 $REPO_ROOT/lab.env.example (如需定制可 cp lab.env.example lab.env)"
fi

# 2. 内核 CONFIG_NET_TEAM 检查
info "2. Linux 内核网络驱动 (CONFIG_NET_TEAM)"
if check_kernel_team_support; then
  ok "内核已支持 CONFIG_NET_TEAM (team 聚合设备可用)"
else
  if is_wsl_env; then
    fail "当前 WSL2 内核未开启 CONFIG_NET_TEAM！微软默认 WSL2 内核不含 team 驱动。"
    echo "         修复方法: sudo bash scripts/build-wsl-kernel.sh 编译并在 .wslconfig 启用后再重启 WSL"
  else
    fail "当前 Linux 内核未能加载 team 模块。若为 Ubuntu 云镜像请安装: sudo apt install -y linux-modules-extra-\$(uname -r)"
  fi
fi

# 3. Git 子模块检查
info "3. 仓库源码与 Git 子模块"
if [[ -f "$REPO_ROOT/$LIBTEAM_SRC_SUBDIR/configure.ac" ]]; then
  ok "libteam 源码子模块已就绪 ($REPO_ROOT/$LIBTEAM_SRC_SUBDIR)"
else
  warn "未检测到 $LIBTEAM_SRC_SUBDIR/configure.ac (二次开发编译前请运行: bash scripts/fetch-sources.sh host)"
fi

# 4. 核心网络工具
info "4. 核心运行时工具 (Python3 / iproute2 / teamd / tcpdump)"
for cmd_item in "python3:Python3" "ip:iproute2(ip)" "bridge:iproute2(bridge)" "teamd:teamd" "teamdctl:teamdctl" "tcpdump:tcpdump"; do
  bin_name="${cmd_item%%:*}"
  label="${cmd_item#*:}"
  if command -v "$bin_name" >/dev/null 2>&1; then
    ok "$label: $(command -v "$bin_name")"
  else
    fail "缺少 $label (可执行 sudo bash scripts/setup-env.sh --install 自动安装)"
  fi
done

if [[ -x "$LIBTEAM_PREFIX/bin/teamd" ]]; then
  ok "检测到私有二次开发版本 teamd: $LIBTEAM_PREFIX/bin/teamd ($("$LIBTEAM_PREFIX/bin/teamd" --version 2>&1 | head -n1))"
else
  info "   (尚未编译私有 teamd；如需二次开发可执行: sudo bash scripts/build-teamd.sh)"
fi

# 5. FRR 动态路由与日志
info "5. 动态路由 (FRR) 与系统日志"
FRR_RESOLVED="$(python3 -c "import sys; sys.path.insert(0, '$SCRIPT_DIR'); import lab_config; print(lab_config.resolve_frr_bin_dir())" 2>/dev/null || echo "/usr/lib/frr")"
if [[ -x "$FRR_RESOLVED/zebra" ]] && command -v vtysh >/dev/null 2>&1; then
  ok "FRR 路由套件就绪 (守护进程目录: $FRR_RESOLVED, vtysh: $(command -v vtysh))"
else
  warn "未安装 FRR (OSPF/BGP 面板不可用，不影响 L2 VLAN 与 LAG/LACP 实验；可运行 --install 补装)"
fi

if [[ -f /var/log/syslog ]]; then
  ok "系统日志文件: /var/log/syslog"
elif [[ -f /var/log/messages ]]; then
  ok "系统日志文件: /var/log/messages"
elif command -v journalctl >/dev/null 2>&1; then
  warn "未发现 /var/log/syslog，实验台将自动回退使用 journalctl 读取日志 (建议启用 rsyslog 获得最佳毫秒级体验)"
else
  warn "未检测到 rsyslog 或 journalctl，Syslog 面板可能为空"
fi

# 6. 二次开发编译链检查与可选 Docker
info "6. teamd 编译工具链与可选 Docker 环境"
MISSING_BUILD=()
for btool in patch rsync gcc make autoconf automake libtoolize pkg-config; do
  command -v "$btool" >/dev/null 2>&1 || MISSING_BUILD+=("$btool")
done
if [[ ${#MISSING_BUILD[@]} -eq 0 ]]; then
  ok "C / Autotools 编译工具链齐全"
else
  warn "缺少编译工具: ${MISSING_BUILD[*]} (二次开发 teamd 前请运行 --install)"
fi

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  ok "Docker 引擎运行中 (支持 Lab B / 实验 C: docker-sonic-vs)"
  if docker image inspect "$MCLAG_VS_IMAGE" >/dev/null 2>&1; then
    ok "sonic-vs 镜像已加载: $MCLAG_VS_IMAGE"
  elif [[ -f "$SONIC_VS_CACHE_DIR/docker-sonic-vs.gz" ]]; then
    warn "sonic-vs 镜像未加载 (修复: docker load -i $SONIC_VS_CACHE_DIR/docker-sonic-vs.gz)"
  else
    info "   (未下载 sonic-vs 镜像；Lab B / 实验 C 需要时执行: bash scripts/download-sonic-vs.sh)"
  fi
elif command -v docker >/dev/null 2>&1; then
  if ! grep -qw '^bridge' /proc/modules 2>/dev/null; then
    warn "Docker 未运行，且 bridge 模块未加载 (docker0 建不起来)。修复: modprobe bridge && echo bridge > /etc/modules-load.d/sonic-lab.conf && systemctl reset-failed docker && systemctl start docker"
  else
    warn "Docker 已安装但未运行 (修复: systemctl reset-failed docker && systemctl start docker)"
  fi
else
  info "   (可选组件 Docker 未安装；Lab A / Web 实验台 / teamd 二次开发均不依赖 Docker)"
fi

if [[ -f "$ICCPD_PREFIX/bin/iccpd" && -f "$ICCPD_PREFIX/bin/mclagdctl" ]]; then
  ok "M-LAG 实验所需 iccpd 已静态编译: $ICCPD_PREFIX/bin/iccpd"
else
  info "   (实验 C M-LAG 需要先编译 iccpd: sudo bash scripts/build-iccpd.sh)"
fi

echo "----------------------------------------------------------------------"
echo -e " 诊断汇总: ${C_GREEN}${PASS_CNT} 项通过${C_RESET} | ${C_YELLOW}${WARN_CNT} 项提示${C_RESET} | ${C_RED}${FAIL_CNT} 项失败${C_RESET}"
echo "======================================================================"

if [[ "$FAIL_CNT" -gt 0 ]]; then
  exit 1
fi
exit 0
