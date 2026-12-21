#!/bin/bash
# ==============================================================================
# 通用可视化网络实验工作台 — 一键安装与环境体检入口 (支持原生 Linux 与 Windows WSL2)
#
# 用法：
#   sudo bash install.sh            # 一键安装系统运行时依赖 + 加载内核模块 + 环境体检
#   sudo bash install.sh --install-base # 最小安装，后续在工作台按实验准备
#   sudo bash install.sh --check    # 命令行体检可能加载模块或创建临时探测接口
# ==============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="${1:---install}"

if [[ "$MODE" == "--check" || "$MODE" == "--install-base" ]]; then
  exec bash "$ROOT_DIR/scripts/setup-env.sh" "$MODE"
elif [[ "$MODE" == "--install" ]]; then
  bash "$ROOT_DIR/scripts/setup-env.sh" --install
  echo ""
  echo "======================================================================"
  echo " 安装完成！可执行以下命令一键启动 Web 实验工作台："
  echo "   sudo bash start-workbench.sh"
  echo " 然后在浏览器访问："
  echo "   工作台主页 : http://127.0.0.1:8765"
  echo "   实操教程页 : http://127.0.0.1:8765/docs/"
  echo "======================================================================"
else
  echo "用法: sudo bash install.sh [--install-base | --install | --check]" >&2
  exit 2
fi
