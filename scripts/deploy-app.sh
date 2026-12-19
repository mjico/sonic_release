#!/bin/bash
# 统一 SONiC APP 容器在线部署与版本回退入口（封装 scripts/sonic_app_build.py）
# 用法：
#   sudo bash scripts/deploy-app.sh iccpd Leaf1             # 升级单节点（自动备份 + 协调重启 + 收敛校验 + 失败回退）
#   sudo bash scripts/deploy-app.sh iccpd Leaf1 Leaf2       # 逐台顺序升级双节点
#   sudo bash scripts/deploy-app.sh iccpd Leaf1 --rollback  # 回退节点到上一备份版本

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ $# -lt 2 ]]; then
  echo "用法: bash scripts/deploy-app.sh <app> <Target...|all> [--rollback] [--no-backup] [--no-verify] [--no-auto-rollback]" >&2
  exit 1
fi

exec python3 -u "$SCRIPT_DIR/sonic_app_build.py" deploy "$@"
