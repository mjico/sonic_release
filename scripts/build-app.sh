#!/bin/bash
# 统一 SONiC APP 编译与排错复现入口（封装 scripts/sonic_app_build.py）
#
# 支持组件：iccpd | teamd | mclagsyncd | orchagent
# 用法：
#   sudo bash scripts/build-app.sh <app>               # 全量编译并记录产物指纹
#   sudo bash scripts/build-app.sh <app> --fast        # 秒级增量编译（仅重编改动的 C/C++ 文件）
#   sudo bash scripts/build-app.sh <app> --verbose     # 开启 V=1 输出完整 gcc/g++ 编译与链接命令行
#   sudo bash scripts/build-app.sh <app> --clean       # 清理该组件构建缓存
#   sudo bash scripts/build-app.sh <app> --print-cmd   # 仅打印底层完整编译与排错命令，不执行
#   sudo bash scripts/build-app.sh <app> --shell       # 一键进入该组件的编译环境交互式终端手动跑 make

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ $# -lt 1 || "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  sed -n '2,12p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit 0
fi

APP="$1"
shift || true

dispatch_direct() {
  case "$APP" in
    iccpd)      exec bash "$SCRIPT_DIR/build-iccpd.sh" "$@" ;;
    teamd)      exec bash "$SCRIPT_DIR/build-sonic-teamd.sh" "$@" ;;
    mclagsyncd) exec bash "$SCRIPT_DIR/build-swss-app.sh" mclagsyncd "$@" ;;
    orchagent)  exec bash "$SCRIPT_DIR/build-swss-app.sh" orchagent "$@" ;;
    *) echo "未知组件: $APP (可选: iccpd | teamd | mclagsyncd | orchagent)" >&2; exit 2 ;;
  esac
}

for arg in "$@"; do
  if [[ "$arg" == "--print-cmd" || "$arg" == "--dry-run" || "$arg" == "--shell" ]]; then
    dispatch_direct "$@"
  fi
done

exec python3 -u "$SCRIPT_DIR/sonic_app_build.py" build "$APP" "$@"
