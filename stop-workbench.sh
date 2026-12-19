#!/bin/bash
# 一键停止可视化网络实验工作台
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec bash "$ROOT_DIR/start-workbench.sh" --stop
