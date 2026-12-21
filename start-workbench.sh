#!/bin/bash
# ==============================================================================
# 通用可视化网络实验工作台 — 根目录一键启动 / 停止 / 状态管理脚本 (Linux & WSL2 通用)
#
# 用法：
#   sudo bash start-workbench.sh               # 后台守护启动 Web 实验台 (默认 8765 端口)
#   sudo bash start-workbench.sh --fg          # 前台启动 (Ctrl+C 退出)
#   sudo bash start-workbench.sh --status      # 查看当前运行状态与监听端口
#   sudo bash start-workbench.sh --stop        # 停止实验台服务
#   sudo bash start-workbench.sh --restart     # 重启 Web 服务并检查 HTTP
#   sudo bash start-workbench.sh --enable-boot # 注册 systemd 自启 (WSL/Linux 启动自动拉起)
# ==============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export _WB_CMD_LOGGED=1
source "$ROOT_DIR/scripts/load-lab-env.sh"

PORT="${LAB_WEB_PORT:-8765}"
HOST="${LAB_WEB_HOST:-127.0.0.1}"
LOG_DIR="$ROOT_DIR/logs"
RUNTIME_LOG="/tmp/wsl-syslog-web.log"
SERVICE_NAME="sonic-net-workbench"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"

ACTION="${1:---start}"

check_http_alive() {
  curl -s -o /dev/null --max-time 1.5 -w "%{http_code}" "http://127.0.0.1:${PORT}/" 2>/dev/null || echo "000"
}

has_systemd() {
  [[ "$(ps -p 1 -o comm= 2>/dev/null || true)" == "systemd" ]] && command -v systemctl >/dev/null 2>&1
}

require_root() {
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "错误：实验台操控 ip netns / teamd / tcpdump 需要 root 权限，请执行："
    echo "  sudo bash start-workbench.sh $*"
    exit 1
  fi
}

do_stop() {
  require_root "--stop"
  if has_systemd && systemctl list-unit-files "${SERVICE_NAME}.service" >/dev/null 2>&1; then
    systemctl stop "${SERVICE_NAME}.service" 2>/dev/null || true
  fi
  if command -v fuser >/dev/null 2>&1; then
    fuser -k "${PORT}/tcp" >/dev/null 2>&1 || true
  fi
  pkill -f "scripts/wsl-syslog-web.py" >/dev/null 2>&1 || true
  sleep 0.3
  echo "[OK] 已停止端口 ${PORT} 上的网络实验工作台服务。"
}

do_status() {
  local code
  code="$(check_http_alive)"
  if [[ "$code" == "200" ]]; then
    echo "[RUNNING] 网络实验工作台正在运行 (HTTP 200)"
    echo "  - 实验工作台 : http://127.0.0.1:${PORT}/"
    echo "  - 总导航门户 : http://127.0.0.1:${PORT}/docs/"
    echo "  - 服务日志   : ${RUNTIME_LOG}"
    echo "  - 命令审计本 : ${RESOLVED_CMD_LOG}"
    ss -tulnp 2>/dev/null | grep ":${PORT} " || true
    return 0
  else
    echo "[STOPPED] 端口 ${PORT} 当前未响应 (HTTP ${code})"
    return 1
  fi
}

install_systemd_unit() {
  cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=SONiC & Linux Visual Network Lab Workbench
After=network.target rsyslog.service

[Service]
Type=simple
User=root
WorkingDirectory=${ROOT_DIR}
ExecStart=/usr/bin/python3 ${ROOT_DIR}/scripts/wsl-syslog-web.py --host ${HOST} --port ${PORT}
Restart=on-failure
RestartSec=2
StandardOutput=append:${RUNTIME_LOG}
StandardError=append:${RUNTIME_LOG}

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable "${SERVICE_NAME}.service" >/dev/null 2>&1 || true
}

prepare_runtime() {
  mkdir -p "$LOG_DIR"
  if [[ -f "$RUNTIME_LOG" ]]; then
    local rsize
    rsize="$(stat -c '%s' "$RUNTIME_LOG" 2>/dev/null || echo 0)"
    if [[ "$rsize" -ge $((10 * 1024 * 1024)) ]]; then
      mv -f "$RUNTIME_LOG" "${RUNTIME_LOG}.1" 2>/dev/null || : > "$RUNTIME_LOG"
    fi
  fi
  for mod in team team_mode_loadbalance 8021q bridge vxlan vrf; do
    modprobe "$mod" 2>/dev/null || true
  done
  if has_systemd; then
    systemctl start rsyslog 2>/dev/null || true
  elif command -v service >/dev/null 2>&1; then
    service rsyslog start 2>/dev/null || true
  fi
}

case "$ACTION" in
  --stop|stop)
    do_stop
    exit 0
    ;;
  --status|status)
    do_status
    exit $?
    ;;
  --fg|fg)
    require_root "--fg"
    do_stop >/dev/null 2>&1 || true
    prepare_runtime
    echo ">>> 前台启动网络实验工作台 (http://127.0.0.1:${PORT}/) ..."
    exec python3 "$ROOT_DIR/scripts/wsl-syslog-web.py" --host "$HOST" --port "$PORT"
    ;;
  --enable-boot)
    require_root "--enable-boot"
    if ! has_systemd; then
      echo "当前环境未启用 systemd，无法注册开机自启，请直接使用 sudo bash start-workbench.sh"
      exit 1
    fi
    prepare_runtime
    install_systemd_unit
    systemctl restart "${SERVICE_NAME}.service"
    sleep 1
    do_status
    echo "[OK] 已开启 systemd 自启 (${SERVICE_NAME}.service)，后续 WSL/Linux 启动时将自动拉起 8765 服务！"
    exit 0
    ;;
  --start|start|""|--restart|restart)
    require_root "$ACTION"
    if [[ "$ACTION" == *restart ]]; then
      if has_systemd; then
        systemctl restart "${SERVICE_NAME}.service"
      else
        # Only stop this checkout's listener, not arbitrary processes on the port.
        for pid in $(fuser "${PORT}/tcp" 2>/dev/null || true); do
          if grep -Fxzq -- "$ROOT_DIR/scripts/wsl-syslog-web.py" "/proc/$pid/cmdline"; then
            kill -TERM "$pid"
            for _ in {1..50}; do
              kill -0 "$pid" 2>/dev/null || break
              sleep 0.1
            done
          fi
        done
        if ! command -v fuser >/dev/null || fuser "${PORT}/tcp" >/dev/null 2>&1; then
          echo "[ERROR] 缺少 fuser 或端口 ${PORT} 仍被占用，已取消重启。"
          exit 1
        fi
        setsid python3 "$ROOT_DIR/scripts/wsl-syslog-web.py" --host "$HOST" --port "$PORT" </dev/null >>"$RUNTIME_LOG" 2>&1 &
      fi
    elif [[ "$(check_http_alive)" == "200" ]]; then
      do_status
      exit 0
    else
      prepare_runtime
      : > "$RUNTIME_LOG"
      if has_systemd; then
        install_systemd_unit
        systemctl restart "${SERVICE_NAME}.service"
      else
        if command -v fuser >/dev/null 2>&1; then
          fuser -k "${PORT}/tcp" >/dev/null 2>&1 || true
        fi
        setsid python3 "$ROOT_DIR/scripts/wsl-syslog-web.py" --host "$HOST" --port "$PORT" </dev/null >>"$RUNTIME_LOG" 2>&1 &
      fi
    fi

    for _ in 1 2 3 4 5 6; do
      if [[ "$(check_http_alive)" == "200" ]]; then
        do_status
        exit 0
      fi
      sleep 0.5
    done

    echo "[ERROR] 服务启动超时，最近日志输出如下："
    tail -n 30 "$RUNTIME_LOG" 2>/dev/null || true
    exit 1
    ;;
  *)
    echo "用法: sudo bash start-workbench.sh [--start | --restart | --fg | --status | --stop | --enable-boot]"
    exit 1
    ;;
esac
