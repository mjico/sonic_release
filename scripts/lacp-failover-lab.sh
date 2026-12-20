#!/bin/bash
# 实验 A 进阶：LAG 持续流量负载分担与断线/恢复演练脚本
# 用法（WSL Ubuntu root）：
#   bash /mnt/d/sonic_release/scripts/lacp-failover-lab.sh setup         # 1. 建拓扑(开 -g 日志 + L4 哈希)
#   bash /mnt/d/sonic_release/scripts/lacp-failover-lab.sh traffic-start # 2. 后台持续发流 (200 pkt/s, 32条UDP流)
#   bash /mnt/d/sonic_release/scripts/lacp-failover-lab.sh watch         # 3. 终端实时观察各口 pps 与总包数
#   bash /mnt/d/sonic_release/scripts/lacp-failover-lab.sh down1         # 4. 拔掉第1条线 (peer-eth0 down)
#   bash /mnt/d/sonic_release/scripts/lacp-failover-lab.sh down2         # 5. 拔掉第2条线 (peer-eth1 down, 全断)
#   bash /mnt/d/sonic_release/scripts/lacp-failover-lab.sh up1           # 6. 恢复第1条线 (peer-eth0 up)
#   bash /mnt/d/sonic_release/scripts/lacp-failover-lab.sh up2           # 7. 恢复第2条线 (peer-eth1 up, 恢复双线分担)
#   bash /mnt/d/sonic_release/scripts/lacp-failover-lab.sh traffic-stop  # 停止发流
#   bash /mnt/d/sonic_release/scripts/lacp-failover-lab.sh clean         # 清理全部实验进程与 netns

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "$SCRIPT_DIR/load-lab-env.sh" ]]; then
  # shellcheck source=load-lab-env.sh
  source "$SCRIPT_DIR/load-lab-env.sh"
fi

PID_RX="/tmp/lacp_udp_sink.pid"
PID_TX="/tmp/lacp_udp_gen.pid"

stop_traffic() {
  for pf in "$PID_TX" "$PID_RX"; do
    if [ -f "$pf" ]; then
      kill "$(cat "$pf")" 2>/dev/null || true
      rm -f "$pf"
    fi
  done
  pkill -f "LACP_LAB_UDP_GEN" 2>/dev/null || true
  pkill -f "LACP_LAB_UDP_SINK" 2>/dev/null || true
}

do_clean() {
  stop_traffic
  for ns in sw peer; do
    if ip netns list | awk '{print $1}' | grep -qx "$ns"; then
      pids=$(ip netns pids "$ns" 2>/dev/null || true)
      [ -n "$pids" ] && kill $pids 2>/dev/null || true
      ip netns del "$ns" 2>/dev/null || true
    fi
  done
  rm -f /var/run/teamd/PortChannel0001.pid /var/run/teamd/PortChannel0001.sock /var/run/teamd/pc0.pid /var/run/teamd/pc0.sock
  ip link del sw-eth0 2>/dev/null || true
  ip link del sw-eth1 2>/dev/null || true
  echo "[OK] 已清理实验 A 的 teamd、流量进程与 sw/peer 命名空间。"
}

do_setup() {
  do_clean >/dev/null

  ip netns add sw
  ip netns add peer
  ip netns exec sw ip link set lo up
  ip netns exec peer ip link set lo up

  ip link add sw-eth0 type veth peer name peer-eth0
  ip link add sw-eth1 type veth peer name peer-eth1
  ip link set sw-eth0 netns sw
  ip link set sw-eth1 netns sw
  ip link set peer-eth0 netns peer
  ip link set peer-eth1 netns peer

  # 成员口入组前必须为 down
  ip netns exec sw ip link set sw-eth0 down
  ip netns exec sw ip link set sw-eth1 down
  ip netns exec peer ip link set peer-eth0 down
  ip netns exec peer ip link set peer-eth1 down

  # 关键1：加 -g 开启详细调试日志（可看到 Selecting/Unselecting LACP port、enabling/disabling port）
  # 关键2：配置 tx_hash 含 "udp"（否则默认只看 MAC+IP，单对主机不会分流到两条线）
  SW_CFG='{"device":"PortChannel0001","runner":{"name":"lacp","active":true,"fast_rate":true,"min_ports":1,"tx_hash":["eth","ipv4","udp"]}}'
  PEER_CFG='{"device":"pc0","runner":{"name":"lacp","active":true,"fast_rate":true,"min_ports":1,"tx_hash":["eth","ipv4","udp"]}}'

  ip netns exec sw teamd -g -d -t PortChannel0001 -c "$SW_CFG"
  ip netns exec peer teamd -g -d -t pc0 -c "$PEER_CFG"

  # 聚合口必须先 UP 才会发 LACPDU
  ip netns exec sw ip link set PortChannel0001 up
  ip netns exec peer ip link set pc0 up

  ip netns exec sw teamdctl PortChannel0001 port config update sw-eth0 '{"lacp_key":1001,"link_watch":{"name":"ethtool"}}'
  ip netns exec sw teamdctl PortChannel0001 port add sw-eth0
  ip netns exec sw teamdctl PortChannel0001 port config update sw-eth1 '{"lacp_key":1001,"link_watch":{"name":"ethtool"}}'
  ip netns exec sw teamdctl PortChannel0001 port add sw-eth1

  ip netns exec peer teamdctl pc0 port config update peer-eth0 '{"lacp_key":1,"link_watch":{"name":"ethtool"}}'
  ip netns exec peer teamdctl pc0 port add peer-eth0
  ip netns exec peer teamdctl pc0 port config update peer-eth1 '{"lacp_key":1,"link_watch":{"name":"ethtool"}}'
  ip netns exec peer teamdctl pc0 port add peer-eth1

  # 配置三层地址
  ip netns exec sw ip addr replace 10.0.0.1/24 dev PortChannel0001
  ip netns exec peer ip addr replace 10.0.0.2/24 dev pc0

  echo "等待 LACP 双成员协商完成..."
  for _ in $(seq 1 20); do
    cnt=$(ip netns exec sw teamdctl PortChannel0001 state dump | grep -c '"selected": true' || true)
    if [ "$cnt" -ge 2 ]; then
      break
    fi
    sleep 0.5
  done

  # 预热 ARP，防止打流首包触发广播影响观察
  ip netns exec sw ping -c 2 -W 1 10.0.0.2 >/dev/null 2>&1 || true

  echo "===== SW (PortChannel0001) ====="
  ip netns exec sw teamdctl PortChannel0001 state view
  echo "[OK] 拓扑与 LACP 已就绪 (10.0.0.1 -> 10.0.0.2)。"
}

start_traffic() {
  stop_traffic
  # 对端静默接收器（监听 UDP 10000，避免产生 ICMP Port Unreachable 干扰反向计数）
  setsid ip netns exec peer python3 -c '
# LACP_LAB_UDP_SINK
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 10000))
while True:
    s.recvfrom(2048)
' </dev/null >/dev/null 2>&1 &
  echo $! > "$PID_RX"

  # 发送端：32 个固定源端口轮流向 10.0.0.2:10000 发包，总速率约 200 pkt/s
  # 全链路全断时 sendto 可能抛 ENETUNREACH/EAGAIN，捕获后继续发，模拟真实业务持续冲击
  setsid ip netns exec sw python3 -c '
# LACP_LAB_UDP_GEN
import socket, time
socks = []
for i in range(32):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("10.0.0.1", 20000 + i))
    s.setblocking(False)
    socks.append(s)
payload = b"Sonic-LAG-Test-" + b"X" * 100
dst = ("10.0.0.2", 10000)
seq = 0
while True:
    t0 = time.monotonic()
    for _ in range(20):
        s = socks[seq & 31]
        seq += 1
        try:
            s.sendto(payload, dst)
        except OSError:
            pass
    dt = 0.1 - (time.monotonic() - t0)
    if dt > 0:
        time.sleep(dt)
' </dev/null >/dev/null 2>&1 &
  echo $! > "$PID_TX"

  echo "[OK] 持续 UDP 流量已启动：sw(10.0.0.1:20000~20031) -> peer(10.0.0.2:10000)，约 200 pkt/s。"
}

watch_counters() {
  python3 - <<'PY'
import subprocess, time

IFACES = [
    ("sw", "PortChannel0001", "SW 聚合口"),
    ("sw", "sw-eth0",         "SW 成员线1"),
    ("sw", "sw-eth1",         "SW 成员线2"),
    ("peer", "pc0",           "PEER 聚合口"),
    ("peer", "peer-eth0",     "PEER 成员线1"),
    ("peer", "peer-eth1",     "PEER 成员线2"),
]

def read_stats():
    res = {}
    for ns, ifn, _ in IFACES:
        cmd = f"ip netns exec {ns} sh -c 'cat /sys/class/net/{ifn}/operstate /sys/class/net/{ifn}/carrier /sys/class/net/{ifn}/statistics/tx_packets /sys/class/net/{ifn}/statistics/rx_packets /sys/class/net/{ifn}/statistics/tx_dropped 2>/dev/null'"
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        parts = p.stdout.strip().splitlines()
        if len(parts) >= 5:
            res[(ns, ifn)] = {
                "oper": parts[0],
                "carrier": "UP" if parts[1] == "1" else "DOWN",
                "tx": int(parts[2]),
                "rx": int(parts[3]),
                "drop": int(parts[4]),
            }
    return res

prev = read_stats()
t_prev = time.monotonic()
try:
    while True:
        time.sleep(1.0)
        curr = read_stats()
        t_now = time.monotonic()
        dt = max(t_now - t_prev, 0.001)
        print("\033[2J\033[H", end="")
        print(f"=== LAG 实时端口流量计数 ({time.strftime('%H:%M:%S')}) · 按 Ctrl+C 退出观察 ===")
        print(f"{'命名空间':<6} {'接口':<17} {'说明':<10} {'物理载波':<8} {'TX pkt/s':>10} {'RX pkt/s':>10} {'累计 TX':>11} {'累计 RX':>11} {'TX Drop':>9}")
        print("-" * 102)
        for ns, ifn, desc in IFACES:
            c = curr.get((ns, ifn))
            p = prev.get((ns, ifn))
            if not c or not p:
                print(f"{ns:<6} {ifn:<17} (接口不存在，请先运行 setup)")
                continue
            tx_pps = (c["tx"] - p["tx"]) / dt
            rx_pps = (c["rx"] - p["rx"]) / dt
            print(f"{ns:<6} {ifn:<17} {desc:<10} {c['carrier']:<8} {tx_pps:>10.1f} {rx_pps:>10.1f} {c['tx']:>11} {c['rx']:>11} {c['drop']:>9}")
        prev, t_prev = curr, t_now
except KeyboardInterrupt:
    print("\n已退出观察。")
PY
}

cmd="${1:-help}"
case "$cmd" in
  setup)         do_setup ;;
  traffic-start) start_traffic ;;
  traffic-stop)  stop_traffic; echo "[OK] 已停止背景流量。" ;;
  watch)         watch_counters ;;
  down1)
    logger -t LAB_ACTION ">>> [动作] 断开第1条线: peer-eth0 down (模拟拔掉线1)"
    ip netns exec peer ip link set peer-eth0 down
    echo "[动作完成] 已断开第1条线 (peer-eth0 down -> sw-eth0 丢失载波)。"
    ;;
  down2)
    logger -t LAB_ACTION ">>> [动作] 断开第2条线: peer-eth1 down (模拟2条线全断)"
    ip netns exec peer ip link set peer-eth1 down
    echo "[动作完成] 已断开第2条线 (peer-eth1 down -> 2条线全断，PortChannel 失载波)。"
    ;;
  up1)
    logger -t LAB_ACTION ">>> [动作] 恢复第1条线: peer-eth0 up (模拟插回线1)"
    ip netns exec peer ip link set peer-eth0 up
    echo "[动作完成] 已恢复第1条线 (peer-eth0 up)。"
    ;;
  up2)
    logger -t LAB_ACTION ">>> [动作] 恢复第2条线: peer-eth1 up (模拟2条线全部恢复)"
    ip netns exec peer ip link set peer-eth1 up
    echo "[动作完成] 已恢复第2条线 (peer-eth1 up)。"
    ;;
  status)
    ip netns exec sw teamdctl PortChannel0001 state view
    ;;
  clean)         do_clean ;;
  *)
    echo "用法: bash $0 {setup|traffic-start|traffic-stop|watch|down1|down2|up1|up2|status|clean}"
    exit 1
    ;;
esac
