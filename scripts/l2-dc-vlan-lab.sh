#!/bin/bash
# 数据中心典型二层场景模板：双交换机 LACP LAG Trunk + 多 VLAN Access 隔离与互通
# 拓扑：
#   netns:h1 (10.10.0.1/24, VLAN 10) ── eth0 ── [sw1: br0] ══ PortChannel1 (双线 LACP Trunk: VLAN 10,20) ══ [sw2: br0] ── eth0 ── netns:h3 (10.10.0.2/24, VLAN 10)
#   netns:h2 (10.20.0.1/24, VLAN 20) ── eth0 ── [        ]                                                  [        ] ── eth0 ── netns:h4 (10.20.0.2/24, VLAN 20)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "$SCRIPT_DIR/load-lab-env.sh" ]]; then
  # shellcheck source=load-lab-env.sh
  source "$SCRIPT_DIR/load-lab-env.sh"
fi

modprobe 8021q 2>/dev/null || true
modprobe bridge 2>/dev/null || true

clean_all() {
  for ns in sw1 sw2 h1 h2 h3 h4; do
    if ip netns list | awk '{print $1}' | grep -qx "$ns"; then
      pids=$(ip netns pids "$ns" 2>/dev/null || true)
      [ -n "$pids" ] && kill $pids 2>/dev/null || true
      ip netns del "$ns" 2>/dev/null || true
    fi
  done
}

cmd="${1:-setup}"
if [ "$cmd" = "clean" ]; then
  clean_all
  echo "[OK] 已清理二层 VLAN 实验节点 (sw1, sw2, h1..h4)。"
  exit 0
fi

clean_all

logger -t TOPO_BUILD ">>> [模板构建] 开始搭建双交换机 LACP Trunk + VLAN 10/20 二层数据中心拓扑..."

for ns in sw1 sw2 h1 h2 h3 h4; do
  ip netns add "$ns"
  ip netns exec "$ns" ip link set lo up
done

# 1. 交换机间双线互联 (sw1 <-> sw2)
ip link add sw1-p0 type veth peer name sw2-p0
ip link add sw1-p1 type veth peer name sw2-p1
ip link set sw1-p0 netns sw1
ip link set sw1-p1 netns sw1
ip link set sw2-p0 netns sw2
ip link set sw2-p1 netns sw2

# 2. 主机接入交换机连线
ip link add h1-eth0 type veth peer name sw1-ac10
ip link set h1-eth0 netns h1
ip link set sw1-ac10 netns sw1

ip link add h2-eth0 type veth peer name sw1-ac20
ip link set h2-eth0 netns h2
ip link set sw1-ac20 netns sw1

ip link add h3-eth0 type veth peer name sw2-ac10
ip link set h3-eth0 netns h3
ip link set sw2-ac10 netns sw2

ip link add h4-eth0 type veth peer name sw2-ac20
ip link set h4-eth0 netns h4
ip link set sw2-ac20 netns sw2

# 3. 在 sw1 和 sw2 上组建 LACP 聚合口（注意不同 netns 共享 /var/run/teamd/*.sock，取名 sw1-po1 / sw2-po1 既不冲突又方便区分日志！）
PORT_CFG='{"lacp_key":101,"link_watch":{"name":"ethtool"}}'

for s in sw1 sw2; do
  po="${s}-po1"
  lag_cfg="{\"device\":\"${po}\",\"runner\":{\"name\":\"lacp\",\"active\":true,\"fast_rate\":true,\"min_ports\":1,\"tx_hash\":[\"eth\",\"vlan\",\"ipv4\",\"udp\",\"tcp\"]}}"
  rm -f "/var/run/teamd/${po}.pid" "/var/run/teamd/${po}.sock"
  ip netns exec "$s" ip link set "${s}-p0" down
  ip netns exec "$s" ip link set "${s}-p1" down
  ip netns exec "$s" teamd -g -d -t "$po" -c "$lag_cfg"
  ip netns exec "$s" ip link set "$po" up
  ip netns exec "$s" teamdctl "$po" port config update "${s}-p0" "$PORT_CFG"
  ip netns exec "$s" teamdctl "$po" port add "${s}-p0"
  ip netns exec "$s" teamdctl "$po" port config update "${s}-p1" "$PORT_CFG"
  ip netns exec "$s" teamdctl "$po" port add "${s}-p1"
done

# 4. 在 sw1 和 sw2 上创建开启 vlan_filtering=1 的二层交换网桥 br0，并配置 Access / Trunk
for s in sw1 sw2; do
  po="${s}-po1"
  ip netns exec "$s" ip link add name br0 type bridge vlan_filtering 1
  ip netns exec "$s" ip link set br0 up

  # 挂载 Access 口与 LACP Trunk 口
  for dev in "${s}-ac10" "${s}-ac20" "$po"; do
    ip netns exec "$s" ip link set "$dev" master br0
    ip netns exec "$s" ip link set "$dev" up
    ip netns exec "$s" bridge vlan del vid 1 dev "$dev" 2>/dev/null || true
  done

  # Access VLAN 10 口 (进打标签 PVID 10，出剥标签 untagged)
  ip netns exec "$s" bridge vlan add vid 10 dev "${s}-ac10" pvid untagged
  # Access VLAN 20 口 (进打标签 PVID 20，出剥标签 untagged)
  ip netns exec "$s" bridge vlan add vid 20 dev "${s}-ac20" pvid untagged
  # LACP Trunk 口 (带标签透传 VLAN 10 和 VLAN 20)
  ip netns exec "$s" bridge vlan add vid 10 dev "$po"
  ip netns exec "$s" bridge vlan add vid 20 dev "$po"
done

# 5. 配置 4 台服务器 IP（故意也可以测试同网段跨 VLAN 隔离，这里默认分清晰子网）
ip netns exec h1 ip link set h1-eth0 up
ip netns exec h1 ip addr replace 10.10.0.1/24 dev h1-eth0

ip netns exec h3 ip link set h3-eth0 up
ip netns exec h3 ip addr replace 10.10.0.2/24 dev h3-eth0

ip netns exec h2 ip link set h2-eth0 up
ip netns exec h2 ip addr replace 10.20.0.1/24 dev h2-eth0

ip netns exec h4 ip link set h4-eth0 up
ip netns exec h4 ip addr replace 10.20.0.2/24 dev h4-eth0

echo "等待 LACP Trunk 协商完成..."
for _ in $(seq 1 20); do
  c=$(ip netns exec sw1 teamdctl sw1-po1 state dump | grep -c '"selected": true' || true)
  [ "$c" -ge 2 ] && break
  sleep 0.5
done

# 触发一次同 VLAN 互通使两台交换机学到动态 MAC 表 (FDB)
ip netns exec h1 ping -c 1 -W 1 10.10.0.2 >/dev/null 2>&1 || true
ip netns exec h2 ping -c 1 -W 1 10.20.0.2 >/dev/null 2>&1 || true

echo "[OK] 双交换机 LACP Trunk + VLAN 10/20 二层实验环境已就绪！"
