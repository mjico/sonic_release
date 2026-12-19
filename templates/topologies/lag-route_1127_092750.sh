#!/bin/bash
# 由 WSL 网络实验工作台自动导出的拓扑重建脚本
set -euo pipefail

echo '>>> 1. 清理同名旧节点并创建网络命名空间...'
pids=$(ip netns pids host 2>/dev/null || true); [ -n "$pids" ] && kill $pids 2>/dev/null || true
rm -rf /var/run/frr/host /etc/frr/host
ip netns del host 2>/dev/null || true
ip netns add host
ip netns exec host ip link set lo up
pids=$(ip netns pids test 2>/dev/null || true); [ -n "$pids" ] && kill $pids 2>/dev/null || true
rm -rf /var/run/frr/test /etc/frr/test
ip netns del test 2>/dev/null || true
ip netns add test
ip netns exec test ip link set lo up
pids=$(ip netns pids peer 2>/dev/null || true); [ -n "$pids" ] && kill $pids 2>/dev/null || true
rm -rf /var/run/frr/peer /etc/frr/peer
ip netns del peer 2>/dev/null || true
ip netns add peer
ip netns exec peer ip link set lo up
pids=$(ip netns pids sw 2>/dev/null || true); [ -n "$pids" ] && kill $pids 2>/dev/null || true
rm -rf /var/run/frr/sw /etc/frr/sw
ip netns del sw 2>/dev/null || true
ip netns add sw
ip netns exec sw ip link set lo up

echo '>>> 2. 创建 veth 虚拟网线连线 (使用临时名防 eth0 撞名)...'
ip link add _tva1 type veth peer name _tvb1
ip link set dev _tva1 netns host
ip netns exec host ip link set dev _tva1 name eth0
ip link set dev _tvb1 netns peer
ip netns exec peer ip link set dev _tvb1 name peer-eth2
ip link add _tva2 type veth peer name _tvb2
ip link set dev _tva2 netns test
ip netns exec test ip link set dev _tva2 name eth0
ip link set dev _tvb2 netns sw
ip netns exec sw ip link set dev _tvb2 name eth2
ip link add _tva3 type veth peer name _tvb3
ip link set dev _tva3 netns peer
ip netns exec peer ip link set dev _tva3 name peer-eth0
ip link set dev _tvb3 netns sw
ip netns exec sw ip link set dev _tvb3 name sw-eth0
ip link add _tva4 type veth peer name _tvb4
ip link set dev _tva4 netns peer
ip netns exec peer ip link set dev _tva4 name peer-eth1
ip link set dev _tvb4 netns sw
ip netns exec sw ip link set dev _tvb4 name sw-eth1

echo '>>> 3. 配置网桥 / LACP 聚合口 / 接口状态与 IP 地址...'
ip netns exec host sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip netns exec host ip link set dev eth0 up
ip netns exec host ip addr add 192.168.1.1/24 dev eth0 2>/dev/null || ip netns exec host ip addr replace 192.168.1.1/24 dev eth0
ip netns exec test sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip netns exec test ip link set dev eth0 up
ip netns exec test ip addr add 10.0.1.2/24 dev eth0 2>/dev/null || ip netns exec test ip addr replace 10.0.1.2/24 dev eth0
ip netns exec test ip route replace default via 10.0.1.1 dev eth0

# --- FRR 动态路由 (netns:test) ---
ip netns exec test sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip netns exec test sysctl -w net.ipv4.fib_multipath_hash_policy=1 >/dev/null
install -d -m 775 -o frr -g frr /var/run/frr/test
install -d -m 775 -o frr -g frrvty /etc/frr/test
cat << 'FRR_EOF' > /etc/frr/test/frr.conf
!
frr version 8.4.4
frr defaults traditional
hostname Henry
domainname localdomain
no ipv6 forwarding
service integrated-vtysh-config
!
end
FRR_EOF
echo 'service integrated-vtysh-config' > /etc/frr/test/vtysh.conf
chown frr:frr /etc/frr/test/frr.conf && chown frr:frrvty /etc/frr/test/vtysh.conf
ip netns exec test /usr/lib/frr/zebra -d -N test -A 127.0.0.1
ip netns exec test /usr/lib/frr/ospfd -d -N test -A 127.0.0.1
ip netns exec test /usr/lib/frr/bgpd -d -N test -A 127.0.0.1
sleep 0.5 && ip netns exec test vtysh -N test -f /etc/frr/test/frr.conf
ip netns exec peer sysctl -w net.ipv4.ip_forward=1 >/dev/null
rm -f /var/run/teamd/PortChannel0001.pid /var/run/teamd/PortChannel0001.sock
ip netns exec peer ip link set dev peer-eth0 down
ip netns exec peer ip link set dev peer-eth1 down
ip netns exec peer teamd -g -d -t PortChannel0001 -c '{"device": "PortChannel0001", "runner": {"name": "lacp", "active": true, "fast_rate": true, "min_ports": 1, "tx_hash": ["eth", "vlan", "ipv4", "udp", "tcp"]}}'
ip netns exec peer ip link set dev PortChannel0001 up
ip netns exec peer teamdctl PortChannel0001 port config update peer-eth0 '{"lacp_key":1001,"link_watch":{"name":"ethtool"}}'
ip netns exec peer teamdctl PortChannel0001 port add peer-eth0
ip netns exec peer teamdctl PortChannel0001 port config update peer-eth1 '{"lacp_key":1001,"link_watch":{"name":"ethtool"}}'
ip netns exec peer teamdctl PortChannel0001 port add peer-eth1
ip netns exec peer ip link set dev PortChannel0001 up
ip netns exec peer ip addr add 172.17.0.1/16 dev PortChannel0001 2>/dev/null || ip netns exec peer ip addr replace 172.17.0.1/16 dev PortChannel0001
ip netns exec peer ip link set dev peer-eth2 up
ip netns exec peer ip addr add 192.168.1.2/24 dev peer-eth2 2>/dev/null || ip netns exec peer ip addr replace 192.168.1.2/24 dev peer-eth2
ip netns exec peer ip route replace default via 172.17.0.2 dev PortChannel0001
ip netns exec sw sysctl -w net.ipv4.ip_forward=1 >/dev/null
rm -f /var/run/teamd/PortChannel0002.pid /var/run/teamd/PortChannel0002.sock
ip netns exec sw ip link set dev sw-eth0 down
ip netns exec sw ip link set dev sw-eth1 down
ip netns exec sw teamd -g -d -t PortChannel0002 -c '{"device": "PortChannel0002", "runner": {"name": "lacp", "active": true, "fast_rate": true, "min_ports": 1, "tx_hash": ["eth", "vlan", "ipv4", "udp", "tcp"]}}'
ip netns exec sw ip link set dev PortChannel0002 up
ip netns exec sw teamdctl PortChannel0002 port config update sw-eth0 '{"lacp_key":1001,"link_watch":{"name":"ethtool"}}'
ip netns exec sw teamdctl PortChannel0002 port add sw-eth0
ip netns exec sw teamdctl PortChannel0002 port config update sw-eth1 '{"lacp_key":1001,"link_watch":{"name":"ethtool"}}'
ip netns exec sw teamdctl PortChannel0002 port add sw-eth1
ip netns exec sw ip link set dev PortChannel0002 up
ip netns exec sw ip addr add 172.17.0.2/16 dev PortChannel0002 2>/dev/null || ip netns exec sw ip addr replace 172.17.0.2/16 dev PortChannel0002
ip netns exec sw ip link set dev eth2 up
ip netns exec sw ip addr add 10.0.1.1/24 dev eth2 2>/dev/null || ip netns exec sw ip addr replace 10.0.1.1/24 dev eth2
ip netns exec sw ip route replace 10.0.1.0/24 via 10.0.1.1 dev eth2
ip netns exec sw ip route replace 172.17.0.0/16 via 172.17.0.2 dev PortChannel0002

echo '[OK] 拓扑恢复完成！'
