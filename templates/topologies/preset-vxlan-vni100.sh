#!/bin/bash
# 预设拓扑模板：数据中心 2-Spine × 3-Leaf × 3-Host 跨三层 ECMP + VXLAN (VNI 100) 大二层互通
set -euo pipefail

modprobe bridge 2>/dev/null || true
modprobe vxlan 2>/dev/null || true

echo '>>> 1. 清理同名旧节点并创建 8 个命名空间 (spine1..2 / leaf1..3 / host1..3)...'
for ns in spine1 spine2 leaf1 leaf2 leaf3 host1 host2 host3 vm1 vm2 spine; do
  pids=$(ip netns pids "$ns" 2>/dev/null || true)
  [ -n "$pids" ] && kill $pids 2>/dev/null || true
  rm -rf "/var/run/frr/$ns" "/etc/frr/$ns"
  ip netns del "$ns" 2>/dev/null || true
done

for ns in spine1 spine2 leaf1 leaf2 leaf3 host1 host2 host3; do
  ip netns add "$ns"
  ip netns exec "$ns" ip link set lo up
done

echo '>>> 2. 创建 Clos 全互联 Underlay 线缆 (6 条) 与主机接入线缆 (3 条)...'
for s in 1 2; do
  for l in 1 2 3; do
    ip link add "s${s}-l${l}" type veth peer name "l${l}-s${s}"
    ip link set dev "s${s}-l${l}" netns "spine${s}"
    ip link set dev "l${l}-s${s}" netns "leaf${l}"
  done
done

for i in 1 2 3; do
  ip link add "l${i}-h${i}" type veth peer name "host${i}-eth0"
  ip link set dev "l${i}-h${i}" netns "leaf${i}"
  ip link set dev "host${i}-eth0" netns "host${i}"
done

echo '>>> 3. 配置双 Spine 与三 Leaf 的 Underlay 三层互联 (MTU 1550) 及 ECMP 等价多路径路由...'
for rns in spine1 spine2 leaf1 leaf2 leaf3; do
  ip netns exec "$rns" sysctl -w net.ipv4.ip_forward=1 >/dev/null
  ip netns exec "$rns" sysctl -w net.ipv4.fib_multipath_hash_policy=1 >/dev/null
  ip netns exec "$rns" sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null
  ip netns exec "$rns" sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null
done

for s in 1 2; do
  ip netns exec "spine${s}" ip addr replace "10.255.0.1${s}/32" dev lo
  for l in 1 2 3; do
    ip netns exec "spine${s}" ip link set dev "s${s}-l${l}" mtu 1550 up
    ip netns exec "spine${s}" ip addr replace "172.16.${s}${l}.1/30" dev "s${s}-l${l}"
    ip netns exec "spine${s}" ip route replace "${l}.${l}.${l}.${l}/32" via "172.16.${s}${l}.2" dev "s${s}-l${l}"
  done
done

for l in 1 2 3; do
  vtep="${l}.${l}.${l}.${l}"
  ip netns exec "leaf${l}" ip addr replace "${vtep}/32" dev lo
  for s in 1 2; do
    ip netns exec "leaf${l}" ip link set dev "l${l}-s${s}" mtu 1550 up
    ip netns exec "leaf${l}" ip addr replace "172.16.${s}${l}.2/30" dev "l${l}-s${s}"
  done
  for peer_l in 1 2 3; do
    if [ "$peer_l" != "$l" ]; then
      peer_vtep="${peer_l}.${peer_l}.${peer_l}.${peer_l}"
      ip netns exec "leaf${l}" ip route replace "${peer_vtep}/32" \
        nexthop via "172.16.1${l}.1" dev "l${l}-s1" weight 1 \
        nexthop via "172.16.2${l}.1" dev "l${l}-s2" weight 1
    fi
  done
done

echo '>>> 4. 配置 3 个 Leaf 的二层网桥 br0、VXLAN (VNI 100) 与多 VTEP 头端复制 FDB 表...'
for l in 1 2 3; do
  vtep="${l}.${l}.${l}.${l}"
  ip netns exec "leaf${l}" ip link add name br0 type bridge
  ip netns exec "leaf${l}" ip link set dev br0 up
  ip netns exec "leaf${l}" ip link set dev "l${l}-h${l}" master br0
  ip netns exec "leaf${l}" ip link set dev "l${l}-h${l}" up
  ip netns exec "leaf${l}" ip link add vxlan100 type vxlan id 100 local "$vtep" dstport 4789
  ip netns exec "leaf${l}" ip link set dev vxlan100 master br0
  ip netns exec "leaf${l}" ip link set dev vxlan100 up
  for peer_l in 1 2 3; do
    if [ "$peer_l" != "$l" ]; then
      ip netns exec "leaf${l}" bridge fdb append 00:00:00:00:00:00 dev vxlan100 dst "${peer_l}.${peer_l}.${peer_l}.${peer_l}"
    fi
  done
done

echo '>>> 5. 配置 3 台主机同网段大二层 IP (10.100.0.1/24 ~ 10.100.0.3/24) 并预热转发表...'
for i in 1 2 3; do
  ip netns exec "host${i}" ip link set dev "host${i}-eth0" up
  ip netns exec "host${i}" ip addr replace "10.100.0.${i}/24" dev "host${i}-eth0"
done
ip netns exec host1 ping -c 1 -W 2 10.100.0.2 >/dev/null 2>&1 || true
ip netns exec host1 ping -c 1 -W 2 10.100.0.3 >/dev/null 2>&1 || true
ip netns exec host2 ping -c 1 -W 2 10.100.0.3 >/dev/null 2>&1 || true

echo '[OK] 2-Spine × 3-Leaf × 3-Host 数据中心 VXLAN (VNI 100) 拓扑恢复完成！'
