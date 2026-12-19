#!/bin/bash
# 数据中心典型 Spine-Leaf Overlay 模板：2 Spine × 3 Leaf × 3 Host 跨三层 ECMP + VXLAN (VNI 100) 大二层互通
# 拓扑结构 (标准三层 Clos 架构)：
#                 [spine1 (L3 ECMP)]               [spine2 (L3 ECMP)]
#                   /      |      \                  /      |      \
#        [leaf1 VTEP 1.1.1.1]   [leaf2 VTEP 2.2.2.2]   [leaf3 VTEP 3.3.3.3]
#          (br0 + vxlan100)       (br0 + vxlan100)       (br0 + vxlan100)
#                 |                      |                      |
#        [host1 10.100.0.1/24]  [host2 10.100.0.2/24]  [host3 10.100.0.3/24]
#
# 技术亮点：
#   1. Underlay：每个 Leaf 双上联 Spine1 与 Spine2，开启 ECMP 四层哈希 (fib_multipath_hash_policy=1)，MTU 1550；
#   2. Overlay ：3 个 Leaf 通过 Bridge FDB 头端复制 (Head-End Replication: 00:00:00:00:00:00) + 动态 MAC 学习组建跨三层 VNI 100 大二层广播域；
#   3. 业务主机：host1 / host2 / host3 同处 10.100.0.0/24 子网，无需配网关即可任意互访，且多流发包自动在双 Spine 间均衡分担。

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "$SCRIPT_DIR/load-lab-env.sh" ]]; then
  # shellcheck source=load-lab-env.sh
  source "$SCRIPT_DIR/load-lab-env.sh"
fi

modprobe bridge 2>/dev/null || true
modprobe vxlan 2>/dev/null || true

VXLAN_NODES=(spine1 spine2 leaf1 leaf2 leaf3 host1 host2 host3)
LEGACY_VXLAN_NODES=(vm1 vm2 spine)

clean_all() {
  for ns in "${VXLAN_NODES[@]}" "${LEGACY_VXLAN_NODES[@]}"; do
    if ip netns list | awk '{print $1}' | grep -qx "$ns"; then
      pids=$(ip netns pids "$ns" 2>/dev/null || true)
      [ -n "$pids" ] && kill $pids 2>/dev/null || true
      rm -rf "/var/run/frr/$ns" "/etc/frr/$ns"
      ip netns del "$ns" 2>/dev/null || true
    fi
  done
}

cmd="${1:-setup}"
if [ "$cmd" = "clean" ]; then
  clean_all
  echo "[OK] 已清理 2-Spine × 3-Leaf × 3-Host VXLAN 实验节点。"
  exit 0
fi

clean_all
logger -t TOPO_BUILD ">>> [模板构建] 开始搭建 2-Spine × 3-Leaf × 3-Host 跨三层 ECMP + VXLAN (VNI 100) 数据中心拓扑..."

# 1. 创建 8 个网络命名空间并拉起回环口
for ns in "${VXLAN_NODES[@]}"; do
  ip netns add "$ns"
  ip netns exec "$ns" ip link set lo up
done

# 2. 创建 Clos 全互联 Underlay 线缆 (2 Spine × 3 Leaf = 6 条) + 主机接入线缆 (3 条)
for s in 1 2; do
  for l in 1 2 3; do
    ip link add "s${s}-l${l}" type veth peer name "l${l}-s${s}"
    ip link set "s${s}-l${l}" netns "spine${s}"
    ip link set "l${l}-s${s}" netns "leaf${l}"
  done
done

for i in 1 2 3; do
  ip link add "l${i}-h${i}" type veth peer name "host${i}-eth0"
  ip link set "l${i}-h${i}" netns "leaf${i}"
  ip link set "host${i}-eth0" netns "host${i}"
done

# 3. 开启 Spine / Leaf 三层路由转发、ECMP 四层哈希与宽松反向路径校验
for rns in spine1 spine2 leaf1 leaf2 leaf3; do
  ip netns exec "$rns" sysctl -w net.ipv4.ip_forward=1 >/dev/null
  ip netns exec "$rns" sysctl -w net.ipv4.fib_multipath_hash_policy=1 >/dev/null
  ip netns exec "$rns" sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null
  ip netns exec "$rns" sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null
done

# 4. 配置双 Spine 接口地址 (172.16.<spine><leaf>.1/30, MTU 1550) 与指向 3 个 VTEP 的静态路由
for s in 1 2; do
  ip netns exec "spine${s}" ip addr replace "10.255.0.1${s}/32" dev lo
  for l in 1 2 3; do
    ip netns exec "spine${s}" ip link set dev "s${s}-l${l}" mtu 1550 up
    ip netns exec "spine${s}" ip addr replace "172.16.${s}${l}.1/30" dev "s${s}-l${l}"
    ip netns exec "spine${s}" ip route replace "${l}.${l}.${l}.${l}/32" via "172.16.${s}${l}.2" dev "s${s}-l${l}"
  done
done

# 5. 配置 3 个 Leaf 的 VTEP Loopback、双上联接口与跨 Spine1/Spine2 的等价多路径 (ECMP) 路由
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

# 6. 在 3 个 Leaf 上创建二层网桥 br0 + VXLAN 隧道口 vxlan100 (VNI 100)，并写入多 VTEP 头端复制 (HER) FDB 表项
for l in 1 2 3; do
  vtep="${l}.${l}.${l}.${l}"
  ip netns exec "leaf${l}" ip link add name br0 type bridge
  ip netns exec "leaf${l}" ip link set dev br0 up
  ip netns exec "leaf${l}" ip link set dev "l${l}-h${l}" master br0
  ip netns exec "leaf${l}" ip link set dev "l${l}-h${l}" up

  # 避免固定 VTEP 的外层路由缓存让所有 UDP 源端口复用同一个下一跳。
  ip netns exec "leaf${l}" ip link add vxlan100 type vxlan id 100 local "$vtep" dstport 4789 tos 0x10
  ip netns exec "leaf${l}" ip link set dev vxlan100 master br0
  ip netns exec "leaf${l}" ip link set dev vxlan100 up

  for peer_l in 1 2 3; do
    if [ "$peer_l" != "$l" ]; then
      ip netns exec "leaf${l}" bridge fdb append 00:00:00:00:00:00 dev vxlan100 dst "${peer_l}.${peer_l}.${peer_l}.${peer_l}"
    fi
  done
done

# 7. 配置 3 台业务主机 IP (同处大二层子网 10.100.0.0/24)
for i in 1 2 3; do
  ip netns exec "host${i}" ip link set dev "host${i}-eth0" up
  ip netns exec "host${i}" ip addr replace "10.100.0.${i}/24" dev "host${i}-eth0"
done

# 预热三台主机之间的 ARP 与 VXLAN 动态 MAC 转发表
ip netns exec host1 ping -c 1 -W 2 10.100.0.2 >/dev/null 2>&1 || true
ip netns exec host1 ping -c 1 -W 2 10.100.0.3 >/dev/null 2>&1 || true
ip netns exec host2 ping -c 1 -W 2 10.100.0.3 >/dev/null 2>&1 || true

logger -t TOPO_BUILD ">>> [模板就绪] 2-Spine × 3-Leaf × 3-Host 跨三层 ECMP + VXLAN (VNI 100) 拓扑搭建完成"
echo "[OK] 2-Spine × 3-Leaf × 3-Host 数据中心 VXLAN (VNI 100) 拓扑就绪：host1(10.100.0.1) / host2(10.100.0.2) / host3(10.100.0.3)"
