#!/bin/bash
# LLDP B: four independent front-panel links, no VLAN bridge or LAG.
set -euo pipefail
image=docker-sonic-vs:latest
nodes=(lldp1 lldp2)
for n in "${nodes[@]}"; do
    if docker inspect "$n" >/dev/null 2>&1 || docker inspect "$n-net" >/dev/null 2>&1 || ip -n "$n" link >/dev/null 2>&1; then
        echo "节点 $n 已存在，请先检查冲突" >&2
        exit 1
    fi
done
created=()
handles=()
cleanup() {
    for n in "${handles[@]}"; do ip netns del "$n" || true; done
    for id in "${created[@]}"; do docker rm -f "$id" >/dev/null || true; done
}
trap cleanup ERR
for i in 0 1; do
    n=${nodes[i]}
    mac="52:54:00:1d:0$i:00"
    id=$(docker run -d --name "$n-net" --hostname "$n" --network none --label sonic-lab.node=holder \
        --label sonic-lab.owner="$n" --label sonic-lab.sysmac="$mac" --entrypoint /bin/sleep "$image" 2147483647)
    created+=("$id")
    ip netns attach "$n" "$(docker inspect -f '{{.State.Pid}}' "$id")"
    handles+=("$n")
    ip -n "$n" link add eth0 address "$mac" type dummy
    ip -n "$n" link set eth0 up
    ip -n "$n" link set lo up
done
peer=(0 1 3 2 4)
for i in 1 2 3 4; do
    ip -n lldp1 link add eth$i type veth peer name eth${peer[i]} netns lldp2
    ip -n lldp1 link set eth$i up
    ip -n lldp2 link set eth${peer[i]} up
done
for n in "${nodes[@]}"; do
    for ((i=4;i<32;i++)); do ip -n "$n" tuntap add dev vEthernet$((4*i)) mode tap; done
    id=$(docker run -d --privileged --name "$n" --label sonic-lab.node=sonic \
        -e BGPD_GRACEFUL_RESTART_ARG= --network "container:$n-net" "$image")
    created+=("$id")
done
for n in "${nodes[@]}"; do
    for ((i=0;i<90;i++)); do
        if [[ $(docker exec "$n" redis-cli -n 0 exists PORT_TABLE:PortInitDone 2>/dev/null) == 1 ]]; then break; fi
        sleep 2
    done
    if ((i==90)); then echo "$n 端口初始化超时" >&2; false; fi
    docker exec "$n" sonic-cfggen -a "{\"DEVICE_METADATA\":{\"localhost\":{\"hostname\":\"$n\"}},\"PORT\":{\"Ethernet0\":{\"admin_status\":\"up\"},\"Ethernet4\":{\"admin_status\":\"up\"},\"Ethernet8\":{\"admin_status\":\"up\"},\"Ethernet12\":{\"admin_status\":\"up\"}}}" --write-to-db
done

# Some VS images unlink the running daemon's socket during startup.
# Recover only this newly created instance, never install a replacement.
for n in "${nodes[@]}"; do
    if docker exec "$n" supervisorctl status lldpd | grep -q RUNNING &&
       docker exec "$n" test ! -S /run/lldpd.socket; then
        docker exec "$n" supervisorctl restart lldpd || true
    fi
    modes=(rx-and-tx tx-only rx-only disabled)
    if [[ $n == lldp2 ]]; then modes[3]=rx-and-tx; fi
    for ((i=0;i<15;i++)); do
        if docker exec "$n" lldpcli -f keyvalue show interfaces ports Ethernet12 2>/dev/null | grep -q '^lldp.Ethernet12.status='; then break; fi
        sleep 1
    done
    if ((i==15)); then echo "$n 原生 LLDP 不可用，请检查 lldpd 和控制套接字"; continue; fi
    if ! docker exec "$n" lldpcli configure lldp tx-interval 5 ||
       ! docker exec "$n" lldpcli configure lldp tx-hold 3; then
        echo "$n LLDP 定时器未生效"
    fi
    for i in 0 1 2 3; do
        docker exec "$n" lldpcli configure ports Ethernet$((4*i)) lldp status "${modes[i]}" ||
            echo "$n Ethernet$((4*i)) LLDP 模式下发失败"
    done
    docker exec "$n" lldpcli update || true
done
