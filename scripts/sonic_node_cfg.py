#!/usr/bin/env python3
"""
sonic 节点（工作台建的 sonic-vs、实验 B 的 vs、实验 C 的 Leaf）的配置翻译：
第 2-7 页签与 M-LAG 卡片的操作改走 SONiC 自己的 config 命令 / CONFIG_DB / 容器内 vtysh，
不再用 WSL 的 teamd、bridge、ip 直接改内核，避免与 teammgrd / vlanmgrd / intfmgrd 冲突。
SONiC 配置覆盖不到的 sysctl / 策略路由 / 自定义路由表 / VXLAN 静态对端，在容器内核里下发并记进节点状态。
"""

import json
import os
import re
import shlex
import subprocess
import sys
import time

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)
import cmd_logger
import lab_nodes
from device_adapter import container_prefix

PORT_RE = re.compile(r"^Ethernet\d{1,3}$")
PO_RE = re.compile(r"^PortChannel\d{1,4}$")
VLAN_IF_RE = re.compile(r"^Vlan(\d{1,4})$")
LOOPBACK_RE = re.compile(r"^Loopback\d{1,4}$")
SUBIF_RE = re.compile(r"^(Ethernet\d{1,3}|PortChannel\d{1,4}|Eth\d{1,3}|Po\d{1,4})\.(\d{1,4})$")
VRF_RE = re.compile(r"^Vrf[A-Za-z0-9_-]{1,12}$")
IP_TABLES = ("INTERFACE", "PORTCHANNEL_INTERFACE", "VLAN_INTERFACE", "LOOPBACK_INTERFACE", "VLAN_SUB_INTERFACE")
# SONiC 建 VLAN 默认 9100，比连线 veth 大，SVI 上跑 OSPF 会因 MTU 不一致卡住
LINK_MTU = str(lab_nodes.LINK_MTU)
SAVE_TABLES = (
    "PORTCHANNEL", "PORTCHANNEL_MEMBER", "PORTCHANNEL_INTERFACE", "VLAN", "VLAN_MEMBER", "VLAN_INTERFACE",
    "VLAN_SUB_INTERFACE", "INTERFACE", "LOOPBACK_INTERFACE", "STATIC_ROUTE", "VRF", "NEIGH",
    "VXLAN_TUNNEL", "VXLAN_TUNNEL_MAP", "VXLAN_EVPN_NVO",
    "MCLAG_DOMAIN", "MCLAG_INTERFACE", "MCLAG_UNIQUE_IP",
)
# vxlanmgrd 建的内核隧道口叫 <VTEP名>-<VLAN号>，整个名字不能超过 15 个字符
VTEP_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,9}$")
MAC_TABLES = ((PORT_RE, "INTERFACE"), (PO_RE, "PORTCHANNEL_INTERFACE"), (VLAN_IF_RE, "VLAN_INTERFACE"))
SYSCTL_KEYS = {"ip_forward": "net.ipv4.ip_forward", "ecmp_l4_hash": "net.ipv4.fib_multipath_hash_policy"}
# 0 / 32766 / 32767 是内核默认规则，1001 是 SONiC 挪过去的 local 表
CORE_RULE_PRIOS = {0, 1001, 32766, 32767}
# swss 热重启要依次停起的进程；syncd、teamd、FRR 不动
SWSS_WARM_DAEMONS = ("orchagent", "intfmgrd", "neighsyncd", "portsyncd", "vlanmgrd", "vrfmgrd", "portmgrd",
                     "nbrmgrd", "vxlanmgrd")
OSPFD_CONF = """[program:ospfd]
command=/usr/lib/frr/ospfd -A 127.0.0.1 -P 0
priority=5
autostart=true
autorestart=true
startsecs=0
stdout_logfile=NONE
stdout_syslog=true
stderr_logfile=NONE
stderr_syslog=true
"""
# 这些行由 CONFIG_DB（bgpcfgd / staticroutebgp）渲染或属于全局设置，回放快照时跳过
_SNAPSHOT_SKIP_RE = re.compile(
    r"^(Building configuration|Current configuration|frr version|frr defaults|hostname |log |service |agentx|"
    r"no service |password |enable password |end$|ip route |ipv6 route |!)"
)


def _dexec(name: str, args: list[str], cmds: list[str] | None, timeout: float = 30.0,
           check: bool = True) -> subprocess.CompletedProcess:
    cmd = container_prefix(name) + args
    if cmds is not None:
        cmds.append(cmd_logger.format_cmd_str(cmd))
    try:
        proc = cmd_logger.run_logged(cmd, category="SONIC_CFG", timeout=timeout)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"命令超时 ({timeout}s): {cmd_logger.format_cmd_str(cmd)}")
    if check and proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"{cmd_logger.format_cmd_str(cmd)} -> {err or f'rc={proc.returncode}'}")
    return proc


def _query(name: str, args: list[str], timeout: float = 8.0) -> subprocess.CompletedProcess:
    return cmd_logger.run_logged(container_prefix(name) + args, category="SONIC_CFG", timeout=timeout, is_poll=True)


def _write_file(name: str, path: str, text: str, cmds: list[str] | None):
    if cmds is not None:
        cmds.append(f"# 写入 {name}:{path}（{len(text.splitlines())} 行）")
    proc = subprocess.run(["docker", "exec", "-i", name, "bash", "-c", f"cat > {path}"],
                          input=text, capture_output=True, text=True, timeout=15)
    if proc.returncode != 0:
        raise RuntimeError(f"写入 {name}:{path} 失败: {(proc.stderr or '').strip()}")


def cfgdb_table(name: str, table: str) -> dict:
    proc = _query(name, ["sonic-cfggen", "-d", "--var-json", table])
    raw = (proc.stdout or "").strip() if proc.returncode == 0 else ""
    try:
        return (json.loads(raw) or {}) if raw else {}
    except ValueError:
        return {}


def cfgdb_patch(name: str, patch: dict, cmds: list[str] | None):
    _dexec(name, ["sonic-cfggen", "-a", json.dumps(patch, separators=(",", ":")), "--write-to-db"], cmds)


def port_of(ifname: str) -> str:
    """网络壳里的 ethN（连线端）对应 SONiC 端口 Ethernet{4*(N-1)}，其余名字原样返回"""
    ifname = (ifname or "").strip()
    if lab_nodes.SONIC_ETH_RE.match(ifname):
        return lab_nodes.eth_to_port(ifname)
    return ifname


def _l3_if(ifname: str) -> str:
    p = port_of(ifname)
    if PORT_RE.match(p) or PO_RE.match(p) or VLAN_IF_RE.match(p) or LOOPBACK_RE.match(p) or SUBIF_RE.match(p):
        return p
    raise ValueError(f"sonic 节点上 {ifname} 不能配 IP：请选 EthernetX / ethN / PortChannelN / VlanN / LoopbackN / 子接口")


def _switch_port(ifname: str, what: str) -> str:
    p = port_of(ifname)
    if PORT_RE.match(p) or PO_RE.match(p):
        return p
    raise ValueError(f"sonic 节点上只有 EthernetX / ethN / PortChannelN 能{what}，{ifname} 不行")


# ==================== 端口 ====================
def set_admin(name: str, ifname: str, up: bool, cmds: list[str]):
    p = port_of(ifname)
    if not (PORT_RE.match(p) or PO_RE.match(p) or SUBIF_RE.match(p)):
        raise ValueError(f"sonic 节点上 {ifname} 不支持 up/down")
    _dexec(name, ["config", "interface", "startup" if up else "shutdown", p], cmds)


def set_mtu(name: str, ifname: str, mtu: int, cmds: list[str]):
    p = port_of(ifname)
    if PORT_RE.match(p):
        _dexec(name, ["config", "interface", "mtu", p, str(int(mtu))], cmds)
    elif PO_RE.match(p):
        cfgdb_patch(name, {"PORTCHANNEL": {p: {"mtu": str(int(mtu))}}}, cmds)
    else:
        raise ValueError(f"sonic 节点上只有 EthernetX / PortChannelN 能改 MTU，{ifname} 不行")


# ==================== IP / 路由 ====================
def current_ips(name: str, port: str) -> list[str]:
    out = []
    for t in IP_TABLES:
        for key in cfgdb_table(name, t):
            ifn, sep, cidr = key.partition("|")
            if sep and ifn == port:
                out.append(cidr)
    return out


def _ensure_l3_parent(name: str, port: str, cmds: list[str]):
    if LOOPBACK_RE.match(port) and port not in cfgdb_table(name, "LOOPBACK_INTERFACE"):
        _dexec(name, ["config", "loopback", "add", port], cmds)
    m = VLAN_IF_RE.match(port)
    if m and port not in cfgdb_table(name, "VLAN"):
        _ensure_vlan(name, int(m.group(1)), cmds)


def config_ip(name: str, ifname: str, action: str, cidr: str, old_cidr: str, cmds: list[str]):
    port = _l3_if(ifname)
    if action == "flush":
        for c in current_ips(name, port):
            _dexec(name, ["config", "interface", "ip", "remove", port, c], cmds)
        return
    if action == "del":
        _dexec(name, ["config", "interface", "ip", "remove", port, cidr], cmds)
        return
    _ensure_l3_parent(name, port, cmds)
    have = current_ips(name, port)
    if action == "update" and old_cidr and old_cidr != cidr and old_cidr in have:
        _dexec(name, ["config", "interface", "ip", "remove", port, old_cidr], cmds)
    elif action == "replace":
        for c in have:
            if c != cidr:
                _dexec(name, ["config", "interface", "ip", "remove", port, c], cmds)
    if cidr not in have:
        _dexec(name, ["config", "interface", "ip", "add", port, cidr], cmds)


def _cli_takes_dev(name: str, dev: str) -> bool:
    """config route add 只认 PORTCHANNEL / VLAN_INTERFACE / INTERFACE / VLAN_SUB_INTERFACE 里有的出接口"""
    if not dev:
        return True
    if PO_RE.match(dev):
        return dev in cfgdb_table(name, "PORTCHANNEL")
    if VLAN_IF_RE.match(dev):
        return dev in cfgdb_table(name, "VLAN_INTERFACE")
    return dev in cfgdb_table(name, "INTERFACE") or dev in cfgdb_table(name, "VLAN_SUB_INTERFACE")


def _add_static_route(name: str, vrf: str, dst: str, hops: list[tuple[str, str]], cmds: list[str]):
    vrf_args = ["vrf", vrf] if vrf else []
    if all(_cli_takes_dev(name, dev) for _, dev in hops):
        for gw, dev in hops:
            nh = ([gw] if gw else []) + (["dev", dev] if dev else [])
            _dexec(name, ["config", "route", "add", "prefix"] + vrf_args + [dst, "nexthop"] + nh, cmds)
        return
    # LoopbackN 等出接口 CLI 会报不存在：直接写 STATIC_ROUTE，bgpcfgd 一样转成 staticd 的 ip route；多跳按位置对齐
    entry = {}
    if any(gw for gw, _ in hops):
        entry["nexthop"] = ",".join(gw for gw, _ in hops)
    if any(dev for _, dev in hops):
        entry["ifname"] = ",".join(dev for _, dev in hops)
    cfgdb_patch(name, {"STATIC_ROUTE": {f"{vrf}|{dst}" if vrf else dst: entry}}, cmds)


def config_route(name: str, action: str, dst: str, hops: list[tuple[str, str]], old_dst: str, cmds: list[str]):
    dst = "0.0.0.0/0" if dst == "default" else dst
    if action == "del":
        _dexec(name, ["config", "route", "del", "prefix", dst], cmds)
        return
    hops = [(gw, dev) for gw, dev in hops if gw or dev]
    if not hops:
        raise ValueError("sonic 节点的静态路由必须填下一跳 IP 或出接口")
    if action == "update" and old_dst and old_dst not in (dst, "default"):
        _dexec(name, ["config", "route", "del", "prefix", old_dst], cmds, check=False)
    if f"default|{dst}" in cfgdb_table(name, "STATIC_ROUTE") or dst in cfgdb_table(name, "STATIC_ROUTE"):
        _dexec(name, ["config", "route", "del", "prefix", dst], cmds, check=False)
    _add_static_route(name, "", dst, [(gw, port_of(dev) if dev else "") for gw, dev in hops], cmds)


# ==================== PortChannel ====================
def _po_members(name: str, po: str) -> list[str]:
    return sorted(k.split("|", 1)[1] for k in cfgdb_table(name, "PORTCHANNEL_MEMBER") if k.startswith(po + "|"))


def _match_po_mtu(name: str, po: str, ports: list[str], cmds: list[str]):
    """config portchannel member add 要求成员口与聚合口 MTU 相同；空聚合口跟随第一个成员口"""
    if not ports:
        return
    want = (cfgdb_table(name, "PORT").get(ports[0]) or {}).get("mtu")
    if want and want != (cfgdb_table(name, "PORTCHANNEL").get(po) or {}).get("mtu"):
        cfgdb_patch(name, {"PORTCHANNEL": {po: {"mtu": want}}}, cmds)


def create_portchannel(name: str, po: str, members: list[str], min_links: int, fast_rate: bool, cidr: str,
                       cmds: list[str]):
    if not PO_RE.match(po):
        raise ValueError("sonic 节点的聚合口名必须是 PortChannel + 数字，例如 PortChannel0001")
    ports = [_switch_port(m, "加入聚合口") for m in members]
    if any(PO_RE.match(p) for p in ports):
        raise ValueError("聚合口不能嵌套")
    if po not in cfgdb_table(name, "PORTCHANNEL"):
        _dexec(name, ["config", "portchannel", "add", "--min-links", str(max(1, int(min_links))),
                      "--fast-rate", "true" if fast_rate else "false", po], cmds)
    have = set(_po_members(name, po))
    if not have:
        _match_po_mtu(name, po, ports, cmds)
    for p in ports:
        if p not in have:
            _dexec(name, ["config", "portchannel", "member", "add", po, p], cmds)
    if cidr:
        config_ip(name, po, "replace", cidr, "", cmds)


def update_portchannel(name: str, po: str, members: list[str], cidr: str, cmds: list[str]):
    if not PO_RE.match(po):
        raise ValueError(f"sonic 节点上 {po} 不是 PortChannel")
    new = [_switch_port(m, "加入聚合口") for m in members]
    cur = _po_members(name, po)
    if not cur:
        _match_po_mtu(name, po, new, cmds)
    for p in cur:
        if p not in new:
            _dexec(name, ["config", "portchannel", "member", "del", po, p], cmds)
    for p in new:
        if p not in cur:
            _dexec(name, ["config", "portchannel", "member", "add", po, p], cmds)
    ips = current_ips(name, po)
    if cidr and ips != [cidr]:
        config_ip(name, po, "replace", cidr, "", cmds)
    elif not cidr and ips:
        config_ip(name, po, "flush", "", "", cmds)


def _vlan_memberships(name: str, port: str) -> dict[int, str]:
    out = {}
    for key, val in cfgdb_table(name, "VLAN_MEMBER").items():
        vl, _, p = key.partition("|")
        if p == port and vl.startswith("Vlan"):
            out[int(vl[4:])] = (val or {}).get("tagging_mode", "tagged")
    return out


def delete_iface(name: str, ifname: str, cmds: list[str]):
    p = port_of(ifname)
    if vxlan_del(name, p, cmds):
        return
    if PO_RE.match(p):
        for m in _po_members(name, p):
            _dexec(name, ["config", "portchannel", "member", "del", p, m], cmds)
        for vid in _vlan_memberships(name, p):
            _dexec(name, ["config", "vlan", "member", "del", str(vid), p], cmds)
        config_ip(name, p, "flush", "", "", cmds)
        _dexec(name, ["config", "portchannel", "del", p], cmds)
    elif VLAN_IF_RE.match(p):
        vid = VLAN_IF_RE.match(p).group(1)
        for vtep in cfgdb_table(name, "VXLAN_TUNNEL"):
            if int(vid) in _vxlan_maps(name, vtep):
                vxlan_del(name, f"{vtep}-{vid}", cmds)
        config_ip(name, p, "flush", "", "", cmds)
        for key in cfgdb_table(name, "VLAN_MEMBER"):
            vl, _, member = key.partition("|")
            if vl == p:
                _dexec(name, ["config", "vlan", "member", "del", vid, member], cmds)
        _dexec(name, ["config", "vlan", "del", vid], cmds)
    elif SUBIF_RE.match(p):
        config_ip(name, p, "flush", "", "", cmds)
        _dexec(name, ["config", "subinterface", "del", p], cmds)
    elif LOOPBACK_RE.match(p):
        config_ip(name, p, "flush", "", "", cmds)
        _dexec(name, ["config", "loopback", "del", p], cmds)
    elif VRF_RE.match(p):
        _dexec(name, ["config", "vrf", "del", p], cmds)
    elif PORT_RE.match(p):
        raise ValueError(f"{p} 是 SONiC 的前面板端口，不能删除；要拔线请删对应的 ethN")
    else:
        raise ValueError(f"sonic 节点上 {ifname} 不能删除（SONiC 自己管理的接口）")


# ==================== 二层 VLAN ====================
def _ensure_vlan(name: str, vid: int, cmds: list[str], vlans: dict | None = None):
    if not (1 <= int(vid) <= 4094):
        raise ValueError("VLAN ID 必须在 1~4094 之间")
    if f"Vlan{int(vid)}" not in (vlans if vlans is not None else cfgdb_table(name, "VLAN")):
        _dexec(name, ["config", "vlan", "add", str(int(vid))], cmds)
        cfgdb_patch(name, {"VLAN": {f"Vlan{int(vid)}": {"mtu": LINK_MTU}}}, cmds)
        if vlans is not None:
            vlans[f"Vlan{int(vid)}"] = {}


def vlan_port(name: str, ifname: str, mode: str, access_vid: int, trunk_vids: list[int], native_vid: int,
              cmds: list[str]):
    port = _switch_port(ifname, "加入 VLAN")
    for vid in _vlan_memberships(name, port):
        _dexec(name, ["config", "vlan", "member", "del", str(vid), port], cmds)
    vlans = cfgdb_table(name, "VLAN")
    if mode == "access":
        _ensure_vlan(name, access_vid, cmds, vlans)
        _dexec(name, ["config", "vlan", "member", "add", "-u", str(int(access_vid)), port], cmds)
    elif mode == "trunk":
        if not trunk_vids:
            raise ValueError("请填写 Trunk 允许通过的 VLAN 列表，如 10,20")
        for v in trunk_vids:
            _ensure_vlan(name, v, cmds, vlans)
            _dexec(name, ["config", "vlan", "member", "add"] + (["-u"] if native_vid == v else []) + [str(v), port], cmds)
        if native_vid and native_vid not in trunk_vids:
            _ensure_vlan(name, native_vid, cmds, vlans)
            _dexec(name, ["config", "vlan", "member", "add", "-u", str(native_vid), port], cmds)
    else:
        raise ValueError(f"不支持的二层端口模式: {mode}")


def vlan_subif(name: str, parent: str, vid: int, cidr: str, cmds: list[str]) -> str:
    """父接口是 Bridge / VlanN 时建 SVI（VlanN 三层口），是端口 / 聚合口时建三层子接口"""
    p = port_of(parent)
    if p == "Bridge" or VLAN_IF_RE.match(p):
        _ensure_vlan(name, vid, cmds)
        target = f"Vlan{int(vid)}"
    else:
        p = _switch_port(parent, "建子接口")
        target = f"{p}.{int(vid)}"
        if len(target) > 15:
            raise ValueError(f"子接口名 {target} 超过 15 个字符，请改用短名（Eth / Po 前缀）")
        if target not in cfgdb_table(name, "VLAN_SUB_INTERFACE"):
            _dexec(name, ["config", "subinterface", "add", target, str(int(vid))], cmds)
    if cidr:
        config_ip(name, target, "add", cidr, "", cmds)
    return target


def query_l2(name: str) -> dict:
    by_port: dict[str, list] = {}
    for key, val in cfgdb_table(name, "VLAN_MEMBER").items():
        vl, _, p = key.partition("|")
        if not vl.startswith("Vlan"):
            continue
        untagged = (val or {}).get("tagging_mode") == "untagged"
        by_port.setdefault(p, []).append({"vlan": int(vl[4:]), "flags": ["PVID", "Egress Untagged"] if untagged else []})
    vlans = [{"ifname": p, "vlans": sorted(v, key=lambda x: x["vlan"])} for p, v in sorted(by_port.items())]
    fdb = []
    proc = _query(name, ["show", "mac"], timeout=10)
    for ln in (proc.stdout or "").splitlines():
        m = re.match(r"^\s*\d+\s+(\d+)\s+([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\s+(\S+)\s+(\S+)", ln)
        if m:
            fdb.append({"mac": m.group(2).lower(), "ifname": m.group(3), "master": f"Vlan{m.group(1)}",
                        "vlan": int(m.group(1)), "state": m.group(4).lower()})
    return {"vlans": vlans, "fdb": fdb}


# ==================== VRF / Loopback / MTU（第 7 页签） ====================
def adv_link(name: str, kind: str, ifname: str, cidr: str, bind_if: str, mtu: int, mac: str, cmds: list[str]):
    if kind == "vrf":
        if not VRF_RE.match(ifname):
            raise ValueError("sonic 节点的 VRF 名必须以 Vrf 开头，例如 VrfBlue")
        if ifname not in cfgdb_table(name, "VRF"):
            _dexec(name, ["config", "vrf", "add", ifname], cmds)
        if bind_if:
            _dexec(name, ["config", "interface", "vrf", "bind", _l3_if(bind_if), ifname], cmds)
    elif kind == "dummy":
        if not LOOPBACK_RE.match(ifname):
            raise ValueError("sonic 节点用 LoopbackN 代替 dummy 口，例如 Loopback0")
        if ifname not in cfgdb_table(name, "LOOPBACK_INTERFACE"):
            _dexec(name, ["config", "loopback", "add", ifname], cmds)
        if cidr:
            config_ip(name, ifname, "add", cidr, "", cmds)
    elif kind == "mtu_mac":
        if mtu:
            set_mtu(name, ifname, mtu, cmds)
        if mac:
            set_if_mac(name, ifname, mac, cmds)
    else:
        raise ValueError(f"sonic 节点不支持的高级链路类型: {kind}")


def set_if_mac(name: str, ifname: str, mac: str, cmds: list[str]):
    """MAC 设在路由接口上：写 INTERFACE / PORTCHANNEL_INTERFACE / VLAN_INTERFACE 的 mac_addr，intfmgrd 改内核口并更新 RIF"""
    p = port_of(ifname)
    table = next((t for rx, t in MAC_TABLES if rx.match(p)), "")
    if not table:
        raise ValueError(f"sonic 节点上只有三层口（EthernetX / PortChannelN / VlanN）能改 MAC，{ifname} 不行")
    if p not in cfgdb_table(name, table):
        raise ValueError(f"{p} 还不是三层口：SONiC 的 MAC 设在路由接口上，先给它配 IP（二层口跟随系统 MAC）")
    _dexec(name, ["sonic-db-cli", "CONFIG_DB", "HSET", f"{table}|{p}", "mac_addr", mac], cmds)


def set_description(name: str, ifname: str, desc: str, cmds: list[str]):
    """SONiC 端口名固定，网页上的「改名」写成端口描述；ethN 再挂同名内核别名，拓扑图上能看到"""
    p = port_of(ifname)
    if not PORT_RE.match(p):
        raise ValueError(f"SONiC 的接口名固定，只有前面板口（ethN / EthernetX）能写描述，{ifname} 不行")
    _dexec(name, ["sonic-db-cli", "CONFIG_DB", "HSET", f"PORT|{p}", "description", desc], cmds)
    # portmgrd 运行中不把 description 同步进 APPL_DB，show interfaces description 要重启后才显示
    _dexec(name, ["redis-cli", "-n", "0", "HSET", f"PORT_TABLE:{p}", "description", desc], cmds, check=False)
    eth = _eth_of(p)
    if eth:
        _dexec(name, ["ip", "link", "set", "dev", eth, "alias", desc], cmds, check=False)


def _eth_of(port: str) -> str:
    m = PORT_RE.match(port) and re.match(r"^Ethernet(\d+)$", port)
    return f"eth{int(m.group(1)) // 4 + 1}" if m and int(m.group(1)) % 4 == 0 else ""


def restore_aliases(name: str):
    """模板加载是容器起来后才写 CONFIG_DB，描述同样要补进 APPL_DB 和内核别名"""
    for p, attrs in cfgdb_table(name, "PORT").items():
        desc, eth = (attrs or {}).get("description", ""), _eth_of(p)
        if not desc:
            continue
        _query(name, ["redis-cli", "-n", "0", "HSET", f"PORT_TABLE:{p}", "description", desc])
        if eth:
            _query(name, ["ip", "link", "set", "dev", eth, "alias", desc])


# ==================== 网桥 = VLAN（第 4 页签） ====================
def bridge_as_vlan(name: str, br_name: str, members: list[str], cidr: str, cmds: list[str]) -> str:
    """Linux 网桥在 SONiC 上就是 VLAN：成员口以 untagged 加入（替换它原来的 VLAN 成员关系），IP 配在 VlanN 上"""
    m = re.match(r"^(?:[Vv]lan|br)?(\d{1,4})$", (br_name or "").strip())
    if not m or not 1 <= int(m.group(1)) <= 4094:
        raise ValueError("sonic 节点上的网桥就是 VLAN：名字写成 VlanN（如 Vlan200），成员口以 untagged 加入这个 VLAN")
    vid = int(m.group(1))
    _ensure_vlan(name, vid, cmds)
    for mem in members:
        vlan_port(name, mem, "access", vid, [], 0, cmds)
    if cidr:
        config_ip(name, f"Vlan{vid}", "replace", cidr, "", cmds)
    return f"Vlan{vid}"


def update_vlan_bridge(name: str, vlan: str, members: list[str], cidr: str, cmds: list[str]):
    vid = int(VLAN_IF_RE.match(vlan).group(1))
    want = [_switch_port(m, "加入 VLAN") for m in members]
    cur = [k.partition("|")[2] for k, v in cfgdb_table(name, "VLAN_MEMBER").items()
           if k.startswith(f"{vlan}|") and (v or {}).get("tagging_mode") == "untagged"]
    for p in cur:
        if p not in want:
            _dexec(name, ["config", "vlan", "member", "del", str(vid), p], cmds)
    for p in want:
        if p not in cur:
            vlan_port(name, p, "access", vid, [], 0, cmds)
    ips = current_ips(name, vlan)
    if cidr and ips != [cidr]:
        config_ip(name, vlan, "replace", cidr, "", cmds)
    elif not cidr and ips:
        config_ip(name, vlan, "flush", "", "", cmds)


# ==================== 静态邻居（第 7 页签） ====================
def neigh(name: str, action: str, ip: str, mac: str, dev: str, cmds: list[str]):
    """静态邻居写 CONFIG_DB NEIGH 表：nbrmgrd 下发成内核 PERMANENT 表项，neighsyncd 再同步进 APPL_DB / ASIC"""
    if action == "flush":
        # 只清动态表项，CONFIG_DB 里的静态邻居是 PERMANENT，不受影响
        _dexec(name, ["ip", "-4", "neigh", "flush", "all"], cmds)
        return
    port = _l3_if(dev)
    if LOOPBACK_RE.match(port):
        raise ValueError("Loopback 口没有二层邻居，静态邻居请挂在 EthernetX / PortChannelN / VlanN 上")
    key = f"{port}|{ip}"
    if action == "replace":
        if not current_ips(name, port):
            raise ValueError(f"{port} 还没有 IP：nbrmgrd 只在三层口上下发静态邻居，先给它配 IP")
        _dexec(name, ["sonic-db-cli", "CONFIG_DB", "HSET", f"NEIGH|{key}", "neigh", mac, "family", "IPv4"], cmds)
    elif action == "del":
        in_cfg = key in cfgdb_table(name, "NEIGH")
        if in_cfg:
            _dexec(name, ["sonic-db-cli", "CONFIG_DB", "DEL", f"NEIGH|{key}"], cmds)
        # nbrmgrd 不处理 NEIGH 表的删除（syslog：Not yet implemented），内核 PERMANENT 表项要自己删，
        # neighsyncd 再把 APPL_DB / ASIC 里的同步删掉
        _dexec(name, ["ip", "neigh", "del", ip, "dev", port], cmds, check=not in_cfg)
    else:
        raise ValueError(f"不支持的 ARP 操作: {action}")


# ==================== VXLAN（第 7 页签） ====================
def _vlan_id(text: str) -> int:
    m = re.match(r"^(?:[Vv]lan)?(\d{1,4})$", (text or "").strip())
    if not m or not 1 <= int(m.group(1)) <= 4094:
        raise ValueError("sonic 节点的 VXLAN 要映射到 VLAN：「挂入网桥」一栏填 VlanN 或 VLAN 号（如 Vlan100）")
    return int(m.group(1))


def _local_ips(name: str) -> set[str]:
    return {k.partition("|")[2].split("/")[0] for t in IP_TABLES for k in cfgdb_table(name, t) if "|" in k}


def _vxlan_maps(name: str, vtep: str) -> dict[int, str]:
    out = {}
    for key, val in cfgdb_table(name, "VXLAN_TUNNEL_MAP").items():
        m = VLAN_IF_RE.match((val or {}).get("vlan", ""))
        if key.partition("|")[0] == vtep and m:
            out[int(m.group(1))] = str(val.get("vni", ""))
    return out


def _wait_link(name: str, dev: str, timeout: float = 20.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if _query(name, ["ip", "link", "show", "dev", dev], timeout=5).returncode == 0:
            return True
        time.sleep(1)
    return False


def _her_dsts(name: str, dev: str) -> list[str]:
    proc = _query(name, ["bridge", "-j", "fdb", "show", "dev", dev])
    try:
        items = json.loads(proc.stdout or "[]") if proc.returncode == 0 else []
    except ValueError:
        items = []
    return [x["dst"] for x in items if x.get("mac") == "00:00:00:00:00:00" and x.get("dst")]


def vxlan_add(name: str, vtep: str, vni: int, src_ip: str, vlan: str, remotes: list[str], cidr: str,
              cmds: list[str]) -> str:
    """VTEP 与 VLAN↔VNI 映射走 config vxlan，vxlanmgrd 建内核隧道口 <VTEP>-<VLAN> 并挂进 Bridge；
    SONiC 只会从 EVPN 学对端，静态对端写成内核头端复制表项（全 0 MAC → 对端 VTEP）"""
    if not VTEP_RE.match(vtep):
        raise ValueError("sonic 节点的 VTEP 名以字母开头、只含字母数字下划线、最长 10 个字符（内核隧道口叫 <VTEP名>-<VLAN号>）")
    vid = _vlan_id(vlan)
    tunnels = cfgdb_table(name, "VXLAN_TUNNEL")
    if tunnels and vtep not in tunnels:
        raise ValueError(f"SONiC 一台交换机只有一个 VTEP，已有 {', '.join(tunnels)}：请沿用这个名字")
    have_src = (tunnels.get(vtep) or {}).get("src_ip", "")
    if have_src and have_src != src_ip:
        raise ValueError(f"VTEP {vtep} 的源地址已是 {have_src}：要换源地址先在「IP 地址 / 静态路由」页签删掉 {vtep}")
    if src_ip not in _local_ips(name):
        raise ValueError(f"本端 VTEP IP {src_ip} 不在本节点的三层口上：先给 Loopback0 配 {src_ip}/32")
    _ensure_vlan(name, vid, cmds)
    if not have_src:
        _dexec(name, ["config", "vxlan", "add", vtep, src_ip], cmds)
    old_vni = _vxlan_maps(name, vtep).get(vid)
    if old_vni and old_vni != str(int(vni)):
        _dexec(name, ["config", "vxlan", "map", "del", vtep, str(vid), old_vni], cmds)
    if old_vni != str(int(vni)):
        _dexec(name, ["config", "vxlan", "map", "add", vtep, str(vid), str(int(vni))], cmds)
    dev = f"{vtep}-{vid}"
    if not _wait_link(name, dev):
        raise RuntimeError(f"vxlanmgrd 20 秒内没建出隧道口 {dev}（看 docker exec {name} show vxlan vlanvnimap）")
    set_her(name, dev, remotes, cmds)
    if cidr:
        config_ip(name, f"Vlan{vid}", "add", cidr, "", cmds)
    return dev


def set_her(name: str, dev: str, remotes: list[str], cmds: list[str]):
    want = list(dict.fromkeys(remotes))
    have = _her_dsts(name, dev)
    for ip in have:
        if ip not in want:
            _dexec(name, ["bridge", "fdb", "del", "00:00:00:00:00:00", "dev", dev, "dst", ip], cmds, check=False)
    for ip in want:
        if ip not in have:
            _dexec(name, ["bridge", "fdb", "append", "00:00:00:00:00:00", "dev", dev, "dst", ip], cmds)
    ks = _kstate(name)
    her = dict(ks.get("vxlan_her") or {})
    if want:
        her[dev] = want
    else:
        her.pop(dev, None)
    ks["vxlan_her"] = her
    _save_kstate(name, ks)


def vxlan_del(name: str, ifname: str, cmds: list[str]) -> bool:
    """删 <VTEP>-<VLAN> 去掉一条映射（最后一条去掉时连 VTEP 一起删），删 VTEP 名全部删掉；不是 VXLAN 返回 False"""
    tunnels = cfgdb_table(name, "VXLAN_TUNNEL")
    vtep, _, vid = ifname.rpartition("-")
    if ifname in tunnels:
        vtep, vids = ifname, None
    elif vtep in tunnels and vid.isdigit():
        vids = [int(vid)]
    else:
        return False
    maps = _vxlan_maps(name, vtep)
    ks = _kstate(name)
    her = dict(ks.get("vxlan_her") or {})
    for v in list(maps) if vids is None else vids:
        if v in maps:
            _dexec(name, ["config", "vxlan", "map", "del", vtep, str(v), maps.pop(v)], cmds)
        her.pop(f"{vtep}-{v}", None)
    ks["vxlan_her"] = her
    _save_kstate(name, ks)
    if not maps:
        for nvo, val in cfgdb_table(name, "VXLAN_EVPN_NVO").items():
            if (val or {}).get("source_vtep") == vtep:
                _dexec(name, ["config", "vxlan", "evpn_nvo", "del", nvo], cmds)
        _dexec(name, ["config", "vxlan", "del", vtep], cmds)
    return True


# ==================== 内核侧配置：sysctl / 策略路由 / 自定义路由表（第 7、3 页签） ====================
# sonic-vs 没有 ASIC，转发面就是容器内核（EthernetX 是 vslib 建的 tap，VLAN 是内核网桥 Bridge），
# SONiC 配置覆盖不到的这几样直接在容器里下发，记进节点状态的 kernel 字段，启动后和加载模板时回放
def _kstate(name: str) -> dict:
    return lab_nodes.load_state(name).get("kernel") or {}


def _save_kstate(name: str, ks: dict):
    st = lab_nodes.load_state(name)
    st["kernel"] = {k: v for k, v in ks.items() if v}
    lab_nodes.save_state(name, st)


def set_sysctl(name: str, values: dict[str, int], cmds: list[str]):
    ks = _kstate(name)
    sc = dict(ks.get("sysctl") or {})
    for k, v in values.items():
        _dexec(name, ["sysctl", "-w", f"{SYSCTL_KEYS[k]}={int(v)}"], cmds)
        sc[SYSCTL_KEYS[k]] = int(v)
    ks["sysctl"] = sc
    _save_kstate(name, ks)


def _rules_json(name: str) -> list[dict]:
    proc = _query(name, ["ip", "-j", "-4", "rule", "show"])
    try:
        return json.loads(proc.stdout or "[]") if proc.returncode == 0 else []
    except ValueError:
        return []


def _rule_argv(r: dict, op: str = "add") -> list[str]:
    argv = ["ip", "rule", op]
    if r.get("src"):
        argv += ["from", r["src"]]
    if r.get("dst"):
        argv += ["to", r["dst"]]
    if r.get("iif"):
        argv += ["iif", r["iif"]]
    return argv + ["lookup", str(r["table"]), "pref", str(r["priority"])]


def _rule_table(name: str, table: str) -> str:
    """数字表号原样用，VRF 名换成 vrfmgrd 分配的内核表号"""
    if table.isdigit():
        return table
    if VRF_RE.match(table):
        proc = _query(name, ["ip", "-j", "-d", "link", "show", "dev", table])
        try:
            return str(json.loads(proc.stdout)[0]["linkinfo"]["info_data"]["table"])
        except (ValueError, IndexError, KeyError, TypeError):
            raise ValueError(f"本节点没有 VRF {table}")
    raise ValueError("sonic 节点策略路由的 table 填数字表号，或已建的 VRF 名（如 VrfBlue）")


def ip_rule(name: str, action: str, src: str, dst: str, iif: str, table: str, priority: int,
            cmds: list[str]) -> int:
    ks = _kstate(name)
    rules = list(ks.get("rules") or [])
    priority = int(priority or 0)
    if priority in CORE_RULE_PRIOS:
        raise ValueError(f"优先级 {priority} 是内核 / SONiC 的默认规则（0、1001 local、32766 main、32767 default），请换一个")
    if action == "add":
        used = {int(r.get("priority", 0)) for r in _rules_json(name)}
        if not priority:
            priority = next(p for p in range(32765, 1001, -1) if p not in used)
        elif priority in used:
            raise ValueError(f"优先级 {priority} 已有规则，请换一个或先删掉它")
        r = {"priority": priority, "src": src, "dst": dst, "iif": port_of(iif) if iif else "",
             "table": _rule_table(name, table)}
        if priority < 1001:
            cmds.append("# 提示：SONiC 的 local 表规则在 1001，优先级更小的规则排在它前面，发往本机地址的包也会先按它查表")
        _dexec(name, _rule_argv(r), cmds)
        rules = [x for x in rules if x["priority"] != priority] + [r]
    elif action == "del":
        mine = next((x for x in rules if x["priority"] == priority), None)
        _dexec(name, _rule_argv(mine, "del") if mine else ["ip", "rule", "del", "pref", str(priority)], cmds)
        rules = [x for x in rules if x["priority"] != priority]
    else:
        raise ValueError(f"不支持的策略路由操作: {action}")
    ks["rules"] = rules
    _save_kstate(name, ks)
    return priority


def _table_route_argv(r: dict) -> list[str]:
    argv = ["ip", "route", "replace", r["dst"], "table", str(r["table"])]
    hops = r["hops"]
    if len(hops) == 1:
        gw, dev = hops[0]
        return argv + (["via", gw] if gw else []) + (["dev", dev] if dev else [])
    for gw, dev in hops:
        argv += ["nexthop"] + (["via", gw] if gw else []) + (["dev", dev] if dev else []) + ["weight", "1"]
    return argv


def table_route(name: str, action: str, dst: str, hops: list[tuple[str, str]], table: str, old_dst: str,
                cmds: list[str]):
    """路由表填 VRF 名走 SONiC 的 VRF 静态路由（STATIC_ROUTE）；填数字写容器内核的自定义表（配合策略路由），记进节点状态"""
    dst = "0.0.0.0/0" if dst == "default" else dst
    old_dst = "0.0.0.0/0" if old_dst == "default" else old_dst
    hops = [(gw, port_of(dev) if dev else "") for gw, dev in hops if gw or dev]
    if action != "del" and not hops:
        raise ValueError("sonic 节点的静态路由必须填下一跳 IP 或出接口")
    # 改目的网段时旧网段要删掉；replace 同一网段先删再加，避免新旧下一跳叠在一起
    stale = {old_dst} - {dst} if action == "update" and old_dst else set()
    if VRF_RE.match(table):
        if table not in cfgdb_table(name, "VRF"):
            raise ValueError(f"本节点没有 VRF {table}，先在「高阶网络工具」页签建")
        have = cfgdb_table(name, "STATIC_ROUTE")
        if action == "del" and f"{table}|{dst}" not in have:
            raise ValueError(f"VRF {table} 里没有静态路由 {dst}")
        for d in sorted(stale | {dst}):
            if f"{table}|{d}" in have:
                _dexec(name, ["config", "route", "del", "prefix", "vrf", table, d], cmds)
        if action != "del":
            _add_static_route(name, table, dst, hops, cmds)
        return
    if not table.isdigit() or int(table) in (0, 253, 254, 255):
        raise ValueError("sonic 节点的路由表填 VRF 名（如 VrfBlue）或自定义表号（1~252 或 256 以上，配合策略路由用）")
    ks = _kstate(name)
    routes = [r for r in (ks.get("table_routes") or []) if not (r["table"] == table and r["dst"] in stale | {dst})]
    for d in sorted(stale | ({dst} if action == "del" else set())):
        _dexec(name, ["ip", "route", "del", d, "table", table], cmds, check=action == "del")
    if action != "del":
        r = {"table": table, "dst": dst, "hops": [list(h) for h in hops]}
        _dexec(name, _table_route_argv(r), cmds)
        routes.append(r)
    ks["table_routes"] = routes
    _save_kstate(name, ks)


def kernel_script_lines(nm: str, ks: dict) -> list[str]:
    """模板脚本里回放内核侧配置：容器是新建的，路由等 IP 就绪、头端复制等隧道口出现后再下发"""
    out = [f"docker exec {nm} sysctl -qw {key}={int(val)}" for key, val in (ks.get("sysctl") or {}).items()]
    for r in ks.get("table_routes") or []:
        out.append(f"for _i in $(seq 1 20); do docker exec {nm} {shlex.join(_table_route_argv(r))} 2>/dev/null && break; sleep 1; done")
    out += [f"docker exec {nm} {shlex.join(_rule_argv(r))}" for r in ks.get("rules") or []]
    for dev, ips in (ks.get("vxlan_her") or {}).items():
        out.append(f"for _i in $(seq 1 30); do docker exec {nm} ip link show {dev} >/dev/null 2>&1 && break; sleep 1; done")
        out += [f"docker exec {nm} bridge fdb append 00:00:00:00:00:00 dev {dev} dst {ip}" for ip in ips]
    return out


def replay_kernel(name: str, cmds: list[str]):
    ks = _kstate(name)
    for key, val in (ks.get("sysctl") or {}).items():
        _dexec(name, ["sysctl", "-w", f"{key}={int(val)}"], cmds, check=False)
    for r in ks.get("table_routes") or []:
        argv = _table_route_argv(r)
        cmds.append(cmd_logger.format_cmd_str(["docker", "exec", name] + argv))
        for _ in range(20):
            if _query(name, argv).returncode == 0:
                break
            time.sleep(1)
        else:
            cmds.append(f"# {r['dst']} table {r['table']} 20 秒内没下发成功（下一跳还不可达？）")
    have = {int(x.get("priority", 0)) for x in _rules_json(name)}
    for r in ks.get("rules") or []:
        if r["priority"] not in have:
            _dexec(name, _rule_argv(r), cmds, check=False)
    for dev, ips in (ks.get("vxlan_her") or {}).items():
        if _wait_link(name, dev, 30):
            set_her(name, dev, ips, cmds)
        else:
            cmds.append(f"# 隧道口 {dev} 没出现，跳过头端复制表项 {ips}")


# ==================== FRR（容器内 bgpd / ospfd / staticd） ====================
def frr_daemons(name: str) -> dict:
    proc = _query(name, ["supervisorctl", "status"], timeout=8)
    out = proc.stdout or ""
    return {d: bool(re.search(rf"^{d}\s+RUNNING", out, re.M)) for d in ("zebra", "ospfd", "bgpd")}


def ensure_ospfd(name: str, cmds: list[str]):
    """sonic-vs 的 supervisord 默认不带 ospfd，补一个 program 并记到节点状态，重启后自动拉起"""
    st = lab_nodes.load_state(name)
    if not st.get("ospfd"):
        st["ospfd"] = True
        lab_nodes.save_state(name, st)
    out = _query(name, ["supervisorctl", "status", "ospfd"]).stdout or ""
    if "RUNNING" in out:
        return
    if "no such process" in out.lower() or not out.strip():
        _write_file(name, "/etc/supervisor/conf.d/ospfd.conf", OSPFD_CONF, cmds)
        _dexec(name, ["supervisorctl", "reread"], cmds)
        _dexec(name, ["supervisorctl", "update"], cmds)
    _dexec(name, ["supervisorctl", "start", "ospfd"], cmds, check=False)
    for _ in range(10):
        if _query(name, ["vtysh", "-d", "ospfd", "-c", "show version"], timeout=5).returncode == 0:
            return
        time.sleep(0.5)


def vtysh(name: str, lines: list[str], cmds: list[str], timeout: float = 15.0) -> str:
    args = ["vtysh"]
    for ln in lines:
        args += ["-c", ln]
    out = _dexec(name, args, cmds, timeout=timeout).stdout or ""
    if any(not ln.strip().lower().startswith(("show", "do show", "ping", "traceroute")) for ln in lines):
        snapshot_frr(name)
    return out


def _frr_running(name: str) -> str | None:
    proc = _query(name, ["vtysh", "-c", "show running-config"], timeout=10)
    if proc.returncode != 0:
        return None
    return "\n".join(ln.rstrip() for ln in (proc.stdout or "").splitlines()
                     if ln.strip() and not _SNAPSHOT_SKIP_RE.match(ln.strip()))


def snapshot_frr(name: str):
    """FRR 配置不落 CONFIG_DB（bgpcfgd 只管 BGP_NEIGHBOR 表），记下 running-config 以便重启 / 模板回放"""
    if lab_nodes.load_state(name).get("frr_stopped"):
        return
    text = _frr_running(name)
    if text is None:
        return
    st = lab_nodes.load_state(name)
    st["frr"] = text
    lab_nodes.save_state(name, st)


def replay_frr(name: str, text: str, cmds: list[str]):
    if not (text or "").strip():
        return
    for _ in range(30):
        if _query(name, ["vtysh", "-d", "bgpd", "-c", "show version"], timeout=5).returncode == 0:
            break
        time.sleep(1)
    _write_file(name, "/tmp/wb-frr.conf", text.strip() + "\n", cmds)
    _dexec(name, ["vtysh", "-f", "/tmp/wb-frr.conf"], cmds, timeout=30, check=False)


def frr_stop(name: str, cmds: list[str]):
    """停 bgpd / ospfd；zebra、staticd 留着（直连、静态路由和 fpmsyncd 靠它们）。先记快照，再启动时回放"""
    snapshot_frr(name)
    st = lab_nodes.load_state(name)
    st["frr_stopped"] = True
    lab_nodes.save_state(name, st)
    for d in ("bgpd", "ospfd"):
        _dexec(name, ["supervisorctl", "stop", d], cmds, check=False)


def ensure_frr(name: str, cmds: list[str], need_ospfd: bool = True):
    st = lab_nodes.load_state(name)
    stopped = bool(st.pop("frr_stopped", False))
    if stopped:
        lab_nodes.save_state(name, st)
        _dexec(name, ["supervisorctl", "start", "bgpd"], cmds, check=False)
    if need_ospfd or (stopped and st.get("ospfd")):
        ensure_ospfd(name, cmds)
    if stopped:
        replay_frr(name, st.get("frr", ""), cmds)


# ==================== M-LAG（iccpd / mclagsyncd） ====================
def _inject_mclag(name: str, cmds: list[str]):
    import mclag_vs_lab
    ok, msg = mclag_vs_lab._iccpd_ok()
    if not ok:
        raise ValueError(f"iccpd 不可用：{msg}。请先编译 iccpd（见 README.md）或在 lab.env 设置 ICCPD_PREFIX")
    mclag_vs_lab._collect_begin()
    try:
        mclag_vs_lab._inject_mclag(name)
    finally:
        cmds.extend(mclag_vs_lab._collect_end())


def mclag_apply(name: str, domain: int, src_ip: str, peer_ip: str, peer_link: str, members: list[str],
                cmds: list[str]):
    _inject_mclag(name, cmds)
    st = lab_nodes.load_state(name)
    if not st.get("mclag"):
        st["mclag"] = True
        lab_nodes.save_state(name, st)
    pl = _switch_port(peer_link, "作 peer-link")
    if str(int(domain)) not in cfgdb_table(name, "MCLAG_DOMAIN"):
        _dexec(name, ["config", "mclag", "add", str(int(domain)), src_ip, peer_ip, pl], cmds)
    have = {k.split("|", 1)[1] for k in cfgdb_table(name, "MCLAG_INTERFACE") if k.startswith(f"{int(domain)}|")}
    for m in members:
        po = port_of(m)
        if not PO_RE.match(po):
            raise ValueError(f"M-LAG 成员必须是 PortChannel，{m} 不行")
        if po not in have:
            _dexec(name, ["config", "mclag", "member", "add", str(int(domain)), po], cmds)


def mclag_status(name: str, domain: int) -> str:
    out = []
    for args in (["mclagdctl", "-i", str(int(domain)), "dump", "state"],
                 ["mclagdctl", "-i", str(int(domain)), "dump", "portlist", "local"]):
        proc = _query(name, args, timeout=8)
        out.append(f"$ {' '.join(args)}\n{(proc.stdout or proc.stderr or '').strip()}")
    return "\n\n".join(out)


# ==================== 启动后恢复 / 模板 ====================
def restore_after_start(name: str, cmds: list[str]):
    st = lab_nodes.load_state(name)
    # supervisord 随容器重启又拉起了 bgpd，之前的「停止 FRR」不再成立
    if st.pop("frr_stopped", None):
        lab_nodes.save_state(name, st)
    if st.get("ospfd"):
        ensure_ospfd(name, cmds)
    if st.get("mclag"):
        _inject_mclag(name, cmds)
    if st.get("frr"):
        replay_frr(name, st["frr"], cmds)
    replay_kernel(name, cmds)
    restore_aliases(name)
    if st.get("lldp"):
        import lldp_lab
        lldp_lab.restore(name, st["lldp"], cmds)
    _dexec(name, ["config", "save", "-y"], cmds, timeout=90, check=False)


def export_node(name: str, persist: bool = True) -> dict:
    """模板保存用：CONFIG_DB 里工作台会改的表 + PORT 的 admin_status/mtu + FRR 快照与 ospfd/M-LAG 标记。
    persist=False 只读（后台自动快照用，不和前台请求抢着写节点状态）"""
    proc = _query(name, ["sonic-cfggen", "-d", "--print-data"], timeout=20)
    try:
        data = json.loads(proc.stdout or "{}") if proc.returncode == 0 else {}
    except ValueError:
        data = {}
    if not data.get("PORT"):
        raise RuntimeError(f"{name} CONFIG_DB 尚未就绪，未保存模板，请等 SONiC 启动完成后重试")
    cfg = {t: data[t] for t in SAVE_TABLES if data.get(t)}
    ports = {}
    for p, attrs in (data.get("PORT") or {}).items():
        keep = {k: v for k, v in (attrs or {}).items() if k in ("admin_status", "mtu", "description")}
        if keep:
            ports[p] = keep
    if ports:
        cfg["PORT"] = ports
    if persist:
        snapshot_frr(name)
    st = lab_nodes.load_state(name)
    live = None if persist or st.get("frr_stopped") else _frr_running(name)
    return {"config_db": cfg, "frr": st.get("frr", "") if live is None else live, "ospfd": bool(st.get("ospfd")),
            "mclag": bool(st.get("mclag")), "kernel": st.get("kernel") or {},
            "frr_stopped": bool(st.get("frr_stopped"))}


# ==================== swss 热重启（ISSU 的软件侧：只重启 swss，syncd 与转发面不动） ====================
def _asic_counts(name: str) -> dict[str, int]:
    proc = _query(name, ["redis-cli", "-n", "1", "--scan", "--pattern", "ASIC_STATE:*"], timeout=20)
    counts: dict[str, int] = {}
    for ln in (proc.stdout or "").splitlines():
        t = ln.split(":")[1] if ln.count(":") >= 2 else ""
        if t.startswith("SAI_OBJECT_TYPE_"):
            counts[t[16:]] = counts.get(t[16:], 0) + 1
    return counts


def _warm_states(name: str) -> dict[str, dict]:
    script = ('for k in $(redis-cli -n 6 --scan --pattern "WARM_RESTART_TABLE|*"); do '
              'echo "$k|$(redis-cli -n 6 hget "$k" state)|$(redis-cli -n 6 hget "$k" restore_count)"; done')
    out = {}
    for ln in (_query(name, ["bash", "-c", script], timeout=15).stdout or "").splitlines():
        parts = ln.split("|")
        if len(parts) == 4:
            out[parts[1]] = {"state": parts[2], "restore_count": int(parts[3]) if parts[3].isdigit() else 0}
    return out


def _fill_port_stubs(name: str, cmds: list[str]) -> list[str]:
    """启动时缺转发口、没建成 hostif 的端口：先放 tap 占位口（规则见 lab_nodes.PORT_STUB_RE），
    热重启时 orchagent 补建它们才不会让 syncd APPLY_VIEW 失败。外部容器、早先启动的节点会走到这里"""
    script = ("for k in $(redis-cli -n 1 --scan --pattern 'ASIC_STATE:SAI_OBJECT_TYPE_HOSTIF:*'); do "
              "redis-cli -n 1 hget \"$k\" SAI_HOSTIF_ATTR_NAME; done")
    have = set((_query(name, ["bash", "-c", script], timeout=20).stdout or "").split())
    missing = sorted((p for p in cfgdb_table(name, "PORT") if p not in have), key=lambda p: int(re.sub(r"\D", "", p) or 0))
    if not missing:
        return []
    devs = set(re.findall(r"^\d+:\s+([^:@\s]+)", _query(name, ["ip", "-o", "link", "show"]).stdout or "", re.M))
    add = [lab_nodes.port_stub(p) for p in missing if lab_nodes.port_stub(p) not in devs]
    cmds.append(f"# {name}：{len(missing)} 个端口启动时没建成 hostif（缺转发口），先放 tap 占位口，热重启时由 orchagent 补建")
    if add:
        subprocess.run(["docker", "exec", "-i", name, "ip", "-force", "-batch", "-"],
                       input="".join(f"tuntap add dev {s} mode tap\n" for s in add), capture_output=True, text=True, timeout=20)
    return missing


def warm_restart_swss(name: str, cmds: list[str], *, keep_neighsyncd=False) -> dict:
    """打开 warm_restart 后依次停、起 orchagent 与各 cfgmgr：进程从 APPL_DB / ASIC_DB 恢复现场，不重新下发硬件对象。
    成功的标志是 ASIC_DB 对象数前后一致（补建的 hostif 除外）、各进程 restore_count 加 1；期间内核转发面一直在转发"""
    status = _query(name, ["supervisorctl", "status", "orchagent", "syncd"]).stdout or ""
    if not all(re.search(rf"^{d}\s+RUNNING", status, re.M) for d in ("orchagent", "syncd")):
        raise ValueError(f"{name} 的 orchagent / syncd 没在运行，热重启无从恢复：先重启这台 SONiC 容器")
    # A daemon-only ISSU keeps kernel neighbours intact; VS does not run
    # the system warmboot neighbour restoration service.
    restart = [d for d in SWSS_WARM_DAEMONS if not (keep_neighsyncd and d == "neighsyncd")]
    filled = _fill_port_stubs(name, cmds)
    before, counts0 = _asic_counts(name), _warm_states(name)
    _dexec(name, ["config", "warm_restart", "enable", "swss"], cmds)
    t0 = time.monotonic()
    states: dict[str, dict] = {}
    try:
        for d in restart:
            _dexec(name, ["supervisorctl", "stop", d], cmds, check=False)
        for d in restart:
            _dexec(name, ["supervisorctl", "start", d], cmds, check=False)
        for _ in range(60):
            states = _warm_states(name)
            if (states.get("orchagent", {}).get("state") in ("restored", "reconciled")
                    and all(states.get(d, {}).get("state") == "reconciled" for d in ("vlanmgrd", "intfmgrd", "vrfmgrd"))):
                break
            time.sleep(1)
    finally:
        _dexec(name, ["config", "warm_restart", "disable", "swss"], cmds, check=False)
    secs = round(time.monotonic() - t0, 1)
    after = _asic_counts(name)
    diff = {k: [before.get(k, 0), after.get(k, 0)] for k in sorted(set(before) | set(after)) if before.get(k, 0) != after.get(k, 0)}
    status = _query(name, ["supervisorctl", "status"] + list(SWSS_WARM_DAEMONS)).stdout or ""
    down = [d for d in SWSS_WARM_DAEMONS if not re.search(rf"^{d}\s+RUNNING", status, re.M)]
    rows = {d: {**states.get(d, {}), "restored": states.get(d, {}).get("restore_count", 0) > counts0.get(d, {}).get("restore_count", 0)}
            for d in SWSS_WARM_DAEMONS if d in states}
    hif = before.get("HOSTIF", 0)
    expected = {"HOSTIF": [hif, hif + len(filled)]} if filled else {}
    ok = diff == expected and not down and rows.get("orchagent", {}).get("restored", False)
    return {"ok": ok, "seconds": secs, "daemons": rows, "asic_before": sum(before.values()),
            "asic_after": sum(after.values()), "asic_diff": diff, "not_running": down, "hostif_filled": filled}
