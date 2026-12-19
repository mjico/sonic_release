"""内置二层和 VXLAN 实验：复用 experiment 快照，仅动态 FDB 和主动探测执行命令。"""

import json
import os
import re
import shutil
import subprocess


def _case(key, title, expected, tool=None):
    protocol = "VLAN" if key.startswith("vlan_") else "VXLAN"
    return dict(id=key, title=f"{protocol} · {title}", protocol="FDB" if key.endswith("_fdb") else protocol,
                mode="active" if tool else "read", expected=expected,
                risk=f"向内置主机发送 {tool}" if tool else "只读，不发包")


CHECKS = [
    _case("vlan_access", "接入口配置", "双桥开启过滤，接入口仅对应 VLAN 10/20，PVID 且出方向不带标签"),
    _case("vlan_trunk", "聚合干道配置", "双端 team 接入 br0，仅带标签透传 VLAN 10、20"),
    _case("vlan_state", "桥与端口运行状态", "双桥、接入口、聚合口及其双成员均启用且有载波"),
    _case("vlan_fdb", "动态 MAC 学习", "两台交换机按 VLAN 在接入口和干道学习四台主机 MAC"),
    _case("vlan_ping", "同 VLAN 互通", "VLAN 10 和 20 均跨交换机双向可达", "ICMP"),
    _case("vlan_isolation", "跨 VLAN 隔离", "同 VLAN 双向 ARP 有应答，跨 VLAN 本地及远端均无应答", "ARP"),
    _case("vxlan_config", "隧道配置", "三台 Leaf 的 VNI 100、UDP 4789、本地 VTEP 与桥成员正确"),
    _case("vxlan_state", "桥与隧道运行状态", "三台 Leaf 的桥、接入口和隧道均启用且有载波"),
    _case("vxlan_underlay", "双上联与 MTU", "六条 Leaf–Spine 链路两端在线、地址正确且 MTU ≥1550"),
    _case("vxlan_ecmp", "VTEP 等价路由", "每个远端 VTEP 都有经双 Spine 的等权下一跳"),
    _case("vxlan_her", "头端复制", "各隧道的全零 MAC 复制列表恰好包含另外两个 VTEP"),
    _case("vxlan_fdb", "动态 MAC 学习", "每个 Leaf 学到本地主机和两个远端主机，远端映射到正确 VTEP"),
    _case("vxlan_ping", "跨 Leaf 互通", "三台业务主机两两双向可达", "ICMP"),
]

_IDS = {item["id"] for item in CHECKS}
_L2 = {"h1": "10.10.0.1", "h2": "10.20.0.1", "h3": "10.10.0.2", "h4": "10.20.0.2"}
_VX = {f"host{i}": f"10.100.0.{i}" for i in (1, 2, 3)}
_VTEP = {i: ".".join([str(i)] * 4) for i in (1, 2, 3)}
_SW = ("sw1", "sw2")
_TOOLS = {"vlan_ping": "ping", "vxlan_ping": "ping", "vlan_isolation": "arping",
          "vlan_fdb": "bridge", "vxlan_fdb": "bridge"}


def _required(key):
    """仅要求检查对象存在；状态、成员关系、地址和表项由 run 断言。"""
    vlan = key.startswith("vlan_")
    if key in _TOOLS:
        for host in (_L2 if vlan else _VX):
            yield host, [host + "-eth0"]
        if _TOOLS[key] != "bridge":
            return
    if vlan:
        for sw in _SW:
            ports = ["br0"]
            if key in ("vlan_access", "vlan_state", "vlan_fdb"):
                ports += [sw + "-ac10", sw + "-ac20"]
            if key != "vlan_access":
                ports.append(sw + "-po1")
            if key == "vlan_state":
                ports += [sw + "-p0", sw + "-p1"]
            yield sw, ports
    elif key == "vxlan_underlay":
        for s in (1, 2):
            yield f"spine{s}", [f"s{s}-l{i}" for i in _VTEP]
        for i in _VTEP:
            yield f"leaf{i}", [f"l{i}-s1", f"l{i}-s2"]
    else:
        for i in _VTEP:
            ports = {"vxlan_ecmp": [f"l{i}-s1", f"l{i}-s2"], "vxlan_her": ["vxlan100"]}
            yield f"leaf{i}", ports.get(key, ["br0", "vxlan100", f"l{i}-h{i}"])


def _ports(nodes, name):
    return {p["ifname"]: p for p in nodes["netns:" + name].get("ifaces", [])}


def reason(key, nodes):
    if key not in _IDS:
        return "未知二层或 VXLAN 检查"
    for name, ports in _required(key):
        if "netns:" + name not in nodes:
            return f"缺少内置实验节点 netns:{name}"
        available = _ports(nodes, name)
        for dev in ports:
            if dev not in available:
                return f"缺少实验接口 {name}/{dev}"
    if key in _TOOLS or key in ("vlan_access", "vlan_trunk", "vxlan_her"):
        for tool in ("ip", _TOOLS.get(key, "bridge")):
            if not shutil.which(tool):
                return f"本机缺少工具 {tool}"
    return ""


def _check(ok, detail):
    if not ok:
        raise ValueError(detail)


def _online(name, port):
    _check(port["admin_up"] and port["carrier"],
           f"{name}/{port['ifname']} 启用={port['admin_up']} 载波={port['carrier']}")


def _vlan(key, nodes):
    details = []
    for sw, required in _required(key):
        ports = _ports(nodes, sw)
        if key == "vlan_state":
            for dev in required:
                _online(sw, ports[dev])
                if dev in (sw + "-p0", sw + "-p1"):
                    _check(ports[dev]["master"] == sw + "-po1", f"{dev} 未加入聚合")
            details.append(f"{sw} 在线：{','.join(required)}")
            continue
        br = ports["br0"]
        _check(br["kind"] == "bridge" and br["vlan_filtering"], f"{sw}/br0 未启用 VLAN 过滤")
        for dev in required[1:]:
            p = ports[dev]
            trunk = key == "vlan_trunk"
            _check(p["master"] == "br0" and (not trunk or p["kind"] == "team"),
                   f"{dev} 类型或网桥归属错误")
            expected = {10: set(), 20: set()} if trunk else {int(dev[-2:]): {"PVID", "Egress Untagged"}}
            rows = p["bridge_vlans"]
            actual = {r["vlan"]: set(r.get("flags", [])) for r in rows}
            _check(len(rows) == len(expected) and actual == expected, f"{dev} VLAN 异常：{rows}")
            details.append(f"{dev} {'tagged' if trunk else 'PVID untagged'} {sorted(actual)}")
    return "; ".join(details)


def _vxlan(key, nodes):
    details = []
    for i, local in _VTEP.items():
        leaf = f"leaf{i}"
        ports = _ports(nodes, leaf)
        peers = set(_VTEP.values()) - {local}
        if key == "vxlan_underlay":
            for s in (1, 2):
                spine = f"spine{s}"
                for name, port, end in [(leaf, ports[f"l{i}-s{s}"], 2),
                                        (spine, _ports(nodes, spine)[f"s{s}-l{i}"], 1)]:
                    _online(name, port)
                    addr = f"172.16.{s}{i}.{end}/30"
                    _check(addr in port["ips"] and port["mtu"] >= 1550,
                           f"{name}/{port['ifname']} 地址={port['ips']} MTU={port['mtu']}")
                    details.append(f"{name} {addr} MTU={port['mtu']}")
        elif key == "vxlan_ecmp":
            routes = nodes["netns:" + leaf]["routes"]
            for peer in sorted(peers):
                matches = [r for r in routes if r["dst"] in (peer, peer + "/32")]
                _check(len(matches) == 1, f"{leaf} 到 {peer} 路由数={len(matches)}")
                hops = matches[0]["nexthops"]
                paths = {(h["dev"], h["gateway"]) for h in hops}
                weights = {h.get("weight", 1) for h in hops}
                _check(len(hops) == 2 and len(weights) == 1 and min(weights) > 0 and
                       paths == {(f"l{i}-s{s}", f"172.16.{s}{i}.1") for s in (1, 2)},
                       f"{leaf} 到 {peer} 下一跳异常：{hops}")
                details.append(f"{leaf}→{peer} {sorted(paths)} 权重={min(weights)}")
        elif key == "vxlan_state":
            for dev in ("br0", "vxlan100", f"l{i}-h{i}"):
                _online(leaf, ports[dev])
                details.append(f"{leaf}/{dev} 在线")
        elif key == "vxlan_her":
            dsts = ports["vxlan100"]["vxlan_fdb_dsts"]
            _check(sorted(dsts) == sorted(peers), f"{leaf} 复制列表异常：{dsts}")
            details.append(f"{leaf} HER={dsts}")
        else:
            vx = ports["vxlan100"]
            config = (vx["kind"], vx["vlan_id"], vx["vxlan_local"], vx["vxlan_port"])
            _check(config == ("vxlan", 100, local, 4789) and not vx["vxlan_remote"],
                   f"{leaf} 隧道参数异常：{config} remote={vx['vxlan_remote']}")
            _check(local + "/32" in ports.get("lo", {}).get("ips", []), f"{leaf} 缺少本地 {local}/32")
            _check(ports["br0"]["kind"] == "bridge" and vx["master"] == ports[f"l{i}-h{i}"]["master"] == "br0",
                   f"{leaf} 桥成员异常")
            details.append(f"{leaf} br0 {config}")
    return "; ".join(details)


def _exec(name, *args):
    return subprocess.run(["ip", "netns", "exec", name, *args], capture_output=True,
                          text=True, timeout=6, env=dict(os.environ, LC_ALL="C"))


def _fdb(vlan, nodes):
    macs = {}
    for host in (_L2 if vlan else _VX):
        mac = _ports(nodes, host)[host + "-eth0"]["mac"].lower()
        _check(re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac) and
               not int(mac[:2], 16) & 1 and mac != "00:00:00:00:00:00" and mac not in macs.values(),
               f"{host} MAC 异常或重复：{mac}")
        macs[host] = mac
    details = []
    for i, name in enumerate(_SW if vlan else ("leaf1", "leaf2", "leaf3"), 1):
        proc = _exec(name, "bridge", "-j", "fdb", "show")
        _check(proc.returncode == 0, f"{name} FDB 读取失败：{proc.stderr}")
        rows = json.loads(proc.stdout)
        # iproute2 uses ifname in bridge -j fdb, unlike ip -j route's dev.
        for row in rows:
            row.setdefault("dev", row.get("ifname"))
        for host, mac in macs.items():
            j = int(host[-1])
            learned = [r for r in rows if r.get("mac", "").lower() == mac
                       and r.get("state", "") in ("", "dynamic", "reachable", "stale")
                       and not {"static", "permanent", "extern_learn"}.intersection(r.get("flags", []))]
            if vlan:
                vid = 10 if j % 2 else 20
                dev = name + (f"-ac{vid}" if (j + 1) // 2 == i else "-po1")
                entries = [(r.get("dev"), r.get("vlan")) for r in learned if r.get("master") == "br0"]
                _check(entries == [(dev, vid)], f"{name} {host} {mac} 学习异常：{entries}")
                details.append(f"{name} V{vid} {mac}@{dev}")
            else:
                dev = f"l{i}-h{i}" if i == j else "vxlan100"
                ports = [r.get("dev") for r in learned if r.get("master") == "br0"]
                dsts = [r["dst"] for r in learned if r.get("dev") == "vxlan100" and r.get("dst")]
                _check(ports == [dev] and dsts == ([] if i == j else [_VTEP[j]]),
                       f"{name} {host} {mac} 学习异常：端口={ports} VTEP={dsts}")
                details.append(f"{name} {mac}@{dev} {','.join(dsts)}")
    return "; ".join(details)


def _probe(key, nodes):
    hosts = _VX if key == "vxlan_ping" else _L2
    for host, ip in hosts.items():
        port = _ports(nodes, host)[host + "-eth0"]
        _check(port["kind"] == "veth" and ip + "/24" in port["ips"], f"{host} 不是预期实验端点 {ip}/24")
        _online(host, port)
    groups = (("host1", "host2", "host3"),) if key == "vxlan_ping" else (("h1", "h3"), ("h2", "h4"))
    pairs = [(a, b, True) for group in groups for a in group for b in group if a != b]
    details = []
    # 先验证同域正对照。跨子网不能用无路由的 ping 证明二层隔离。
    if key == "vlan_isolation":
        pairs.extend((a, b, False) for group in groups for a in group for b in hosts if b not in group)
    for src, dst, same in pairs:
        dev = src + "-eth0"
        if key == "vlan_isolation":
            p = _exec(src, "arping", "-I", dev, "-s", hosts[src], "-b", "-c", "1", "-w", "2", hosts[dst])
            sent = re.search(r"Sent 1 probes?\b", p.stdout)
            received = re.search(r"Received (\d+) responses?\b", p.stdout)
            _check(sent and received and not p.stderr.strip() and p.returncode == (0 if same else 1)
                   and (int(received[1]) > 0) == same, f"{src}→{dst} ARP 异常：{p.stderr or p.stdout}")
            details.append(f"{src}→{dst} ARP 应答={received[1]}")
        else:
            p = _exec(src, "ping", "-n", "-I", dev, "-c", "1", "-W", "2", hosts[dst])
            _check(p.returncode == 0, f"{src}→{dst} ping 失败：{p.stderr or p.stdout}")
            details.append(f"{src}→{hosts[dst]} ICMP 可达")
    return "; ".join(details)


def run(key, nodes):
    try:
        why = reason(key, nodes)
        _check(not why, why)
        if key.endswith("_fdb"):
            return _fdb(key == "vlan_fdb", nodes)
        if key in _TOOLS:
            return _probe(key, nodes)
        return _vlan(key, nodes) if key.startswith("vlan_") else _vxlan(key, nodes)
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, AttributeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{key} 采集失败或数据异常：{exc}") from exc
