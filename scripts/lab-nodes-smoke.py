#!/usr/bin/env python3
"""工作台容器节点冒烟测试：全程走网页同一套 HTTP API。

basic（默认）：建 sonic-vs 交换机 ts1、Linux 主机 th1、netns tn1 三个节点 → 连线（sonic 端口自动分配）→ 启动 SONiC →
IP / VLAN+SVI / 静态路由 / 热插线保存重启 / PortChannel↔teamd / BGP / OSPF → 控制台 / 二层表 / 抓包 / 打流 / 日志 →
模板保存、清空、再加载 → 清理。
mclag：建两台 sonic tm1 / tm2、双归 Linux 服务器 tms、单归 netns tmo → 成员口 / peer-link / keepalive / VLAN 100 →
「链路聚合与网桥」页签 M-LAG 卡片下发 → 会话、LACP 双归、跨 peer-link 转发、成员口断开再插回 → 模板保存、清空、再加载 → 清理。
adv：sonic ta1 + netns tan（Linux VTEP）/ tah1 / tah2 → 网桥建成 Vlan100、VXLAN 与 Linux VTEP 互通、改 MAC、静态 ARP、
sysctl、策略路由 + 自定义表、VRF 静态路由、停止 / 启动 FRR、改名写成描述、swss 热重启（持续 ping）→
模板保存、清空、再加载 → 停容器删 netns 模拟 WSL 重启，按自动快照一键恢复 → 清理。
只动这些测试节点，不碰正在运行的其它实验。

用法（WSL，root）：
  python3 scripts/lab-nodes-smoke.py                    # basic，结束后清理
  python3 scripts/lab-nodes-smoke.py --scenario mclag   # 只跑 M-LAG（两台 sonic-vs，多占约 0.6 GB 内存）
  python3 scripts/lab-nodes-smoke.py --scenario adv     # 只跑 sonic 高级功能 + 热重启 + WSL 重启恢复
  python3 scripts/lab-nodes-smoke.py --scenario all
  python3 scripts/lab-nodes-smoke.py --keep             # 保留节点，便于在网页上继续看
  python3 scripts/lab-nodes-smoke.py --skip-template
"""
import argparse
import json
import os
import re
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

S, L, N = "ts1", "th1", "tn1"
DS, DL, NN = f"docker:{S}", f"docker:{L}", f"netns:{N}"
TEST_NODES = [DS, DL, NN]
M1, M2, MS, MO = "tm1", "tm2", "tms", "tmo"
DM1, DM2, DMS, NMO = f"docker:{M1}", f"docker:{M2}", f"docker:{MS}", f"netns:{MO}"
MCLAG_NODES = [DM1, DM2, DMS, NMO]
# teamd 的 pid / sock 文件按 team 名放在 WSL 的 /var/run/teamd，和 basic 场景的 po1 错开
MS_TEAM = "po2"
KA_IP = {DM1: ("192.168.81.1", "192.168.81.2"), DM2: ("192.168.81.2", "192.168.81.1")}
MS_IP, MO_IP = "10.81.100.11", "10.81.100.13"
A, AN, AH1, AH2 = "ta1", "tan", "tah1", "tah2"
DA, NAN, NAH1, NAH2 = f"docker:{A}", f"netns:{AN}", f"netns:{AH1}", f"netns:{AH2}"
ADV_NODES = [DA, NAN, NAH1, NAH2]
VA, VN = "10.82.255.1", "10.82.255.2"  # ta1 Loopback0 / tan vtep0：两端 VTEP 地址
A_MAC = "02:00:00:82:00:01"
TPL_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "templates", "topologies"))
BASE = os.getenv("LAB_TEST_BASE", "http://127.0.0.1:8765")
RESULTS: list[tuple[str, bool, str]] = []


class StepFail(Exception):
    pass


def api(path: str, body: dict | None = None, timeout: float = 60) -> dict:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(BASE + path, data=data,
                                 headers={"Content-Type": "application/json"} if data else {})
    if os.getenv("LAB_TEST_RUN"):
        req.add_header("X-Lab-Run", os.environ["LAB_TEST_RUN"])
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read().decode())
        except ValueError:
            return {"ok": False, "error": f"HTTP {e.code}"}


def must(res: dict, what: str) -> dict:
    if not res.get("ok"):
        raise StepFail(f"{what} 失败：{res.get('error') or res}")
    return res


def topo() -> dict:
    return must(api("/api/topo"), "读取拓扑")


def node(nid: str) -> dict | None:
    return next((n for n in topo()["nodes"] if n["id"] == nid), None)


def ping(scope: str, ip: str, tries: int = 1, wait: float = 2.0) -> bool:
    for i in range(tries):
        res = api("/api/topo/ping", {"scope": scope, "target_ip": ip, "count": 3})
        if res.get("ok") and res.get("reachable"):
            return True
        if i < tries - 1:
            time.sleep(wait)
    return False


def sh(cmd: str) -> str:
    return subprocess.run(["bash", "-c", cmd], capture_output=True, text=True).stdout


def step(title: str):
    def deco(fn):
        def run(*a, **kw):
            t0 = time.monotonic()
            try:
                detail = fn(*a, **kw) or ""
                RESULTS.append((title, True, detail))
                print(f"[PASS] {title} ({time.monotonic() - t0:.1f}s) {detail}", flush=True)
                return True
            except StepFail as e:
                RESULTS.append((title, False, str(e)))
                print(f"[FAIL] {title} ({time.monotonic() - t0:.1f}s) {e}", flush=True)
                return False
        return run
    return deco


def wait_for(fn, timeout: float, interval: float = 2.0):
    end = time.monotonic() + timeout
    last = None
    while time.monotonic() < end:
        last = fn()
        if last:
            return last
        time.sleep(interval)
    return last


# ==================== 步骤 ====================
def cleanup(nodes: list[str], teams: tuple[tuple[str, str], ...] = (), quiet: bool = False):
    have = [n["id"] for n in topo()["nodes"] if n["id"] in nodes]
    # 不覆盖用户的「清空前自动备份」（它是误清空后的唯一后悔药）
    res = api("/api/topo/clear", {"only_nodes": nodes, "auto_backup": False}, timeout=180) if have else {"ok": True}
    for ns, team in teams:
        sh(f"ip -n {ns} link del {team} 2>/dev/null; true")
    if not quiet:
        print(f"[INFO] 清理测试节点 {have or '（无）'}：{'ok' if res.get('ok') else res.get('error')}", flush=True)


@step("创建三类节点（sonic 网络壳 / Linux 容器 / netns）")
def s_create(sonic_img: str, linux_img: str):
    must(api("/api/topo/netns", {"action": "add", "name": N}), "创建 netns")
    must(api("/api/topo/container", {"action": "create", "name": S, "kind": "sonic", "image": sonic_img}, 120), "创建 sonic 节点")
    must(api("/api/topo/container", {"action": "create", "name": L, "kind": "linux", "image": linux_img}, 120), "创建 Linux 节点")
    s, l = node(DS), node(DL)
    if not s or s["kind"] != "sonic" or not s["managed"] or s["state"] != "created":
        raise StepFail(f"sonic 节点状态不对：{s and {k: s[k] for k in ('kind', 'managed', 'state')}}")
    if not l or l["kind"] != "linux" or not l["managed"]:
        raise StepFail(f"Linux 节点状态不对：{l and {k: l[k] for k in ('kind', 'managed', 'state')}}")
    return f"sysmac={s['sysmac']} linux镜像={linux_img}"


@step("连线：sonic 端口自动分配 eth1 / eth2，对端关 tx 校验和")
def s_links():
    r1 = must(api("/api/topo/veth", {"scope_a": DS, "if_a": "", "scope_b": DL, "if_b": "eth1", "auto_up": True}), "连线 ts1-th1")
    r2 = must(api("/api/topo/veth", {"scope_a": DS, "if_a": "auto", "scope_b": NN, "if_b": "eth0", "auto_up": True}), "连线 ts1-tn1")
    if (r1.get("if_a"), r2.get("if_a")) != ("eth1", "eth2"):
        raise StepFail(f"自动端口不是 eth1/eth2：{r1.get('if_a')} {r2.get('if_a')}")
    for ns, ifn in ((L, "eth1"), (N, "eth0")):
        out = sh(f"ip netns exec {ns} ethtool -k {ifn} | grep '^tx-checksumming'")
        if "off" not in out:
            raise StepFail(f"{ns}/{ifn} 的 tx 校验和没关：{out.strip()}")
    return "eth1→Ethernet0, eth2→Ethernet4"


@step("启动 SONiC（ts1）")
def s_start():
    res = must(api("/api/topo/container", {"action": "start", "name": S}, 420), "启动 SONiC")
    s = node(DS)
    if s["state"] != "ready" or s["pending_eths"]:
        raise StepFail(f"启动后状态 {s['state']} 待重启 {s['pending_eths']}")
    return f"{len(res.get('cmds') or [])} 条命令"


@step("三层口 IP：ts1 eth1(Ethernet0) ↔ th1，互 ping")
def s_ip():
    must(api("/api/topo/ip", {"scope": DS, "ifname": "eth1", "action": "add", "cidr": "10.81.1.1/24"}), "ts1 配 IP")
    must(api("/api/topo/ip", {"scope": DL, "ifname": "eth1", "action": "add", "cidr": "10.81.1.2/24"}), "th1 配 IP")
    if not ping(DL, "10.81.1.1", tries=8):
        raise StepFail("th1 ping 10.81.1.1 不通")
    if not ping(DS, "10.81.1.2", tries=3):
        raise StepFail("ts1 ping 10.81.1.2 不通")


@step("VLAN：eth2 Access 10 + SVI Vlan10，tn1 ping 网关")
def s_vlan():
    must(api("/api/topo/vlan/port", {"scope": DS, "ifname": "eth2", "mode": "access", "access_vid": 10}), "Access VLAN")
    res = must(api("/api/topo/vlan/subif", {"scope": DS, "parent_if": "Bridge", "vlan_id": 10, "cidr": "10.81.10.1/24"}), "SVI")
    must(api("/api/topo/ip", {"scope": NN, "ifname": "eth0", "action": "add", "cidr": "10.81.10.2/24"}), "tn1 配 IP")
    if not ping(NN, "10.81.10.1", tries=8):
        raise StepFail("tn1 ping 10.81.10.1 不通")
    l2 = must(api(f"/api/topo/l2?scope={urllib.parse.quote(DS)}"), "二层表")
    return f"SVI={res.get('target') or res.get('subif') or 'Vlan10'} l2.source={l2.get('source')}"


@step("静态路由：th1 ↔ tn1 经 SONiC 三层转发")
def s_route():
    must(api("/api/topo/route", {"scope": DL, "action": "replace", "dst": "10.81.10.0/24", "via": "10.81.1.1"}), "th1 路由")
    must(api("/api/topo/route", {"scope": NN, "action": "replace", "dst": "10.81.1.0/24", "via": "10.81.10.1"}), "tn1 路由")
    if not ping(DL, "10.81.10.2", tries=8):
        raise StepFail("th1 ping 10.81.10.2（跨 SONiC）不通")


@step("控制台：容器内 show 命令 + 命名空间模式")
def s_console():
    r1 = must(api("/api/cmdlog/exec", {"scope": DS, "cmd": "show vlan brief", "mode": "auto"}), "show vlan brief")
    if "Vlan10" not in r1.get("output", "") and "10" not in r1.get("output", ""):
        raise StepFail(f"show vlan brief 没有 Vlan10：{r1.get('output', '')[:200]}")
    r2 = must(api("/api/cmdlog/exec", {"scope": DS, "cmd": "ip -br addr show eth1", "mode": "netns"}), "netns 模式")
    r3 = must(api("/api/cmdlog/exec", {"scope": DL, "cmd": "hostname", "mode": "container"}), "Linux 容器内执行")
    return f"rc={r1.get('rc')},{r2.get('rc')},{r3.get('rc')}"


@step("热插线：SONiC 运行中再接 eth3 → 待重启 → 保存并重启 → 原配置还在")
def s_hotplug():
    r = must(api("/api/topo/veth", {"scope_a": DS, "if_a": "", "scope_b": DL, "if_b": "eth2", "auto_up": True}), "热插连线")
    if r.get("if_a") != "eth3":
        raise StepFail(f"自动端口不是 eth3：{r.get('if_a')}")
    if node(DS)["pending_eths"] != ["eth3"]:
        raise StepFail(f"待重启列表不对：{node(DS)['pending_eths']}")
    must(api("/api/topo/container", {"action": "restart", "name": S}, 420), "保存并重启")
    s = node(DS)
    if s["state"] != "ready" or s["pending_eths"]:
        raise StepFail(f"重启后状态 {s['state']} 待重启 {s['pending_eths']}")
    if not ping(DL, "10.81.1.1", tries=10):
        raise StepFail("重启后 th1 ping 10.81.1.1 不通（IP 没保存？）")
    if not ping(DL, "10.81.10.2", tries=5):
        raise StepFail("重启后跨 SONiC 不通（VLAN / SVI 没保存？）")


@step("聚合：ts1 PortChannel0001(eth3) ↔ th1 teamd po1(eth2)，LACP 起来后互 ping")
def s_lag():
    must(api("/api/topo/lag", {"scope": DS, "lag_name": "PortChannel0001", "members": ["eth3"], "cidr": "10.81.2.1/24"}, 90), "SONiC PortChannel")
    must(api("/api/topo/lag", {"scope": DL, "lag_name": "po1", "members": ["eth2"], "lacp_key": 1001, "cidr": "10.81.2.2/24"}, 90), "teamd LAG")
    if not ping(DL, "10.81.2.1", tries=20, wait=2):
        out = api("/api/cmdlog/exec", {"scope": DS, "cmd": "show interfaces portchannel"}).get("output", "")
        raise StepFail(f"LAG 上 ping 不通：{out[-300:]}")


@step("BGP：th1（WSL FRR）↔ ts1（容器 bgpd）建立邻居")
def s_bgp():
    st = must(api(f"/api/topo/frr?scope={urllib.parse.quote(DS)}"), "查 ts1 FRR")
    asn = int(st.get("bgp_asn") or 65081)
    must(api("/api/topo/frr/bgp", {"scope": DS, "action": "add", "asn": asn, "router_id": "10.81.1.1",
                                    "neighbor_ip": "10.81.1.2", "remote_as": 65082, "redistribute_connected": True}), "ts1 BGP")
    must(api("/api/topo/frr/bgp", {"scope": DL, "action": "add", "asn": 65082, "router_id": "10.81.1.2",
                                    "neighbor_ip": "10.81.1.1", "remote_as": asn}), "th1 BGP")

    def est():
        a = api(f"/api/topo/frr?scope={urllib.parse.quote(DS)}")
        b = api(f"/api/topo/frr?scope={urllib.parse.quote(DL)}")
        sa = [p["state"] for p in a.get("bgp_peers", []) if p["peer"] == "10.81.1.2"]
        sb = [p["state"] for p in b.get("bgp_peers", []) if p["peer"] == "10.81.1.1"]
        return (sa == ["Established"] and sb == ["Established"]) and (sa, sb)
    got = wait_for(est, 60, 3)
    if not got:
        raise StepFail(f"BGP 没建立：{est()}")
    return f"ts1 AS {asn}"


@step("OSPF：ts1（supervisor 拉起 ospfd）↔ th1 在 LAG 网段建邻居")
def s_ospf():
    must(api("/api/topo/frr/ospf", {"scope": DS, "action": "add", "router_id": "10.81.1.1", "network_cidr": "10.81.2.0/24", "area": "0"}, 90), "ts1 OSPF")
    must(api("/api/topo/frr/ospf", {"scope": DL, "action": "add", "router_id": "10.81.1.2", "network_cidr": "10.81.2.0/24", "area": "0"}), "th1 OSPF")

    def full():
        a = api(f"/api/topo/frr?scope={urllib.parse.quote(DS)}")
        st = [x["state"] for x in a.get("ospf_neighbors", [])]
        return any(s.startswith("Full") for s in st) and st
    got = wait_for(full, 90, 3)
    if not got:
        raise StepFail(f"OSPF 邻居没 Full：{full()}")
    return f"{got}"


@step("抓包：ts1 eth1 抓 ICMP")
def s_capture():
    must(api("/api/capture/start", {"scope": DS, "ifname": "eth1", "bpf_filter": "icmp", "max_packets": 50, "duration_sec": 20}), "开始抓包")
    time.sleep(1.5)
    ping(DL, "10.81.1.1")
    time.sleep(1.5)
    st = api("/api/capture/status?after_idx=0")
    api("/api/capture/stop", {})
    cnt = st.get("total_packets") or len(st.get("packets") or [])
    if not cnt:
        raise StepFail(f"没抓到包：{ {k: st.get(k) for k in ('running', 'error', 'total_packets')} }")
    return f"{cnt} 个包"


@step("打流：th1 → tn1（经 SONiC 转发），tn1 收包计数增长")
def s_traffic():
    def rx():
        out = sh(f"ip -n {N} -s -j link show eth0")
        try:
            return json.loads(out)[0]["stats64"]["rx"]["packets"]
        except (ValueError, IndexError, KeyError):
            return 0
    before = rx()
    must(api("/api/traffic/start", {"tx_scope": DL, "sink_scope": NN, "src_ip": "10.81.1.2", "dst_ip": "10.81.10.2",
                                    "dst_port": 10000, "flows": 4, "pps": 100, "size": 128}), "开始打流")
    time.sleep(4)
    st = api("/api/traffic/status")
    api("/api/traffic/stop", {})
    gained = rx() - before
    if gained < 100:
        raise StepFail(f"tn1 只多收了 {gained} 个包，发流状态 {st.get('running')}")
    return f"tn1 多收 {gained} 包"


@step("日志：Linux 节点日志源（FRR 分文件）+ sonic 容器 syslog")
def s_logs():
    a = must(api(f"/api/logs?source=node:{L}&hide_noise=0&limit=200"), "node 日志")
    b = must(api(f"/api/logs?source={urllib.parse.quote(DS)}&hide_noise=0&limit=200"), "sonic 日志")
    frr_lines = [it for it in a.get("items", []) if f"frr-{L}" in json.dumps(it, ensure_ascii=False)]
    if not frr_lines:
        raise StepFail(f"node:{L} 里没有 FRR 日志行（/var/log/frr/{L}.log）：{a.get('warning')}")
    if not b.get("returned"):
        raise StepFail(f"{DS} 没有日志行：{b.get('warning')}")
    return f"node:{L} {a['returned']} 行（FRR {len(frr_lines)} 行），{DS} {b['returned']} 行"


@step("模板：保存三节点 → 清空 → 加载（不清空其它实验）→ 配置恢复")
def s_template():
    res = must(api("/api/topo/templates/save", {"name": "lab-nodes-smoke", "only_nodes": TEST_NODES}, 180), "保存模板")
    tid = res.get("id") or (res.get("template") or {}).get("id")
    if not tid:
        raise StepFail(f"保存模板没返回 id：{list(res)}")
    try:
        must(api("/api/topo/clear", {"only_nodes": TEST_NODES, "auto_backup": False}, 180), "清空三节点")
        sh(f"ip -n {L} link del po1 2>/dev/null; true")
        left = [n["id"] for n in topo()["nodes"] if n["id"] in TEST_NODES]
        if left:
            raise StepFail(f"清空后还剩 {left}")
        must(api("/api/topo/templates/load", {"id": tid, "clear_first": False}, 600), "加载模板")
        s = node(DS)
        if not s or s["state"] != "ready":
            raise StepFail(f"加载后 sonic 状态 {s and s['state']}")
        if not ping(DL, "10.81.1.1", tries=15):
            raise StepFail("加载后 th1 ping 10.81.1.1 不通")
        if not ping(DL, "10.81.10.2", tries=8):
            raise StepFail("加载后跨 SONiC 不通")

        def est():
            a = api(f"/api/topo/frr?scope={urllib.parse.quote(DS)}")
            return [p["state"] for p in a.get("bgp_peers", [])] == ["Established"]
        if not wait_for(est, 60, 3):
            raise StepFail("加载后 BGP 没恢复")
    finally:
        api("/api/topo/templates/delete", {"id": tid})
    return f"模板 {tid}"


# ==================== M-LAG 场景 ====================
def mclag_state(nid: str) -> tuple[dict, str]:
    res = api("/api/topo/sonic/mclag", {"scope": nid, "action": "status", "domain": 1})
    out = res.get("output", "") if res.get("ok") else str(res.get("error"))
    st: dict[str, str] = {}
    for ln in out.splitlines():
        k, sep, v = ln.partition(":")
        if sep:
            st.setdefault(k.strip(), v.strip())
    return st, out


def mclag_up():
    sts = [mclag_state(nid)[0] for nid in (DM1, DM2)]
    good = all(s.get("The MCLAG's keepalive is") == "OK" and s.get("MCLAG info sync is") == "completed" for s in sts)
    return good and sts


def mclag_dump() -> str:
    return " | ".join(mclag_state(nid)[1][-300:].replace("\n", " ") for nid in (DM1, DM2))


def team_ports(ns: str, team: str) -> dict[str, tuple[bool, str]]:
    """teamd LACP 成员口：{口: (是否被选中, 对端系统 MAC)}"""
    out = sh(f"ip netns exec {ns} teamdctl {team} state dump 2>/dev/null")
    try:
        ports = json.loads(out).get("ports") or {}
    except ValueError:
        return {}
    res = {}
    for p, d in ports.items():
        r = d.get("runner") or {}
        res[p] = (bool(r.get("selected")), (r.get("partner_lacpdu_info") or {}).get("system", ""))
    return res


def dual_homed():
    ps = team_ports(MS, MS_TEAM)
    good = len(ps) == 2 and all(sel for sel, _ in ps.values()) and len({sysmac for _, sysmac in ps.values()}) == 1
    return good and ps


@step("M-LAG 创建：tm1 / tm2（sonic）+ tms（Linux 双归服务器）+ tmo（netns 单归）")
def m_create(sonic_img: str, linux_img: str):
    must(api("/api/topo/netns", {"action": "add", "name": MO}), "创建 tmo")
    for nm, kind, img in ((M1, "sonic", sonic_img), (M2, "sonic", sonic_img), (MS, "linux", linux_img)):
        must(api("/api/topo/container", {"action": "create", "name": nm, "kind": kind, "image": img}, 120), f"创建 {nm}")


@step("M-LAG 连线：eth1 成员口、eth2 peer-link、eth3 keepalive、tm2 eth4 单归（sonic 端口自动分配）")
def m_links():
    plan = ((DM1, DMS, "eth1"), (DM2, DMS, "eth2"), (DM1, DM2, ""), (DM1, DM2, ""), (DM2, NMO, "eth0"))
    got = []
    for a, b, if_b in plan:
        r = must(api("/api/topo/veth", {"scope_a": a, "if_a": "", "scope_b": b, "if_b": if_b, "auto_up": True}), f"连线 {a} - {b}")
        got.append((r.get("if_a"), r.get("if_b")))
    want = [("eth1", "eth1"), ("eth1", "eth2"), ("eth2", "eth2"), ("eth3", "eth3"), ("eth4", "eth0")]
    if got != want:
        raise StepFail(f"端口分配 {got}，预期 {want}")


@step("M-LAG 启动 SONiC（tm1、tm2）")
def m_start():
    secs = []
    for nm, nid in ((M1, DM1), (M2, DM2)):
        res = must(api("/api/topo/container", {"action": "start", "name": nm}, 420), f"启动 {nm}")
        n = node(nid)
        if n["state"] != "ready" or n["pending_eths"]:
            raise StepFail(f"{nm} 启动后状态 {n['state']} 待重启 {n['pending_eths']}")
        secs.append(f"{nm} {res.get('seconds')} 秒")
    return "，".join(secs)


@step("M-LAG 二三层：PortChannel0001（成员）/ PortChannel0010（peer-link）、keepalive IP、VLAN 100、tms teamd")
def m_l2l3():
    for nid in (DM1, DM2):
        must(api("/api/topo/lag", {"scope": nid, "lag_name": "PortChannel0001", "members": ["eth1"]}, 90), f"{nid} 成员聚合口")
        must(api("/api/topo/lag", {"scope": nid, "lag_name": "PortChannel0010", "members": ["eth2"]}, 90), f"{nid} peer-link")
        must(api("/api/topo/ip", {"scope": nid, "ifname": "eth3", "action": "add", "cidr": f"{KA_IP[nid][0]}/30"}), f"{nid} keepalive IP")
        must(api("/api/topo/vlan/port", {"scope": nid, "ifname": "PortChannel0001", "mode": "access", "access_vid": 100}), f"{nid} 成员口 VLAN")
        must(api("/api/topo/vlan/port", {"scope": nid, "ifname": "PortChannel0010", "mode": "trunk", "trunk_vlans": "100"}), f"{nid} peer-link VLAN")
    must(api("/api/topo/vlan/port", {"scope": DM2, "ifname": "eth4", "mode": "access", "access_vid": 100}), "tm2 单归口 VLAN")
    must(api("/api/topo/lag", {"scope": DMS, "lag_name": MS_TEAM, "members": ["eth1", "eth2"], "lacp_key": 1001,
                               "cidr": f"{MS_IP}/24"}, 90), "tms teamd")
    must(api("/api/topo/ip", {"scope": NMO, "ifname": "eth0", "action": "add", "cidr": f"{MO_IP}/24"}), "tmo IP")
    if not ping(DM1, KA_IP[DM1][1], tries=10):
        raise StepFail(f"keepalive 直连不通：tm1 ping {KA_IP[DM1][1]}")


@step("M-LAG 卡片：注入 iccpd，config mclag add / member add，两端 keepalive OK、信息同步完成")
def m_apply():
    for nid in (DM1, DM2):
        src, peer = KA_IP[nid]
        must(api("/api/topo/sonic/mclag", {"scope": nid, "action": "apply", "domain": 1, "src_ip": src, "peer_ip": peer,
                                          "peer_link": "PortChannel0010", "members": ["PortChannel0001"]}, 180), f"{nid} 下发 M-LAG")
    got = wait_for(mclag_up, 120, 3)
    if not got:
        raise StepFail(f"M-LAG 会话没起来：{mclag_dump()}")
    return "角色：" + "，".join(f"{nid.split(':', 1)[1]} {s.get('Role', '?')}" for nid, s in zip((DM1, DM2), got))


@step("M-LAG 双归：tms 的两个成员口都被 LACP 选中，且看到同一个对端系统 MAC")
def m_dualhome():
    got = wait_for(dual_homed, 60, 2)
    if not got:
        raise StepFail(f"{MS_TEAM} 成员口：{team_ports(MS, MS_TEAM)}")
    return f"对端系统 MAC {next(iter(got.values()))[1]}"


@step("M-LAG 转发：tms ↔ tmo 互 ping；拔掉去 tm2 的成员口后经 tm1 + peer-link 仍通，插回后恢复双归")
def m_forward():
    if not ping(DMS, MO_IP, tries=10):
        raise StepFail(f"tms ping {MO_IP} 不通")
    if not ping(NMO, MS_IP, tries=5):
        raise StepFail(f"tmo ping {MS_IP} 不通")
    must(api("/api/topo/iface/update", {"scope": DMS, "ifname": "eth2", "admin_state": "down"}), "tms eth2 down")
    try:
        if not ping(DMS, MO_IP, tries=15):
            raise StepFail("只剩去 tm1 的成员口时 tms ping tmo 不通（peer-link 没转发？）")
    finally:
        must(api("/api/topo/iface/update", {"scope": DMS, "ifname": "eth2", "admin_state": "up"}), "tms eth2 up")
    if not wait_for(dual_homed, 60, 2):
        raise StepFail(f"插回后没恢复双归：{team_ports(MS, MS_TEAM)}")


@step("M-LAG 模板：保存四节点 → 清空 → 加载 → 会话、双归、互通恢复")
def m_template():
    res = must(api("/api/topo/templates/save", {"name": "lab-nodes-smoke-mclag", "only_nodes": MCLAG_NODES}, 240), "保存模板")
    tid = res.get("id")
    if not tid:
        raise StepFail(f"保存模板没返回 id：{list(res)}")
    try:
        must(api("/api/topo/clear", {"only_nodes": MCLAG_NODES, "auto_backup": False}, 180), "清空四节点")
        left = [n["id"] for n in topo()["nodes"] if n["id"] in MCLAG_NODES]
        if left:
            raise StepFail(f"清空后还剩 {left}")
        t0 = time.monotonic()
        must(api("/api/topo/templates/load", {"id": tid, "clear_first": False}, 900), "加载模板")
        load_s = time.monotonic() - t0
        for nid in (DM1, DM2):
            n = node(nid)
            if not n or n["state"] != "ready":
                raise StepFail(f"加载后 {nid} 状态 {n and n['state']}")
        if not wait_for(mclag_up, 150, 3):
            raise StepFail(f"加载后 M-LAG 会话没恢复：{mclag_dump()}")
        if not wait_for(dual_homed, 60, 2):
            raise StepFail(f"加载后没恢复双归：{team_ports(MS, MS_TEAM)}")
        if not ping(DMS, MO_IP, tries=10):
            raise StepFail(f"加载后 tms ping {MO_IP} 不通")
    finally:
        api("/api/topo/templates/delete", {"id": tid})
    return f"加载用时 {load_s:.0f} 秒"


# ==================== sonic 高级功能 / 热重启 / WSL 重启恢复 ====================
def q(nid: str) -> str:
    return urllib.parse.quote(nid)


def ip_adv(nid: str) -> dict:
    return must(api(f"/api/topo/ip-adv?scope={q(nid)}"), f"查 {nid} 高阶表")


def bgp_state(nid: str, peer: str) -> str:
    st = api(f"/api/topo/frr?scope={q(nid)}")
    return next((p["state"] for p in st.get("bgp_peers", []) if p["peer"] == peer), "")


def a_bgp_up() -> bool:
    return bgp_state(DA, "10.82.0.2") == "Established"


@step("高级：建 sonic ta1 + netns tan / tah1 / tah2，连线并启动 SONiC")
def a_setup(sonic_img: str):
    for ns in (AN, AH1, AH2):
        must(api("/api/topo/netns", {"action": "add", "name": ns}), f"创建 {ns}")
    must(api("/api/topo/container", {"action": "create", "name": A, "kind": "sonic", "image": sonic_img}, 120), "创建 ta1")
    r1 = must(api("/api/topo/veth", {"scope_a": DA, "if_a": "", "scope_b": NAN, "if_b": "eth0", "auto_up": True}), "连线 ta1-tan")
    r2 = must(api("/api/topo/veth", {"scope_a": DA, "if_a": "", "scope_b": NAH1, "if_b": "eth0", "auto_up": True}), "连线 ta1-tah1")
    must(api("/api/topo/veth", {"scope_a": NAN, "if_a": "eth1", "scope_b": NAH2, "if_b": "eth0", "auto_up": True}), "连线 tan-tah2")
    if (r1.get("if_a"), r2.get("if_a")) != ("eth1", "eth2"):
        raise StepFail(f"自动端口不是 eth1/eth2：{r1.get('if_a')} {r2.get('if_a')}")
    res = must(api("/api/topo/container", {"action": "start", "name": A}, 420), "启动 ta1")
    return f"SONiC 启动 {res.get('seconds')} 秒"


@step("高级：underlay（ta1 Loopback0 / tan dummy 作 VTEP 地址，静态路由互通）")
def a_underlay():
    must(api("/api/topo/ip", {"scope": DA, "ifname": "eth1", "action": "add", "cidr": "10.82.0.1/30"}), "ta1 eth1 IP")
    must(api("/api/topo/adv-link", {"scope": DA, "kind": "dummy", "ifname": "Loopback0", "cidr": f"{VA}/32"}), "ta1 Loopback0")
    must(api("/api/topo/ip", {"scope": NAN, "ifname": "eth0", "action": "add", "cidr": "10.82.0.2/30"}), "tan eth0 IP")
    must(api("/api/topo/adv-link", {"scope": NAN, "kind": "dummy", "ifname": "vtep0", "cidr": f"{VN}/32"}), "tan vtep0")
    must(api("/api/topo/route", {"scope": DA, "action": "replace", "dst": f"{VN}/32", "via": "10.82.0.2"}), "ta1 路由")
    must(api("/api/topo/route", {"scope": NAN, "action": "replace", "dst": f"{VA}/32", "via": "10.82.0.1"}), "tan 路由")
    if not wait_for(lambda: api("/api/topo/ping", {"scope": NAN, "target_ip": VA, "count": 2, "src_ip": VN}).get("reachable"), 40, 2):
        raise StepFail("tan 从 VTEP 地址 ping ta1 Loopback0 不通")


@step("高级：网桥建成 Vlan100（eth2 untagged + SVI）+ VXLAN VNI 10100 对接 Linux VTEP，tah1 ↔ tah2 二层互通")
def a_vxlan():
    r = must(api("/api/topo/bridge", {"scope": DA, "br_name": "Vlan100", "members": ["eth2"], "cidr": "10.82.100.254/24"}), "ta1 网桥")
    if r.get("name") != "Vlan100":
        raise StepFail(f"网桥没建成 Vlan100：{r.get('name')}")
    rv = must(api("/api/topo/adv-link", {"scope": DA, "kind": "vxlan", "ifname": "vtep1", "vni": 10100, "local_ip": VA,
                                         "remote_ip": VN, "bridge": "Vlan100"}, 90), "ta1 VXLAN")
    if rv.get("name") != "vtep1-100":
        raise StepFail(f"隧道口名不对：{rv.get('name')}")
    must(api("/api/topo/bridge", {"scope": NAN, "br_name": "br0", "members": ["eth1"]}), "tan br0")
    must(api("/api/topo/adv-link", {"scope": NAN, "kind": "vxlan", "ifname": "vxlan100", "vni": 10100, "local_ip": VN,
                                    "remote_ip": VA, "bridge": "br0"}), "tan VXLAN")
    must(api("/api/topo/ip", {"scope": NAH1, "ifname": "eth0", "action": "add", "cidr": "10.82.100.1/24"}), "tah1 IP")
    must(api("/api/topo/route", {"scope": NAH1, "action": "replace", "dst": "default", "via": "10.82.100.254"}), "tah1 默认路由")
    must(api("/api/topo/ip", {"scope": NAH2, "ifname": "eth0", "action": "add", "cidr": "10.82.100.2/24"}), "tah2 IP")
    if not ping(NAH1, "10.82.100.2", tries=10):
        raise StepFail(f"tah1 ping tah2（经 VXLAN）不通；ta1 头端复制表：{sh(f'docker exec {A} bridge fdb show dev vtep1-100')}")
    vmap = sh(f"docker exec {A} show vxlan vlanvnimap")
    if "10100" not in vmap:
        raise StepFail(f"show vxlan vlanvnimap 没有 10100：{vmap[-200:]}")
    return "vtep1-100 ↔ vxlan100"


@step("高级：改 MAC（三层口 eth1 → 02:00:00:82:00:01），tan 重新学到新 MAC")
def a_mac():
    must(api("/api/topo/adv-link", {"scope": DA, "kind": "mtu_mac", "ifname": "eth1", "mac": A_MAC}), "改 MAC")

    def cur() -> str:
        return sh(f"docker exec {A} cat /sys/class/net/Ethernet0/address").strip()
    if not wait_for(lambda: cur() == A_MAC, 20, 1):
        raise StepFail(f"Ethernet0 的 MAC 没变：{cur()}")
    sh(f"ip -n {AN} neigh flush all")
    if not ping(NAN, "10.82.0.1", tries=5):
        raise StepFail("改 MAC 后 tan ping 10.82.0.1 不通")
    got = sh(f"ip -n {AN} neigh show 10.82.0.1")
    if A_MAC not in got:
        raise StepFail(f"tan 学到的不是新 MAC：{got.strip()}")
    if not ping(NAH1, "10.82.100.2", tries=5):
        raise StepFail("改 MAC 后 VXLAN 不通")


@step("高级：静态 ARP（CONFIG_DB NEIGH → 内核 PERMANENT → APPL_DB），删除后消失")
def a_neigh():
    must(api("/api/topo/neigh", {"scope": DA, "action": "replace", "ip": "10.82.0.99", "mac": "02:00:00:82:00:99", "dev": "eth1"}), "绑定")

    def kern() -> str:
        return sh(f"docker exec {A} ip neigh show 10.82.0.99")

    def appl() -> str:
        return sh(f"docker exec {A} redis-cli -n 0 exists NEIGH_TABLE:Ethernet0:10.82.0.99").strip()
    if not wait_for(lambda: "PERMANENT" in kern() and appl() == "1", 20, 1):
        raise StepFail(f"内核：{kern().strip()}；APPL_DB exists={appl()}")
    if not any(n["ip"] == "10.82.0.99" and n["state"] == "PERMANENT" for n in ip_adv(DA)["neighs"]):
        raise StepFail("高阶网络工具页签 ARP 表里没有这条静态邻居")
    must(api("/api/topo/neigh", {"scope": DA, "action": "del", "ip": "10.82.0.99", "dev": "eth1"}), "删除")
    if not wait_for(lambda: "02:00:00:82:00:99" not in kern(), 15, 1):
        raise StepFail(f"删除后内核里还在：{kern().strip()}")
    must(api("/api/topo/neigh", {"scope": DA, "action": "replace", "ip": "10.82.0.98", "mac": "02:00:00:82:00:98", "dev": "eth1"}),
         "再绑一条留给模板检查")


@step("高级：sysctl（关 ip_forward 后跨 ta1 不通、打开恢复；ECMP 四层哈希读回为 1）")
def a_sysctl():
    must(api("/api/topo/route", {"scope": NAN, "action": "replace", "dst": "10.82.100.0/24", "via": "10.82.0.1"}), "tan 路由")
    if not ping(NAN, "10.82.100.1", tries=5):
        raise StepFail("tan ping tah1（经 ta1 三层转发）不通")
    must(api("/api/topo/sysctl", {"scope": DA, "ip_forward": False, "ecmp_l4_hash": False}), "关转发")
    try:
        if ping(NAN, "10.82.100.1"):
            raise StepFail("关了 ip_forward 仍能经 ta1 转发")
    finally:
        must(api("/api/topo/sysctl", {"scope": DA, "ip_forward": True, "ecmp_l4_hash": True}), "开转发")
    if not ping(NAN, "10.82.100.1", tries=5):
        raise StepFail("重新打开转发后不通")
    sc = ip_adv(DA)["sysctls"]
    if sc != {"ip_forward": 1, "ecmp_l4_hash": 1}:
        raise StepFail(f"读回 {sc}")


@step("高级：策略路由 + 自定义表 100（只有源 10.82.100.0/24 走 table 100 到 tan 的 10.82.200.1）")
def a_pbr():
    must(api("/api/topo/adv-link", {"scope": NAN, "kind": "dummy", "ifname": "pbr0", "cidr": "10.82.200.1/32"}), "tan pbr0")
    if ping(NAH1, "10.82.200.1"):
        raise StepFail("还没配策略路由就通了（main 表不该有 10.82.200.0/24）")
    must(api("/api/topo/route", {"scope": DA, "action": "replace", "dst": "10.82.200.0/24", "via": "10.82.0.2", "table": "100"}), "table 100 路由")
    r = must(api("/api/topo/rule", {"scope": DA, "action": "add", "src": "10.82.100.0/24", "table": "100", "priority": 2000}), "ip rule")
    if r.get("priority") != 2000:
        raise StepFail(f"规则优先级 {r.get('priority')}")
    if not ping(NAH1, "10.82.200.1", tries=5):
        raise StepFail(f"策略路由不通：{sh(f'docker exec {A} ip rule; docker exec {A} ip route show table 100')}")
    if ping(DA, "10.82.200.1"):
        raise StepFail("ta1 自己（源 10.82.0.1）也通了：规则没按源地址匹配")
    adv = ip_adv(DA)
    mine = [x for x in adv["rules"] if x["priority"] == 2000]
    if not mine or mine[0]["src"] != "10.82.100.0/24" or mine[0]["core"]:
        raise StepFail(f"高阶网络工具页签规则显示不对：{mine}")
    if not [x for x in adv["table_routes"] if x["table"] == "100" and x["dst"] == "10.82.200.0/24"]:
        raise StepFail(f"非 main 表路由里没有 table 100：{adv['table_routes']}")
    bad = api("/api/topo/rule", {"scope": DA, "action": "add", "src": "10.9.9.0/24", "table": "100", "priority": 1001})
    if bad.get("ok"):
        raise StepFail("优先级 1001（SONiC 的 local 表规则）没被拦下")
    return "系统规则 " + ",".join(str(x["priority"]) for x in adv["rules"] if x["core"])


@step("高级：VRF 静态路由（VrfT 绑 Loopback1，「IP 地址 / 静态路由」页签路由表填 VRF 名 → STATIC_ROUTE VrfT|…）")
def a_vrf_route():
    must(api("/api/topo/adv-link", {"scope": DA, "kind": "dummy", "ifname": "Loopback1"}), "Loopback1")
    must(api("/api/topo/adv-link", {"scope": DA, "kind": "vrf", "ifname": "VrfT", "bind_if": "Loopback1"}), "VrfT 绑 Loopback1")
    must(api("/api/topo/ip", {"scope": DA, "ifname": "Loopback1", "action": "add", "cidr": "10.82.250.1/32"}), "Loopback1 IP")
    must(api("/api/topo/route", {"scope": DA, "action": "replace", "dst": "10.82.201.0/24", "dev": "Loopback1", "table": "VrfT"}), "VRF 路由")

    def keys() -> str:
        return sh(f"docker exec {A} sonic-db-cli CONFIG_DB keys 'STATIC_ROUTE|VrfT|*'")
    if "10.82.201.0/24" not in keys():
        raise StepFail(f"CONFIG_DB 没有 STATIC_ROUTE|VrfT|10.82.201.0/24：{keys()}")
    got = wait_for(lambda: [x for x in ip_adv(DA)["table_routes"] if x["table"] == "VrfT" and x["dst"] == "10.82.201.0/24"], 30, 2)
    if not got:
        raise StepFail(f"VRF 表里没装上路由：{sh(f'docker exec {A} ip route show vrf VrfT')}")
    must(api("/api/topo/route", {"scope": DA, "action": "del", "dst": "10.82.201.0/24", "table": "VrfT"}), "删除 VRF 路由")
    if "10.82.201.0/24" in keys():
        raise StepFail("删除后 CONFIG_DB 里还在")
    return f"内核 table {got[0].get('vrf') or got[0]['table']} dev {got[0]['dev']}"


@step("高级：停止 / 启动 FRR（停 bgpd 后会话断、静态路由与 VXLAN 不受影响；启动后配置回放、会话恢复）")
def a_frr():
    st = must(api(f"/api/topo/frr?scope={q(DA)}"), "查 ta1 FRR")
    asn = int(st.get("bgp_asn") or 65201)
    must(api("/api/topo/frr/bgp", {"scope": DA, "action": "add", "asn": asn, "router_id": VA,
                                    "neighbor_ip": "10.82.0.2", "remote_as": 65202}), "ta1 BGP")
    must(api("/api/topo/frr/bgp", {"scope": NAN, "action": "add", "asn": 65202, "router_id": VN,
                                    "neighbor_ip": "10.82.0.1", "remote_as": asn}), "tan BGP")
    if not wait_for(a_bgp_up, 60, 3):
        raise StepFail(f"BGP 没建立：{bgp_state(DA, '10.82.0.2')}")
    d = must(api("/api/topo/frr/ctrl", {"scope": DA, "action": "stop"}), "停止 FRR").get("daemons") or {}
    if d.get("bgpd") or not d.get("zebra"):
        raise StepFail(f"停止后进程状态 {d}")
    if not wait_for(lambda: bgp_state(NAN, "10.82.0.1") not in ("", "Established"), 30, 2):
        raise StepFail(f"停 bgpd 后 tan 侧会话仍是 {bgp_state(NAN, '10.82.0.1')}")
    if not ping(NAH1, "10.82.100.2", tries=3) or not ping(NAH1, "10.82.200.1", tries=3):
        raise StepFail("停 FRR 后 VXLAN / 静态路由断了")
    must(api("/api/topo/frr/ctrl", {"scope": DA, "action": "start"}, 120), "启动 FRR")
    if not wait_for(a_bgp_up, 90, 3):
        raise StepFail(f"启动后 BGP 没恢复：{bgp_state(DA, '10.82.0.2')}")
    return f"ta1 AS {asn}"


@step("高级：改名 → 端口描述（eth1 改成 uplink：CONFIG_DB / show interfaces description / 内核别名）")
def a_desc():
    must(api("/api/topo/iface/update", {"scope": DA, "ifname": "eth1", "new_name": "uplink"}), "改名")
    cfg = sh(f"docker exec {A} sonic-db-cli CONFIG_DB hget 'PORT|Ethernet0' description").strip()
    out = sh(f"docker exec {A} show interfaces description Ethernet0")
    alias = next((i.get("alias") for i in node(DA)["ifaces"] if i["ifname"] == "eth1"), None)
    if cfg != "uplink" or "uplink" not in out or alias != "uplink":
        raise StepFail(f"CONFIG_DB={cfg!r} show={out.strip()[-120:]!r} alias={alias!r}")


def _ping_stats(text: str) -> tuple[int, int]:
    m = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", text or "")
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


@step("高级：swss 热重启（VXLAN 与三层两路持续 ping 不丢包，ASIC_DB 对象数不变）")
def a_warm():
    pings = [subprocess.Popen(["ip", "netns", "exec", ns, "ping", "-i", "0.2", "-W", "1", dst],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
             for ns, dst in ((AH1, "10.82.100.2"), (AN, "10.82.100.1"))]
    time.sleep(2)
    try:
        res = must(api("/api/topo/container", {"action": "warm_restart", "name": A}, 240), "热重启")
        time.sleep(3)
    finally:
        for p in pings:
            p.send_signal(signal.SIGINT)
    stats = [_ping_stats(p.communicate(timeout=15)[0]) for p in pings]
    r = res["result"]
    if not r["ok"]:
        raise StepFail(f"热重启结果异常：{ {k: r[k] for k in ('asic_diff', 'not_running', 'daemons')} }")
    lost = [s for s in stats if not s[0] or s[0] - s[1] > max(1, s[0] // 50)]
    if lost:
        raise StepFail(f"丢包：VXLAN {stats[0]}，三层 {stats[1]}（发 / 收）")
    return f"{r['seconds']} 秒，ASIC {r['asic_before']}→{r['asic_after']}；ping 发/收 VXLAN {stats[0]} 三层 {stats[1]}"


def a_verify_restored() -> str:
    n = node(DA)
    if not n or n["state"] != "ready":
        raise StepFail(f"ta1 状态 {n and n['state']}")
    if not ping(NAH1, "10.82.100.2", tries=20):
        raise StepFail("VXLAN（tah1 → tah2）没恢复")
    if not ping(NAH1, "10.82.200.1", tries=10):
        raise StepFail(f"策略路由没恢复：{sh(f'docker exec {A} ip rule; docker exec {A} ip route show table 100')}")
    mac = sh(f"docker exec {A} cat /sys/class/net/Ethernet0/address").strip()
    if mac != A_MAC:
        raise StepFail(f"MAC 没恢复：{mac}")
    if "PERMANENT" not in sh(f"docker exec {A} ip neigh show 10.82.0.98"):
        raise StepFail("静态 ARP 没恢复")
    if ip_adv(DA)["sysctls"].get("ecmp_l4_hash") != 1:
        raise StepFail("sysctl 没恢复")
    alias = next((i.get("alias") for i in node(DA)["ifaces"] if i["ifname"] == "eth1"), None)
    if alias != "uplink":
        raise StepFail(f"端口描述没恢复：{alias!r}")
    if not wait_for(a_bgp_up, 90, 3):
        raise StepFail(f"BGP 没恢复：{bgp_state(DA, '10.82.0.2')}")
    return "VXLAN / 策略路由 / MAC / 静态 ARP / sysctl / 描述 / BGP 均恢复"


@step("高级：模板（保存四节点 → 清空 → 加载 → 各项配置恢复）")
def a_template():
    res = must(api("/api/topo/templates/save", {"name": "lab-nodes-smoke-adv", "only_nodes": ADV_NODES}, 240), "保存模板")
    tid = res.get("id")
    if not tid:
        raise StepFail(f"保存模板没返回 id：{list(res)}")
    try:
        must(api("/api/topo/clear", {"only_nodes": ADV_NODES, "auto_backup": False}, 180), "清空四节点")
        left = [n["id"] for n in topo()["nodes"] if n["id"] in ADV_NODES]
        if left:
            raise StepFail(f"清空后还剩 {left}")
        t0 = time.monotonic()
        must(api("/api/topo/templates/load", {"id": tid, "clear_first": False}, 900), "加载模板")
        load_s = time.monotonic() - t0
        detail = a_verify_restored()
    finally:
        api("/api/topo/templates/delete", {"id": tid})
    return f"加载 {load_s:.0f} 秒；{detail}"


@step("高级：WSL 重启恢复（等自动快照 → 停容器、删 netns 模拟重启 → 提示恢复 → 一键恢复）")
def a_recovery():
    snap = os.path.join(TPL_DIR, "_auto_snapshot.json")
    # 先做一次修改，确保快照拍的是现在的样子
    must(api("/api/topo/sysctl", {"scope": DA, "ip_forward": True, "ecmp_l4_hash": True}), "触发快照")
    t_mut = time.time()

    def fresh():
        try:
            with open(snap, "r", encoding="utf-8") as f:
                meta = json.load(f)
        except (OSError, ValueError):
            return None
        return os.path.getmtime(snap) > t_mut and set(ADV_NODES) <= set(meta.get("node_ids") or []) and meta
    meta = wait_for(fresh, 90, 3)
    if not meta:
        raise StepFail(f"90 秒内自动快照没更新（{snap}）")
    st = api("/api/topo/recovery")
    if st.get("needed"):
        raise StepFail(f"节点都在时不该提示恢复：{st}")
    sh(f"docker stop -t 2 {A} {A}-net >/dev/null")
    for ns in (AN, AH1, AH2):
        sh(f'pids=$(ip netns pids {ns} 2>/dev/null); [ -n "$pids" ] && kill $pids; ip netns del {ns}')
    st = wait_for(lambda: (r := api("/api/topo/recovery")).get("needed") and r, 20, 2)
    if not st:
        raise StepFail(f"模拟重启后没提示恢复：{api('/api/topo/recovery')}")
    if set(st["missing"]) != set(ADV_NODES) or st["stopped"] != [DA]:
        raise StepFail(f"缺失 {st['missing']} 停止 {st['stopped']}")
    t0 = time.monotonic()
    must(api("/api/topo/recovery", {"action": "restore"}, 900), "一键恢复")
    secs = time.monotonic() - t0
    detail = a_verify_restored()
    if api("/api/topo/recovery").get("needed"):
        raise StepFail("恢复后仍提示恢复")
    return f"快照 {meta.get('updated_at')}（{len(meta['node_ids'])} 个节点），恢复 {secs:.0f} 秒；{detail}"


def run_adv(args, sonic_img: str):
    cleanup(ADV_NODES)
    if a_setup(sonic_img) and a_underlay():
        a_vxlan()
        a_mac()
        a_neigh()
        a_sysctl()
        a_pbr()
        a_vrf_route()
        a_frr()
        a_desc()
        a_warm()
        if not args.skip_template:
            a_template()
        a_recovery()
    if not args.keep:
        cleanup(ADV_NODES)


def run_basic(args, sonic_img: str, linux_img: str):
    teams = ((L, "po1"),)
    cleanup(TEST_NODES, teams)
    if s_create(sonic_img, linux_img) and s_links() and s_start() and s_ip():
        s_vlan() and s_route()
        s_console()
        s_hotplug() and s_lag()
        s_bgp()
        s_ospf()
        s_capture()
        s_traffic()
        s_logs()
        if not args.skip_template:
            s_template()
    if not args.keep:
        cleanup(TEST_NODES, teams)


def run_mclag(args, sonic_img: str, linux_img: str):
    teams = ((MS, MS_TEAM),)
    cleanup(MCLAG_NODES, teams)
    if m_create(sonic_img, linux_img) and m_links() and m_start() and m_l2l3() and m_apply():
        m_dualhome()
        m_forward()
        if not args.skip_template:
            m_template()
    if not args.keep:
        cleanup(MCLAG_NODES, teams)


def main():
    global BASE
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", choices=("basic", "mclag", "adv", "all"), default="basic")
    ap.add_argument("--keep", action="store_true", help="结束后保留测试节点")
    ap.add_argument("--skip-template", action="store_true")
    ap.add_argument("--base", default=BASE)
    args = ap.parse_args()
    BASE = args.base.rstrip("/")

    imgs = must(api("/api/topo/images"), "镜像列表")
    sonic_img = imgs.get("default_sonic") or "docker-sonic-vs:latest"
    plain = [i["ref"] for i in imgs.get("images", []) if not i["sonic"]]
    linux_img = plain[0] if plain else sonic_img

    if args.scenario in ("basic", "all"):
        run_basic(args, sonic_img, linux_img)
    if args.scenario in ("mclag", "all"):
        run_mclag(args, sonic_img, linux_img)
    if args.scenario in ("adv", "all"):
        run_adv(args, sonic_img)

    failed = [t for t, good, _ in RESULTS if not good]
    print(f"\n共 {len(RESULTS)} 步，失败 {len(failed)}：{failed or '无'}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
