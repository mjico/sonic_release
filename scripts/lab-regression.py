#!/usr/bin/env python3
"""WSL root：原有实验回归。独占发流器；C 会注入故障，结束后保留实验。"""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import signal
import subprocess
from threading import Event
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import issu_checks


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def api(path, **body):
    req = Request(os.getenv("LAB_TEST_BASE", "http://127.0.0.1:8765") + "/api/" + path,
                  json.dumps(body).encode() if body else None,
                  {"Content-Type": "application/json", "X-Lab-Run": os.getenv("LAB_TEST_RUN", "")})
    try:
        with urlopen(req, timeout=240) as resp:
            data = json.load(resp)
    except HTTPError as exc:
        raise RuntimeError(f"{path}: {exc.read().decode(errors='replace')[:1600]}") from exc
    check(data.get("ok"), f"{path}: {data.get('error', data)}")
    return data


def run(*args):
    p = subprocess.run(args, text=True, capture_output=True, timeout=60)
    check(not p.returncode, f"{args}: {p.stderr or p.stdout}")
    return p.stdout.strip()


def wait(test, title, timeout=40):
    end = time.monotonic() + timeout
    while not test():
        check(time.monotonic() < end, title + " 超时")
        time.sleep(1)


def vacant(names):
    used = {s.split()[0] for s in run("ip", "netns", "list").splitlines()}
    used.update(run("docker", "ps", "-a", "--format", "{{.Names}}").splitlines())
    clash = used.intersection(names.split())
    check(not clash, f"同名节点已存在，拒绝覆盖：{clash}")


def ping(ns, ip, expected=True):
    r = api("topo/ping", scope="netns:" + ns, target_ip=ip, count=3)
    check(r["reachable"] == expected, f"{ns} → {ip}: {r}")


def selected(ns, team, count):
    def ready():
        st = json.loads(run("ip", "netns", "exec", ns, "teamdctl", team, "state", "dump"))
        return sum(p["runner"]["selected"] for p in st["ports"].values()) == count
    wait(ready, f"{team} selected={count}")


def sample(targets, mode):
    def read():
        a, b, dst = api("counters?targets=" + targets)["items"]
        return a["tx"], b["tx"], dst["rx"]
    before = read()
    time.sleep(3)
    x, y, rx = [v - u for u, v in zip(before, read())]
    print(mode, "TX", x, y, "RX", rx, flush=True)
    check_sample(x, y, rx, mode)


def check_sample(x, y, rx, mode):
    check(rx > 350 and x + y > 350, "发流或接收不足")
    if mode == "failover":
        check(y >= .95 * (x + y), "未切换到第二条链路")
    elif mode == "single":
        check(max(x, y) >= .95 * (x + y), "单流未固定")
    else:
        check(min(x, y) >= .1 * (x + y), "双链路未分担")


def traffic(src, dst, prefix, flows, targets):
    api("traffic/start", tx_scope="netns:" + src, sink_scope="netns:" + dst,
        src_ip=prefix + "1", dst_ip=prefix + ("3" if dst == "host3" else "2"),
        dst_port=10000, flows=flows, pps=200, size=128)
    try:
        time.sleep(1)
        sample(targets, "single" if flows == 1 else "multi")
        if src == "sw" and flows > 1:
            for state, n, mode in [("down", 1, "failover"), ("up", 2, "restore")]:
                api("link", scope="netns:peer", ifname="peer-eth0", state=state)
                selected("sw", "PortChannel0001", n)
                sample(targets, mode)
    finally:
        api("traffic/stop", action="stop")


def lab_a():
    selected("sw", "PortChannel0001", 2)
    ping("sw", "10.0.0.2")
    for flows in (32, 1):
        traffic("sw", "peer", "10.0.0.", flows, "netns:sw/sw-eth0,netns:sw/sw-eth1,netns:peer/pc0")


def l2():
    selected("sw1", "sw1-po1", 2)
    ping("h1", "10.10.0.2")
    ping("h2", "10.20.0.2")
    run("ip", "-n", "h1", "addr", "add", "10.20.0.9/24", "dev", "h1-eth0")
    ping("h1", "10.20.0.2", False)


def vxlan():
    for i, j in [(1, 2), (1, 3), (2, 3)]:
        ping(f"host{i}", f"10.100.0.{j}")
    traffic("host1", "host3", "10.100.0.", 32, "netns:leaf1/l1-s1,netns:leaf1/l1-s2,netns:host3/host3-eth0")


def lab_b():
    servers = [f"sw-srv{i}" for i in range(4)]
    vacant("sw vs " + " ".join(servers))
    image = "docker-sonic-vs:latest"
    pc = "PortChannel0001"

    def vs(*cmd):
        return run("docker", "exec", "vs", *cmd)

    def ready():
        p = subprocess.run(["docker", "exec", "vs", "redis-cli", "exists", "PORT_TABLE:PortInitDone"],
                           capture_output=True, text=True, timeout=5)
        return p.stdout.strip() == "1"

    def keys(db, pattern):
        return vs("redis-cli", "-n", str(db), "--scan", "--pattern", pattern).splitlines()

    run("docker", "run", "--privileged", "-id", "--name", "sw", "--entrypoint", "bash", image)
    try:
        run("/root/create_vnet.sh", "-n", "4", "sw")
        run("docker", "run", "--privileged", "-e", "BGPD_GRACEFUL_RESTART_ARG=",
            "-v", "/var/run/redis-vs/sw:/var/run/redis", "--network", "container:sw", "-d", "--name", "vs", image)
        try:
            wait(ready, "PortInitDone", 90)
            daemons = ("teammgrd", "teamsyncd", "orchagent", "syncd")
            # PortInitDone 可能早于 teamsyncd；supervisorctl 在 STARTING 时也会返回非零。
            wait(lambda: subprocess.run(["docker", "exec", "vs", "supervisorctl", "status", *daemons],
                                        capture_output=True, timeout=10).returncode == 0, "SONiC 服务就绪")
            check(any(n["id"] == "docker:vs" and n["kind"] == "sonic" for n in api("topo")["nodes"]),
                  "未识别 docker:vs")
            vs("config", "portchannel", "add", pc)
            for port in ("Ethernet0", "Ethernet4"):
                vs("config", "portchannel", "member", "add", pc, port)
            wait(lambda: keys(0, "LAG_TABLE:" + pc) and keys(1, "ASIC_STATE:SAI_OBJECT_TYPE_LAG:*"), "LAG")
            check(len(keys(4, "PORTCHANNEL_MEMBER|" + pc + "|*")) == 2, "CONFIG_DB 成员数")
            wait(lambda: len(json.loads(vs("teamdctl", pc, "state", "dump"))["ports"]) == 2, "teamd 成员数")
        finally:
            run("docker", "rm", "-f", "vs")
    finally:
        run("docker", "rm", "-f", "sw")
        for ns in servers:
            if Path("/run/netns", ns).exists():
                run("ip", "netns", "del", ns)


def manual_template():
    """手工新建的混合拓扑：带非默认 MAC、永久邻居和自定义策略表。"""
    vacant("rtlinux rtns")
    ids = ["docker:rtlinux", "netns:rtns"]
    saved = None
    api("topo/container", action="create", name="rtlinux", kind="linux", image="docker-sonic-vs:latest")
    try:
        api("topo/netns", action="add", name="rtns")
        api("topo/veth", scope_a=ids[0], if_a="rt0", scope_b=ids[1], if_b="rt1", auto_up=True)
        for i, scope in enumerate(ids):
            api("topo/ip", scope=scope, ifname=f"rt{i}", action="add", cidr=f"10.89.0.{i+1}/24")
        mac = "02:00:00:89:00:02"
        run("ip", "-n", "rtns", "link", "set", "rt1", "address", mac)
        run("ip", "-n", "rtlinux", "neigh", "replace", "10.89.0.2", "lladdr", mac, "nud", "permanent", "dev", "rt0")
        run("ip", "-n", "rtlinux", "route", "add", "10.89.1.0/24", "via", "10.89.0.2", "table", "109")
        run("ip", "-n", "rtlinux", "rule", "add", "from", "10.89.0.0/24", "table", "109", "priority", "1234")
        saved = api("topo/templates/save", name=f"manual-{time.time_ns()}", only_nodes=ids)["id"]
        api("topo/clear", only_nodes=ids, auto_backup=False)
        api("topo/templates/load", id=saved, clear_first=False)
        check(mac in run("ip", "-n", "rtns", "link", "show", "rt1"), "MAC")
        check("PERMANENT" in run("ip", "-n", "rtlinux", "neigh", "show"), "永久邻居")
        check("table 109" in run("ip", "-n", "rtlinux", "route", "get", "10.89.1.2", "from", "10.89.0.1"), "策略路由")
        ping("rtlinux", "10.89.0.2")
    finally:
        api("topo/clear", only_nodes=ids, auto_backup=False)
        if saved:
            api("topo/templates/delete", id=saved)


def verify_lab_b():
    pc = "PortChannel0001"
    src, dst = "netns:sw-srv3", "netns:sw-srv2"
    targets = f"{src}/eth0,{src}/eth1,{dst}/eth0"

    def converged(count):
        selected("sw-srv3", "bond0", count)

        def switch_ready():
            p = subprocess.run(["docker", "exec", "vs", "teamdctl", pc, "state", "dump"],
                               capture_output=True, text=True, timeout=5)
            if p.returncode:
                return False
            ports = json.loads(p.stdout)["ports"]
            return sum(x["runner"]["selected"] for x in ports.values()) == count
        wait(switch_ready, f"vs {pc} selected={count}")

    topo = api("topo")
    check({"docker:vs", src, dst} <= {n["id"] for n in topo["nodes"]}, "缺少实验 B 节点")
    check(sum("docker:vs" in (lk["a"]["node"], lk["b"]["node"]) for lk in topo["links"]) == 3, "连线不完整")
    converged(2)
    for db, pattern, expected in [(4, "PORTCHANNEL_MEMBER|PortChannel0001|*", 2),
                                  (0, "LAG_TABLE:PortChannel0001", 1),
                                  (1, "ASIC_STATE:SAI_OBJECT_TYPE_LAG_MEMBER:*", 2)]:
        check(len(run("docker", "exec", "vs", "redis-cli", "-n", str(db), "--scan", "--pattern",
                      pattern).splitlines()) == expected, f"DB {db}: {pattern}")
    ping("sw-srv3", "10.20.0.2")
    ping("sw-srv2", "10.20.0.3")
    check(not api("traffic/status")["running"], "发流器已占用")
    for flows in (1, 32):
        api("traffic/start", tx_scope=src, sink_scope=dst, src_ip="10.20.0.3", dst_ip="10.20.0.2",
            dst_port=10000, flows=flows, pps=200, size=128)
        try:
            time.sleep(1)
            sample(targets, "single" if flows == 1 else "multi")
            if flows > 1:
                try:
                    api("link", scope=src, ifname="eth0", state="down")
                    converged(1)
                    sample(targets, "failover")
                finally:
                    api("link", scope=src, ifname="eth0", state="up")
                converged(2)
                sample(targets, "restore")
        finally:
            api("traffic/stop", action="stop")


def lab_b_template():
    ids = ["docker:vs", "netns:sw-srv2", "netns:sw-srv3"]
    vacant("vs vs-net sw-srv2 sw-srv3")
    tpl = None
    ui = {"monitored": [{"scope": "docker:vs", "ifname": "Ethernet8"}],
          "trafficForm": {"tx_scope": ids[2], "sink_scope": ids[1], "flows": "32"}}

    api("template/init", template="lab_b_vs", clear_first=False)
    try:
        verify_lab_b()
        tpl = api("topo/templates/save", name=f"test-b-{time.time_ns()}", only_nodes=ids, ui_state=ui)["id"]
        api("topo/clear", only_nodes=ids, auto_backup=False)
        restored = api("topo/templates/load", id=tpl, clear_first=False)
        check(restored["ui_state"] == ui, "界面状态不完整")
        verify_lab_b()
    finally:
        api("topo/clear", only_nodes=ids, auto_backup=False)
        if tpl:
            api("topo/templates/delete", id=tpl)


def job_done():
    job = api("mclag/status")["job"]
    if job["running"]:
        return False
    check(job["exit_code"] == 0, job["log_tail"])
    return True


def recovered(st=None):
    if st is None:
        st = api("mclag/status")
    states = [v.get("mclag", {}).get("state", {}) for v in st["leaves"].values()]
    bond = st["servers"]["Server1"]["bond"]
    slaves = bond["slaves"]
    bgp = st["spine"]["bgp"]
    flows = st["probe"]["flows"]
    return (len(st["links"]) == 9 and all(x["up"] for x in st["links"])
            and st["probe"]["running"]
            and len(states) == 2 and all(s.get("The MCLAG's keepalive is") == "OK"
                                    and s.get("MCLAG info sync is") == "completed" for s in states)
            and len(slaves) == 2 and bond["partner_mac"] == "52:54:00:01:00:00"
            and bond["active_aggregator"] is not None
            and all(s["aggregator"] == bond["active_aggregator"] for s in slaves.values())
            and len(bgp) == 2 and all(p["state"] == "Established" for p in bgp.values())
            and len(flows) == 6 and all(time.time() - f["stats"].get("ts", 0) < 2
                                       and len(f["stats"]["flows"]) == 4
                                       and all(x["last_rx_age_ms"] < 500 for x in f["stats"]["flows"])
                                       for f in flows))


def lab_c_template():
    check(not api("mclag/status")["present"], "已有实验 C，不会为回归清空它")
    ids = ["docker:Leaf1", "docker:Leaf2", "netns:Spine", "netns:Server1", "netns:Server2", "netns:Server3"]
    saved = None
    api("template/init", template="lab_c", clear_first=False)
    try:
        wait(job_done, "实验 C 搭建", 360)
        result = api("topo/templates/save", name=f"test-c-{time.time_ns()}", only_nodes=ids)
        saved = result["id"]
        check(result["lab_c"] and result["node_count"] == 6 and result["link_count"] == 9, "实验 C 元数据")
        api("topo/clear", only_nodes=ids, auto_backup=False)
        check(api("topo/templates/load", id=saved, clear_first=False)["job"], "未发起重建")
        wait(job_done, "实验 C 恢复", 360)
        api("mclag/probe", action="start", pps=200)
        wait(recovered, "实验 C 恢复后收敛", 90)
    finally:
        if not api("mclag/status")["job"]["running"]:
            api("topo/clear", only_nodes=ids, auto_backup=False)
        if saved:
            api("topo/templates/delete", id=saved)


C_LINKS = {
    "member_down": {"eth1"}, "peerlink_down": {"eth2", "eth3"},
    "keepalive_down": {"eth5"}, "dual_down": {"eth2", "eth3", "eth5"},
    "uplink_down": {"eth6"},
}
C_CASES = (*C_LINKS, "iccpd_restart", "leaf_power")


def service_pids(st):
    procs = st["leaves"].get("Leaf1", {}).get("procs", {})
    return {name: (procs.get(name) or {}).get("pid") for name in ("mclagsyncd", "iccpd")}


def probe_delta(before, current):
    """只比较同一轮探测。事件窗口被截断时，不把历史最大中断当成本场景值。"""
    old = {f["id"]: f["stats"] for f in before["probe"]["flows"]}
    result = {}
    for flow in current["probe"]["flows"]:
        a, b = old.get(flow["id"], {}), flow["stats"]
        if (a.get("started") is None or a["started"] != b.get("started")
                or "lost" not in a or "lost" not in b or b["lost"] < a["lost"]):
            continue
        lost = b["lost"] - a["lost"]
        row = {"lost": lost}
        # RX includes duplicates. Sequence gaps become observable only after reception resumes.
        if all("rx" in s and "dup" in s for s in (a, b)):
            received = (b["rx"] - b["dup"]) - (a["rx"] - a["dup"])
            if received >= 0 and received + lost:
                row["loss_pct"] = round(100 * lost / (received + lost), 3)
        events = [e for e in b.get("events", []) if e["ts"] > a["ts"]]
        if events and sum(e["lost"] for e in events) == lost:
            row["max_gap_ms"] = max(e["gap_ms"] for e in events)
        elif "max_gap_ms" in a and b.get("max_gap_ms", -1) > a["max_gap_ms"]:
            row["max_gap_ms"] = b["max_gap_ms"]
        result[flow["id"]] = row
    return result


def report_c(sid, phase, st, before=None, **metrics):
    data = {
        "down": [f"{x['leaf']}/{x['leaf_if']}" for x in st["links"] if not x["up"]],
        "iccp": {k: v.get("mclag", {}).get("state", {}).get("The MCLAG's keepalive is")
                 for k, v in st["leaves"].items()},
        "Leaf1_pid": service_pids(st),
        "bond": {k: v.get("aggregator") for k, v in st["servers"]["Server1"]["bond"]["slaves"].items()},
        "bgp": {k: v.get("state") for k, v in st["spine"]["bgp"].items()},
        "stalled_subflows": {f["id"]: sum(x["last_rx_age_ms"] >= 500 for x in f["stats"]["flows"])
                             for f in st["probe"]["flows"] if f["stats"].get("flows")},
    }
    if before is not None:
        data["probe_delta"] = probe_delta(before, st)
    print("[C]", sid, phase, json.dumps({**data, **metrics}, ensure_ascii=False), flush=True)


def converged_c(title, timeout, cancel=None, require_services=False):
    def ready():
        nonlocal snapshot
        if cancel:
            cancel()
        snapshot = api("mclag/status")
        return recovered(snapshot) and (not require_services or all(service_pids(snapshot).values()))

    snapshot = None
    wait(ready, title, timeout)
    return snapshot


def scenario_c(sid, before, stopping):
    report_c(sid, "故障前", before)
    if stopping.is_set():
        return
    restart = sid == "iccpd_restart"
    if restart:
        check(all(service_pids(before).values()), "缺少重启前 PID")
    started = time.monotonic()
    try:
        api("mclag/scenario", id=sid, restore=False)
        hold = 20 if sid in ("keepalive_down", "dual_down", "leaf_power") else 6
        if stopping.wait(0 if restart else hold):
            return
        fault = api("mclag/status")
        report_c(sid, "故障中", fault, before)
        if restart:
            pids = service_pids(fault)
            check(all(pid and pid != service_pids(before)[name] for name, pid in pids.items()),
                  f"Leaf1 服务未全部重启: {pids}")
        elif sid == "leaf_power":
            check(set(fault["leaves"]) == {"Leaf2"}, sid)
        else:
            down = {(x["leaf"], x["leaf_if"]) for x in fault["links"] if not x["leaf_admin_up"]}
            check(down == {("Leaf1", eth) for eth in C_LINKS[sid]}, f"{sid}: {down}")
    finally:
        # restart 是同步操作，计时从触发开始；scenario restore 对它不执行服务修复。
        if not restart:
            started = time.monotonic()
        try:
            result = (api("mclag/lab", action="restore") if restart
                      else api("mclag/scenario", id=sid, restore=True))
            if "job" in result:
                wait(job_done, sid, 180)
        finally:
            after = converged_c(sid + " 恢复", 120, require_services=restart)
            report_c(sid, "恢复后", after, before, recovery_s=round(time.monotonic() - started, 3))


def lab_c(sid=None):
    # 不打断正在提交的 HTTP 请求，避免后台注入和恢复竞态；清理期间重复 TERM 也只置位。
    stopping = Event()

    def cancel():
        if stopping.is_set():
            raise SystemExit(128 + signal.SIGTERM)

    previous = signal.signal(signal.SIGTERM, lambda *_: stopping.set())
    try:
        run_c((sid,) if sid else C_CASES, stopping, cancel)
    finally:
        signal.signal(signal.SIGTERM, previous)
        cancel()


def run_c(scenarios, stopping, cancel):
    st = api("mclag/status")
    check(not st["job"]["running"] and not st["probe"]["running"], "实验 C 已有任务或探测流")
    cancel()
    if not st["present"]:
        api("template/init", template="lab_c", clear_first=False)
        wait(job_done, "实验 C 搭建", 360)
    else:
        check(len(st["links"]) == 9 and all(x["up"] for x in st["links"]), "已有实验 C 链路不完整")
    cancel()
    try:
        api("mclag/probe", action="start", pps=200)
        for sid in scenarios:
            before = converged_c("基线收敛", 90, cancel)
            cancel()
            print("[RUN]", sid, flush=True)
            scenario_c(sid, before, stopping)
            cancel()
            print("[PASS]", sid, "ICCP / bond / BGP / 24 子流恢复", flush=True)
    finally:
        check(not api("mclag/probe", action="stop")["running"], "探测未停止")


TEMPLATES = {
    "a": ("lab_a", "lacp-failover", "sw peer", lab_a),
    "l2": ("l2_dc_vlan", "l2-dc-vlan", "sw1 sw2 h1 h2 h3 h4", l2),
    "vxlan": ("vxlan_dc", "vxlan-dc", "spine1 spine2 leaf1 leaf2 leaf3 host1 host2 host3 vm1 vm2 spine", vxlan),
}


def template(name, roundtrip=False):
    tid, script, names, test = TEMPLATES[name]
    vacant(names)
    check(not api("traffic/status").get("running"), "发流器已占用")
    saved = None
    try:
        api("template/init", template=tid, clear_first=False)
        if roundtrip:
            ids = ["netns:" + n for n in names.split() if Path("/run/netns", n).exists()]
            saved = api("topo/templates/save", name=f"test-{name}-{time.time_ns()}", only_nodes=ids)["id"]
            api("topo/clear", only_nodes=ids, auto_backup=False)
            api("topo/templates/load", id=saved, clear_first=False)
        test()
    finally:
        run("bash", Path(__file__).with_name(script + "-lab.sh"), "clean")
        if saved:
            api("topo/templates/delete", id=saved)


def private_nodes(names, cleanup):
    import net_topo_builder as topo

    vacant(" ".join(names))
    for name in names:
        for base in ("/run/frr", "/etc/frr"):
            check(not (Path(base) / name).exists(), f"已有 FRR 目录 {base}/{name}")
        run("ip", "netns", "add", name)
        cleanup.callback(topo.delete_netns, name, force=True)


def fdb_lifecycle():
    sw, host = "test-fdb1", "test-fdb2"
    dynamic, static = "02:00:00:00:0a:01", "02:00:00:00:0a:02"
    bridge = ("ip", "netns", "exec", sw, "bridge")

    def ports(mac):
        table = json.loads(run(*bridge, "-j", "fdb", "show", "br", "br0"))
        # One static entry may appear twice (untagged and default VLAN 1).
        return {row["ifname"] for row in table if row["mac"] == mac and row.get("master") == "br0"}

    with ExitStack() as cleanup:
        private_nodes((sw, host), cleanup)
        run("ip", "netns", "exec", host, "sysctl", "-qw", "net.ipv6.conf.default.disable_ipv6=1")
        run("ip", "-n", sw, "link", "add", "br0", "type", "bridge", "ageing_time", "400")
        run("ip", "-n", sw, "addr", "add", "192.0.2.1/24", "dev", "br0")
        run("ip", "-n", sw, "link", "set", "br0", "up")
        for port in ("p1", "p2"):
            run("ip", "-n", sw, "link", "add", port, "type", "veth", "peer", "name", port, "netns", host)
            run("ip", "-n", sw, "link", "set", port, "master", "br0", "up")
            run("ip", "-n", host, "link", "set", port, "address", dynamic, "up")
        run(*bridge, "fdb", "add", static, "dev", "p1", "master", "static")
        for port in ("p1", "p2"):
            # Move only the IP. Keeping both links up avoids flushing the old port's FDB.
            run("ip", "-n", host, "addr", "add", "192.0.2.2/24", "dev", port)
            run("ip", "netns", "exec", host, "ping", "-I", port, "-c", "1", "-W", "2", "192.0.2.1")
            check(ports(dynamic) == {port}, f"动态 MAC 未学到 {port}")
            run("ip", "-n", host, "addr", "del", "192.0.2.2/24", "dev", port)
            print(f"动态 MAC {dynamic} → {port}", flush=True)
        wait(lambda: not ports(dynamic), "动态 MAC 老化", timeout=16)
        check(ports(static) == {"p1"}, "静态 MAC 未保留")
        run(*bridge, "fdb", "del", static, "dev", "p1", "master")
        check(not ports(static), "静态 MAC 未删除")
        print("动态 MAC 老化，静态 MAC 保留、删除验证通过")


def routing_recovery(protocol):
    """Only the two private routers are disrupted, never the user's existing FRR nodes."""
    import net_topo_builder as topo

    names = ("test-frr1", "test-frr2")
    with ExitStack() as cleanup:
        private_nodes(names, cleanup)
        run("ip", "-n", names[0], "link", "add", "test0", "type", "veth",
            "peer", "name", "test0", "netns", names[1])
        for i, name in enumerate(names, 1):
            rid = f"192.0.2.{i}"
            for dev, prefix in (("test0", f"10.42.0.{i}/30"), ("lo", rid + "/32")):
                run("ip", "-n", name, "link", "set", dev, "up")
                run("ip", "-n", name, "addr", "add", prefix, "dev", dev)
            scope = "netns:" + name
            if protocol == "bgp":
                topo.config_frr_bgp(scope, asn=65000+i, router_id=rid, neighbor_ip=f"10.42.0.{3-i}",
                                    remote_as=65003-i, network_cidr=rid + "/32")
            else:
                topo.config_frr_ospf(scope, router_id=rid, network_cidr=f"10.42.0.0/30 {rid}/32", p2p_if="test0")

        def routes(present):
            for i, name in enumerate(names, 1):
                table = json.loads(run("ip", "-n", name, "-j", "route", "show", "proto", protocol))
                learned = any(r["dst"].split("/")[0] == f"192.0.2.{3-i}" for r in table)
                if learned != present:
                    return False
            return True

        def verify():
            wait(lambda: routes(True), "双向路由学习", timeout=75)
            for i, name in enumerate(names, 1):
                run("ip", "netns", "exec", name, "ping", "-I", f"192.0.2.{i}",
                    "-c", "1", "-W", "2", f"192.0.2.{3-i}")

        verify()
        start = time.monotonic()
        run("ip", "-n", names[0], "link", "set", "test0", "down")
        try:
            wait(lambda: routes(False), "双向路由撤销", timeout=55)
            print(f"{protocol} 双向撤销 {time.monotonic()-start:.2f}s", flush=True)
        finally:
            start = time.monotonic()
            run("ip", "-n", names[0], "link", "set", "test0", "up")
        verify()
        print(f"{protocol} 双向路由与回环互通恢复 {time.monotonic()-start:.2f}s", flush=True)


def issu_case(key, confirmed):
    """Submit through the workbench so CLI rehearsals obey the same interlocks."""
    active = key in issu_checks.ACTIVE
    check(key not in issu_checks.UNSUPPORTED, "隔离 ISSU 回归尚未开放")
    check(not active or confirmed is True, "重启当前实验进程需要 --confirm-issu")
    job = api("tests/start", mode=issu_checks.BY_ID[key]["mode"], ids=[key],
              confirmed=active, issu_confirmed=[key] if active else [])["job"]
    job_id = job["id"]
    deadline = time.monotonic() + 1800
    while job["running"]:
        check(time.monotonic() < deadline, f"等待超时，任务 {job_id} 可能仍在运行，请在测试中心核对")
        time.sleep(1)
        job = api("tests/status")["job"]
        check(job.get("id") == job_id, "测试任务已变化，请在测试中心核对结果")
    row, = job["results"]
    check(row["id"] == key and row["status"] == "pass" and not job.get("error"),
          row.get("detail") or job.get("error") or "ISSU 未通过")
    print(row["detail"], flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cases = {k: (lambda k=k: template(k)) for k in TEMPLATES}
    cases.update({k + "_template": (lambda k=k: template(k, True)) for k in TEMPLATES})
    cases["b"] = lab_b
    cases["b_template"] = lab_b_template
    cases["manual"] = manual_template
    cases["c"] = lab_c
    cases.update({"c_" + sid: (lambda sid=sid: lab_c(sid)) for sid in C_CASES})
    cases["c_template"] = lab_c_template
    cases["bgp_recovery"] = lambda: routing_recovery("bgp")
    cases["ospf_recovery"] = lambda: routing_recovery("ospf")
    cases["fdb_lifecycle"] = fdb_lifecycle
    parser.add_argument("--confirm-issu", action="store_true",
                        help="允许 ISSU 原位演练打流并重启当前实验进程，可能中断业务")
    parser.add_argument("cases", nargs="+", choices=[*cases, *issu_checks.BY_ID])
    args = parser.parse_args(argv)
    if any(k in issu_checks.BY_ID for k in args.cases) and len(args.cases) != 1:
        parser.error("ISSU 用例请单独执行，禁止混合其他回归")
    failed = False
    for name in args.cases:
        print("[RUN]", name, flush=True)
        try:
            if name in issu_checks.BY_ID:
                issu_case(name, args.confirm_issu)
            else:
                cases[name]()
            print("[PASS]", name, flush=True)
        except Exception as exc:
            print("[FAIL]", name, exc, flush=True)
            failed = True
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
