"""Lab C qualification evidence. Never changes links, routes or container state."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

import mclag_vs_lab as lab
import sonic_app_build as build


ROOT = Path("/var/lib/sonic-lab-issu")
ROUNDS = 3
BASELINE_SECONDS = 60
TTL = 3600
TRIALS = ("baseline", "drain")


def identity():
    containers = subprocess.check_output(
        ["docker", "inspect", "-f", "{{.Id}}:{{.State.StartedAt}}", *lab.LEAVES],
        text=True, timeout=6).splitlines()
    if len(containers) != 2 or not all(containers):
        raise RuntimeError("无法确认实验 C 实例")
    mode = subprocess.run(["ip", "netns", "exec", "Server1", sys.executable,
                           str(Path(__file__).resolve().with_name("issu_bond.py"))],
                          text=True, capture_output=True, timeout=6)
    mux = mode.stdout.strip() if not mode.returncode else "coupled_control=unknown"
    return containers + [os.stat("/var/run/netns/" + n).st_ino for n in ("Spine", "Server1")] + [mux]


def prerequisite(action, instance, root=ROOT):
    if action == "baseline":
        return None
    previous = "baseline" if action == "drain" else "drain"
    record = build._read_json(root / (previous + ".json"), {})
    ok = (record.get("instance") == instance and record.get("ok") is True
          and 0 <= time.time() - record.get("ts", 0) < TTL)
    return dict(name="P2 基线" if previous == "baseline" else "P3 双向排空",
                ok=ok, detail=f"本实验实例最近 1 小时内须完成 {previous} 三轮验证")


def record(action, instance, ok, root=ROOT):
    if action == "baseline" and not ok:
        record("drain", instance, False, root)
    if action == "drain" and not ok:
        build._atomic_json(root / "cycle-orchagent.json", {"ok": False})
    build._atomic_json(root / (action + ".json"),
                       dict(instance=instance, ts=time.time(), ok=ok))


def qualified(app, version, root=ROOT):
    receipt = build._read_json(root / f"cycle-{app}.json", {})
    return (receipt.get("ok") is True and all(receipt.get(k) == v for k, v in version.items())
            and receipt.get("strategy") == version.get("strategy")
            and receipt.get("functional_p3") == version.get("functional_p3")
            and 0 <= time.time() - receipt.get("ts", 0) < TTL)


def cycle_result(app, version, ok, root=ROOT):
    build._atomic_json(root / f"cycle-{app}.json", dict(version, ts=time.time(), ok=ok))


def functional_gate(job_id, instance, root=ROOT):
    """Functional and lossless receipts are separate, both require six takeovers."""
    drain = build._read_json(root / "drain.json", {})
    job = build._read_json(root / "job.json", {})
    if job.get("id") != job_id:
        job = build._read_json(root / "reports" / f"{job_id}.json", {})
    rows = job.get("results", [])
    versions = job.get("versions", [])
    valid = (job.get("id") == job_id and job.get("options", {}).get("action") == "drain"
             and job.get("running") is False and job.get("ok") is True
             and drain.get("instance") == instance
             and job.get("started_at", 0) <= drain.get("ts", 0) <= job.get("ended_at", 0)
             and 0 <= time.time() - drain.get("ts", 0) < TTL
             and prerequisite("drain", instance, root)["ok"]
             and len(versions) == 2 and all(v.get("instance") == instance for v in versions)
             and len(rows) == 2 * ROUNDS and all(r.get("ok") for r in rows))
    return dict(name="P3 功能验证", ok=bool(valid), detail=f"{job_id} · 三轮双向倒换，仅功能验收")


def withdrawal_only(traffic):
    return (traffic.get("valid") and not traffic.get("duplicates") and traffic.get("lost", 0) > 0
            and len(traffic.get("streams", [])) == 32
            and all(not s["send_errors"] for s in traffic["streams"])
            and sum(p["lost"] for p in traffic["phases"] if p["phase"] == "LACP 摘口") == traffic["lost"])


def counters():
    """Sample TX on both ends: Server1 chooses LACP, Spine chooses ECMP."""
    result = {}
    for ns, ports in (("Server1", ("eth0", "eth1")), ("Spine", ("eth1", "eth2"))):
        links = json.loads(subprocess.check_output(
            ["ip", "-n", ns, "-j", "-s", "link", "show"], timeout=5))
        stats = {link["ifname"]: link["stats64"]["tx"]["packets"]
                 for link in links if link["ifname"] in ports}
        for leaf, port in zip(("Leaf1", "Leaf2"), ports):
            result[f"{ns}→{leaf}"] = stats[port]
    return result


def verify_paths(before, after, seconds, isolated=None):
    delta = {key: after[key] - value for key, value in before.items()}
    for key, count in delta.items():
        # A single 20 ms flow is ~50 pps. Ignore low-rate LACP/BGP chatter.
        idle = isolated and key.endswith("→" + isolated)
        if count < 0 or (count > seconds * 10 if idle else count < seconds * 20):
            raise RuntimeError(f"路径计数不符合预期（隔离={isolated}）：{delta}")
    return delta


def observe(probe, seconds, cancelled, isolated=None):
    before = counters()
    deadline = time.monotonic() + seconds
    while True:
        if cancelled():
            raise InterruptedError("请求停止，退出流量验证")
        probe.guard()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(.25, remaining))
    return verify_paths(before, counters(), seconds, isolated)


def health():
    states = {n: lab._mclag_state(n) for n in lab.LEAVES}
    bond = lab._server1_bond()
    return dict(roles={n: s.get("Role", "") for n, s in states.items()},
                lacp=sum(s.get("mii") == "up" and bond.get("active_aggregator") is not None
                         and s.get("aggregator") == bond["active_aggregator"]
                         for s in bond.get("slaves", {}).values()),
                ecmp=len(lab._spine_ecmp()),
                iccp=all(s.get("The MCLAG's keepalive is") == "OK"
                         and s.get("MCLAG info sync is") == "completed" for s in states.values()))
