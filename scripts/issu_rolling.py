"""Lab C only. The caller must exclude topology changes and fault injection."""
from contextlib import contextmanager
import json
import os
import re
import threading
import time

import mclag_vs_lab as lab
import protocol_checks
from issu_node import RestorationFailed


_lock = threading.Lock()
_ips = {n: c["uplink"].split("/")[0] for n, c in lab.LEAVES.items()}
_members = {n: remote for n, _, _, _, remote, role in lab.LINKS if role == "mclag"}


def _check(checks, name, ok, detail):
    checks.append({"name": name, "ok": bool(ok), "detail": str(detail)})


class BothRemote(ValueError):
    def __init__(self, ip, mac):
        super().__init__(f"Server1 {ip} 两端均为远端")
        self.ip, self.mac = ip, mac


def _protected_tables():
    ip = lab.SERVERS["Server1"].split("/")[0]
    bond = json.loads(lab._run(["ip", "-n", "Server1", "-j", "addr", "show", "dev", "bond0"],
                               poll=True).stdout)[0]
    mac = bond["address"].lower()
    if not any(addr.get("local") == ip for addr in bond["addr_info"]):
        raise ValueError(f"Server1 bond0 缺少 {ip}")
    flags, ports = {}, {}
    for leaf in lab.LEAVES:
        ctl = ["mclagdctl", "-i", str(lab.DOMAIN_ID), "dump"]
        arp = lab._dexec(leaf, ctl + ["arp"], poll=True).stdout
        rows = [p for line in arp.splitlines() if len(p := line.split()) >= 5
                and p[1] == ip and p[3] == lab.VLAN_IF]
        if len(rows) != 1 or rows[0][2].lower() != mac or rows[0][4] not in ("L", "R"):
            raise ValueError(f"{leaf} Server1 ARP 冲突或缺失，期望 {ip}/{mac}: {rows}")
        flags[leaf] = rows[0][4]
        fdb = lab._dexec(leaf, ctl + ["mac"], poll=True).stdout
        entries = [p for line in fdb.splitlines() if len(p := line.split()) >= 5
                   and p[2].lower() == mac and p[3] == str(lab.VLAN_ID)]
        if len(entries) > 1 or any(p[4] != lab.MCLAG_PO for p in entries):
            raise ValueError(f"{leaf} Server1 FDB 出口异常：{entries}")
        ports[leaf] = entries[0][4] if entries else "无动态项，执行时须验证 UDP"
    if set(flags.values()) == {"R"}:
        raise BothRemote(ip, mac)
    return f"{ip} {mac} ARP={flags}, FDB={ports}"


def _forwarding(leaf):
    data = json.loads(lab._run(["ip", "-n", "Server1", "-j", "-d", "link", "show", "dev",
                                _members[leaf]], poll=True).stdout)
    slave = data[0]["linkinfo"]["info_slave_data"]
    # MII up and matching aggregator IDs precede the distributing state.
    flags = [slave["ad_" + side + "_oper_port_state"] for side in ("actor", "partner")]
    bridge = json.loads(lab._dexec(leaf, ["bridge", "-j", "link", "show", "dev", lab.MCLAG_PO],
                                  poll=True).stdout)
    state = bridge[0]["state"] if bridge else "absent"
    return all(f & 0xfc == 0x3c for f in flags) and state == "forwarding", f"LACP={flags}, bridge={state}"


def _health(withdrawn=None, isolated=None, *, probe=False, filtered=False):
    """Sample all gates afresh; never combine successes from different polls."""
    checks, order = [], []
    try:
        expected = {(n, "leaf") for n in lab.LEAVES}
        expected.update((c["holder"], "holder") for c in lab.LEAVES.values())
        running = {(c["name"], c["role"]) for c in lab.lab_containers() if c["running"]}
        _check(checks, "Lab C containers", running == expected, sorted(running))
        # set_link changes the holder interface, not the scenario registry.
        # Check both: a manual link failure can occur with no active scenario.
        faults = lab._active_faults()
        _check(checks, "No injected faults", not faults, faults)
        links = [link for link in lab.links_state() if link["role"] != "orphan"]
        bad = []
        for link in links:
            expected_up = not (link["leaf"] == isolated and link["leaf_if"] == "eth1")
            if link["up"] is not expected_up or link["leaf_admin_up"] is not expected_up:
                bad.append(f"{link['leaf']}/{link['leaf_if']}")
        inventory = {(link["leaf"], link["leaf_if"], link["role"]) for link in links}
        expected = {(n, port, role) for n, port, _, _, _, role in lab.LINKS if role != "orphan"}
        _check(checks, "Physical links", inventory == expected and len(links) == len(expected) and not bad,
               f"unexpected={bad}, count={len(links)}")

        roles = {}
        for n in lab.LEAVES:
            state = lab._mclag_state(n)
            roles[n] = state.get("Role", "").strip().lower()
            ka = state.get("The MCLAG's keepalive is")
            sync = state.get("MCLAG info sync is")
            _check(checks, f"{n} ICCP", ka == "OK" and sync == "completed",
                   f"keepalive={ka}, sync={sync}")
        if sorted(roles.values()) == ["active", "standby"]:
            order = sorted(roles, key=roles.get, reverse=True)
        _check(checks, "Complementary roles", order, roles)

        peers = {ip: p["state"] for ip, p in lab._spine_bgp().items()}
        wanted = {ip for n, ip in _ips.items() if n != withdrawn}
        established = {ip for ip, state in peers.items() if state == "Established"}
        ok = set(peers) == set(_ips.values()) and established == (set(_ips.values()) if filtered else wanted)
        if withdrawn and not filtered:
            ok = ok and peers.get(_ips[withdrawn]) in ("Idle", "Idle (Admin)", "Shutdown")
        _check(checks, "Spine BGP", ok, peers)
        hops = lab._spine_ecmp()
        _check(checks, "Spine VLAN route", sorted(hops) == sorted(wanted), hops)

        bond = lab._server1_bond()
        agg, slaves = bond.get("active_aggregator"), bond.get("slaves", {})
        partner = lab.LEAVES[order[1]]["sys_mac"] if order else None
        good = bool(agg and agg > 0 and partner) and set(slaves) == set(_members.values())
        for n, member in _members.items():
            s = slaves.get(member, {})
            if n == isolated:
                good = good and s.get("mii") == "down"
            else:
                good = (good and s.get("mii") == "up" and s.get("aggregator") == agg
                        and s.get("partner_mac") == partner)
                _check(checks, f"{n} Server1 forwarding", *_forwarding(n))
        _check(checks, "Server1 LACP", good and bond.get("partner_mac") == partner, bond)
        if probe and (not withdrawn or isolated):
            server = "Server1"
            ping = lab._run(["ip", "netns", "exec", server, "ping", "-c", "2", "-i", "0.2",
                             "-W", "1", lab.SPINE_LO], check=False, poll=True, timeout=5)
            _check(checks, f"{server} → Spine", ping.returncode == 0 and
                   re.search(r"\b0% packet loss", ping.stdout), ping.stdout.strip())
        # Dynamic tables may legitimately diverge while the member is isolated.
        # Require fresh, positive evidence before draining and after rejoining.
        keys = ("mlag_process",) if withdrawn or isolated else ("mlag_process", "mlag_peerlink", "mlag_keepalive")
        for key in keys:
            try:
                detail = protocol_checks.run(key, {}, lambda _: None)
                _check(checks, key, True, detail)
            except ValueError as exc:
                _check(checks, key, False, exc)
        if not withdrawn and not isolated:
            try:
                _check(checks, "Server1 ARP/FDB", True, _protected_tables())
            except ValueError as exc:
                _check(checks, "Server1 ARP/FDB", False, exc)
    except Exception as exc:
        _check(checks, "Lab C observation", False, exc)
    return {"ok": all(c["ok"] for c in checks), "order": order, "checks": checks}


def preflight():
    return _health()


def _require(result):
    if not result["ok"]:
        raise RuntimeError("; ".join(f"{c['name']}: {c['detail']}" for c in result["checks"] if not c["ok"]))


def _wait(withdrawn=None, isolated=None, timeout=90, *, filtered=False):
    deadline = time.monotonic() + timeout
    while True:
        result = _health(withdrawn, isolated, probe=True, filtered=filtered)
        if result["ok"] or time.monotonic() >= deadline:
            return _require(result)
        time.sleep(2)


def _bgp(node, shutdown):
    # Spine-side admin shutdown persists across a Leaf FRR restart.
    cmd = f"neighbor {_ips[node]} shutdown"
    lab._run(["ip", "netns", "exec", lab.SPINE, "vtysh", "-N", lab.SPINE,
              "-c", "conf t", "-c", f"router bgp {lab.SPINE_ASN}",
              "-c", cmd if shutdown else "no " + cmd, "-c", "end"])


def _spine(*commands):
    return lab._run(["ip", "netns", "exec", lab.SPINE, "vtysh", "-N", lab.SPINE,
                     *(part for cmd in commands for part in ("-c", cmd))]).stdout


_POLICY = "WB_ISSU_C_DRAIN"


def _check_policy(node):
    config = _spine("show running-config")
    peer = re.escape(_ips[node])
    if (not config or _POLICY in config or
            re.search(rf"neighbor {peer} (?:prefix-list|route-map|distribute-list|filter-list|peer-group) ", config)):
        raise RuntimeError("Spine 存在邻居策略或未清理的 ISSU 过滤器，禁止覆盖")


def _filter(node, enable):
    # Stop using the Leaf for return traffic without revoking the Leaf's
    # northbound route to Spine while bond0 may still select this member.
    prefix = f"ip prefix-list {_POLICY}"
    binding = f"neighbor {_ips[node]} prefix-list {_POLICY} in"
    commands = ["conf t"]
    if enable:
        commands += [f"{prefix} seq 5 deny {lab.VLAN_SUBNET}", f"{prefix} seq 10 permit any"]
    commands += [f"router bgp {lab.SPINE_ASN}", "address-family ipv4 unicast",
                 binding if enable else "no " + binding, "end"]
    if not enable:
        commands += ["conf t", "no " + prefix, "end"]
    _spine(*commands)
    _spine(f"clear bgp ipv4 unicast {_ips[node]} soft in")
    config = _spine("show running-config")
    if not config or (binding not in config if enable else _POLICY in config):
        raise RuntimeError("Spine 临时入向策略对账失败")


def _record(log, message):
    # A disconnected UI must never prevent restoration.
    for sink in (log, lambda text: lab._log_event("issu", text)):
        try:
            sink(message)
        except Exception:
            pass


@contextmanager
def _exclusive():
    if not _lock.acquire(blocking=False):
        raise RuntimeError("Lab C maintenance already running")
    try:
        # The lab runs on Linux/WSL; also exclude other workbench processes.
        import fcntl
        lab._ensure_state_dir()
        with open(os.path.join(lab.STATE_DIR, "issu.lock"), "a") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
    finally:
        _lock.release()


def _relearn_server(node, error, log):
    # Only the returning Leaf may refresh this one dynamic entry. Both
    # kernel neighbours must already match the protected Server1 identity.
    _require(_health(node, filtered=True, probe=True))
    binding = f"neighbor {_ips[node]} prefix-list {_POLICY} in"
    if binding not in _spine("show running-config"):
        raise RuntimeError("回程过滤不在位，禁止刷新邻居")
    for leaf in lab.LEAVES:
        rows = json.loads(lab._dexec(leaf, ["ip", "-j", "neigh", "show", error.ip,
                                             "dev", lab.VLAN_IF], poll=True).stdout)
        if (len(rows) != 1 or rows[0].get("lladdr", "").lower() != error.mac or
                not set(rows[0].get("state", [])) & {"STALE", "REACHABLE", "DELAY", "PROBE"}):
            raise RuntimeError(f"{leaf} Server1 动态邻居未确认，禁止刷新")
    _record(log, f"{node}: 回程仍排空，重新学习 Server1 {error.ip}")
    lab._dexec(node, ["ip", "neigh", "del", error.ip, "dev", lab.VLAN_IF])
    # Both leaves own the same gateway IP; echo replies can land on the
    # other leaf. This stimulates ARP, not a per-leaf ICMP acceptance test.
    result = lab._dexec(node, ["ping", "-I", lab.VLAN_IF, "-c", "3", "-w", "5", error.ip], check=False)
    if result.returncode == 1:
        _record(log, f"{node}: 共享网关未收到完整回显，核验实际邻居、Server1 探针与双向计数")
    elif result.returncode != 0:
        raise RuntimeError("无法触发 Server1 邻居解析")
    _require(_health(node, filtered=True, probe=True))
    _record(log, _protected_tables())


@contextmanager
def maintenance(node, log, *, stage=None, cold_roll=False):
    if node not in lab.LEAVES:
        raise ValueError(f"Not a Lab C leaf: {node}")
    with _exclusive():
        _require(_health(probe=True))
        def mark(name):
            if stage:
                try:
                    stage(name)
                except Exception as exc:
                    _record(log, f"阶段标记失败：{exc}")

        _check_policy(node)
        member_touched = bgp_touched = False
        failure = None
        mark("Spine 回程排空")
        _record(log, f"{node}: draining Spine return traffic {_ips[node]}")
        try:
            _filter(node, True)
            _wait(node, filtered=True)
            mark("LACP 摘口")
            _record(log, f"{node}: withdrawing Server1 member eth1")
            member_touched = True  # a command timeout can occur after applying
            lab.set_link(node, "eth1", False)
            _wait(node, node, filtered=True)
            mark("BGP 邻居维护")
            bgp_touched = True
            _bgp(node, True)
            _wait(node, node)
            mark("接管验证")
            _record(log, f"{node}: peer takeover verified")
            yield
        except Exception as exc:
            failure = exc
            _record(log, f"{node}: maintenance failed: {exc}")
            raise
        finally:
            try:
                if bgp_touched:
                    if isinstance(failure, RestorationFailed):
                        raise RuntimeError("版本恢复未验证，保留排空状态")
                    protocol_checks.run("mlag_process", {}, lambda _: None)
                    mark("恢复 BGP")
                    _bgp(node, False)
                    _wait(node, node, filtered=True)
                if member_touched:
                    mark("恢复成员")
                    _record(log, f"{node}: waiting for ICCP sync and peer forwarding")
                    # A failed down command may have left the member fully up.
                    if not _health(node, filtered=True)["ok"]:
                        _wait(node, node, filtered=True)
                        mark("LACP 重协商与网桥恢复")
                        lab.set_link(node, "eth1", True)
                        _wait(node, filtered=True)
                if member_touched:
                    try:
                        _protected_tables()
                    except BothRemote as exc:
                        if not cold_roll or not bgp_touched:
                            raise
                        _relearn_server(node, exc, log)
                    except ValueError as exc:
                        raise RuntimeError(f"Server1 ARP/FDB: {exc}") from exc
                mark("恢复 ECMP")
                _filter(node, False)
                _wait()
            except Exception as exc:
                _record(log, f"{node}: recovery incomplete; stop rolling. Check ICCP, eth1 "
                        f"and Spine neighbor {_ips[node]}: {exc}")
                first = f"{failure}; " if failure else ""
                raise RuntimeError(f"{first}{node}: recovery incomplete: {exc}") from exc
            _record(log, f"{node}: recovery verified (ICCP, bond, BGP, ECMP, ping, FDB, ARP)")


_UNSUPPORTED = ("Lab C has no verified image restore for runtime CONFIG_DB, injected "
                "artifacts and FRR state; no container changes made")


def image_inspect(node, tag):
    checks = []
    current = target = ""
    valid = node in lab.LEAVES and isinstance(tag, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_./:@-]{0,199}", tag)
    _check(checks, "Lab C leaf and image reference", valid, f"{node}: {tag}")
    if valid:
        try:
            current = lab._run(["docker", "container", "inspect", "-f", "{{.Image}}", node], poll=True).stdout.strip()
            target = lab._run(["docker", "image", "inspect", "-f", "{{.Id}}", tag], poll=True).stdout.strip()
            _check(checks, "Different local image", current and target and current != target, f"{current} → {target}")
        except Exception as exc:
            _check(checks, "Local image inspection", False, exc)
    _check(checks, "Safe image replacement", False, _UNSUPPORTED)
    return {"ok": False, "checks": checks, "current": current, "target": target}


def image_upgrade(node, tag, log):
    log(f"{node}: {_UNSUPPORTED}")
    raise RuntimeError(_UNSUPPORTED)


def image_rollback(node, log):
    log(f"{node}: {_UNSUPPORTED}")
    raise RuntimeError(_UNSUPPORTED)
