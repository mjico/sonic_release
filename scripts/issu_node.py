"""Single-container ISSU operations. Container restarts require an explicit drained rollout.

Upgrade replaces the named daemon only, not libraries or companion utilities.
Traffic validation and peer sequencing belong to the caller.
"""
import json
import re
import subprocess
import time
import uuid

import sonic_app_build as build
import sonic_node_cfg as cfg


APPS = ("orchagent", "teamd", "iccpd", "mclagsyncd", "bgpd")
DUMP = "/var/warmboot/teamd/"


class RestorationFailed(RuntimeError):
    """The node must remain drained until an operator verifies recovery."""


def _require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def _validate(node, app, action):
    _require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", node), "Invalid container name")
    _require(app in APPS and action in ("rehearsal", "upgrade", "cold"), "Invalid app/action")


def _run(node, *args):
    p = subprocess.run(["docker", "exec", node, *args], capture_output=True,
                       text=True, timeout=25)
    _require(not p.returncode, (p.stderr or p.stdout or f"{args[0]} failed").strip()[:500])
    return p.stdout.strip()


def _binary(app):
    return "/usr/lib/frr/bgpd" if app == "bgpd" else "/usr/bin/" + app


def _sha(node, path):
    value = _run(node, "sha256sum", path).split()[0]
    _require(re.fullmatch("[a-f0-9]{64}", value), "Invalid binary digest")
    return value


def _pid(node, daemon):
    return int(_run(node, "supervisorctl", "pid", daemon))


def _handler(node, pid):
    _require(pid > 1, "Unsafe or missing daemon PID")
    status = _run(node, "cat", f"/proc/{pid}/status")
    match = re.search(r"^SigCgt:\s*([0-9a-fA-F]+)", status, re.M)
    _require(match and int(match[1], 16) & (1 << 9), f"PID {pid} does not catch SIGUSR1")


def _teams(node):
    teams = {}
    for pid in _run(node, "pgrep", "-x", "teamd").split():
        args = _run(node, "cat", f"/proc/{int(pid)}/cmdline").rstrip("\0").split("\0")
        lag = args[args.index("-t") + 1]
        _require(re.fullmatch(r"PortChannel\d+", lag) and lag not in teams, "Invalid teamd instance")
        teams[lag] = (int(pid), args)
    _require(teams, "No running teamd instances")
    return teams


def _lacp(node):
    teams = _teams(node)
    configured = _run(node, "redis-cli", "-n", "4", "--scan", "--pattern", "PORTCHANNEL_MEMBER|*")
    members = {}
    for key in configured.splitlines():
        _, lag, port = key.split("|")
        members.setdefault(lag, set()).add(port)
    _require(teams.keys() == members.keys(), "teamd / CONFIG_DB LAG mismatch")
    result = {}
    for lag in teams:
        ports = json.loads(_run(node, "teamdctl", lag, "state", "dump"))["ports"]
        _require(ports.keys() == members[lag], f"{lag} member mismatch")
        result[lag] = {}
        for port, data in ports.items():
            runner = data["runner"]
            _require(re.fullmatch(r"Ethernet\d+", port) and runner["selected"] is True,
                     f"{port} not selected")
            pair = [runner[key + "_lacpdu_info"] for key in ("actor", "partner")]
            for info in pair:
                _require(info["state"] & 0xfc == 0x3c and info["system"] != "00:00:00:00:00:00",
                         f"{port} missing synchronized forwarding LACPDU")
            # Preserve identity and timeout bits, not transient counters.
            result[lag][port] = [{key: info[key] for key in ("system", "key", "port", "state")}
                                 for info in pair]
    return result


def _bgp(node):
    peers = json.loads(_run(node, "vtysh", "-c", "show bgp neighbors json"))
    _require(peers, "No BGP peers")
    result = {}
    for addr, peer in peers.items():
        _require(peer["bgpState"] == "Established" and peer["addressFamilyInfo"],
                 f"{addr} not Established")
        gr = peer.get("gracefulRestartInfo") or {}
        result[addr] = {
            # FRR suffixes inherited GR mode with '*', e.g. "Helper*".
            "local": (gr.get("localGrMode") or "").rstrip("*"),
            "remote": (gr.get("remoteGrMode") or "").rstrip("*"),
            "prefixes": {af: data["acceptedPrefixCounter"]
                         for af, data in peer["addressFamilyInfo"].items()},
        }
    return result


def _bridge_state(node, counts):
    # Compare identities and attributes, not just the number of objects.
    data = json.loads(_run(node, "python3", "-c", """
import json, re, redis
r = redis.Redis(db=1, decode_responses=True)
prefix = 'ASIC_STATE:SAI_OBJECT_TYPE_'
objects = {}
for key in r.scan_iter(prefix + '*'):
    kind, oid = key[len(prefix):].split(':', 1)
    if kind in ('PORT', 'LAG', 'LAG_MEMBER', 'BRIDGE_PORT', 'VLAN', 'VLAN_MEMBER', 'NEIGHBOR_ENTRY') or kind.startswith('ACL_'):
        attrs = {} if kind == 'PORT' else r.hgetall(key)
        if attrs.get('NULL') == 'NULL':
            del attrs['NULL']  # Redis placeholder, not a SAI attribute.
        objects.setdefault(kind, {})[oid] = attrs
mapping = r.hgetall('VIDTORID')
def rid(match):
    vid = match.group()
    return vid if int(vid[4:], 16) == 0 else mapping[vid]
# APPLY_VIEW may assign new virtual IDs to the same SAI object. Resolve
# keys, structured neighbour keys and attribute references together.
objects = json.loads(re.sub('oid:0x[0-9a-fA-F]+', rid, json.dumps(objects)))
profile = dict(line.strip().split('=', 1) for line in open('/usr/share/sonic/hwsku/sai.profile')
               if line.startswith('SAI_VS_SWITCH_TYPE='))
print(json.dumps([profile.get('SAI_VS_SWITCH_TYPE'), objects]))
"""))
    platform, objects = data
    _require(platform, "Unknown VS switch type")
    monitored = {"PORT", "LAG", "LAG_MEMBER", "BRIDGE_PORT", "VLAN", "VLAN_MEMBER", "NEIGHBOR_ENTRY"}
    for kind in set(objects) | monitored | {k for k in counts if k.startswith("ACL_")}:
        _require(len(objects.get(kind, {})) == counts.get(kind, 0), f"Unstable ASIC_DB: {kind}")
    lag_ports = []
    for oid, attrs in objects["BRIDGE_PORT"].items():
        port = attrs.get("SAI_BRIDGE_PORT_ATTR_PORT_ID")
        if port in objects.get("LAG", {}):
            lag_ports.append(oid)
        else:
            _require(port in objects.get("PORT", {}), f"Invalid bridge reference {oid}: {port}")
    return dict(platform=platform, lag_ports=sorted(lag_ports), objects=objects)


def _bridge_gate(state, target):
    bridge = state.get("bridge", {})
    if bridge.get("platform") != "SAI_VS_SWITCH_TYPE_BCM56850" or not bridge["lag_ports"]:
        return
    # No pair has passed both directions on this VS. A successful forward
    # restart alone must never qualify the rollback image.
    raise RuntimeError(f"BCM56850: {len(bridge['lag_ports'])} LAG 桥端口，"
                       f"{state['sha'][:12]} ↔ {target[:12]} 未通过双向热恢复验证，禁止操作")


def snapshot(node, app):
    """Return stable, JSON-serializable state; reject missing or unhealthy baselines."""
    _validate(node, app, "rehearsal")
    state = {"node": node, "app": app, "sha": _sha(node, _binary(app))}
    if app == "orchagent":
        _run(node, "supervisorctl", "status", "syncd", *cfg.SWSS_WARM_DAEMONS)
        counts = cfg._asic_counts(node)
        _require(counts.get("SWITCH"), "Empty ASIC_DB or missing switch")
        state.update(asic=counts, syncd_pid=_pid(node, "syncd"), neighsyncd_pid=_pid(node, "neighsyncd"),
                     warm=cfg._warm_states(node))
        if counts.get("BRIDGE_PORT"):
            state["bridge"] = _bridge_state(node, counts)
        for scope in ("system", "swss"):
            flag = _run(node, "redis-cli", "-n", "6", "HGET",
                        "WARM_RESTART_ENABLE_TABLE|" + scope, "enable")
            _require(flag in ("", "false"), f"{scope} warm restart already enabled")
    elif app == "teamd":
        _run(node, "supervisorctl", "status", "teammgrd", "teamsyncd")
        state["lacp"] = _lacp(node)
    elif app == "bgpd":
        _run(node, "supervisorctl", "status", "bgpd", "zebra")
        state["peers"] = _bgp(node)
    else:
        probe = build._probe_container_mclag(node)
        _require(probe["domains"] and all(probe["daemons"].get(d, {}).get("state") == "RUNNING"
                 for d in ("iccpd", "mclagsyncd")), "Missing MCLAG domain or daemon")
        state["domains"] = {}
        for domain in probe["domains"]:
            session = build._query_domain_session(node, domain)
            _require(session["ok"] and session["keepalive"] == "OK" and
                     session["sync"] == "completed" and session["role"],
                     f"Domain {domain} not synchronized")
            state["domains"][str(domain)] = session
    return state


def _capability(node, app, state):
    if app == "mclagsyncd":
        raise RuntimeError("mclagsyncd has no warm state reconciliation")
    if app == "iccpd":
        pid = _pid(node, app)
        _handler(node, pid)
        # The peer hold is driven by the outgoing notification. In this
        # iccpd tree the boot command line only changes the startup log.
        _run(node, "grep", "-aqF", "Send warmboot flag to peer", f"/proc/{pid}/exe")
        conf = _run(node, "cat", "/etc/supervisor/conf.d/mclag.conf")
        section = conf.partition("[program:iccpd]")[2].split("[", 1)[0]
        _require(re.search(r"^autorestart\s*=\s*true\s*$", section, re.M),
                 "iccpd SIGUSR1 exit requires supervisor autorestart=true")
    elif app == "teamd":
        help_text = _run(node, _binary(app), "-h")
        _require("--warm-start" in help_text and "--lacp-directory" in help_text,
                 "Missing teamd -w/-L LACPDU support")
        _run(node, "test", "-w", DUMP)
        _run(node, "sh", "-c", "command -v od >/dev/null && command -v kill >/dev/null")
        for lag, (pid, args) in _teams(node).items():
            _handler(node, pid)
            _require("-L" in args and args[args.index("-L") + 1].rstrip("/") == DUMP.rstrip("/"),
                     f"{lag} not configured for LACPDU dump")
            for name in (lag, *state["lacp"][lag]):
                _run(node, "test", "!", "-e", DUMP + name)
    elif app == "bgpd":
        for addr, peer in state["peers"].items():
            _require(peer["local"] == "Restart" and peer["remote"] in ("Restart", "Helper"),
                     f"{addr}: BGP GR restart/helper not negotiated")
        raise RuntimeError("BGP GR advertised but no verified forwarding-preserving bgpd exit in VS")


def inspect_node(node, app, action, *, cold_roll=False):
    checks = []
    result = dict(node=node, app=app, action=action, current="", target="", checks=checks)
    name = "request"
    try:
        _validate(node, app, action)
        name = "baseline"
        state = snapshot(node, app)
        result.update(current=state["sha"], target=state["sha"], before=state)
        pids = [pid for pid, _ in _teams(node).values()] if app == "teamd" else [_pid(node, app)]
        _require(pids and all(pid > 1 and _sha(node, f"/proc/{pid}/exe") == state["sha"]
                              for pid in pids), "Installed and running binaries differ")
        checks.append(dict(name=name, ok=True, detail="Running and synchronized"))
        if action == "upgrade":
            name = "artifact"
            result["target"] = ""
            _require(app in build.APPS, f"No {app} build artifact provider")
            artifacts = build.inspect_artifacts(app)
            _require(artifacts["ready"] and not artifacts["needs_rebuild"] and
                     not artifacts["has_patch_conflict"], "Missing or stale build")
            result["target"] = next(b["sha256"] for b in artifacts["binaries"] if b["name"] == app)
            _require(result["target"] != result["current"], "Already running target; use rehearsal")
            checks.append(dict(name=name, ok=True, detail=result["target"]))
        if cold_roll:
            import issu_cold
            name = "路线 A · 冷重启准备"
            _require(app == "orchagent" and action == "upgrade" and node in ("Leaf1", "Leaf2"),
                     "仅支持实验 C 的 orchagent")
            _require(len(state.get("bridge", {}).get("lag_ports", [])) == 2, "缺少 LAG 桥端口")
            result["config"] = issu_cold.configuration(node)[0]
            checks.append(dict(name=name, ok=True, detail="CONFIG_DB 已落盘，FRR 可回放；将冷重启原容器"))
        elif action != "cold":
            if app == "orchagent":
                name = "VS bridge warm restart / rollback"
                _bridge_gate(state, result["target"])
            name = "warm capability"
            _capability(node, app, state)
            detail = "Warm prerequisites met"
            if app == "teamd":
                detail = "LACPDU save/restore; timeout " + str(_lacp_timeout(state)) + "s"
            checks.append(dict(name=name, ok=True, detail=detail))
    except Exception as exc:
        checks.append(dict(name=name, ok=False, detail=str(exc)))
    result["ok"] = all(c["ok"] for c in checks)
    return result


def _verify(before, after, target, warm, filled=()):
    expected = dict(before, sha=target)
    if "asic" in before:
        if filled:
            expected["asic"] = dict(before["asic"], HOSTIF=before["asic"].get("HOSTIF", 0) + len(filled))
        if warm:
            for daemon in ("orchagent", "vlanmgrd", "intfmgrd", "vrfmgrd"):
                row = after["warm"].get(daemon, {})
                valid = ("restored", "reconciled") if daemon == "orchagent" else ("reconciled",)
                _require(row.get("state") in valid and row.get("restore_count", 0) >
                         before["warm"].get(daemon, {}).get("restore_count", 0),
                         f"{daemon} warm state not restored")
    diff = {k: [v, after.get(k)] for k, v in expected.items() if k != "warm" and after.get(k) != v}
    if "asic" in diff and after.get("asic"):
        old, new = diff["asic"]
        diff["asic"] = {k: [old.get(k, 0), new.get(k, 0)]
                        for k in old.keys() | new.keys() if old.get(k) != new.get(k)}
    if "bridge" in diff and after.get("bridge"):
        old, new = (item["objects"] for item in diff["bridge"])
        diff["bridge"] = {
            f"{kind}:{oid}": [old.get(kind, {}).get(oid), new.get(kind, {}).get(oid)]
            for kind in sorted(old.keys() | new.keys())
            for oid in sorted(old.get(kind, {}).keys() | new.get(kind, {}).keys())
            if old.get(kind, {}).get(oid) != new.get(kind, {}).get(oid)
        } or "platform or LAG membership changed"
    _require(not diff, f"State diff: {str(diff)[:1500]}")


def _swap(node, app, source, digest):
    """Stage alongside the executable; rename leaves the old process intact."""
    dest = _binary(app)
    tmp = dest + ".issu-" + uuid.uuid4().hex
    try:
        subprocess.run(["docker", "cp", str(source), f"{node}:{tmp}"],
                       check=True, capture_output=True, timeout=30)
        _require(_sha(node, tmp) == digest, "Staged binary SHA mismatch")
        _run(node, "chmod", "0755", tmp)
        if app == "teamd":
            help_text = _run(node, tmp, "-h")
            _require("--warm-start" in help_text and "--lacp-directory" in help_text,
                     "Target lacks LACPDU restore support")
        if app == "iccpd":
            _run(node, "grep", "-aqF", "Send warmboot flag to peer", tmp)
        _run(node, "mv", "-f", tmp, dest)
    finally:
        _run(node, "rm", "-f", tmp)


def _lacp_timeout(state):
    fast = any(info["state"] & 2 for ports in state["lacp"].values()
               for pair in ports.values() for info in pair)
    return 3 if fast else 90


def _team_restart(node, context):
    for lag, (pid, args) in context["teams"].items():
        if lag in context["done"]:
            continue
        if lag not in context["sent"]:
            _handler(node, pid)
            started = time.monotonic()
            _run(node, "kill", "-USR1", str(pid))
            context["sent"].add(lag)
        else:
            started = None
        for _ in range(25):
            if _run(node, "sh", "-c", 'test -d "/proc/$1" || echo exited', "_", str(pid)):
                break
            time.sleep(.1)
        else:
            raise RuntimeError(f"{lag} SIGUSR1 timeout")
        members = context["before"]["lacp"][lag]
        saved = _run(node, "cat", DUMP + lag).splitlines()
        # SONiC libteam patch 0008: carrier, count, then (name, enabled) pairs.
        _require(saved[:2] == ["1", str(len(members))] and
                 set(saved[2::2]) == set(members) and saved[3::2] == ["1"] * len(members),
                 f"{lag} incomplete LACPDU member dump")
        for port in members:
            frame = bytes.fromhex(_run(node, "od", "-An", "-v", "-tx1", "-N124", DUMP + port))
            partner = members[port][1]["system"].replace(":", "").lower()
            _require(len(frame) == 124 and frame[12:15] == b"\x88\x09\x01" and
                     frame[20:26].hex() == partner and frame[32] & 0xfc == 0x3c,
                     f"{port} missing, invalid or stale LACPDU")
        argv = [arg for arg in args[1:] if arg not in ("-r", "-w", "-o")]
        _run(node, _binary("teamd"), "-w", "-o", *argv)
        context["done"].add(lag)
        # Daemonization can complete before the LACP runner reads the dumps.
        files = [DUMP + name for name in (lag, *members)]
        for _ in range(20):
            pending = _run(node, "sh", "-c", 'for f; do if test -e "$f"; then echo "$f"; fi; done',
                           "_", *files)
            if not pending:
                break
            time.sleep(.1)
        _require(not pending, f"{lag} LACPDU dumps not consumed: {pending}")
        if started is not None:
            _require(time.monotonic() - started < _lacp_timeout(context["before"]),
                     f"{lag} LACP timeout exceeded")


def _restart(node, app, context):
    if context["cold"]:
        if app == "teamd":
            _run(node, "supervisorctl", "stop", "teammgrd")
            try:
                _run(node, "sh", "-c", "if pgrep -x teamd >/dev/null; then pkill -TERM -x teamd; fi")
            finally:
                _run(node, "supervisorctl", "start", "teammgrd")
        else:
            _run(node, "supervisorctl", "restart", app)
            if app == "bgpd":
                cfg.replay_frr(node, context["frr"], [])
    elif app == "orchagent":
        report = cfg.warm_restart_swss(node, [], keep_neighsyncd=True)
        context["report"] = report
        _require(report["ok"], f"SWSS warm restart failed: {report}")
    elif app == "teamd":
        _team_restart(node, context)
    elif app == "iccpd":
        pid = _pid(node, app)
        _handler(node, pid)
        _run(node, "kill", "-USR1", str(pid))
        # Lab supervisor has autorestart=true. Never issue stop/restart here.
    else:
        raise RuntimeError(f"No warm restart implementation for {app}")


def _context(node, app, before, cold):
    ctx = dict(before=before, cold=cold, report={})
    if app == "teamd" and not cold:
        ctx.update(teams=_teams(node), sent=set(), done=set())
    elif app == "bgpd":
        ctx["pid"] = _pid(node, app)
        ctx["frr"] = cfg._frr_running(node)
        _require(ctx["frr"], "Cannot capture FRR configuration")
    else:
        ctx["pid"] = _pid(node, app) if app != "teamd" else None
    return ctx


def _execute(node, app, context, digest):
    _restart(node, app, context)
    deadline = time.monotonic() + 45
    while True:
        try:
            after = snapshot(node, app)
            if app == "teamd":
                pids = [pid for pid, _ in _teams(node).values()]
            else:
                pids = [_pid(node, app)]
                _require(pids[0] != context["pid"], f"{app} PID unchanged")
            for pid in pids:
                _require(pid > 1 and _sha(node, f"/proc/{pid}/exe") == digest,
                         "Running process SHA mismatch")
            if app == "iccpd" and not context["cold"]:
                _handler(node, pids[0])
            _verify(context["before"], after, digest, not context["cold"],
                    context["report"].get("hostif_filled", []))
            return dict(ok=True, before=context["before"], after=after, diff={}, report=context["report"])
        except Exception:
            if time.monotonic() >= deadline:
                raise
            time.sleep(1)


def _recover(node, app, context, source, log):
    before = context["before"]
    if app == "orchagent" and not context["cold"]:
        _bridge_gate(before, before["sha"])
    if source:
        _swap(node, app, source, before["sha"])
    if app == "orchagent" and not context["cold"]:
        # A failed binary may leave orchagent down. Start missing daemons
        # with warm enabled before invoking the normal SWSS sequence again.
        _run(node, "config", "warm_restart", "enable", "swss")
        try:
            for daemon in cfg.SWSS_WARM_DAEMONS:
                if daemon != "neighsyncd" and not _pid(node, daemon):
                    _run(node, "supervisorctl", "start", daemon)
        finally:
            _run(node, "config", "warm_restart", "disable", "swss")
    if app == "teamd" and not context["cold"]:
        _team_restart(node, context)
    if app == "iccpd" and not _pid(node, app):
        _run(node, "supervisorctl", "start", app)
    retry = _context(node, app, before, context["cold"]) if app != "bgpd" else context
    result = _execute(node, app, retry, before["sha"])
    log(f"{node} {app}: restored {before['sha'][:12]}")
    return result


def _marker(manager, node, app):
    return manager.state_root / app / "backups" / node / "issu.json"


def _cold_execute(node, instance, config, frr, digest, before):
    import issu_cold
    after = issu_cold.restart(node, instance, config, frr, digest, snapshot,
                              lambda n: _sha(n, f"/proc/{_pid(n, 'orchagent')}/exe"))
    return dict(ok=True, before=before, after=after, strategy=issu_cold.STRATEGY,
                instance_after=list(instance), config=config)


def perform(node, app, action, log, *, expected=None, cold_instance=None):
    _validate(node, app, action)
    manager = build.AppBuildManager()
    with manager._file_lock():
        cold_roll = cold_instance is not None
        plan = inspect_node(node, app, action, cold_roll=cold_roll)
        _require(plan["ok"], plan["checks"][-1]["detail"])
        if expected is not None:
            _require(expected["node"] == node and all(plan[k] == expected[k] for k in ("current", "target")),
                     "Version changed after preflight")
        before = plan["before"]
        if cold_roll:
            import issu_cold
            issu_cold.drained(node)
            config, frr = issu_cold.configuration(node)
            _require(expected and expected["config"] == plan["config"] == config and
                     issu_cold.validation.identity() == cold_instance, "冷重启配置或实例变化")
        ctx = _context(node, app, before, action == "cold")
        source = None
        if action == "upgrade":
            # Keep daemon-only snapshots out of the full APP rollback index.
            # The outer lock still serializes with normal builds/deployments.
            manager = build.AppBuildManager(state_root=manager.state_root / "issu")
            entry = manager._save_node_backup(app, node, {"shas": {app: before["sha"]}}, log)
            marker = _marker(manager, node, app)
            source = marker.parent / entry["id"] / app
            _require(build._sha256_file(source) == before["sha"], "Backup digest mismatch")
            artifact = build.resolve_app_paths(app)["prefix_dir"] / "bin" / app
        log(f"{node} {app}: {action} {plan['current'][:12]} -> {plan['target'][:12]}")
        if source:
            try:
                _swap(node, app, artifact, plan["target"])
            except Exception:
                # Staging errors must not trigger a restart of the healthy daemon.
                if _sha(node, _binary(app)) != before["sha"]:
                    _swap(node, app, source, before["sha"])
                raise
        try:
            result = (_cold_execute(node, cold_instance, config, frr, plan["target"], before)
                      if cold_roll else _execute(node, app, ctx, plan["target"]))
            if source:
                build._atomic_json(marker, dict(id=entry["id"], container=entry["container_id"],
                                                before=before, after=result["after"], target=plan["target"],
                                                cold_roll=cold_roll, config=plan.get("config")))
                result["backup"] = entry["id"]
            return result
        except Exception as exc:
            try:
                log(f"{node} {app}: execution failed: {exc}")
            except Exception:
                pass  # A disconnected console must not prevent rollback.
            try:
                if cold_roll:
                    _require(issu_cold.validation.identity() == cold_instance, "恢复前实例变化")
                    issu_cold.drained(node)
                    _swap(node, app, source, before["sha"])
                    _cold_execute(node, cold_instance, config, frr, before["sha"], before)
                else:
                    _recover(node, app, ctx, source, log)
            except Exception as recovery:
                raise RestorationFailed(f"{exc}; restoration FAILED: {recovery}") from exc
            raise RuntimeError(f"{exc}; original version restored") from exc


def rollback(node, app, log, *, cold_instance=None):
    _validate(node, app, "upgrade")
    manager = build.AppBuildManager()
    with manager._file_lock():
        manager = build.AppBuildManager(state_root=manager.state_root / "issu")
        marker = _marker(manager, node, app)
        saved = build._read_json(marker, None)
        _require(saved and saved["container"] == manager._container_id(node),
                 "No ISSU backup for this container")
        _require(_sha(node, _binary(app)) == saved["target"], "Current binary changed since upgrade")
        source = marker.parent / saved["id"] / app
        # Compare against the most recent restore counters, including any
        # HOSTIF objects legitimately filled by the first warm restart.
        before = dict(saved["after"], sha=saved["before"]["sha"])
        cold_roll = cold_instance is not None
        _require(cold_roll == saved.get("cold_roll", False), "回退方式与备份不匹配")
        if cold_roll:
            import issu_cold
            issu_cold.drained(node)
            config, frr = issu_cold.configuration(node)
            _require(app == "orchagent" and config == saved["config"] and
                     issu_cold.validation.identity() == cold_instance, "回退前配置或实例变化")
        elif app == "orchagent":
            _bridge_gate(snapshot(node, app), before["sha"])
        _require(build._sha256_file(source) == before["sha"], "Backup digest mismatch")
        ctx = _context(node, app, before, False)
        _swap(node, app, source, before["sha"])
        result = (_cold_execute(node, cold_instance, config, frr, before["sha"], saved["after"])
                  if cold_roll else _execute(node, app, ctx, before["sha"]))
        marker.unlink()
        log(f"{node} {app}: rolled back to {saved['id']}")
        return result
