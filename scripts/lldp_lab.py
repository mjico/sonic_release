"""SONiC VS native LLDP. Never install daemons or touch unmanaged containers."""
import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import lab_nodes
import sonic_node_cfg as cfg

MODES = {"RX and TX": "rx-and-tx", "TX only": "tx-only", "RX only": "rx-only", "disabled": "disabled"}
LOCK = threading.Lock()


def _show(name, *args):
    p = cfg._query(name, ["lldpcli", "-f", "json0", "show", *args])
    if p.returncode:
        raise RuntimeError((p.stderr or p.stdout or "lldpcli 查询失败").strip()[-350:])
    return json.loads(p.stdout)


def _val(obj, key, attr="value"):
    return (obj.get(key) or [{}])[0].get(attr)


def _tlvs(row):
    chassis = row.get("chassis", [{}])[0]
    port = row.get("port", [{}])[0]
    return dict(chassis=_val(chassis, "id"), system=_val(chassis, "name"),
                port=_val(port, "id"), description=_val(port, "descr"),
                ttl=_val(port, "ttl") or _val(row, "ttl", "ttl"),
                system_description=_val(chassis, "descr"),
                management=[v["value"] for v in chassis.get("mgmt-ip", [])],
                capabilities=[c["type"] for c in chassis.get("capability", []) if c.get("enabled")],
                age=row.get("age"))


def _inspect(name):
    result = {"name": name, "interfaces": {}, "ready": False}
    try:
        services = cfg._query(name, ["supervisorctl", "status", "lldpd", "lldpmgrd", "lldp-syncd"])
        result["services"] = (services.stdout or services.stderr).strip()
        conf = _show(name, "configuration")["configuration"][0]["config"][0]
        result.update(interval=int(_val(conf, "tx-delay")), hold=int(_val(conf, "tx-hold")))
        links = {lab_nodes.eth_to_port(e): e for e in lab_nodes.present_eths(name)}
        if not links:
            raise ValueError("没有已连线的前面板接口")

        def rows(section):
            return _show(name, section, "ports", ",".join(links))["lldp"][0].get("interface", [])

        ports = result["interfaces"]
        for row in rows("interfaces"):
            port = row["name"]
            if port in links:
                ports[port] = dict(eth=links[port], mode=MODES.get(_val(row, "status")),
                                   local=_tlvs(row), neighbors=[], stats={})
        for row in rows("neighbors"):
            if row["name"] in ports and row.get("via") == "LLDP":
                ports[row["name"]]["neighbors"].append(_tlvs(row))
        for row in rows("statistics"):
            if row["name"] in ports:
                ports[row["name"]]["stats"] = {k: _val(row, k, k) for k in
                                               ("tx", "rx", "ageout_cnt", "rx_discarded_cnt", "rx_unrecognized_cnt")}
        if not ports:
            raise ValueError("lldpd 尚未识别已连线的 Ethernet 接口")
        result["missing"] = sorted(links.keys() - ports.keys())
        result["ready"] = True
    except Exception as exc:
        result["error"] = f"原生 LLDP 不可用：{exc}"
    return result


def _validate(profile):
    interval, hold = profile["interval"], profile["hold"]
    if type(interval) is not int or not 1 <= interval <= 3600 or type(hold) is not int or not 2 <= hold <= 10:
        raise ValueError("发送间隔应为 1–3600 秒，保持倍数应为 2–10")
    for port, mode in profile["ports"].items():
        if not re.fullmatch(r"Ethernet[0-9]+", port) or mode not in MODES.values():
            raise ValueError("无效的 LLDP 端口或模式")


def _apply(name, profile, cmds):
    _validate(profile)
    for option, key in (("tx-interval", "interval"), ("tx-hold", "hold")):
        cfg._dexec(name, ["lldpcli", "configure", "lldp", option, str(profile[key])], cmds)
    for port, mode in profile["ports"].items():
        cfg._dexec(name, ["lldpcli", "configure", "ports", port, "lldp", "status", mode], cmds)
    cfg._dexec(name, ["lldpcli", "update"], cmds)


def restore(name, profile, cmds):
    """Replay runtime-only timers and port modes for a newly started VS."""
    try:
        if (cfg._query(name, ["test", "!", "-S", "/run/lldpd.socket"]).returncode == 0
                and "RUNNING" in cfg._query(name, ["supervisorctl", "status", "lldpd"]).stdout):
            cfg._dexec(name, ["supervisorctl", "restart", "lldpd"], cmds)
        _validate(profile)
        deadline = time.monotonic() + 12
        while True:
            rows = _show(name, "interfaces")["lldp"][0].get("interface", [])
            missing = profile["ports"].keys() - {r["name"] for r in rows}
            if not missing:
                break
            if time.monotonic() >= deadline:
                raise ValueError("等待接口超时：" + ", ".join(sorted(missing)))
            time.sleep(0.5)
        _apply(name, profile, cmds)
    except Exception as exc:
        cmds.append(f"# {name} 原生 LLDP 未恢复：{exc}")


def configure(body):
    name = body["name"]
    profile = {k: body[k] for k in ("interval", "hold", "ports")}
    _validate(profile)
    descriptions = body.get("descriptions", {})
    with LOCK:
        lab_nodes.require_managed(name, "sonic")
        before = _inspect(name)
        if not before["ready"]:
            raise ValueError(before["error"])
        if not profile["ports"] or not descriptions.keys() <= profile["ports"].keys() <= before["interfaces"].keys():
            raise ValueError("请选择已连线且可用的 LLDP 接口")
        if any(not isinstance(v, str) or len(v.encode()) > 255 or not v.isprintable() for v in descriptions.values()):
            raise ValueError("端口描述须为不超过 255 字节的可打印文本")
        old = dict(interval=before["interval"], hold=before["hold"],
                   ports={p: before["interfaces"][p]["mode"] for p in profile["ports"]})
        cmds = []
        try:
            _apply(name, profile, cmds)
            after = _inspect(name)
            if (not after["ready"] or after["interval"] != profile["interval"] or after["hold"] != profile["hold"]
                    or any(after["interfaces"][p]["mode"] != m for p, m in profile["ports"].items())):
                raise RuntimeError("LLDP 模式或定时器回读不一致")
            if descriptions:
                cfg.cfgdb_patch(name, {"PORT": {p: {"description": v} for p, v in descriptions.items()}}, cmds)
        except Exception:
            _apply(name, old, cmds)
            raise
        state = lab_nodes.load_state(name)
        state["lldp"] = {**profile, "ports": {p: r["mode"] for p, r in after["interfaces"].items() if r["mode"]}}
        lab_nodes.save_state(name, state)
        return {"ok": True, "cmds": cmds}


def status():
    names = sorted(n for n, node in lab_nodes.managed_nodes(lab_nodes.inventory(force=True)).items()
                   if node["kind"] == "sonic")
    with ThreadPoolExecutor(max_workers=4) as pool:
        nodes = {node["name"]: node for node in pool.map(_inspect, names)}
    for name, other in (("lldp1", "lldp2"), ("lldp2", "lldp1")):
        for i, j in enumerate((0, 8, 4, 12)):
            row = nodes.get(name, {}).get("interfaces", {}).get(f"Ethernet{i*4}")
            if not row:
                continue
            peer = nodes.get(other, {}).get("interfaces", {}).get(f"Ethernet{j}")
            row["expected"] = f"{other}/Ethernet{j}"
            row["check"] = "对端不可用"
            if not peer:
                continue
            if row["mode"] in ("tx-only", "disabled") or peer["mode"] in ("rx-only", "disabled"):
                row["check"] = "预期不收" if not row["neighbors"] else "等待老化"
            elif not row["neighbors"]:
                row["check"] = "尚未发现"
            else:
                row["check"] = "匹配" if all(
                    all(n[k] and n[k] == peer["local"][k] for k in ("chassis", "port"))
                    for n in row["neighbors"]) else "邻居不符"
    return {"ok": True, "nodes": nodes}
