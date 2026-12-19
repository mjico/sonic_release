#!/usr/bin/env python3
"""
在 docker-sonic-vs 容器内一次性导出 M-LAG 相关状态（实验 C，由 mclag_vs_lab.py 注入到 /usr/local/bin/）
输出 JSON：CONFIG / APPL / STATE / ASIC 四库中与 MCLAG 链路相关的表项，以及 mclagdctl、teamdctl、
内核邻居与 FDB、ebtables、BGP 摘要、关键进程与 iccpd/mclagsyncd 日志尾部。
用法（容器内）：python3 /usr/local/bin/mclag-vs-dump.py [--domain 1] [--vlan 100] [--no-logs]
"""

import argparse
import json
import re
import subprocess
import time

import redis

SOCK = "/var/run/redis/redis.sock"
APPL_DB, ASIC_DB, COUNTERS_DB, CONFIG_DB, STATE_DB = 0, 1, 2, 4, 6

CONFIG_PATTERNS = [
    "MCLAG_DOMAIN|*", "MCLAG_INTERFACE|*", "MCLAG_UNIQUE_IP|*", "PORTCHANNEL|*", "PORTCHANNEL_MEMBER|*",
    "VLAN|*", "VLAN_MEMBER|*", "VLAN_INTERFACE|*", "INTERFACE|*", "LOOPBACK_INTERFACE|*", "DEVICE_METADATA|localhost",
]
APPL_PATTERNS = [
    "LAG_TABLE:*", "LAG_MEMBER_TABLE:*", "MCLAG_FDB_TABLE:*", "ISOLATION_GROUP_TABLE:*",
    "ACL_TABLE_TABLE:mclag*", "ACL_RULE_TABLE:mclag*", "INTF_TABLE:Vlan*", "NEIGH_TABLE:Vlan*",
]
STATE_PATTERNS = [
    "MCLAG_TABLE|*", "MCLAG_LOCAL_INTF_TABLE|*", "MCLAG_REMOTE_INTF_TABLE|*", "MCLAG_REMOTE_FDB_TABLE|*",
    "LAG_TABLE|*", "LAG_MEMBER_TABLE|*", "FDB_TABLE|*", "ACL_TABLE_TABLE|mclag*", "ACL_RULE_TABLE|mclag*",
]
LINK_NAME_RE = re.compile(r"^(eth\d+|Ethernet(0|4|8|12|16|20)|PortChannel\d+|Vlan\d+|Bridge|Loopback\d+)$")
WATCH_PROCS = ["iccpd", "mclagsyncd", "orchagent", "syncd", "teammgrd", "teamsyncd", "vlanmgrd", "bgpd", "zebra"]


def run(cmd: list[str], timeout: float = 5.0) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.stdout if p.returncode == 0 else ""
    except Exception:
        return ""


def run_json(cmd: list[str], default):
    out = run(cmd)
    try:
        return json.loads(out) if out.strip() else default
    except ValueError:
        return default


def dump_tables(r: redis.Redis, patterns: list[str], limit: int = 300) -> dict:
    keys: list[str] = []
    for pat in patterns:
        keys.extend(sorted(r.scan_iter(match=pat, count=1000)))
    keys = keys[:limit]
    pipe = r.pipeline()
    for k in keys:
        pipe.hgetall(k)
    out = {}
    for k, v in zip(keys, pipe.execute(raise_on_error=False)):
        if isinstance(v, dict):
            out[k] = v
    return out


def asic_objects(r: redis.Redis, obj_type: str) -> dict:
    keys = list(r.scan_iter(match=f"ASIC_STATE:SAI_OBJECT_TYPE_{obj_type}:*", count=2000))
    pipe = r.pipeline()
    for k in keys:
        pipe.hgetall(k)
    prefix = f"ASIC_STATE:SAI_OBJECT_TYPE_{obj_type}:"
    return {k[len(prefix):]: v for k, v in zip(keys, pipe.execute(raise_on_error=False)) if isinstance(v, dict)}


def dump_asic(asic: redis.Redis, counters: redis.Redis, vlan_id: int) -> dict:
    oid_name: dict[str, str] = {}
    for table in ("COUNTERS_PORT_NAME_MAP", "COUNTERS_LAG_NAME_MAP"):
        for name, oid in (counters.hgetall(table) or {}).items():
            oid_name[oid] = name

    vlans = {oid: attrs.get("SAI_VLAN_ATTR_VLAN_ID", "") for oid, attrs in asic_objects(asic, "VLAN").items()}
    bridge_ports = {
        oid: oid_name.get(attrs.get("SAI_BRIDGE_PORT_ATTR_PORT_ID", ""), attrs.get("SAI_BRIDGE_PORT_ATTR_TYPE", ""))
        for oid, attrs in asic_objects(asic, "BRIDGE_PORT").items()
    }
    rifs = {}
    for oid, attrs in asic_objects(asic, "ROUTER_INTERFACE").items():
        rif_type = attrs.get("SAI_ROUTER_INTERFACE_ATTR_TYPE", "").replace("SAI_ROUTER_INTERFACE_TYPE_", "")
        if rif_type == "VLAN":
            name = f"Vlan{vlans.get(attrs.get('SAI_ROUTER_INTERFACE_ATTR_VLAN_ID', ''), '?')}"
        elif rif_type == "PORT":
            name = oid_name.get(attrs.get("SAI_ROUTER_INTERFACE_ATTR_PORT_ID", ""), "port")
        else:
            name = rif_type.lower()
        rifs[oid] = {"name": name, "type": rif_type, "src_mac": attrs.get("SAI_ROUTER_INTERFACE_ATTR_SRC_MAC_ADDRESS", "")}

    fdb = []
    for key, attrs in asic_objects(asic, "FDB_ENTRY").items():
        try:
            k = json.loads(key)
        except ValueError:
            continue
        vid = vlans.get(k.get("bvid", ""), "")
        if str(vid) != str(vlan_id):
            continue
        fdb.append({
            "mac": k.get("mac", "").lower(),
            "vlan": vid,
            "port": bridge_ports.get(attrs.get("SAI_FDB_ENTRY_ATTR_BRIDGE_PORT_ID", ""), ""),
            "type": attrs.get("SAI_FDB_ENTRY_ATTR_TYPE", "").replace("SAI_FDB_ENTRY_TYPE_", "").lower(),
        })
    fdb.sort(key=lambda x: x["mac"])

    lag_members = []
    for oid, attrs in asic_objects(asic, "LAG_MEMBER").items():
        lag_members.append({
            "lag": oid_name.get(attrs.get("SAI_LAG_MEMBER_ATTR_LAG_ID", ""), attrs.get("SAI_LAG_MEMBER_ATTR_LAG_ID", "")),
            "port": oid_name.get(attrs.get("SAI_LAG_MEMBER_ATTR_PORT_ID", ""), attrs.get("SAI_LAG_MEMBER_ATTR_PORT_ID", "")),
            "ingress_disable": attrs.get("SAI_LAG_MEMBER_ATTR_INGRESS_DISABLE", "false"),
            "egress_disable": attrs.get("SAI_LAG_MEMBER_ATTR_EGRESS_DISABLE", "false"),
        })
    lag_members.sort(key=lambda x: (x["lag"], x["port"]))

    iso_groups = asic_objects(asic, "ISOLATION_GROUP")
    iso_members = []
    for oid, attrs in asic_objects(asic, "ISOLATION_GROUP_MEMBER").items():
        iso_members.append({
            "group": attrs.get("SAI_ISOLATION_GROUP_MEMBER_ATTR_ISOLATION_GROUP_ID", ""),
            "port": oid_name.get(attrs.get("SAI_ISOLATION_GROUP_MEMBER_ATTR_ISOLATION_OBJECT", ""),
                                 bridge_ports.get(attrs.get("SAI_ISOLATION_GROUP_MEMBER_ATTR_ISOLATION_OBJECT", ""), "")),
        })

    acl_entries = []
    for oid, attrs in asic_objects(asic, "ACL_ENTRY").items():
        if "SAI_ACL_ENTRY_ATTR_FIELD_OUT_PORTS" in attrs or "SAI_ACL_ENTRY_ATTR_FIELD_OUT_PORT" in attrs:
            acl_entries.append({"oid": oid, "attrs": attrs})

    neighbors = []
    for key, attrs in asic_objects(asic, "NEIGHBOR_ENTRY").items():
        try:
            k = json.loads(key)
        except ValueError:
            continue
        rif = rifs.get(k.get("rif", ""), {})
        neighbors.append({"ip": k.get("ip", ""), "rif": rif.get("name", ""),
                          "mac": attrs.get("SAI_NEIGHBOR_ENTRY_ATTR_DST_MAC_ADDRESS", "").lower()})
    neighbors.sort(key=lambda x: x["ip"])

    routes = []
    for key in asic.scan_iter(match="ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:*", count=2000):
        try:
            dest = json.loads(key.split(":", 2)[2]).get("dest", "")
        except (ValueError, IndexError):
            continue
        if dest.startswith(("172.16.", "10.100.", "10.255.")):
            routes.append(dest)

    return {
        "fdb": fdb,
        "lag_members": lag_members,
        "isolation_groups": len(iso_groups),
        "isolation_members": iso_members,
        "acl_out_port_entries": acl_entries,
        "rifs": sorted(rifs.values(), key=lambda x: x["name"]),
        "neighbors": neighbors,
        "routes": sorted(routes),
    }


def parse_kv_lines(text: str) -> dict:
    out = {}
    for ln in text.splitlines():
        if ":" in ln:
            k, v = ln.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def parse_mclag_table(text: str, cols: list[str]) -> list[dict]:
    rows = []
    for ln in text.splitlines():
        parts = ln.split()
        if not parts or not parts[0].isdigit():
            continue
        rows.append(dict(zip(cols, parts[1:])))
    return rows


def summarize_team(po: str) -> dict:
    st = run_json(["teamdctl", po, "state", "dump"], {})
    if not st:
        return {}
    ports = {}
    for name, p in (st.get("ports") or {}).items():
        rn = p.get("runner") or {}
        actor = rn.get("actor_lacpdu_info") or {}
        partner = rn.get("partner_lacpdu_info") or {}
        ports[name] = {
            "link_up": (p.get("link") or {}).get("up"),
            "selected": rn.get("selected"),
            "state": rn.get("state"),
            "aggregator": (rn.get("aggregator") or {}).get("id"),
            "actor_system": actor.get("system"),
            "actor_key": actor.get("key"),
            "partner_system": partner.get("system"),
            "partner_key": partner.get("key"),
            "partner_port": partner.get("port"),
        }
    runner = st.get("runner") or {}
    return {"active": runner.get("active"), "fast_rate": runner.get("fast_rate"),
            "hwaddr": (st.get("team_device") or {}).get("ifinfo", {}).get("dev_addr"), "ports": ports}


def process_table() -> dict:
    out = {}
    for ln in run(["ps", "-eo", "comm=,pid=,etimes="]).splitlines():
        parts = ln.split()
        if len(parts) == 3 and parts[0] in WATCH_PROCS and parts[0] not in out:
            out[parts[0]] = {"pid": int(parts[1]), "uptime_s": int(parts[2])}
    return {name: out.get(name) for name in WATCH_PROCS}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--domain", type=int, default=1)
    ap.add_argument("--vlan", type=int, default=100)
    ap.add_argument("--no-logs", action="store_true")
    args = ap.parse_args()
    t0 = time.time()

    conn = {db: redis.Redis(unix_socket_path=SOCK, db=db, decode_responses=True)
            for db in (APPL_DB, ASIC_DB, COUNTERS_DB, CONFIG_DB, STATE_DB)}
    did = str(args.domain)

    links = []
    for it in run_json(["ip", "-j", "link", "show"], []):
        name = it.get("ifname", "")
        if LINK_NAME_RE.match(name):
            links.append({"ifname": name, "operstate": it.get("operstate", ""), "mac": it.get("address", ""),
                          "master": it.get("master", ""), "up": "UP" in (it.get("flags") or []),
                          "lower_up": "LOWER_UP" in (it.get("flags") or [])})

    fdb = []
    for it in run_json(["bridge", "-j", "fdb", "show", "br", "Bridge"], []):
        if it.get("vlan") == args.vlan and "permanent" not in (it.get("state") or ""):
            fdb.append({"mac": it.get("mac", ""), "dev": it.get("ifname", ""), "flags": it.get("flags", [])})

    neigh = [{"ip": n.get("dst"), "mac": n.get("lladdr", ""), "state": (n.get("state") or [""])[0]}
             for n in run_json(["ip", "-j", "neigh", "show", "dev", f"Vlan{args.vlan}"], []) if n.get("dst")]

    bgp_raw = run_json(["vtysh", "-c", "show ip bgp summary json"], {})
    bgp_peers = {}
    for peer, info in ((bgp_raw.get("ipv4Unicast") or {}).get("peers") or {}).items():
        bgp_peers[peer] = {"state": info.get("state"), "pfx_rcd": info.get("pfxRcd"), "uptime": info.get("peerUptime"),
                           "remote_as": info.get("remoteAs")}

    ebtables = [ln.strip() for ln in run(["ebtables", "-L", "FORWARD"]).splitlines() if ln.strip().startswith("-")]

    data = {
        "ts": t0,
        "hostname": run(["hostname"]).strip(),
        "procs": process_table(),
        "mclag": {
            "state": parse_kv_lines(run(["mclagdctl", "-i", did, "dump", "state"])),
            "mac": parse_mclag_table(run(["mclagdctl", "-i", did, "dump", "mac"]),
                                     ["type", "mac", "vid", "dev", "origin_dev", "age"]),
            "arp": parse_mclag_table(run(["mclagdctl", "-i", did, "dump", "arp"]), ["ip", "mac", "dev", "flag"]),
        },
        "lacp": {po: summarize_team(po) for po in ("PortChannel0001", "PortChannel0010")},
        "links": links,
        "kernel": {"fdb": fdb, "neigh": neigh, "ebtables": ebtables},
        "bgp": bgp_peers,
        "db": {
            "CONFIG_DB": dump_tables(conn[CONFIG_DB], CONFIG_PATTERNS),
            "APPL_DB": dump_tables(conn[APPL_DB], APPL_PATTERNS),
            "STATE_DB": dump_tables(conn[STATE_DB], STATE_PATTERNS),
            "ASIC_DB": dump_asic(conn[ASIC_DB], conn[COUNTERS_DB], args.vlan),
        },
    }
    if not args.no_logs:
        logs = run(["bash", "-c", "grep -hE '#(iccpd|mclagsyncd)' /var/log/syslog | tail -n 80"])
        data["logs"] = logs.splitlines()
    data["elapsed_ms"] = int((time.time() - t0) * 1000)
    print(json.dumps(data, ensure_ascii=False))


if __name__ == "__main__":
    main()
