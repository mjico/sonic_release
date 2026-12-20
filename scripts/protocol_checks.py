"""实验 B/C 的固定拓扑只读检查；不补装工具，不触发流量。"""

import json
import re
import subprocess

import mclag_vs_lab as ml
import device_adapter


def _case(key, title, expected):
    b = key.startswith("lacp_")
    return dict(id=key, title=("B · " if b else "C · ") + title,
                expected=expected, protocol="LACP" if b else "M-LAG")


CHECKS = [
    _case("lacp_process", "LACP 进程", "vs 的 teammgrd、teamsyncd、teamd 存活，双端 teamd 应答"),
    _case("lacp_members", "LACP 配置成员", "CONFIG_DB 与双端 teamd 实际配置符合实验 B"),
    _case("lacp_partner", "LACP Actor / Partner", "逐链路双向系统、Key、端口与优先级匹配"),
    _case("lacp_bits", "LACP 同步与收发位", "双端选中，Actor/Partner 聚合、同步、收发置位，未超时"),
    _case("lacp_counters", "LACPDU 被动计数", "srv3 两口 4 秒内均收到并发出 LACPDU"),
    _case("mlag_process", "M-LAG 进程", "两台 Leaf 的 iccpd、mclagsyncd、orchagent 存活"),
    _case("mlag_role", "M-LAG 角色", "域 1：Leaf1 Active，Leaf2 Standby"),
    _case("mlag_peerlink", "M-LAG Peer-Link", "两端 PortChannel0010 绑定正确，双成员在线且选中"),
    _case("mlag_keepalive", "M-LAG Keepalive", "Ethernet16 有载波，ICCP 地址互指且 keepalive OK"),
    _case("mlag_system_mac", "M-LAG System MAC", "两端 PortChannel0001 的 LACP Actor 使用 Active 系统 MAC"),
    _case("mlag_bond", "M-LAG 双归 bond", "Server1 双口在线、同一在用聚合组、对端均为 Active MAC"),
    _case("mlag_fdb", "M-LAG FDB 同步", "域同步完成，VLAN 100 动态 MAC 集合非空一致且存在对端学习证据"),
    _case("mlag_arp", "M-LAG ARP 同步", "域同步完成，Vlan100 服务器 IP/MAC 一致且存在本地/远端配对"),
]

VS = device_adapter.container_prefix("vs")
SRV = device_adapter.local("netns:sw-srv3").prefix()
PAIRS = {"Ethernet0": "eth0", "Ethernet4": "eth1"}
ACTIVE = ml.LEAVES["Leaf1"]["sys_mac"]


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _read(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=6)
    _require(p.returncode == 0 and p.stdout.strip(),
             f"{' '.join(cmd)}：{p.stderr.strip() or '无有效输出'}")
    return p.stdout.strip()


def _processes(prefix, names):
    rows = _read(prefix + ["ps", "-eo", "comm=,stat="]).splitlines()
    live = set()
    for row in rows:
        parts = row.rsplit(None, 1)
        if len(parts) == 2 and parts[1][0] not in "ZXTt":
            live.add(parts[0].strip())
    missing = set(names) - live
    _require(not missing, f"{prefix[-1]} 缺少活动进程：{sorted(missing)}")
    return ", ".join(names)


def _team(prefix, team, members, config=False):
    args = ["config", "dump", "actual"] if config else ["state", "dump"]
    data = json.loads(_read(prefix + ["teamdctl", team] + args))
    ports = data["ports"]
    _require(isinstance(ports, dict) and set(ports) == set(members),
             f"{prefix[-1]}/{team} 成员异常：{list(ports)}")
    if config:
        _require(data["runner"]["name"] == "lacp", f"{team} 不是 LACP")
    return ports


def _mac(value):
    value = value.lower()
    _require(re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", value)
             and value != "00:00:00:00:00:00" and not int(value[:2], 16) & 1,
             f"无效单播 MAC：{value}")
    return value


def _identity(pdu):
    fields = tuple(pdu[k] for k in ("key", "port", "system_priority", "port_priority"))
    _require(all(type(n) is int and 0 <= n <= 65535 for n in fields) and fields[1],
             f"LACP 标识异常：{fields}")
    return (_mac(pdu["system"]), *fields)


# libteam 状态不提供协议计数。仅在 srv3 命名空间监听，不设置混杂模式；
# ETH_P_ALL 才能同时观察 PACKET_OUTGOING，按慢协议子类型过滤 Marker。
_SAMPLE = """
import json, socket, time
counts = {name: [0, 0] for name in ('eth0', 'eth1')}
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as sock:
    sock.settimeout(0.1)
    end = time.monotonic() + 4
    while time.monotonic() < end:
        try:
            frame, addr = sock.recvfrom(128)
        except socket.timeout:
            continue
        if addr[0] in counts and len(frame) >= 74 and frame[12:18] == bytes.fromhex('880901010114'):
            counts[addr[0]][int(addr[2] == socket.PACKET_OUTGOING)] += 1
print(json.dumps(counts))
"""


def _counters(pause):
    with subprocess.Popen(SRV + ["python3", "-B", "-c", _SAMPLE],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
        try:
            for _ in range(70):
                if proc.poll() is not None:
                    break
                pause(0.1)
            out, err = proc.communicate(timeout=1)
        finally:
            if proc.poll() is None:
                proc.kill()
    _require(proc.returncode == 0, f"LACPDU 采样失败：{err.strip()}")
    counts = json.loads(out)
    report = []
    for port in PAIRS.values():
        rx, tx = counts[port]
        report.append(f"{port} RX={rx} TX={tx}")
    text = "；".join(report)
    _require(all(n > 0 for port in PAIRS.values() for n in counts[port]), text)
    return text


def _lacp(key, pause):
    if key == "lacp_counters":
        return _counters(pause)
    if key == "lacp_process":
        names = _processes(VS, ["teammgrd", "teamsyncd", "teamd"])
        for prefix, team in ((VS, "PortChannel0001"), (SRV, "bond0")):
            data = json.loads(_read(prefix + ["teamdctl", team, "state", "dump"]))
            _require(isinstance(data.get("runner"), dict), f"{team} 无有效 teamd 应答")
        return f"vs：{names}；双端 teamd 应答"
    config = key == "lacp_members"
    left = _team(VS, "PortChannel0001", PAIRS, config)
    pause(0)
    right = _team(SRV, "bond0", PAIRS.values(), config)
    if config:
        prefix = "PORTCHANNEL_MEMBER|PortChannel0001|"
        keys = _read(VS + ["redis-cli", "-n", "4", "--scan", "--pattern", prefix + "*"])
        _require(set(keys.splitlines()) == {prefix + p for p in PAIRS}, f"CONFIG_DB：{keys}")
        return "CONFIG_DB / vs：Ethernet0、Ethernet4；srv3：eth0、eth1"
    report = []
    for a, b in PAIRS.items():
        x, y = left[a]["runner"], right[b]["runner"]
        for name, local, remote in ((a, x, y), (b, y, x)):
            actor = local["actor_lacpdu_info"]
            if key == "lacp_partner":
                ident = _identity(actor)
                peer = _identity(remote["partner_lacpdu_info"])
                _require(ident == peer, f"{name} Actor {ident} ≠ 对端 Partner {peer}")
                report.append(f"{name} {ident[0]} key={ident[1]} port={ident[2]}")
            else:
                states = (actor["state"], local["partner_lacpdu_info"]["state"])
                # bit 2..5：Aggregation/Sync/Collecting/Distributing，6..7：Defaulted/Expired。
                _require(local["selected"] is True and all(type(s) is int and 0 <= s <= 255
                         and s & 0xfc == 0x3c for s in states), f"{name} 未选中或状态异常：{states}")
                report.append(f"{name} A/P={states[0]:#04x}/{states[1]:#04x}")
    return "；".join(report)


def _bond():
    bond = ml.parse_bonding(_read(["ip", "netns", "exec", "Server1", "cat", "/proc/net/bonding/bond0"]))
    agg, slaves = bond["active_aggregator"], bond["slaves"]
    _require(agg and agg > 0 and bond["partner_mac"].lower() == ACTIVE
             and set(slaves) == {"eth0", "eth1"} and all(
                 s["mii"] == "up" and s["aggregator"] == agg and s["partner_mac"].lower() == ACTIVE
                 for s in slaves.values()), f"Server1 bond0 异常：{bond}")
    return f"Server1 eth0、eth1：聚合组 {agg}，Partner {ACTIVE}"


def _table(text, arp):
    rows = {}
    servers = {ip.split("/")[0] for ip in ml.SERVERS.values()}
    for line in text.splitlines():
        p = line.split()
        if not p or not p[0].isdigit():
            continue
        if arp:
            if p[3] != ml.VLAN_IF or p[1] not in servers:
                continue
            ident, flag = (p[1], _mac(p[2])), p[4]
            _require(flag in ("L", "R") and not any(k[0] == p[1] for k in rows),
                     f"ARP 来源或地址冲突：{line}")
        else:
            if p[1] != "D" or p[3] != str(ml.VLAN_ID):
                continue
            ident = _mac(p[2])
            # AGE=L 表示本地已老化，仅对端持有；空白表示两端均未老化。
            flag = p[6] if len(p) > 6 else ""
            _require(len(p) >= 6 and flag in ("", "L", "P"), f"FDB 来源异常：{line}")
        _require(ident not in rows, f"重复表项：{line}")
        rows[ident] = flag
    return rows


def _sync(tables, arp):
    a, b = tables
    _require(a and a.keys() == b.keys(), f"无同步证据或表项不同：Leaf1={a} Leaf2={b}")
    evidence = []
    for ident in a:
        flags = {a[ident], b[ident]}
        if arp:
            _require(flags != {"R"}, f"ARP 两端均为远端：{ident}")
            if flags == {"L", "R"}:
                evidence.append(ident)
        else:
            _require(flags in ({"L", "P"}, {""}), f"FDB 两端 AGE 不匹配：{ident} {flags}")
            if flags == {"L", "P"}:
                evidence.append(ident)
    _require(evidence, "未发现本地与远端配对的同步证据")
    return f"双端一致 {len(a)} 条，含同步证据 {len(evidence)} 条，示例：{evidence[0]}"


def _mlag(key, pause):
    running = {c["name"] for c in ml.lab_containers() if c["role"] == "leaf" and c["running"]}
    _require(ml.LEAVES.keys() <= running, "请先搭建实验 C 并确保两台 Leaf 正在运行")
    if key == "mlag_bond":
        return _bond()
    report, tables = [], []
    for leaf, cfg in ml.LEAVES.items():
        pause(0)
        prefix = ["docker", "exec", leaf]
        if key == "mlag_process":
            detail = _processes(prefix, ["iccpd", "mclagsyncd", "orchagent"])
        elif key == "mlag_system_mac":
            port = _team(prefix, ml.MCLAG_PO, ["Ethernet0"])["Ethernet0"]
            detail = _mac(port["runner"]["actor_lacpdu_info"]["system"])
            _require(detail == ACTIVE, f"{leaf} Actor MAC 异常：{detail}")
        else:
            ctl = prefix + ["mclagdctl", "-i", str(ml.DOMAIN_ID), "dump"]
            text = _read(ctl + ["state"])
            state = {k.strip(): v.strip() for k, v in
                     (line.split(":", 1) for line in text.splitlines() if ":" in line)}
            _require(state.get("Domain id") == str(ml.DOMAIN_ID), f"{leaf} 域异常：{state}")
            if key == "mlag_role":
                detail = state.get("Role")
                _require(detail == ("Active" if leaf == "Leaf1" else "Standby"), f"{leaf} 角色：{detail}")
            elif key == "mlag_peerlink":
                ports = _team(prefix, ml.PEER_LINK, ["Ethernet4", "Ethernet8"])
                _require(state.get("Peer Link Interface") == ml.PEER_LINK and all(
                    p["link"]["up"] is True and p["runner"]["selected"] is True for p in ports.values()),
                    f"{leaf} Peer-Link 绑定或成员异常")
                detail = f"{ml.PEER_LINK} Ethernet4/8 已选中"
            elif key == "mlag_keepalive":
                link = json.loads(_read(prefix + ["ip", "-j", "link", "show", "dev", "Ethernet16"]))[0]
                _require("LOWER_UP" in link["flags"] and state.get("The MCLAG's keepalive is") == "OK"
                         and state.get("Local Ip") == cfg["ka_ip"] and state.get("Peer Ip") == cfg["peer_ka_ip"],
                         f"{leaf} Ethernet16 或 keepalive 异常：{state}")
                detail = f"Ethernet16 {cfg['ka_ip']} → {cfg['peer_ka_ip']} OK"
            else:
                _require(state.get("MCLAG info sync is") == "completed"
                         and state.get("The MCLAG's keepalive is") == "OK", f"{leaf} ICCP 同步未就绪")
                arp = key == "mlag_arp"
                tables.append(_table(_read(ctl + ["arp" if arp else "mac"]), arp))
                continue
        report.append(f"{leaf}：{detail}")
    return _sync(tables, key == "mlag_arp") if tables else "；".join(report)


def run(key, nodes, pause):
    _require(any(c["id"] == key for c in CHECKS), f"未知协议检查：{key}")
    pause(0)
    try:
        if key.startswith("lacp_"):
            _require(nodes.get("docker:vs", {}).get("managed") and "netns:sw-srv3" in nodes
                     and "netns:sw-srv2" in nodes, "请先搭建新版实验 B")
            return _lacp(key, pause)
        return _mlag(key, pause)
    except (OSError, subprocess.SubprocessError, ml.LabError, KeyError, IndexError, TypeError, AttributeError) as exc:
        raise ValueError(f"{key} 采集失败或字段异常：{exc}") from exc
