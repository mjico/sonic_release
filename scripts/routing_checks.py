"""默认 VRF 的 IPv4 FRR 只读检查。只使用已有命名空间，不启动服务或补建句柄。"""

import ipaddress
import json
import re
import subprocess
import time


def _case(key, title, expected):
    protocol = key.split("_")[0].upper()
    return dict(id=key, title=f"{protocol} {title}", protocol=protocol, mode="read",
                expected=expected, risk="只读查询 FRR，不修改配置")


CHECKS = [
    _case("bgp_config", "配置", "各实例配置有效本地 AS 和 IPv4 邻居 remote-as"),
    _case("bgp", "邻居", "至少一个邻居且全部 Established，配置邻居均可见，AS 匹配"),
    _case("bgp_routes", "IPv4 路由", "全网至少一条选中的 BGP 路由有活动下一跳"),
    _case("bgp_stable", "收敛稳定性", "间隔 2 秒两次邻居均正常，邻居和选中路由、下一跳集合不变"),
    _case("ospf_config", "配置", "各实例配置 IPv4 network 和有效区域号"),
    _case("ospf", "邻居", "每节点至少一个 Full 邻居，其余允许广播网段的 2-Way"),
    _case("ospf_routes", "IPv4 路由", "全网至少一条选中的 OSPF 路由有活动下一跳"),
    _case("ospf_stable", "收敛稳定性", "间隔 2 秒两次邻居均正常，邻居和选中路由、下一跳集合不变"),
]
_IDS = {item["id"] for item in CHECKS}


def _show(prefix, command):
    result = subprocess.run([*prefix, "-c", command], capture_output=True, text=True, timeout=6)
    if result.returncode or not result.stdout.strip():
        raise ValueError(f"{command} 查询失败：{result.stderr.strip()[:160] or '无有效输出'}")
    return result.stdout


def _targets(nodes):
    for scope, node in nodes.items():
        kind = node.get("kind")
        scheme, _, name = scope.partition(":")
        if not re.fullmatch(r"[\w.][\w.-]*", name):
            continue
        if scheme == "docker" and kind == "sonic":
            yield scope, ["docker", "exec", name, "vtysh"]
        elif ((scheme, kind) in (("netns", "netns"), ("docker", "linux"))
              and any((node.get("frr") or {}).values())):
            yield scope, ["ip", "netns", "exec", name, "vtysh", "-N", name]


def _probe(nodes):
    found = {"bgp": {}, "ospf": {}}
    errors = []
    for scope, prefix in _targets(nodes):
        try:
            config = _show(prefix, "show running-config")
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            errors.append(f"{scope}：{exc}")
            continue
        # 只解析默认实例，避免把其他 VRF 或协议的 network 混入。
        for block in re.split(r"(?m)(?=^router )", config):
            header, _, body = block.partition("\n")
            match = re.fullmatch(r"router (bgp) (\d+)|router (ospf)", header.strip())
            if match:
                proto = match[1] or match[3]
                found[proto][scope] = (prefix, match[2], body)
    return found, errors


def _reason(proto, found, errors):
    if found[proto]:
        return ""
    if errors:
        return "无法确认 FRR 配置：" + "；".join(errors)
    return f"未发现默认 VRF 的 {proto.upper()} 配置，请先在 netns、Linux 容器或 SONiC 节点配置协议"


def reasons(nodes):
    """一次筛选只读每个候选节点一次；执行时重新采集，避免复用过期状态。"""
    found, errors = _probe(nodes)
    return {key: _reason(key.split("_")[0], found, errors) for key in _IDS}


def reason(key, nodes):
    if key not in _IDS:
        return "未知路由检查项"
    return reasons(nodes)[key]


def _asn(value):
    number = int(value)
    if not 0 < number < 2**32:
        raise ValueError(f"AS 号越界：{number}")
    return number


def _bgp_config(local, body):
    peers = {}
    for addr, remote in re.findall(r"(?m)^[ \t]+neighbor ([\d.]+) remote-as (\d+)[ \t]*$", body):
        peers[str(ipaddress.IPv4Address(addr))] = _asn(remote)
    if not peers:
        raise ValueError("缺少 IPv4 邻居及数字 remote-as（仅支持直接配置的 IPv4 邻居）")
    return _asn(local), peers


def _ospf_config(body):
    networks = []
    for cidr, area in re.findall(r"(?m)^[ \t]+network (\S+) area (\S+)[ \t]*$", body):
        area_id = ipaddress.IPv4Address(int(area) if area.isdecimal() else area)
        networks.append(f"{ipaddress.IPv4Network(cidr)} area {area_id}")
    if not networks:
        raise ValueError("缺少 network 网段及 area 配置")
    return ", ".join(networks)


def _neighbors(proto, prefix, local, body):
    if proto == "bgp":
        asn, expected = _bgp_config(local, body)
        data = json.loads(_show(prefix, "show bgp ipv4 unicast summary json"))
        if data["as"] != asn:
            raise ValueError(f"本地 AS 实测 {data['as']}，期望 {asn}")
        peers = data["peers"]
        missing = expected.keys() - peers.keys()
        if missing:
            raise ValueError(f"缺少配置邻居：{sorted(missing)}")
        result = set()
        for addr, row in peers.items():
            remote = row["remoteAs"]
            state = row["state"]
            if state != "Established" or remote != expected.get(addr, remote):
                raise ValueError(f"{addr} 状态 {state}，AS {remote}，期望 Established / {expected.get(addr)}")
            result.add(f"{addr} AS {remote} {state}")
        return result

    data = json.loads(_show(prefix, "show ip ospf neighbor json"))
    result = set()
    full = False
    for rid, entries in data["neighbors"].items():
        for row in entries:
            state = row.get("nbrState") or row.get("state", "")
            phase = state.split("/")[0].strip().lower()
            if phase not in ("full", "2-way", "twoway"):
                raise ValueError(f"{rid} 邻居状态异常：{state}")
            full |= phase == "full"
            result.add(f"{rid} {row.get('ifaceName', '')} {state}")
    if not full:
        raise ValueError(f"没有 Full 邻居：{sorted(result)}")
    return result


def _routes(proto, prefix):
    data = json.loads(_show(prefix, f"show ip route {proto} json"))
    routes = set()
    for dst, entries in data.items():
        for row in entries:
            if row["protocol"] != proto or not row.get("selected"):
                continue
            hops = {(h.get("ip", ""), h.get("interfaceName", ""))
                    for h in row["nexthops"] if h.get("active") and (h.get("ip") or h.get("interfaceName"))}
            if not hops:
                raise ValueError(f"{dst} 没有活动下一跳")
            for ip, dev in hops:
                routes.add(f"{ipaddress.IPv4Network(dst)} via {ip} {dev}".strip())
    return routes


def _sample(proto, action, targets):
    snapshot = {}
    for scope, (prefix, local, body) in targets.items():
        try:
            if action == "config":
                if proto == "bgp":
                    asn, peers = _bgp_config(local, body)
                    snapshot[scope] = {f"AS {asn} → {ip} AS {remote}" for ip, remote in peers.items()}
                else:
                    snapshot[scope] = {_ospf_config(body)}
                continue
            values = set()
            if action != "routes":
                values.update(_neighbors(proto, prefix, local, body))
            if action in ("routes", "stable"):
                values.update(_routes(proto, prefix))
            snapshot[scope] = values
        except (OSError, subprocess.SubprocessError, KeyError, AttributeError, TypeError, ValueError) as exc:
            raise ValueError(f"{scope} {proto.upper()}：{exc}") from exc
    if action == "routes" and not any(snapshot.values()):
        raise ValueError(f"未发现选中的 {proto.upper()} IPv4 路由")
    return snapshot


def run(key, nodes):
    if key not in _IDS:
        raise ValueError("未知路由检查项")
    proto, _, action = key.partition("_")
    found, errors = _probe(nodes)
    if errors:
        raise ValueError("FRR 配置采集不完整：" + "；".join(errors))
    if not found[proto]:
        raise ValueError(_reason(proto, found, errors))
    first = _sample(proto, action, found[proto])
    if action == "stable":
        time.sleep(2)
        second = _sample(proto, action, found[proto])
        for scope, values in first.items():
            if values != second[scope]:
                raise ValueError(f"{scope} 两次采样发生变化：{sorted(values ^ second[scope])[:8]}")
    detail = [f"{scope}（{len(values)} 项）：{', '.join(sorted(values)[:8]) or '无'}"
              for scope, values in first.items()]
    return ("间隔 2 秒两次采样一致\n" if action == "stable" else "") + "\n".join(detail)
