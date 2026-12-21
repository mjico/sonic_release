"""工作台测试中心：白名单用例、串行执行、独立回归备份与恢复。"""
import copy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import shutil
import subprocess
import sys
import threading
import time

import lab_nodes
import device_adapter
import endpoint_lab
import lab_config
import cmd_logger
import op_logger
import lldp_lab
import net_topo_builder as topo
import mclag_vs_lab as ml
import protocol_checks
import fabric_checks
import routing_checks
import issu_checks

HERE = Path(__file__).resolve().parent
check_sample = runpy.run_path(str(HERE / "lab-regression.py"))["check_sample"]
B_HOST = "netns:sw-srv3"
B_PEER = "netns:sw-srv2"
B_PC = "PortChannel0001"
FAULTS = {"c_" + sid: "C · " + sc["title"] for sid, sc in ml.SCENARIOS.items()}
FULL = {
    "a": "A · Linux LACP 与倒换", "l2": "VLAN 互通与隔离", "vxlan": "VXLAN 与 ECMP",
    "bgp_recovery": "BGP · 断链撤销与恢复", "ospf_recovery": "OSPF · 断链撤销与恢复",
    "fdb_lifecycle": "FDB · 动态学习、迁移、老化与静态表项增删",
    "manual": "手工 Linux + netns 模板恢复", "a_template": "A · 保存恢复",
    "l2_template": "VLAN · 保存恢复", "vxlan_template": "VXLAN · 保存恢复",
    "b_template": "B · SONiC 双链路 LACP 与模板恢复",
    "c_template": "C · 双活模板恢复与 24 子流", **FAULTS,
    "basic": "容器冒烟 · 基础", "mclag": "容器冒烟 · 自建双活", "adv": "容器冒烟 · 高级与热重启",
}
SMOKE = {"basic", "mclag", "adv"}
TEST_IDS = {"netns:" + n for n in (
    "sw peer sw1 sw2 h1 h2 h3 h4 spine1 spine2 leaf1 leaf2 leaf3 host1 host2 host3 "
    "vm1 vm2 spine sw-srv2 sw-srv3 rtns tn1 tmo tan tah1 tah2 test-frr1 test-frr2 test-fdb1 test-fdb2").split()}
TEST_IDS.update("docker:" + n for n in "vs rtlinux ts1 th1 tm1 tm2 tms ta1".split())
TEST_IDS.update("netns:" + n for n in ml.LAB_NETNS)
TEST_IDS.update("docker:" + n for n in ml.LEAVES)


PROTOCOLS = {
    "基础环境": ("nodes", "manual", "basic", "adv"),
    "LACP": ("lacp", "db", "ping", "single", "multi", "failover", "a", "a_template", "b_template"),
    "M-LAG": ("iccp", "mclag", "c_template", *FAULTS),
    "LLDP": ("lldp_modes", "lldp_neighbors", "lldp_tlv", "lldp_db", "lldp_flow"),
    "VLAN": ("l2", "l2_template"),
    "VXLAN": ("vxlan", "vxlan_template"),
    "BGP": ("bgp_recovery",),
    "OSPF": ("ospf_recovery",),
    "FDB": ("fdb_lifecycle",),
}
GROUP = {key: protocol for protocol, keys in PROTOCOLS.items() for key in keys}
EXTRA_READ = {item["id"] for item in protocol_checks.CHECKS}
EXTENSIONS = {item["id"]: module for module in (fabric_checks, routing_checks)
              for item in module.CHECKS}


def case(key, title, mode, expected, risk="不修改配置"):
    protocol = "自定义" if key.startswith("user-") else GROUP[key]
    return dict(id=key, title=title, protocol=protocol, mode=mode, expected=expected, risk=risk)


CATALOG = [
    case("nodes", "实验节点与端口", "read", "存在实验节点，受管容器已就绪"),
    case("lacp", "B · LACP 协商", "read", "两端各选中两个成员"),
    case("db", "B · SONiC 三库", "read", "配置成员 2，应用 LAG 1，ASIC 成员 2"),
    case("iccp", "C · M-LAG 会话", "read", "两端 keepalive OK、同步完成"),
    case("lldp_modes", "LLDP · 四链路配置", "read", "双 VS 八个接口模式正确，间隔 5 秒、保持倍数 3"),
    case("lldp_neighbors", "LLDP · 邻居与交叉布线", "read", "每台仅 Ethernet0 和 Ethernet8 有邻居，机箱和端口 ID 匹配"),
    case("lldp_tlv", "LLDP · TLV 一致性", "read", "四个接收方向的 ID、系统名、端口描述与对端一致，TTL 15 秒"),
    case("lldp_db", "LLDP · APPL_DB 同步", "read", "LLDP_ENTRY_TABLE 的机箱和端口 ID 与邻居表一致"),
    case("lldp_flow", "LLDP · 收发计数", "read", "观察 8 秒，核对双向、只发、只收和禁用口的增量"),
    case("ping", "B · 双向 Ping", "active", "srv3 与 srv2 互通", "发送 ICMP"),
    case("single", "B · 单流固定", "active", "单口占比 ≥95%，接收 >350 包", "UDP 200 pps"),
    case("multi", "B · 32 流分担", "active", "每口占比 ≥10%，接收 >350 包", "UDP 200 pps"),
    case("failover", "B · 断链倒换与恢复", "active", "eth1 接管 ≥95%，恢复双口分担", "发流并短暂断开 srv3/eth0"),
] + [dict(item, mode="read", risk="不修改配置") for item in protocol_checks.CHECKS] + [
    *fabric_checks.CHECKS, *routing_checks.CHECKS, *issu_checks.CHECKS,
] + [
    case(k, title, "full", "验证故障，恢复 ICCP、bond、BGP 和 24 子流" if k in FAULTS else "脚本所有检查通过",
         "备份、清空、测试后重建原环境") for k, title in FULL.items()
]


def require(ok, message):
    if not ok:
        raise ValueError(message)


BOUND_WARNING = "已绑定物理设备，仅允许只读检查；请先解除绑定再进行主动探测、完整回归或恢复"


def device_cases(devices):
    """Use only server-side bindings; a revision change invalidates old selections."""
    if devices is None:
        return []
    cases = []
    for device in devices.status()["devices"]:
        if not device["bound"] or device.get("missing") or not device["verified"]:
            continue
        scope, revision = device["id"], device["revision"]
        ports = dict(device["ports"])
        a, b = ports.get("member_a"), ports.get("member_b")
        bound_ports = "、".join(filter(None, ports.values()))
        source = "模拟 SSH（非真机）" if device["simulated"] else "物理设备 SSH"
        group = f"{source} · {device['label']} ({scope})"
        for operation, name, expected in (
            ("get_ports", "端口", f"端口表包含所有绑定端口：{bound_ports}" if bound_ports else "端口表非空"),
            ("get_lacp_state", "LACP", f"{a or 'member_a'} 和 {b or 'member_b'} 在同一聚合组中均选中"),
            ("get_lldp", "LLDP", "至少发现一个邻居"),
            ("get_bgp_state", "BGP", "至少一个对等体且全部为 Established"),
        ):
            reason = ""
            if operation == "get_lacp_state" and not (a and b and a != b):
                reason = "请绑定两个不同的 member_a、member_b 端口"
            cases.append(dict(id=f"{scope}:{revision}:{operation}", protocol=group, title=f"{group} · {name}",
                              device_id=scope, revision=revision, simulated=device["simulated"], ports=ports,
                              operation=operation, mode="read", expected=expected, reason=reason, risk="只读查询"))
    return cases


def check_device(devices, row):
    operation = row["operation"]
    ports = row["ports"]
    data = devices.query(row["device_id"], row["revision"], operation, {})["data"]
    if operation == "get_ports":
        names = {p["name"] for p in data["ports"] if p.get("name")}
        missing = set(filter(None, ports.values())) - names
        require(names, "端口表为空")
        require(not missing, "缺少绑定端口：" + "、".join(sorted(missing)))
        return f"发现 {len(names)} 个端口" + ("，绑定端口均存在" if ports else "")
    if operation == "get_lacp_state":
        a, b = ports["member_a"], ports["member_b"]
        for group in data["groups"]:
            selected = {m["port"] for m in group["members"] if m["selected"] is True}
            if {a, b} <= selected:
                return f"{group['name']} 已选中 {a}、{b}"
        raise ValueError(f"{a}、{b} 未在同一聚合组中同时选中")
    if operation == "get_lldp":
        neighbors = data["neighbors"]
        require(isinstance(neighbors, list) and neighbors, "未发现 LLDP 邻居")
        return f"发现 {len(neighbors)} 个 LLDP 邻居"
    require(operation == "get_bgp_state", "未知设备检查")
    peers = data["peers"]
    count = sum(p["state"] == "Established" for p in peers)
    detail = f"BGP Established：{count}/{len(peers)}"
    require(peers and count == len(peers), detail)
    return detail


def validate_custom(items):
    require(isinstance(items, list) and len(items) <= 100, "最多 100 条自定义用例")
    seen = set()
    for item in items:
        key, kind = item["id"], item["kind"]
        require(re.fullmatch(r"user-[a-zA-Z0-9_-]{1,80}", key) and key not in seen, "用例 ID 重复或非法")
        seen.add(key)
        require(isinstance(item["title"], str) and 0 < len(item["title"].strip()) <= 100, "用例名不合法")
        require(re.fullmatch(r"(docker|netns):[\w.-]+", item["scope"]), "仅允许实验节点")
        require(kind in ("port", "lacp", "ping", "counter", "balance"), "未知断言")
        if kind == "ping":
            ipaddress.IPv4Address(item["target"])
        else:
            require(re.fullmatch(r"[\w.-]+", item["iface"]), "接口名非法")
        if kind == "balance":
            require(re.fullmatch(r"[\w.-]+", item["peer"]) and item["peer"] != item["iface"], "需要两个不同接口")
        if kind in ("balance", "counter"):
            require(item["direction"] in ("tx", "rx"), "请选择 TX 或 RX")
        limit = {"port": 1, "ping": 1, "balance": 50, "lacp": 256, "counter": 10**12}[kind]
        require(type(item["value"]) is int and 0 <= item["value"] <= limit, "阈值不合法")
        require(type(item["seconds"]) is int and 1 <= item["seconds"] <= 30, "时间范围为 1–30 秒")
    return items


def custom_case(item):
    kind = item["kind"]
    goal = {"port": "链路状态", "ping": "可达", "lacp": "选中成员数",
            "counter": "新增包数 ≥", "balance": "较小占比(%) ≥"}[kind]
    target = item["target"] if kind == "ping" else item["iface"]
    if kind == "balance":
        target += "/" + item["peer"]
    return case(item["id"], item["title"], "active" if kind == "ping" else "read",
                f"{item['scope']} {target} {goal} {item['value']}", "发送 ICMP" if kind == "ping" else "只读采样")


def atomic_json(path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def inspect_cmd(args):
    p = subprocess.run(args, capture_output=True, text=True, timeout=8)
    require(not p.returncode, f"{args[0]} 查询失败，请确认目标服务和接口已就绪")
    return p.stdout.strip()


def experiment():
    data = topo.discover_topology()
    nodes = {n["id"]: n for n in data["nodes"] if n["id"] != "host"}
    links = sorted(sorted([lk[k]["node"] + "/" + lk[k]["ifname"] for k in ("a", "b")])
                   for lk in data["links"] if any(lk[k]["node"] in nodes for k in ("a", "b")))
    return nodes, links


def safe_detail(text, limit=800):
    return "\n".join(line for line in str(text).splitlines()
                     if not re.search(r"password|secret|token|private.key|authorization|community ", line, re.I))[-limit:]


def custom_reason(item, nodes):
    scope = item["scope"]
    if scope not in nodes:
        return f"缺少节点 {scope}"
    if item["kind"] == "ping":
        if not any(item["target"] == ip.split("/")[0] for node in nodes.values()
                   for port in node["ifaces"] for ip in port["ips"]):
            return "目标 IPv4 不在当前实验中"
    else:
        ports = {p["ifname"] for p in nodes[scope]["ifaces"]}
        for name in ("iface", "peer") if item["kind"] == "balance" else ("iface",):
            if item[name] not in ports:
                return f"{scope} 缺少接口 {item[name]}"
    return ""


def lldp_reason(nodes):
    for name in ("lldp1", "lldp2"):
        node = nodes.get("docker:" + name, {})
        if not (node.get("managed") and node.get("kind") == "sonic"):
            return "需要内置 LLDP 双 VS 实验"
        if not {"eth1", "eth2", "eth3", "eth4"} <= {p["ifname"] for p in node["ifaces"]}:
            return f"{name} 缺少实验前面板接口"
        try:
            inspect_cmd(["docker", "exec", name, "which", "lldpcli"])
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return f"{name} 无法使用原生 lldpcli，请检查容器和镜像"
    return ""


def assess(nodes, links, custom, mode=None):
    """Only probe prerequisites. Broken adjacencies and failed assertions remain testable."""
    cases = [c for c in CATALOG if mode is None or c["mode"] == mode]
    cases.extend(c for c in map(custom_case, custom.values()) if mode is None or c["mode"] == mode)
    routing = {}
    lldp_error = ""
    if mode in (None, "read"):
        lldp_error = lldp_reason(nodes)
        try:
            routing = routing_checks.reasons(nodes)
        except Exception as exc:
            routing = {c["id"]: "路由能力查询失败：" + safe_detail(exc) for c in routing_checks.CHECKS}
    c_error = ""
    if mode in (None, "full"):
        try:
            c_error = "；".join(c["msg"] for c in ml.preflight(fix=False, required_only=True)["checks"]
                               if c["required"] and not c["ok"])
        except Exception as exc:
            c_error = "实验 C 预检异常：" + safe_detail(exc)

    def reason(case):
        key, protocol = case["id"], case["protocol"]
        if key in custom:
            return custom_reason(custom[key], nodes)
        if key in issu_checks.BY_ID:
            return issu_checks.reason(key, nodes)
        if case["mode"] == "full":
            # These cases create their own topology; never require its nodes up front.
            if any(end.startswith("host/") for link in links for end in link):
                return "不能完整备份宿主机连线"
            if any(n.get("pending_eths") or n.get("state") == "starting" for n in nodes.values()):
                return "请先完成容器启动或待生效连线"
            if key in FAULTS or key == "c_template":
                return c_error
            if key == "fdb_lifecycle" and not all(shutil.which(cmd) for cmd in ("bridge", "ip", "ping", "docker")):
                return "需要 bridge、ip、ping 和 Docker"
            if key in ("bgp_recovery", "ospf_recovery"):
                bindir = Path(lab_config.resolve_frr_bin_dir())
                if not all(shutil.which(cmd) for cmd in ("vtysh", "ping", "ip", "docker")) or not all(
                        os.access(bindir / d, os.X_OK) for d in ("bgpd", "ospfd", "zebra")):
                    return "需要 FRR（zebra、bgpd、ospfd、vtysh）、ip、ping 和 Docker"
            if key in SMOKE | {"manual", "b_template"} and not shutil.which("docker"):
                return "缺少 Docker"
            return ""
        if key in EXTENSIONS:
            if EXTENSIONS[key] is routing_checks:
                return routing.get(key, "")
            return fabric_checks.reason(key, nodes)
        if key == "nodes":
            return "" if nodes else "未发现实验节点"
        if protocol == "LLDP":
            return lldp_error
        if protocol == "LACP":
            vs = nodes.get("docker:vs", {})
            if not ({B_HOST, B_PEER} <= nodes.keys() and vs.get("managed") and vs.get("kind") == "sonic"):
                return "需要实验 B 的 vs、sw-srv2 和 sw-srv3"
            if case["mode"] == "active":
                for scope, addr in ((B_HOST, "10.20.0.3"), (B_PEER, "10.20.0.2")):
                    if not any(ip.split("/")[0] == addr for p in nodes[scope]["ifaces"] for ip in p["ips"]):
                        return f"{scope} 缺少 {addr}"
        if protocol == "M-LAG":
            if not all("docker:" + name in nodes for name in ml.LEAVES):
                return "需要实验 C 的 Leaf1 和 Leaf2"
            if key == "mlag_bond" and "netns:Server1" not in nodes:
                return "缺少双归 Server1"
        return ""

    return [dict(c, reason=reason(c)) for c in cases]


def coverage(cases, results):
    """Denominator is the whole applicable catalog in the run's mode, frozen before execution."""
    selected = {r["id"]: r for r in results}
    groups = {}
    for case in cases:
        protocol = case["protocol"]
        g = groups.setdefault(protocol, dict(protocol=protocol, total=0, applicable=0, executed=0,
                                             passed=0, failed=0, skipped=0, unselected=0, reasons=[]))
        g["total"] += 1
        row = selected.get(case["id"])
        reason = case["reason"]
        if not reason:
            g["applicable"] += 1
            if not row:
                g["unselected"] += 1
            elif row["status"] in ("pass", "fail"):
                g["executed"] += 1
                g["passed" if row["status"] == "pass" else "failed"] += 1
            elif row["status"] in ("skipped", "cancelled"):
                reason = row["detail"] or "任务中止"
        if reason:
            g["skipped"] += 1
            g["reasons"].append(f"{case['title']}：{reason}")
    for g in groups.values():
        for metric, part, whole in (("coverage", "executed", "applicable"), ("pass_rate", "passed", "executed")):
            g[metric] = round(100 * g[part] / g[whole], 1) if g[whole] else None
    return list(groups.values())


class Cancelled(Exception):
    pass


class Center:
    def __init__(self, web, port, root="/var/lib/sonic-lab-tests"):
        self.web = web
        self.base = f"http://127.0.0.1:{port}"
        self.root = Path(root)
        self.pending = self.root / "pending.json"
        self.lock = threading.RLock()
        self.cancel = threading.Event()
        self.job = {}
        self.snapshot = []
        self.token = ""
        self.inflight = 0
        self.components = None
        if self.pending.exists():
            self.job = dict(running=False, phase="上次回归中断，请核对环境后重试恢复",
                            recovery="待恢复", results=[], backup=self.pending.read_text(encoding="utf-8").strip('"'))

    def _bound(self):
        devices = getattr(self, "devices", None)
        return devices is not None and devices.has_bindings()

    def endpoints(self, action, body):
        """Separate from read/active/full: never call the workspace or an SSH adapter."""
        require(action in ("inspect", "simulate") and set(body) <= {"plan", "states", "confirmed"},
                "端点模拟参数无效")
        plan, states = body.get("plan"), body.get("states")
        result = endpoint_lab.assess(plan, states)
        if action == "inspect":
            return dict(ok=True, **result)
        require(body.get("confirmed") is True, "请明确确认隔离模拟")
        require(not result["issues"], "；".join(result["issues"]))
        with self.lock:
            require(not (self.components and self.components.status().get("running"))
                    and not self.job.get("running") and not self.inflight and not self.pending.exists()
                    and not self.web.ISSU_JOBS.running() and not self.web.MCLAG_JOBS.running()
                    and not self.web.APP_BUILDS.running(), "工作台忙或存在待恢复任务")
            self.inflight += 1
        try:
            return dict(ok=True, report=endpoint_lab.simulate(plan, states), **result)
        finally:
            with self.lock:
                self.inflight -= 1

    def _require_virtual(self):
        require(not self._bound(), BOUND_WARNING)

    def status(self, assess_catalog=False):
        try:
            bound = self._bound()
            catalog = assess(*experiment(), {}) if assess_catalog else CATALOG
            if bound:
                catalog = [dict(c, reason=BOUND_WARNING) if c["mode"] != "read" else c for c in catalog]
                catalog += device_cases(self.devices)
        except Exception as exc:
            return dict(ok=False, error="无法评估实验环境：" + safe_detail(exc))
        with self.lock:
            job = copy.deepcopy(self.job)
            job["coverage"] = coverage(self.snapshot, job.get("results", []))
            return dict(ok=True, catalog=catalog, job=job, pending=self.pending.exists(), physical_bound=bound)

    def update(self, **values):
        with self.lock:
            self.job.update(values)

    def internal(self, handler):
        return bool(self.token and handler.client_address[0] == "127.0.0.1" and
                    secrets.compare_digest(handler.headers.get("X-Lab-Run", ""), self.token))

    def request(self, action, body):
        with self.lock:
            if action == "stop":
                require(self.job.get("running"), "没有运行中的测试")
                self.cancel.set()
                self.update(stopping=True)
                return self.status()
            require(action in ("start", "retry"), "未知测试操作")
            app_builds = getattr(self.web, "APP_BUILDS", None)
            app_busy = app_builds is not None and app_builds.running() is True
            issu_jobs = getattr(self.web, "ISSU_JOBS", None)
            issu_busy = issu_jobs is not None and issu_jobs.running() is True
            require(not self.job.get("running") and not self.inflight and not self.web.MCLAG_JOBS.running()
                    and not app_busy and not issu_busy,
                    "工作台正忙，请稍后重试")
            retry = action == "retry"
            require(retry == self.pending.exists(), "请先恢复未完成的回归备份" if not retry else "没有待恢复备份")
            mode = "full" if retry else body["mode"]
            require(mode in ("read", "active", "full"), "未知模式")
            if mode != "read":
                self._require_virtual()
                require(body.get("confirmed") is True, "必须先确认操作影响")
                self._idle()
            custom = {x["id"]: x for x in validate_custom(body.get("custom", []))}
            cases = CATALOG + [custom_case(x) for x in custom.values()]
            if mode == "read":
                cases += device_cases(getattr(self, "devices", None))
            ids = [] if retry else body["ids"]
            rows = [dict(c, status="pending", detail="", seconds=0) for c in cases if c["id"] in ids and c["mode"] == mode]
            require(retry or (isinstance(ids, list) and rows and len(rows) == len(ids)), "用例与模式不符或没有选择用例")
            for row in rows:
                if "device_id" in row:
                    require(not row["reason"], row["reason"])
            require(not issu_checks.UNSUPPORTED.intersection(ids), "隔离 ISSU 回归尚未开放")
            rehearsals = [key for key in ids if key in issu_checks.ACTIVE]
            require(not rehearsals or body.get("issu_confirmed") == rehearsals, "必须单独确认所选 ISSU 原位演练")
            self.cancel.clear()
            self.snapshot = []
            self.token = secrets.token_hex(24)
            self.job = dict(id=secrets.token_hex(8), running=True, phase="准备", mode=mode, results=rows,
                            started=time.time(), versions={}, recovery="无需恢复", error="", stopping=False, backup="")
            threading.Thread(target=op_logger.worker(self._work, self.job),
                             args=(custom, body.get("ui_state") or {}, retry, rehearsals),
                             name="lab-tests", daemon=True).start()
            return self.status()

    def _idle(self):
        require(not self.web.TRAFFIC_MGR.status()["running"] and not self.web.PCAP_MGR.status()["running"]
                and not ml.probe_status()["running"], "请先停止工作台发流、抓包和 M-LAG 探测")

    def _pause(self, seconds=0):
        if self.cancel.wait(seconds):
            raise Cancelled("用户停止")

    def _work(self, custom, ui, retry, rehearsals=()):
        full = self.job["mode"] == "full"
        ready = False
        try:
            if retry or self.job["mode"] != "read":
                self._require_virtual()
            ready = retry
            if not retry:
                nodes, links = experiment()
                snapshot = assess(nodes, links, custom, self.job["mode"])
                if self.job["mode"] == "read":
                    snapshot += device_cases(getattr(self, "devices", None))
                reasons = {c["id"]: c["reason"] for c in snapshot}
                with self.lock:
                    self.snapshot = snapshot
                    for row in self.job["results"]:
                        reason = reasons.get(row["id"], "设备绑定或核验状态已变化，请刷新")
                        if reason:
                            row.update(status="skipped", detail=reason)
                    runnable = [r for r in self.job["results"] if r["status"] == "pending"]
                if not runnable:
                    self.update(error="所选用例均不适用，请刷新拓扑后重新选择")
                    return
                self.update(versions={"WSL teamd": str(self.web.ACTIVE_TEAMD_BIN or "系统默认"),
                                      **{i: n["image"] for i, n in nodes.items() if n.get("image")}})
                if full:
                    self._require_virtual()
                    if any(r["id"] in FAULTS or r["id"] == "c_template" for r in runnable):
                        topo.check_lab_c_ready()
                    self._backup(nodes, links, ui)
                    self._pause()
                    self._require_virtual()
                    atomic_json(self.pending, self.job["id"])
                    ready = True
                    self.update(recovery="等待恢复")
                    self._clear(set(nodes))
                for row in runnable:
                    self._pause()
                    if self.job["mode"] != "read":
                        self._require_virtual()
                    key = row["id"]
                    self.update(phase=row["title"])
                    start = time.monotonic()
                    with self.lock:
                        row["status"] = "running"
                    try:
                        if "device_id" in row:
                            result = check_device(self.devices, row)
                        elif key in issu_checks.BY_ID:
                            result = issu_checks.run(
                                key, nodes, confirmed=key in rehearsals,
                                log=lambda msg: self.update(phase=safe_detail(msg, 200)),
                                cancelled=self.cancel.is_set)
                            self._pause()
                        elif full:
                            result = self._script(key, row)
                        elif key in custom:
                            result = self._custom(custom[key], nodes)
                        else:
                            result = self._builtin(key, nodes)
                        status = "pass"
                    except Cancelled as e:
                        status, result = "cancelled", str(e)
                    except Exception as e:
                        status = "cancelled" if key in issu_checks.ACTIVE and self.cancel.is_set() else "fail"
                        result = str(e)
                    with self.lock:
                        long_report = key in FAULTS or key in issu_checks.BY_ID
                        detail = safe_detail(result, 6000 if long_report else 800)
                        if row.get("simulated"):
                            detail = "模拟 SSH（非真机）：" + detail
                        row.update(status=status, detail=detail,
                                   seconds=round(time.monotonic()-start, 1))
                    op_logger.event("progress", job_id=self.job["id"], step=1 + self.job["results"].index(row),
                                    code="FAILED" if status == "fail" else "")
                    if key in issu_checks.ACTIVE and status != "pass":
                        self.update(error="ISSU 演练未完成，已停止后续测试，请核对实验状态")
                        break
                    if full:
                        self._require_virtual()
                        self._clean_test()
                    if self.job["recovery"].startswith("失败"):
                        break
        except Cancelled:
            self.update(stopping=True)
        except Exception as exc:
            self.update(error=safe_detail(exc))
        finally:
            if ready:
                try:
                    self._require_virtual()
                    self._restore()
                except Exception as exc:
                    self.update(recovery="失败：" + safe_detail(exc))
            with self.lock:
                for row in self.job["results"]:
                    if row["status"] == "pending":
                        row["status"] = "cancelled" if self.cancel.is_set() else "skipped"
                        row["detail"] = "用户停止" if self.cancel.is_set() else self.job.get("error") or "任务中止"
                self.token = ""
                self.update(running=False, stopping=False, phase="已停止" if self.cancel.is_set() else "已结束")

    def _custom(self, item, nodes):
        scope, kind, value = item["scope"], item["kind"], item["value"]
        require(scope in nodes, f"当前拓扑中没有 {scope}")
        if kind == "ping":
            ip = item["target"]
            require(any(ip == addr.split("/")[0] for n in nodes.values() for i in n["ifaces"] for addr in i["ips"]),
                    "目标 IP 必须属于当前实验节点")
            r = topo.run_ping_test(scope, ip)
            require(r["reachable"] == bool(value), r["output"])
            return r["output"]
        iface = item["iface"]
        require(any(i["ifname"] == iface for i in nodes[scope]["ifaces"]), f"接口不存在：{iface}")
        if kind == "lacp":
            data = device_adapter.local(scope).query("get_lacp_state", {"group": iface})
            ports = data["groups"][0]["members"]
            count = sum(p["selected"] is True for p in ports)
            require(count == value, f"实际选中 {count}/{len(ports)}")
            return f"选中 {count}/{len(ports)}"
        names = [iface, item["peer"]] if kind == "balance" else [iface]

        def read():
            rows = {v["ifname"]: v for v in self.web.read_scope_counters(scope, names) if v["exists"]}
            require(all(n in rows for n in names), "接口计数不可用")
            return [rows[n] for n in names]
        before = read()
        if kind == "port":
            up = before[0]["admin_up"] and before[0]["carrier"]
            require(up == bool(value), f"实际链路 {'up' if up else 'down'}")
            return "up" if up else "down"
        self._pause(item["seconds"])
        d = item["direction"]
        delta = [b[d]-a[d] for a, b in zip(before, read())]
        require(min(delta) >= 0, "采样期间计数器重置")
        if kind == "balance":
            require(sum(delta) > 0, "未观测到流量")
            actual = min(delta)*100 / sum(delta)
        else:
            actual = delta[0]
        evidence = f"{d.upper()} {delta}，实测 {actual:.2f}"
        require(actual >= value, evidence)
        return evidence

    def _lldp(self, key, nodes):
        names = ("lldp1", "lldp2")
        for name in names:
            node = nodes.get("docker:" + name, {})
            require(node.get("managed") and node.get("kind") == "sonic", "请先搭建内置 LLDP B 双 VS 四链路实验")
        # (本端模式，预期收到的远端口，预期发送)。禁用链路的另一端仍会发送。
        def sample():
            result = {}
            for name in names:
                self._pause()
                state = lldp_lab._inspect(name)
                require(state["ready"], f"{name}: {state.get('error')}")
                result[name] = state
            return result

        states = sample()
        if key == "lldp_flow":
            self._pause(8)
            end = sample()
        details = []
        for name, other in (names, names[::-1]):
            state = states[name]
            if key == "lldp_modes":
                require((state["interval"], state["hold"]) == (5, 3),
                        f"{name} 定时器实际 {state['interval']} × {state['hold']}，期望 5 × 3")
            layout = [("rx-and-tx", "Ethernet0"), ("tx-only", None), ("rx-only", "Ethernet4"),
                      ("disabled" if name == "lldp1" else "rx-and-tx", None)]
            for index, (mode, peer_port) in enumerate(layout):
                port = "Ethernet" + str(index*4)
                label = f"{name}/{port}"
                row = state["interfaces"].get(port)
                require(row, f"{label} 未识别")
                if key == "lldp_modes":
                    require(row["mode"] == mode, f"{label} 实际 {row['mode']}，期望 {mode}")
                    details.append(f"{label} {mode}")
                    continue
                if key == "lldp_flow":
                    last = end[name]["interfaces"][port]["stats"]
                    tx, rx = (int(last[k])-int(row["stats"][k]) for k in ("tx", "rx"))
                    expected = (mode in ("rx-and-tx", "tx-only"), bool(peer_port))
                    detail = f"{label} TX +{tx} RX +{rx}"
                    require(min(tx, rx) >= 0 and (tx > 0, rx > 0) == expected, detail + "，方向不符")
                    details.append(detail)
                    continue
                neighbors = row["neighbors"]
                if not peer_port and key == "lldp_tlv":
                    continue
                require(len(neighbors) == int(bool(peer_port)),
                        f"{label} 发现 {len(neighbors)} 个邻居，期望 {int(bool(peer_port))}；启动期旧通告可能需 120 秒老化")
                if key == "lldp_db":
                    db = inspect_cmd(["docker", "exec", name, "redis-cli", "-n", "0", "--raw",
                                      "hmget", "LLDP_ENTRY_TABLE:" + port, "lldp_rem_chassis_id", "lldp_rem_port_id"])
                    expected = [neighbors[0][k] for k in ("chassis", "port")] if neighbors else []
                    require(db.splitlines() == expected, f"{label} APPL_DB {db!r}，期望 {expected}")
                    details.append(f"{label} 同步正常")
                elif peer_port:
                    remote = states[other]["interfaces"].get(peer_port)
                    require(remote, f"{other}/{peer_port} 未识别")
                    fields = ["chassis", "port"]
                    if key == "lldp_tlv":
                        fields += ["system", "description", "ttl"]
                        require(str(neighbors[0]["ttl"]) == "15", f"{label} TTL={neighbors[0]['ttl']}")
                    for field in fields:
                        actual, expected = neighbors[0][field], remote["local"][field]
                        require(actual and actual == expected, f"{label} {field} 实际 {actual!r}，期望 {expected!r}")
                    details.append(f"{label} ← {other}/{peer_port} TTL={neighbors[0]['ttl']}")
        return "\n".join(details)

    def _builtin(self, key, nodes):
        if key in EXTENSIONS:
            return EXTENSIONS[key].run(key, nodes)
        if key in EXTRA_READ:
            return protocol_checks.run(key, nodes, self._pause)
        if key.startswith("lldp_"):
            return self._lldp(key, nodes)
        if key == "nodes":
            require(nodes, "未发现实验节点")
            bad = [n for n, v in nodes.items() if v.get("managed") and v["state"] not in ("running", "ready")]
            require(not bad, f"未就绪：{bad}")
            return "；".join(f"{i}：{sum(x['carrier'] for x in n['ifaces'])} 个端口有载波" for i, n in nodes.items())
        if key == "iccp":
            require(ml.lab_containers(), "未搭建实验 C")
            for leaf in ml.LEAVES:
                state = ml._mclag_state(leaf)
                require(state.get("The MCLAG's keepalive is") == "OK" and state.get("MCLAG info sync is") == "completed",
                        f"{leaf} 会话或同步未就绪")
            return "Leaf1 / Leaf2：OK，completed"
        require({B_HOST, B_PEER, "docker:vs"} <= nodes.keys() and nodes["docker:vs"].get("managed"),
                "请先搭建新版实验 B")
        if key == "db":
            counts = []
            for db, pattern in [(4, "PORTCHANNEL_MEMBER|PortChannel0001|*"), (0, "LAG_TABLE:PortChannel0001"),
                                (1, "ASIC_STATE:SAI_OBJECT_TYPE_LAG_MEMBER:*")]:
                counts.append(len(inspect_cmd(["docker", "exec", "vs", "redis-cli", "-n", str(db),
                                               "--scan", "--pattern", pattern]).splitlines()))
            require(counts == [2, 1, 2], f"CONFIG/APPL/ASIC：{counts}")
            return f"CONFIG/APPL/ASIC：{counts}"
        require(self.web.lab_b_lacp_ready(), "双端 LACP 未各选中两口")
        if key == "lacp":
            return "srv3/bond0：2；vs/PortChannel0001：2"
        for scope, addr in ((B_HOST, "10.20.0.3"), (B_PEER, "10.20.0.2")):
            require(any(ip.split("/")[0] == addr for i in nodes[scope]["ifaces"] for ip in i["ips"]),
                    f"{scope} 缺少 {addr}")
        if key == "ping":
            for scope, dst in ((B_HOST, "10.20.0.2"), (B_PEER, "10.20.0.3")):
                res = topo.run_ping_test(scope, dst)
                require(res["reachable"], res["output"])
            return "两个方向均可达"
        return self._traffic(key)

    def _sample(self, mode):
        def read():
            rows = {v["ifname"]: v for v in self.web.read_scope_counters(B_HOST, ["eth0", "eth1"])}
            return rows["eth0"]["tx"], rows["eth1"]["tx"], self.web.read_scope_counters(B_PEER, ["eth0"])[0]["rx"]
        before = read()
        self._pause(3)
        x, y, rx = [b-a for a, b in zip(before, read())]
        detail = f"{mode}: TX {x}/{y}，RX {rx}"
        try:
            check_sample(x, y, rx, mode)
        except RuntimeError as exc:
            raise RuntimeError(f"{exc}；{detail}") from exc
        return detail

    def _traffic(self, key):
        self._idle()
        mgr = self.web.TRAFFIC_MGR
        mgr.start(dict(tx_scope=B_HOST, sink_scope=B_PEER, src_ip="10.20.0.3", dst_ip="10.20.0.2",
                       dst_port=10000, flows=1 if key == "single" else 32, pps=200, size=128))
        try:
            self._pause(1)
            if key != "failover":
                return self._sample(key)
            ports = self.web.read_scope_counters(B_HOST, ["eth0"])
            require(ports and ports[0]["admin_up"] and ports[0]["carrier"], "eth0 初始状态不是 up，取消断链")
            try:
                self.web.set_link_state(B_HOST, "eth0", "down")
                self._pause(4)
                detail = self._sample("failover")
            finally:
                try:
                    self.web.set_link_state(B_HOST, "eth0", "up")
                    for _ in range(35):
                        if self.web.lab_b_lacp_ready():
                            break
                        time.sleep(1)
                    else:
                        raise RuntimeError("双端 LACP 未重新选中两个成员")
                    self.update(recovery="已恢复 eth0 和双端 LACP")
                except Exception as exc:
                    self.update(recovery="失败：" + safe_detail(exc))
                    raise
            return detail + "；" + self._sample("restore")
        finally:
            mgr.stop()

    def _backup(self, nodes, links, ui):
        self.update(phase="校验回归前备份")
        require(not topo.recovery_status().get("needed"), "请先在顶部处理 WSL 重启恢复提示（恢复或忽略旧快照）")
        require(not lab_nodes.stopped_nodes(), "请先处理停止的容器")
        require(not any(end.startswith("host/") for link in links for end in link), "不能完整备份宿主机连线")
        if ml.lab_containers():
            require(all(x["up"] for x in ml.links_state()), "请先恢复实验 C 的故障")
            topo.check_lab_c_ready()
        for n in nodes.values():
            if n["type"] == "docker" and not n["managed"]:
                require(n["name"] in ml.LEAVES and ml.lab_containers(), "外部容器无法完整备份")
            require(n.get("state") != "starting" and not n.get("pending_eths"), "请先完成容器启动或待生效连线")
        directory = self.root / self.job["id"]
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory.mkdir(mode=0o700)
        manifest = dict(nodes=sorted(nodes), links=links, ui=ui)
        if nodes:
            topo.save_topology_template("回归前独立备份", ui_state=ui, tpl_id_override="original",
                                        private_dir=str(directory))
            raw = (directory / "original.json").read_bytes()
            meta = json.loads(raw)
            require(sorted(meta["node_ids"]) == sorted(nodes) and meta["link_count"] == len(links),
                    "备份节点或连线数不完整，拒绝清空")
            require(meta["script"].strip() and meta["script"] == (directory / "original.sh").read_text(encoding="utf-8"),
                    "备份脚本校验失败")
            inspect_cmd(["bash", "-n", str(directory / "original.sh")])
            topo.check_template_images(x["image"] for x in meta["containers"])
            manifest["sha256"] = hashlib.sha256(raw).hexdigest()
        atomic_json(directory / "manifest.json", manifest)
        require(json.loads((directory / "manifest.json").read_bytes()) == manifest, "备份清单校验失败")
        self.update(backup=str(directory))

    def _clear(self, ids):
        self._require_virtual()
        if not ids:
            return
        self.web.clear_experiment(only_nodes=sorted(ids), auto_backup=False)
        left = set(experiment()[0]) & ids
        require(not left, f"未清理完成：{sorted(left)}")

    def _wait_job(self, check=False):
        end = time.monotonic() + 420
        while self.web.MCLAG_JOBS.running():
            require(time.monotonic() < end, "M-LAG 任务超时，待结束后重试恢复")
            time.sleep(1)
        if check:
            require(self.web.MCLAG_JOBS.status()["exit_code"] == 0, "M-LAG 重建未收敛")

    def _clean_test(self):
        self._wait_job()
        if self.web.TRAFFIC_MGR.status()["running"]:
            self.web.TRAFFIC_MGR.stop()
        if self.web.PCAP_MGR.status()["running"]:
            self.web.PCAP_MGR.stop()
        if ml.probe_status()["running"]:
            ml.probe_stop()
        nodes = set(experiment()[0])
        require(nodes <= TEST_IDS, "发现非测试节点，停止清理")
        self._clear(nodes)

    def _restore(self):
        self._require_virtual()
        key = json.loads(self.pending.read_bytes())
        require(re.fullmatch("[0-9a-f]{16}", key), "备份编号无效")
        directory = self.root / key
        self.update(phase="恢复原实验并验证", backup=str(directory), recovery="恢复中")
        meta = json.loads((directory / "manifest.json").read_bytes())
        wanted = set(meta["nodes"])
        if wanted:
            raw = (directory / "original.json").read_bytes()
            require(hashlib.sha256(raw).hexdigest() == meta["sha256"], "备份校验不通过，未清空")
            record = json.loads(raw)
            topo.check_template_images(x["image"] for x in record["containers"])
            if record.get("lab_c"):
                topo.check_lab_c_ready()
        self._wait_job()
        self._idle()
        current = set(experiment()[0])
        require(current <= TEST_IDS | wanted, "存在额外节点，未覆盖；请先处理后重试")
        self._clear(current)
        if wanted:
            result = topo.load_topology_template("original", clear_first=False, private_dir=str(directory))
            if result.get("lab_c"):
                self.web.mclag_lab_action("setup")
                self._wait_job(check=True)
        nodes, links = experiment()
        require(set(nodes) == wanted and links == meta["links"], "恢复后节点或连线与备份不符")
        if {B_HOST, B_PEER, "docker:vs"} <= wanted and any(
                i["ifname"] == "bond0" for i in nodes[B_HOST]["ifaces"]):
            for _ in range(40):
                if self.web.lab_b_lacp_ready():
                    break
                time.sleep(1)
            else:
                raise RuntimeError("恢复后实验 B LACP 未收敛")
        self.pending.unlink()
        self._prune_old_runs()
        topo.note_mutation(True)
        topo.note_mutation(False)
        self.update(recovery=f"成功：{len(nodes)} 节点 / {len(links)} 连线", ui_state=meta["ui"])

    def _prune_old_runs(self, keep: int = 10):
        """清理历史完整回归留下的旧任务目录，保护当前任务与待恢复备份。"""
        if not self.root.is_dir():
            return
        protected = {str(self.job.get("id") or "")}
        if self.pending.exists():
            try:
                protected.add(json.loads(self.pending.read_bytes()))
            except Exception:
                return
        dirs = []
        for child in self.root.iterdir():
            if child.is_dir() and re.fullmatch(r"[0-9a-f]{16}", child.name) and child.name not in protected:
                try:
                    dirs.append((child.stat().st_mtime, child))
                except OSError:
                    pass
        dirs.sort(key=lambda item: item[0], reverse=True)
        for _, old_dir in dirs[keep:]:
            shutil.rmtree(old_dir, ignore_errors=True)

    def _script(self, key, row):
        require(key in FULL, "未知脚本")
        args = ["lab-nodes-smoke.py", "--scenario", key] if key in SMOKE else ["lab-regression.py", key]
        env = dict(os.environ, LAB_TEST_RUN=self.token, LAB_TEST_BASE=self.base)
        deadline = time.monotonic() + 1200
        path = self.root / self.job["id"] / (key + ".log")
        with path.open("w", encoding="utf-8") as log:
            proc = subprocess.Popen([sys.executable, "-u", *args], cwd=HERE, stdout=log, stderr=log,
                                    env=env, start_new_session=True)
            while proc.poll() is None:
                if self.cancel.is_set() or time.monotonic() > deadline:
                    proc.terminate()
                    try:
                        # Allow the scenario's finally block to restore Leaf1 and recheck convergence.
                        proc.wait(360 if key in FAULTS else 8)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                    with self.lock:
                        self.token = secrets.token_hex(24)
                    while self.inflight:
                        time.sleep(.5)
                    if self.cancel.is_set():
                        raise Cancelled("已取消，清理测试环境")
                    raise TimeoutError("测试运行超过 20 分钟")
                with self.lock:
                    try:
                        tail_txt = "".join(cmd_logger.tail_lines(path, 160, 256 * 1024))
                    except OSError:
                        tail_txt = ""
                    row["detail"] = safe_detail(tail_txt)
                time.sleep(.5)
        output = "".join(cmd_logger.tail_lines(path, 4000, 512 * 1024))
        require(proc.returncode == 0, f"退出码 {proc.returncode}：{output[-5600:]}")
        if key in SMOKE:
            require(output.count("[PASS]") >= {"basic": 15, "adv": 13, "mclag": 8}[key], "冒烟步骤未全部执行")
        else:
            require(f"[PASS] {key}" in output, "未收到回归完成标记")
        return output
