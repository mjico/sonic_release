"""Deployment-neutral wiring intents. This module never enumerates host NICs."""
from collections import defaultdict
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import threading


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


@dataclass(frozen=True)
class Mapping:
    host: str
    nic: str
    identity: str
    node: str
    iface: str
    peer: str
    port: str
    bond: str = ""
    vlan: int = 1
    tagged: bool = False

    @property
    def resource(self):
        return self.host, self.nic

    @property
    def endpoint(self):
        return self.host, self.node, self.bond or self.iface


def parse(plan):
    """All names are opaque labels, never arguments to Linux networking tools."""
    require(isinstance(plan, list) and 0 < len(plan) <= 128, "每份模拟规划需 1–128 个端口")
    result = []
    used = set()
    for index, row in enumerate(plan, 1):
        require(isinstance(row, dict), "无效的端点规划")
        try:
            m = Mapping(**row)
        except TypeError:
            raise ValueError(f"第 {index} 行：端点字段缺失或包含额外字段") from None
        for field, value in asdict(m).items():
            if field not in ("vlan", "tagged") and not (field == "bond" and value == ""):
                require(isinstance(value, str) and re.fullmatch(r"[\w.:-][\w./:-]{0,63}", value),
                        f"第 {index} 行：{field} 必须是 1–64 字符的逻辑名称")
        require(type(m.vlan) is int and 1 <= m.vlan <= 4094 and type(m.tagged) is bool,
                f"第 {index} 行：VLAN ID 或标签模式无效")
        for item in [("网卡", *m.resource), ("网卡身份", m.host, m.identity),
                     ("逻辑接口", m.host, m.node, m.iface), ("对端", m.peer, m.port)]:
            require(item not in used, f"第 {index} 行：{item[0]}重复占用 {'/'.join(item[1:])}")
            used.add(item)
        result.append(m)
    return result


def groups(mappings):
    by_endpoint = defaultdict(list)
    for m in mappings:
        by_endpoint[m.endpoint].append(m)
    return by_endpoint


def intent(plan):
    return [asdict(m) for m in parse(plan)]


def topology_errors(mappings):
    endpoints = groups(mappings)
    errors = []
    if not 2 <= len(endpoints) <= 16 or len(mappings) > 32:
        errors.append("单次隔离运行限 2–16 个端点、32 个网卡")
    for name, members in endpoints.items():
        if any(m.bond for m in members):
            if len(members) < 2 or any(not m.bond or m.iface == m.bond for m in members):
                errors.append(f"{'/'.join(name)}：聚合至少两个成员，组名不能与接口同名")
            if len({(m.vlan, m.tagged) for m in members}) != 1:
                errors.append(f"{'/'.join(name)}：聚合成员 VLAN 和标签模式必须一致")
    return errors


USAGE = {"management": "管理口", "route": "默认路由口", "configured": "存在业务配置",
         "busy": "其他任务占用", "unknown": "用途未知"}


def simulated_pool(mappings, states=None):
    """Synthetic inventory independent of the identity pinned by a saved mapping."""
    if states is None:
        states = ["dedicated"] * len(mappings)
    require(isinstance(states, list) and len(states) == len(mappings), "模拟网卡清单已变化")
    pool = {}
    for m, state in zip(mappings, states):
        require(isinstance(state, str) and state in (*USAGE, "dedicated", "missing", "changed", "plain"),
                "未知的模拟网卡状态")
        if state != "missing":
            pool[m.resource] = dict(identity="replaced" if state == "changed" else f"sim:{m.nic}",
                                    usage=state if state in USAGE else "dedicated",
                                    capabilities={"ethernet"} if state == "plain" else {"ethernet", "vlan", "bond"})
    return pool


class Resources:
    """Single workbench process; no shared real devices or persistent reservations."""
    def __init__(self):
        self.lock = threading.RLock()
        self.busy = set()

    def inspect(self, mappings, pool):
        problems = []
        with self.lock:
            for m in mappings:
                item = pool.get(m.resource)
                reason = ""
                if not item:
                    reason = "未找到网卡"
                elif item.get("identity") != m.identity:
                    reason = "网卡身份变化，请重新映射"
                elif item.get("usage") != "dedicated":
                    reason = USAGE.get(item.get("usage"), "未明确为实验专用")
                elif m.resource in self.busy:
                    reason = "模拟任务正在占用"
                else:
                    needed = {"ethernet"}
                    if m.bond:
                        needed.add("bond")
                    if m.tagged:
                        needed.add("vlan")
                    missing = needed.difference(item.get("capabilities", ()))
                    if missing:
                        reason = "缺少能力 " + ", ".join(sorted(missing))
                if reason:
                    problems.append(f"{m.host}/{m.nic}：{reason}")
        return problems

    @contextmanager
    def lease(self, mappings, pool):
        keys = {m.resource for m in mappings}
        with self.lock:
            errors = self.inspect(mappings, pool)
            require(not errors, "；".join(errors))
            self.busy.update(keys)
        try:
            yield
        finally:
            with self.lock:
                self.busy.difference_update(keys)


resources = Resources()


def assess(plan, states=None):
    mappings = parse(plan)
    pool = simulated_pool(mappings, states)
    issues = resources.inspect(mappings, pool) + topology_errors(mappings)
    bundles = [members for members in groups(mappings).values() if members[0].bond]
    vlans = [g[0].vlan for g in groups(mappings).values()]
    cases = {
        "双向 UDP / 抓包 / 计数 / FDB": "",
        "VLAN 互通": "" if len(set(vlans)) < len(vlans) else "至少两个同 VLAN 端点",
        "VLAN 隔离": "" if len(set(vlans)) > 1 else "至少两个不同 VLAN",
        "802.3ad 双端选中": "" if bundles else "需配置聚合组",
        "双归接入模拟": "" if any(len({m.peer for m in g}) > 1 for g in bundles) else "同组成员需连接不同对端",
        "M-LAG / ICCP": "模拟网桥不验证双机协议同步",
        "LLDP": "请使用第 2 页已核验设备的只读发现",
        "VXLAN / ECMP": "需具备 VTEP 和多路径的独立拓扑",
        "BGP / OSPF": "需具备路由实例及邻居的独立拓扑",
        "ISSU": "不对真实设备执行升级",
    }
    if not hasattr(os, "setns") or not hasattr(os, "CLONE_NEWNET"):
        issues.append("隔离运行需要 Linux Python 3.12+ 的 setns")
    for tool in ("ip", "bridge", "unshare"):
        if not shutil.which(tool):
            issues.append("缺少工具 " + tool)
    return dict(simulated=True, issues=issues, cases=cases, interfaces=len(mappings), endpoints=len(groups(mappings)))


def simulate(plan, states=None):
    mappings = parse(plan)
    errors = topology_errors(mappings)
    require(not errors, "；".join(errors))
    with resources.lease(mappings, simulated_pool(mappings, states)):
        worker = Path(__file__).with_name("endpoint_sandbox.py").resolve()
        # Kill the namespace init if unshare is terminated. No user-provided
        # executable, device name, address or namespace is passed to the OS.
        try:
            proc = subprocess.run(["unshare", "--net", "--pid", "--fork", "--kill-child", "--mount-proc",
                                   sys.executable, "-B", str(worker), os.readlink("/proc/self/ns/net")],
                                  input=json.dumps(plan), text=True, capture_output=True, timeout=45)
        except subprocess.TimeoutExpired:
            raise ValueError("隔离模拟超过 45 秒，已终止；请核对环境与聚合收敛") from None
        require(proc.returncode == 0, "隔离模拟失败：" + proc.stderr.strip()[-400:])
        report = json.loads(proc.stdout)
    report["cleanup"] = "隔离进程已退出，模拟网卡锁已释放"
    return report
