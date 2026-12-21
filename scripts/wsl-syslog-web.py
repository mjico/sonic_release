#!/usr/bin/env python3
"""
WSL & 容器 通用网络实验台：接口监控 + 自定义发流器 + Syslog 查看器 (零依赖单文件版)
用法（在 WSL Ubuntu root 下运行）：
    python3 /mnt/d/sonic_release/scripts/wsl-syslog-web.py
然后在 Windows 浏览器打开：
    http://127.0.0.1:8765
"""

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import syslog
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)
import lab_config

ACTIVE_TEAMD_BIN = lab_config.apply_custom_teamd_env()

import net_topo_builder as topo_builder
import packet_capture
import lldp_lab
import cmd_logger
import op_logger
import component_manager
import lab_nodes
import lab_test_center
import device_registry
import mclag_vs_lab as mclag_lab
import sonic_app_build
import sonic_issu

TRAFFIC_GEN_SCRIPT = os.path.join(SCRIPT_DIR, "traffic-gen.py")
LAB_A_SCRIPT = os.path.join(SCRIPT_DIR, "lacp-failover-lab.sh")
LAB_L2_VLAN_SCRIPT = os.path.join(SCRIPT_DIR, "l2-dc-vlan-lab.sh")
LAB_VXLAN_SCRIPT = os.path.join(SCRIPT_DIR, "vxlan-dc-lab.sh")
MCLAG_LAB_SCRIPT = os.path.join(SCRIPT_DIR, "mclag_vs_lab.py")
SYSLOG_PATH, SYSLOG_ROTATED = lab_config.resolve_syslog_paths()

SAFE_TOKEN_RE = re.compile(r"^[a-zA-Z0-9_.:@-]+$")
ANSI_ESCAPE_RE = re.compile(r"(?:\x1b|#033)\[[0-9;]*[a-zA-Z]")

LINE_ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<tag>[^:\[\s]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)
LINE_TRAD_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<tag>[^:\[\s]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)

NOISE_RE = re.compile(r"wsl-pro-service|packagekit|systemd-resolved|cron\[", re.IGNORECASE)

PRESETS = {
    "lag": r"teamd|teammgrd|teamsyncd|tlm_teamd|portchannel|lacp|sw-eth|peer-eth|pc\d|LAB_ACTION|LINK_CTRL|TRAFFIC_CTRL|TOPO_BUILD|PCAP_CTRL",
    "routing": r"zebra|ospfd|bgpd|frr|ospf|bgp|ADJCHANGE|Established|LAB_ACTION|LINK_CTRL|TOPO_BUILD|PCAP_CTRL",
    "sonic": r"teamd|teammgrd|teamsyncd|tlm_teamd|orchagent|syncd|portsyncd|swss|redis|bgpd",
    "kernel": r"kernel|veth|link|eth\d|PortChannel",
    "all": "",
}


# ==================== 后台发流进程管理 ====================
class TrafficManager:
    def __init__(self):
        self.lock = threading.Lock()
        self.proc: subprocess.Popen | None = None
        self.config: dict | None = None
        self.started_at: float | None = None

    def status(self) -> dict:
        with self.lock:
            running = self.proc is not None and self.proc.poll() is None
            if not running:
                self.proc = None
            return {
                "running": running,
                "config": self.config if running else None,
                "uptime_sec": round(time.time() - self.started_at, 1) if (running and self.started_at) else 0,
            }

    def stop(self) -> dict:
        with self.lock:
            if self.proc and self.proc.poll() is None:
                try:
                    # 结束整个进程组（含 sink 与 tx 子进程）
                    os.killpg(os.getpgid(self.proc.pid), 15)
                except Exception:
                    try:
                        self.proc.terminate()
                    except Exception:
                        pass
                try:
                    self.proc.wait(timeout=2)
                except Exception:
                    pass
                cmd_logger.log_command(
                    "# 停止背景流量发生器 (traffic-gen.py)",
                    returncode=0,
                    stdout="已终止发流与接收统计子进程组",
                    category="TRAFFIC",
                )
                emit_lab_log("TRAFFIC_CTRL", ">>> [发流停止] 已停止背景流量发生器")
            self.proc = None
            self.config = None
            self.started_at = None
            return {"ok": True, "running": False}

    def start(self, cfg: dict) -> dict:
        tx_scope = str(cfg.get("tx_scope", "host")).strip()
        sink_scope = str(cfg.get("sink_scope", "")).strip()
        src_ip = str(cfg.get("src_ip", "")).strip()
        dst_ip = str(cfg.get("dst_ip", "10.0.0.2")).strip()
        dst_port = int(cfg.get("dst_port", 10000))
        base_sport = int(cfg.get("base_sport", 20000))
        flows = max(1, min(int(cfg.get("flows", 32)), 1024))
        pps = max(1, min(int(cfg.get("pps", 200)), 100000))
        size = max(16, min(int(cfg.get("size", 128)), 9000))

        validate_scope(tx_scope)
        if sink_scope and sink_scope != "none":
            validate_scope(sink_scope)
        if not dst_ip or not SAFE_TOKEN_RE.match(dst_ip):
            raise ValueError("目的 IP 格式不合法")
        if src_ip and not SAFE_TOKEN_RE.match(src_ip):
            raise ValueError("源 IP 格式不合法")

        self.stop()

        cmd = [
            sys.executable,
            TRAFFIC_GEN_SCRIPT,
            "--tx-scope", tx_scope,
            "--sink-scope", sink_scope if sink_scope != "none" else "",
            "--src-ip", src_ip,
            "--dst-ip", dst_ip,
            "--dst-port", str(dst_port),
            "--base-sport", str(base_sport),
            "--flows", str(flows),
            "--pps", str(pps),
            "--size", str(size),
        ]
        with self.lock:
            self.proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            self.config = {
                "tx_scope": tx_scope,
                "sink_scope": sink_scope,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "base_sport": base_sport,
                "flows": flows,
                "pps": pps,
                "size": size,
            }
            self.started_at = time.time()
            pid_val = self.proc.pid if self.proc else 0

        cmd_logger.log_command(
            cmd,
            returncode="BG",
            stdout=f"后台发流已启动 (PID={pid_val}): {tx_scope} -> {dst_ip}:{dst_port}, {flows}流, {pps} pkt/s, {size}B",
            category="TRAFFIC",
        )
        emit_lab_log(
            "TRAFFIC_CTRL",
            f">>> [发流启动] {tx_scope}({src_ip or 'auto'}) -> {dst_ip}:{dst_port} | {flows}条流 | {pps} pkt/s | {size}B",
        )
        return {"ok": True, **self.status()}


TRAFFIC_MGR = TrafficManager()
PCAP_MGR = packet_capture.PacketCaptureManager()


# ==================== M-LAG 实验（双 docker-sonic-vs）后台任务 ====================
class MclagJobManager:
    """搭建 / 拆除 / 恢复要几十秒，放到子进程执行，页面轮询进度文件"""

    def __init__(self):
        self.lock = threading.Lock()
        self.proc: subprocess.Popen | None = None
        self.kind = ""
        self.started_at = 0.0
        self.exit_code: int | None = None
        self.op_id = ""
        self.progress_path = os.path.join(mclag_lab.STATE_DIR, "job-progress.jsonl")
        self.log_path = os.path.join(mclag_lab.STATE_DIR, "job.log")

    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def start(self, kind: str, args: list[str]) -> dict:
        with self.lock:
            if self.running():
                raise RuntimeError(f"M-LAG 后台任务「{self.kind}」仍在执行，请稍候")
            os.makedirs(mclag_lab.STATE_DIR, exist_ok=True)
            open(self.progress_path, "w", encoding="utf-8").close()
            cmd = [sys.executable, MCLAG_LAB_SCRIPT, *args, "--progress", self.progress_path]
            if shutil.which("systemd-run") and os.path.isdir("/run/systemd/system"):
                # 工作台服务重启时 systemd 会杀掉服务 cgroup 内的全部进程，搭建时拉起的 Spine FRR 要放到独立 scope
                cmd = ["systemd-run", "--scope", "--quiet", "--collect", f"--unit=sonic-lab-mclag-{kind}-{int(time.time())}", *cmd]
            with open(self.log_path, "w", encoding="utf-8") as log_fp:
                self.proc = subprocess.Popen(cmd, stdout=log_fp, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                             env={**os.environ, "PYTHONUNBUFFERED": "1", "_WB_GUIDED": "1"}, start_new_session=True)
            self.kind, self.started_at, self.exit_code = kind, time.time(), None
            self.op_id = cmd_logger.operation_id.get()
            if self.op_id:
                job = dict(running=True, id=f"{int(self.started_at)}-{self.proc.pid}")
                def wait_for_job(proc):
                    count = 0
                    while proc.poll() is None:
                        try:
                            proc.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            try:
                                current = len(cmd_logger.tail_lines(self.progress_path, 1000))
                            except OSError:
                                continue
                            if current > count:
                                count = current
                                op_logger.event("progress", job_id=job["id"], step=count)
                    job.update(ok=proc.wait() == 0, running=False)
                threading.Thread(target=op_logger.worker(wait_for_job, job),
                                 args=(self.proc,), daemon=True).start()
        cmd_logger.log_command(cmd, returncode="BG", stdout=f"后台任务 pid={self.proc.pid}", category="MCLAG")
        return self.status()

    def status(self) -> dict:
        with self.lock:
            if self.proc is not None and self.exit_code is None:
                self.exit_code = self.proc.poll()
            kind, started, exit_code = self.kind, self.started_at, self.exit_code
            op_id = self.op_id
            running = self.proc is not None and exit_code is None
        if not kind:
            return {"kind": "", "running": False, "steps": [], "log_tail": ""}
        steps = []
        try:
            with open(self.progress_path, "r", encoding="utf-8") as f:
                for line in f:
                    try:
                        steps.append(json.loads(line))
                    except ValueError:
                        pass
        except OSError:
            pass
        tail = ""
        try:
            tail = "".join(cmd_logger.tail_lines(self.log_path, 30))
        except OSError:
            pass
        return {"kind": kind, "running": running, "started_at": started, "exit_code": exit_code,
                "steps": steps[-80:], "log_tail": tail, "op_id": op_id}


MCLAG_JOBS = MclagJobManager()
APP_BUILDS = sonic_app_build.AppBuildManager(sys.modules[__name__])
ISSU_JOBS = sonic_issu.Manager()
TEMPLATE_LOCK = threading.Lock()
MCLAG_NODE_IDS = ({f"netns:{ns}" for ns in mclag_lab.LAB_NETNS}
                  | {f"docker:{leaf}" for leaf in mclag_lab.LEAVES}
                  | {f"docker:{cfg['holder']}" for cfg in mclag_lab.LEAVES.values()})
# 不改拓扑的 POST，不触发自动快照
SNAPSHOT_IGNORED_POSTS = {"/api/topo/ping", "/api/topo/templates/save", "/api/topo/templates/delete", "/api/topo/teamd-mode"}


def mclag_require_lab(allow_job: bool = False):
    if not allow_job and MCLAG_JOBS.running():
        raise RuntimeError(f"M-LAG 后台任务「{MCLAG_JOBS.kind}」执行中，请稍候")
    if not mclag_lab.lab_containers():
        raise RuntimeError("请先在顶部「实验模板」选择实验 C，点击「搭建 / 恢复」")


def mclag_teardown_if_present(only_nodes: list[str] | None = None) -> list[str]:
    """清空拓扑时整体拆除 M-LAG 实验：只删命名空间会留下失联的 Leaf 容器"""
    if only_nodes and not set(only_nodes) & MCLAG_NODE_IDS:
        return []
    if MCLAG_JOBS.running():
        raise RuntimeError(f"M-LAG 后台任务「{MCLAG_JOBS.kind}」执行中，请等待完成后再清空拓扑")
    if APP_BUILDS.running():
        raise RuntimeError("组件编译或在线部署正在执行，请等待完成后再清空拓扑")
    if not mclag_lab.lab_containers():
        return []
    res = mclag_lab.teardown()
    return [f"# [M-LAG 实验] 已拆除容器 {', '.join(res['removed_containers'])}，"
            f"命名空间 {', '.join(res['removed_netns']) or '无'}"]


def mclag_status(with_logs: bool) -> dict:
    try:
        st = mclag_lab.status(with_logs=with_logs)
    except Exception as e:
        st = {"ok": False, "present": False, "error": str(e)}
    st["job"] = MCLAG_JOBS.status()
    return st


def mclag_lab_action(action: str) -> dict:
    if action not in ("setup", "teardown", "restore"):
        raise ValueError(f"未知操作: {action}")
    if action == "restore":
        mclag_require_lab()
    return {"ok": True, "job": MCLAG_JOBS.start(action, [action])}


def mclag_scenario(sid: str, restore: bool) -> dict:
    sc = mclag_lab.SCENARIOS.get(sid)
    if not sc:
        raise ValueError(f"未知场景: {sid}")
    mclag_require_lab()
    if sc["kind"] == "power" and restore:
        args = ["scenario", sid, "--restore"]
        return {"ok": True, "job": MCLAG_JOBS.start("power_on", args)}
    return mclag_lab.run_scenario(sid, restore=restore)


def mclag_probe(action: str, pps) -> dict:
    if action == "start":
        mclag_require_lab(allow_job=True)
        res = mclag_lab.probe_start(pps=max(20, min(2000, int(pps or 200))))
    elif action == "stop":
        res = mclag_lab.probe_stop()
    else:
        raise ValueError(f"未知操作: {action}")
    return {"ok": True, **res}


def emit_lab_log(ident: str, message: str):
    try:
        syslog.openlog(ident=ident, facility=syslog.LOG_USER)
        syslog.syslog(syslog.LOG_NOTICE, message)
        syslog.closelog()
    except Exception:
        pass


# ==================== 空间与接口发现 / 读取 / 控制 ====================
def validate_scope(scope: str) -> tuple[str, str]:
    if scope == "host":
        return ("host", "")
    if ":" not in scope:
        raise ValueError(f"非法 scope: {scope}")
    kind, name = scope.split(":", 1)
    if kind not in ("netns", "docker") or not SAFE_TOKEN_RE.match(name):
        raise ValueError(f"非法 scope: {scope}")
    return (kind, name)


def scope_exec_prefix(scope: str) -> list[str]:
    validate_scope(scope)
    return lab_nodes.exec_prefix(scope)


def list_ifaces_in_scope(scope: str) -> list[dict]:
    """列出指定 scope 中的所有接口及其 IPv4 地址和链路状态"""
    prefix = scope_exec_prefix(scope)
    try:
        proc = subprocess.run(
            prefix + ["ip", "-j", "-4", "addr", "show"],
            capture_output=True,
            text=True,
            timeout=2.5,
        )
        addr_map: dict[str, list[str]] = {}
        if proc.returncode == 0 and proc.stdout.strip():
            for item in topo_builder.loads_ip_json(proc.stdout):
                ifn = item.get("ifname", "")
                ips = [
                    f"{a['local']}/{a['prefixlen']}"
                    for a in item.get("addr_info", [])
                    if a.get("family") == "inet" and "local" in a
                ]
                addr_map[ifn] = ips

        # 用 ip -j link show 拿到即便没有配 IPv4 的二层成员口（如 sw-eth0）
        lproc = subprocess.run(
            prefix + ["ip", "-j", "link", "show"],
            capture_output=True,
            text=True,
            timeout=2.5,
        )
        result = []
        if lproc.returncode == 0 and lproc.stdout.strip():
            for item in topo_builder.loads_ip_json(lproc.stdout):
                ifn = item.get("ifname", "")
                if not ifn or lab_nodes.PORT_STUB_RE.match(ifn):
                    continue
                # 去掉 veth if12@if13 尾巴（ip -j 里 ifname 本身已是干净名字）
                flags = item.get("flags", [])
                result.append({
                    "ifname": ifn,
                    "operstate": item.get("operstate", "UNKNOWN"),
                    "admin_up": "UP" in flags,
                    "carrier": "LOWER_UP" in flags,
                    "ips": addr_map.get(ifn, []),
                })
        return result
    except Exception:
        return []


def discover_environment() -> dict:
    host_label = "WSL 本机 (host)" if lab_config.is_wsl() else "Linux 本机 (host)"
    scopes = [{"id": "host", "label": host_label, "type": "host", "kind": "host", "log_source": "wsl"}]
    inv = lab_nodes.inventory()
    managed = lab_nodes.managed_nodes(inv) if inv is not None else {}
    handle_names = lab_nodes.registered_handles() | set(managed)

    # 发现 ip netns（容器节点的句柄不单列）
    try:
        p = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True, timeout=2)
        if p.returncode == 0:
            for line in p.stdout.splitlines():
                ns = line.split()[0].strip() if line.strip() else ""
                if ns and SAFE_TOKEN_RE.match(ns) and ns not in handle_names:
                    scopes.append({"id": f"netns:{ns}", "label": f"命名空间 netns:{ns}", "type": "netns",
                                   "kind": "netns", "log_source": "wsl"})
    except Exception:
        pass

    # 工作台容器节点按节点名列出（网络壳 / SONiC 容器不单列）；其余运行中的容器跳过网络壳
    for name, mn in sorted(managed.items()):
        owner = (inv or {}).get(mn["net_owner"])
        if not owner or not owner["running"] or not SAFE_TOKEN_RE.match(name):
            continue
        if mn["kind"] == "sonic":
            app = (inv or {}).get(name)
            label = f"sonic 交换机 docker:{name}" + ("" if app and app["running"] else "（SONiC 未启动）")
            log_source = f"docker:{name}"
        else:
            label = f"Linux 主机 docker:{name}"
            log_source = f"node:{name}"
        scopes.append({"id": f"docker:{name}", "label": label, "type": "docker", "kind": mn["kind"],
                       "managed": True, "log_source": log_source})
    for c in sorted((inv or {}).values(), key=lambda x: x["name"]):
        cname = c["name"]
        if not c["running"] or cname in managed or c["role"] in ("holder", "sonic") or not SAFE_TOKEN_RE.match(cname):
            continue
        kind = lab_nodes.container_kind(cname, inv)
        if kind == "holder":
            continue
        label = f"{'sonic 容器' if kind == 'sonic' else '容器'} docker:{cname}"
        scopes.append({"id": f"docker:{cname}", "label": label, "type": "docker", "kind": kind,
                       "log_source": f"docker:{cname}"})

    scope_ifaces = {}
    for s in scopes:
        scope_ifaces[s["id"]] = list_ifaces_in_scope(s["id"])

    t_status = lab_config.get_teamd_status()
    return {
        "ok": True,
        "scopes": scopes,
        "interfaces": scope_ifaces,
        "protected_host_ifaces": sorted(lab_config.get_protected_host_ifaces()),
        "syslog_path": SYSLOG_PATH if os.path.exists(SYSLOG_PATH) else "journalctl",
        "is_wsl": lab_config.is_wsl(),
        "active_teamd": t_status["active_bin"],
        "teamd_info": t_status,
    }


def read_scope_counters(scope: str, ifnames: list[str]) -> list[dict]:
    valid_ifs = [i for i in ifnames if SAFE_TOKEN_RE.match(i)]
    if not valid_ifs:
        return []

    kind, _ = validate_scope(scope)
    items = []

    if kind == "host":
        for ifn in valid_ifs:
            base = f"/sys/class/net/{ifn}"
            if not os.path.isdir(base):
                items.append({"scope": scope, "ifname": ifn, "exists": False})
                continue
            items.append(_read_sysfs_iface(scope, ifn, base))
        return items

    prefix = scope_exec_prefix(scope)
    # 在目标空间内用单次 sh 批量读多个接口，极低开销
    quoted = " ".join(valid_ifs)
    sh_code = (
        f"for i in {quoted}; do "
        "if [ -d /sys/class/net/$i ]; then "
        "fl=$(cat /sys/class/net/$i/flags 2>/dev/null || echo 0x0); "
        "ca=$(cat /sys/class/net/$i/carrier 2>/dev/null || echo 0); "
        "tx=$(cat /sys/class/net/$i/statistics/tx_packets 2>/dev/null || echo 0); "
        "rx=$(cat /sys/class/net/$i/statistics/rx_packets 2>/dev/null || echo 0); "
        "dr=$(cat /sys/class/net/$i/statistics/tx_dropped 2>/dev/null || echo 0); "
        'echo "$i|1|$fl|$ca|$tx|$rx|$dr"; '
        "else "
        'echo "$i|0|0x0|0|0|0|0"; '
        "fi; done"
    )
    try:
        proc = subprocess.run(prefix + ["sh", "-c", sh_code], capture_output=True, text=True, timeout=2.5)
        if proc.returncode != 0:
            return [{"scope": scope, "ifname": i, "exists": False} for i in valid_ifs]
        for line in proc.stdout.strip().splitlines():
            parts = line.split("|")
            if len(parts) == 7:
                ifn, ex, fl, ca, tx, rx, dr = parts
                flags_int = int(fl, 16) if fl.startswith("0x") else 0
                items.append({
                    "scope": scope,
                    "ifname": ifn,
                    "exists": ex == "1",
                    "admin_up": bool(flags_int & 0x1),
                    "carrier": ca.strip() == "1",
                    "tx": int(tx),
                    "rx": int(rx),
                    "drop": int(dr),
                })
    except Exception:
        return [{"scope": scope, "ifname": i, "exists": False} for i in valid_ifs]
    return items


def _read_sysfs_iface(scope: str, ifn: str, base: str) -> dict:
    def rd(rel: str, default: str = "0") -> str:
        try:
            with open(os.path.join(base, rel), "r") as f:
                return f.read().strip()
        except Exception:
            return default

    fl = rd("flags", "0x0")
    flags_int = int(fl, 16) if fl.startswith("0x") else 0
    return {
        "scope": scope,
        "ifname": ifn,
        "exists": True,
        "admin_up": bool(flags_int & 0x1),
        "carrier": rd("carrier", "0") == "1",
        "tx": int(rd("statistics/tx_packets", "0")),
        "rx": int(rd("statistics/rx_packets", "0")),
        "drop": int(rd("statistics/tx_dropped", "0")),
    }


def query_custom_counters(params: dict) -> dict:
    raw_targets = params.get("targets", [""])[0].strip()
    if not raw_targets:
        return {"ok": True, "ts": time.time(), "items": [], "traffic": TRAFFIC_MGR.status()}

    grouped: dict[str, list[str]] = {}
    order: list[tuple[str, str]] = []
    for token in raw_targets.split(","):
        if "/" not in token:
            continue
        scope, ifname = token.split("/", 1)
        scope, ifname = scope.strip(), ifname.strip()
        try:
            validate_scope(scope)
            if not SAFE_TOKEN_RE.match(ifname):
                continue
        except ValueError:
            continue
        order.append((scope, ifname))
        if ifname not in grouped.setdefault(scope, []):
            grouped[scope].append(ifname)

    fetched: dict[tuple[str, str], dict] = {}
    for scope, iflist in grouped.items():
        for item in read_scope_counters(scope, iflist):
            fetched[(item["scope"], item["ifname"])] = item

    ordered_items = [
        fetched.get((s, i), {"scope": s, "ifname": i, "exists": False})
        for s, i in order
    ]
    return {"ok": True, "ts": time.time(), "items": ordered_items, "traffic": TRAFFIC_MGR.status()}


def set_link_state(scope: str, ifname: str, state: str) -> dict:
    validate_scope(scope)
    if not SAFE_TOKEN_RE.match(ifname):
        raise ValueError(f"非法接口名: {ifname}")
    if state not in ("up", "down"):
        raise ValueError("state 只能是 up 或 down")

    prefix = scope_exec_prefix(scope)
    emit_lab_log("LINK_CTRL", f">>> [链路控制] {scope} 接口 {ifname} -> {state.upper()}")
    proc = cmd_logger.run_logged(
        prefix + ["ip", "link", "set", "dev", ifname, state],
        category="LINK_CTRL",
        timeout=3,
    )
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout or "ip link set 失败").strip())
    return {"ok": True, "scope": scope, "ifname": ifname, "state": state}


def lab_b_lacp_ready() -> bool:
    for prefix, team, members in (
        (["docker", "exec", "vs"], "PortChannel0001", {"Ethernet0", "Ethernet4"}),
        (["ip", "netns", "exec", "sw-srv3"], "bond0", {"eth0", "eth1"}),
    ):
        p = subprocess.run(prefix + ["teamdctl", team, "state", "dump"],
                           capture_output=True, text=True, timeout=5)
        if p.returncode:
            return False
        ports = json.loads(p.stdout).get("ports", {})
        if set(ports) != members or not all(x["runner"].get("selected") for x in ports.values()):
            return False
    return True


def build_lab_b() -> dict:
    """用受管节点搭建，保存、清空和恢复不依赖外部 sw 或 create_vnet.sh。"""
    cmds, created = [], []
    try:
        cmds.extend(topo_builder.create_container_node("vs", "sonic")["cmds"])
        created.append("docker:vs")
        for ns in ("sw-srv2", "sw-srv3"):
            cmds.extend(topo_builder.create_netns(ns)["cmds"])
            created.append("netns:" + ns)
        for port, peer, iface in (("eth1", "sw-srv3", "eth0"), ("eth2", "sw-srv3", "eth1"),
                                  ("eth3", "sw-srv2", "eth0")):
            cmds.extend(topo_builder.create_veth_link("docker:vs", port, "netns:" + peer, iface)["cmds"])
        cmds.extend(topo_builder.start_container_node("vs")["cmds"])
        for _ in range(45):
            p = subprocess.run(["docker", "exec", "vs", "supervisorctl", "status", "teammgrd",
                                "teamsyncd", "orchagent", "syncd"], capture_output=True, text=True, timeout=10)
            if p.returncode == 0 and p.stdout.count("RUNNING") == 4:
                break
            time.sleep(1)
        else:
            raise RuntimeError("SONiC 服务未就绪：" + (p.stdout or p.stderr))
        for i in range(3):
            cmds.extend(topo_builder.update_interface("docker:vs", f"Ethernet{4*i}", admin_state="up")["cmds"])
        cmds.extend(topo_builder.create_lag_bond("docker:vs", "PortChannel0001", ["eth1", "eth2"])["cmds"])
        cmds.extend(topo_builder.create_lag_bond("netns:sw-srv3", "bond0", ["eth0", "eth1"],
                                                cidr="10.20.0.3/24")["cmds"])
        for port in ("PortChannel0001", "Ethernet8"):
            cmds.extend(topo_builder.config_bridge_vlan_port("docker:vs", "", port, "access", 20)["cmds"])
        cmds.extend(topo_builder.config_ip("netns:sw-srv2", "eth0", "add", "10.20.0.2/24")["cmds"])
        for _ in range(35):
            if lab_b_lacp_ready():
                break
            time.sleep(1)
        else:
            raise RuntimeError("LACP 未收敛：请检查 vs/PortChannel0001 和 sw-srv3/bond0 的双成员状态")
        for _ in range(6):
            if topo_builder.run_ping_test("netns:sw-srv2", "10.20.0.3", 2)["reachable"]:
                break
            time.sleep(1)
        else:
            raise RuntimeError("VLAN 20 验证失败：sw-srv2 无法到达 sw-srv3")
        return {"ok": True, "cmds": cmds}
    except Exception:
        if created:
            topo_builder.clear_topology(only_nodes=created, auto_backup=False)
        raise


def clear_experiment(only_nodes=None, auto_backup=True, ui_state=None):
    if MCLAG_JOBS.running():
        raise RuntimeError("请等待 M-LAG 后台任务完成")
    # 必须先保存实验 C 的搭建信息，不能先拆掉 Leaf 再备份。
    has_c = bool(mclag_lab.lab_containers())
    backed = False
    if has_c and auto_backup:
        topo_builder.save_topology_template("🕒 [自动备份] 上次清空前快照", ui_state=ui_state,
                                            tpl_id_override=topo_builder.AUTO_BACKUP_ID, is_auto_backup=True)
        backed = True
    if not only_nodes:
        TRAFFIC_MGR.stop()
        PCAP_MGR.stop()
    pre = mclag_teardown_if_present(only_nodes)
    res = topo_builder.clear_topology(only_nodes, auto_backup and not backed, ui_state)
    res["backed_up"] |= backed
    if pre:
        res["removed_count"] += len(mclag_lab.LEAVES) + len(mclag_lab.LAB_NETNS)
        res["cmds"] = pre + [c for c in res["cmds"] if not c.startswith("# 当前已无")]
    return res


def run_template_init(template_id: str, clear_first: bool = False, current_ui_state: dict | None = None) -> dict:
    if template_id == "lldp_vs":
        if MCLAG_JOBS.running():
            raise RuntimeError("请等待 M-LAG 后台任务完成")
        return topo_builder.load_topology_template(topo_builder.BUILTIN_LLDP, clear_first,
                                                   current_ui_state, clear_fn=clear_experiment)
    targets = {
        "lab_a": {"sw", "peer"},
        "l2_dc_vlan": {"sw1", "sw2", "h1", "h2", "h3", "h4"},
        "vxlan_dc": {"spine1", "spine2", "leaf1", "leaf2", "leaf3", "host1", "host2", "host3", "vm1", "vm2", "spine"},
        "lab_b_vs": {"vs", "vs-net", "sw-srv2", "sw-srv3"},
        "lab_c": {s.split(":")[1] for s in MCLAG_NODE_IDS},
    }
    if template_id not in targets:
        raise ValueError(f"未知初始化模板: {template_id}")
    if MCLAG_JOBS.running():
        raise RuntimeError("请等待 M-LAG 后台任务完成")
    if template_id == "lab_b_vs":
        topo_builder.check_template_images([lab_nodes.SONIC_IMAGE])
    if template_id == "lab_c":
        topo_builder.check_lab_c_ready()
    topo_builder.check_template_names(targets[template_id], clear_first)
    pre_cmds: list[str] = []
    if clear_first:
        clr = clear_experiment(ui_state=current_ui_state)
        if clr.get("backed_up"):
            pre_cmds.append("# 清空前快照可在顶部「实验模板 → 自动备份与快照」恢复")
        for c in clr.get("cmds") or []:
            if not c.startswith("# 当前已无"):
                pre_cmds.append(c)
        if pre_cmds:
            pre_cmds.append("# --- 开始搭建新模板拓扑 ---")

    if template_id == "lab_c":
        res = mclag_lab_action("setup")
        res["cmds"] = ["# M-LAG 双活搭建：在「M-LAG 双活实验」页签查看进度与验证结果"]
    elif template_id == "lab_b_vs":
        res = build_lab_b()
    elif template_id == "lab_a":
        if not os.path.exists(LAB_A_SCRIPT):
            raise RuntimeError(f"未找到脚本: {LAB_A_SCRIPT}")
        emit_lab_log("LAB_ACTION", ">>> [模板初始化] 正在构建实验 A (netns:sw <-> netns:peer) 双线 LACP 拓扑...")
        res = topo_builder.run_script_with_trace(LAB_A_SCRIPT, "setup", timeout=25.0)
    elif template_id == "l2_dc_vlan":
        if not os.path.exists(LAB_L2_VLAN_SCRIPT):
            raise RuntimeError(f"未找到脚本: {LAB_L2_VLAN_SCRIPT}")
        emit_lab_log("LAB_ACTION", ">>> [模板初始化] 正在构建双交换机 LACP Trunk + VLAN 10/20 二层数据中心拓扑...")
        res = topo_builder.run_script_with_trace(LAB_L2_VLAN_SCRIPT, "setup", timeout=30.0)
    elif template_id == "vxlan_dc":
        if not os.path.exists(LAB_VXLAN_SCRIPT):
            raise RuntimeError(f"未找到脚本: {LAB_VXLAN_SCRIPT}")
        emit_lab_log("LAB_ACTION", ">>> [模板初始化] 正在构建数据中心 2-Spine × 3-Leaf × 3-Host 跨三层 ECMP + VXLAN (VNI 100) 拓扑...")
        res = topo_builder.run_script_with_trace(LAB_VXLAN_SCRIPT, "setup", timeout=35.0)
    else:
        raise ValueError(f"未知初始化模板: {template_id}")

    if pre_cmds:
        res["cmds"] = pre_cmds + (res.get("cmds") or [])
    return res


# ==================== Syslog 解析与查询 ====================
def parse_syslog_line(raw_line: str, idx: int) -> dict:
    clean = ANSI_ESCAPE_RE.sub("", raw_line.rstrip("\r\n"))
    m = LINE_ISO_RE.match(clean) or LINE_TRAD_RE.match(clean)
    if m:
        ts = m.group("ts")
        short_ts = ts
        if "T" in ts:
            date_part, time_part = ts.split("T", 1)
            time_part = re.sub(r"(Z|[+-]\d{2}:\d{2})$", "", time_part)
            if "." in time_part:
                sec, frac = time_part.split(".", 1)
                time_part = f"{sec}.{frac[:3]}"
            short_ts = f"{date_part} {time_part}"
        tag = m.group("tag")
        pid = m.group("pid") or ""
        msg = m.group("msg")
    else:
        short_ts = ""
        tag = "raw"
        pid = ""
        msg = clean

    lower = f"{tag} {msg}".lower()
    level = "info"
    if tag.upper() in ("LAB_ACTION", "LINK_CTRL", "TRAFFIC_CTRL", "TOPO_BUILD"):
        level = "action"
    elif any(k in lower for k in ["error", "err:", "failed", "fatal", "crit", "panic"]):
        level = "err"
    elif any(k in lower for k in ['-> "current"', "went up", "carrier changed to up", "successfully started", "selected into aggregator", "enabling port", "established", "-> full", "to full"]):
        level = "ok"
    elif any(k in lower for k in ["warn", '-> "expired"', '-> "defaulted"', '-> "disabled"', "went down", "carrier changed to down", "unselected from aggregator", "disabling port", "removed", "notification", "neighbor down"]):
        level = "warn"

    return {"id": idx, "ts": short_ts, "tag": tag, "pid": pid, "msg": msg, "level": level, "raw": clean}


def read_local_lines(include_rotated: bool, max_scan: int = 25000) -> list[str]:
    lines: list[str] = []
    paths = [SYSLOG_ROTATED, SYSLOG_PATH] if include_rotated else [SYSLOG_PATH]
    found_file = False
    for p in paths:
        if p and os.path.exists(p):
            found_file = True
            try:
                lines.extend(cmd_logger.tail_lines(p, max_scan, 8 * 1024 * 1024))
            except OSError:
                pass
    if not found_file:
        # 原生 Linux 若未装 rsyslog，自动回退通过 journalctl 读取系统日志
        try:
            proc = subprocess.run(
                ["journalctl", "-n", str(min(max_scan, 5000)), "--no-pager", "-o", "short-iso"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if proc.returncode == 0:
                lines = [ln for ln in proc.stdout.splitlines() if not ln.startswith("-- ")]
        except Exception:
            pass
    return lines[-max_scan:] if len(lines) > max_scan else lines


def read_docker_lines(container: str, max_lines: int = 5000) -> tuple[list[str], str]:
    if not SAFE_TOKEN_RE.match(container):
        return [], "非法容器名"
    try:
        proc = subprocess.run(
            ["docker", "exec", container, "tail", "-n", str(max_lines), "/var/log/syslog"],
            capture_output=True,
            text=True,
            timeout=4,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "无法读取容器日志").strip()
            return [], f"容器 {container} 未运行或无 /var/log/syslog：{err}"
        return proc.stdout.splitlines(), ""
    except Exception as e:
        return [], str(e)


_FRR_LOG_TS_RE = re.compile(r"^(\d{4})/(\d{2})/(\d{2}) (\d{2}:\d{2}:\d{2}(?:\.\d+)?) (.*)$")


def read_node_lines(name: str, include_rotated: bool) -> tuple[list[str], str]:
    """Linux 容器节点的日志：WSL syslog 里属于该节点的行（节点名、其 LAG 的 teamd_<lag>）+ 该节点 FRR 的日志文件"""
    if not SAFE_TOKEN_RE.match(name):
        return [], "非法节点名"
    keys = [re.escape(name)]
    try:
        lp = subprocess.run(["ip", "-n", name, "-j", "link", "show", "type", "team"], capture_output=True, text=True, timeout=2)
        if lp.returncode == 0 and lp.stdout.strip():
            keys += [re.escape(f"teamd_{i['ifname']}") for i in json.loads(lp.stdout) if i.get("ifname")]
    except Exception:
        pass
    node_re = re.compile(r"(?<![A-Za-z0-9_-])(" + "|".join(keys) + r")(?![A-Za-z0-9_-])")
    lines = [ln for ln in read_local_lines(include_rotated=include_rotated) if node_re.search(ln)]
    frr_log = f"/var/log/frr/{name}.log"
    warning = ""
    if os.path.exists(frr_log):
        host = os.uname().nodename
        try:
            for raw in cmd_logger.tail_lines(frr_log, 5000):
                m = _FRR_LOG_TS_RE.match(raw.rstrip("\n"))
                if m:
                    lines.append(f"{m.group(1)}-{m.group(2)}-{m.group(3)}T{m.group(4)} {host} frr-{name}: {m.group(5)}")
        except OSError as e:
            warning = f"读取 {frr_log} 失败: {e}"
    lines.sort(key=lambda ln: ln[:26] if ln[:4].isdigit() else "")
    return lines, warning


def query_logs(params: dict) -> dict:
    source = params.get("source", ["wsl"])[0]
    preset = params.get("preset", ["custom"])[0]
    keyword = params.get("q", [""])[0].strip()
    if not keyword and preset in PRESETS:
        keyword = PRESETS[preset]

    hide_noise = params.get("hide_noise", ["1"])[0] == "1"
    include_rot = params.get("rotated", ["0"])[0] == "1"
    since_ts = params.get("since_ts", [""])[0].strip()
    limit = min(max(int(params.get("limit", ["500"])[0]), 50), 3000)

    warning = ""
    if source.startswith("docker:"):
        cname = source.split(":", 1)[1] or "vs"
        raw_lines, warning = read_docker_lines(cname, max_lines=10000)
    elif source.startswith("node:"):
        raw_lines, warning = read_node_lines(source.split(":", 1)[1], include_rotated=include_rot)
    else:
        raw_lines = read_local_lines(include_rotated=include_rot)

    regex_hint = ""
    kw_re = None
    if keyword:
        try:
            kw_re = re.compile(keyword, re.IGNORECASE)
        except re.error as e:
            regex_hint = f"正则语法未闭合 ({e})，已临时按纯文本匹配"
            kw_re = re.compile(re.escape(keyword), re.IGNORECASE)

    matched = []
    for i, line in enumerate(raw_lines, start=1):
        if hide_noise and NOISE_RE.search(line):
            continue
        if kw_re and not kw_re.search(line):
            continue
        item = parse_syslog_line(line, i)
        if since_ts and item["ts"] and item["ts"] < since_ts:
            continue
        matched.append(item)

    total_matched = len(matched)
    sliced = matched[-limit:]
    return {
        "ok": True,
        "warning": warning,
        "regex_hint": regex_hint,
        "server_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "scanned": len(raw_lines),
        "matched": total_matched,
        "returned": len(sliced),
        "items": sliced,
    }


# ==================== 前端单页应用 ====================
INDEX_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>WSL & SONiC 通用网络实验工作台</title>
  <style>
    :root {
      --bg: #f4f7fb;
      --card: #ffffff;
      --navy: #0b2545;
      --blue: #1f6feb;
      --teal: #0e7c66;
      --amber: #a15c07;
      --red: #c92a2a;
      --border: #e2e8f0;
      --muted: #5c6b7a;
    }
    * { box-sizing: border-box; }
    body { margin: 0; background: var(--bg); color: #1c2834; font-family: "Microsoft YaHei", "Segoe UI", sans-serif; }
    header { background: var(--navy); color: #fff; padding: 14px 24px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }
    header h1 { margin: 0; font-size: 19px; }
    header .sub { font-size: 12px; color: #cbd5e1; margin-top: 2px; }
    .header-right { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .tpl-bar { background: rgba(255,255,255,0.1); padding: 5px 10px; border-radius: 8px; display: flex; align-items: center; gap: 8px; font-size: 13px; }
    .tpl-bar select { padding: 4px 8px; border-radius: 5px; border: none; font-size: 13px; }
    .status-pill { font-size: 12px; padding: 5px 12px; border-radius: 999px; background: rgba(255,255,255,0.14); color: #7ee0c6; font-family: Consolas, monospace; }

    main { max-width: 1480px; margin: 0 auto; padding: 14px 18px 40px; display: flex; flex-direction: column; gap: 12px; }
    .panel { background: var(--card); border-radius: 10px; padding: 12px 16px; box-shadow: 0 1px 3px rgba(11,37,69,.07); }
    .panel-head { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; margin-bottom: 10px; }
    .panel-head h2 { margin: 0; font-size: 15px; color: var(--navy); display: flex; align-items: center; gap: 8px; }
    .row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    label { font-size: 12px; color: var(--muted); font-weight: 600; }
    select, input[type="text"], input[type="number"] { padding: 6px 9px; border: 1px solid #cbd5e1; border-radius: 6px; font-size: 13px; font-family: inherit; }
    input[type="number"] { width: 88px; font-family: Consolas, monospace; }
    button { cursor: pointer; border: 1px solid #cbd5e1; background: #fff; color: #1c2834; padding: 5px 11px; border-radius: 6px; font-size: 12px; transition: all .15s; }
    button:hover:not(:disabled) { border-color: var(--blue); color: var(--blue); }
    button:disabled { opacity: 0.45; cursor: not-allowed; }
    button.primary { background: var(--blue); color: #fff; border-color: var(--blue); font-weight: 600; }
    button.primary:hover { opacity: 0.92; color: #fff; }
    button.teal { background: var(--teal); color: #fff; border-color: var(--teal); font-weight: 600; }
    button.danger { background: #fff5f5; color: var(--red); border-color: #ffa8a8; font-weight: 600; }
    button.active { background: var(--blue); color: #fff; border-color: var(--blue); font-weight: 600; }
    button.btn-mark { background: #fff6e6; border-color: #f59f00; color: var(--amber); font-weight: 600; }
    button.btn-live.on { background: #e7f6f2; border-color: var(--teal); color: var(--teal); font-weight: 600; }

    /* 拓扑与网络搭建面板 */
    .topo-canvas-wrap { background: #f8fafc; background-image: radial-gradient(#cbd5e1 1px, transparent 1px); background-size: 20px 20px; border: 1px solid var(--border); border-radius: 8px; overflow: hidden; position: relative; height: 460px; min-height: 220px; resize: vertical; cursor: grab; }
    .topo-canvas-wrap.panning { cursor: grabbing; }
    .topo-svg { display: block; width: 100%; height: 100%; user-select: none; }
    .topo-node-hdr { cursor: grab; }
    .topo-node-hdr:active { cursor: grabbing; }
    .topo-iface-row { cursor: pointer; }
    .topo-iface-row:hover rect.if-bg { fill: #e8f1fe !important; stroke: #1f6feb !important; }
    .builder-wrap { margin-top: 10px; border-top: 1px solid var(--border); padding-top: 10px; }
    .btabs { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 10px; align-items: stretch; }
    .btab-group { flex: 1 1 auto; background: #f8fafc; border: 1px solid #dbe4f0; border-left: 3.5px solid #94a3b8; border-radius: 8px; padding: 6px 9px; display: flex; flex-direction: column; gap: 5px; transition: border-color .15s, background .15s, box-shadow .15s; }
    .btab-group[data-bgroup="l1"] { border-left-color: #0284c7; }
    .btab-group[data-bgroup="l2"] { border-left-color: #0d9488; }
    .btab-group[data-bgroup="l3"] { border-left-color: #2563eb; }
    .btab-group[data-bgroup="ops"] { border-left-color: #7c3aed; }
    .btab-group.has-active { background: #f0f7ff; border-color: #93c5fd; box-shadow: 0 1px 4px rgba(15, 23, 42, 0.06); }
    .btab-group-title { font-size: 11px; font-weight: 700; color: #475569; letter-spacing: 0.02em; display: flex; align-items: center; gap: 5px; user-select: none; }
    .btab-group.has-active .btab-group-title { color: var(--navy); }
    .btab-group-btns { display: flex; flex-wrap: wrap; gap: 5px; }
    .btabs button { padding: 4px 9px; font-size: 12px; }
    .btabs button.active { background: var(--navy); border-color: var(--navy); color: #fff; }
    .btab-pane { display: none; background: #f8fafc; border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; }
    .btab-pane.active { display: block; }
    .chk-pills { display: flex; flex-wrap: wrap; gap: 6px; }
    .chk-pill { display: inline-flex; align-items: center; gap: 4px; background: #fff; border: 1px solid #cbd5e1; padding: 3px 8px; border-radius: 6px; font-size: 12px; font-family: Consolas, monospace; cursor: pointer; }
    .cmd-echo-wrap { margin-top: 10px; background: #0d1b2a; border-radius: 7px; overflow: hidden; display: none; border: 1px solid #1e3a5f; }
    .cmd-echo-head { display: flex; justify-content: space-between; align-items: center; padding: 5px 11px; background: #162a42; color: #93c5fd; font-size: 12px; font-weight: 700; }
    .cmd-echo { color: #7ee0c6; font-family: Consolas, monospace; font-size: 12px; padding: 8px 11px; white-space: pre-wrap; max-height: 220px; overflow-y: auto; margin: 0; }
    .topo-err-box { margin-top: 10px; background: #fff5f5; border: 1.5px solid #ffa8a8; border-radius: 7px; padding: 9px 12px; color: #c92a2a; font-size: 12.5px; display: none; }
    .topo-err-head { display: flex; justify-content: space-between; align-items: center; font-weight: 700; margin-bottom: 4px; gap: 8px; }
    .topo-err-body { font-family: Consolas, "Microsoft YaHei", monospace; white-space: pre-wrap; color: #7f1d1d; line-height: 1.5; }
    .res-table-wrap { max-height: 195px; overflow-y: auto; border: 1px solid #cbd5e1; border-radius: 6px; background: #fff; margin-bottom: 9px; }
    table.res-table { width: 100%; border-collapse: collapse; font-size: 12px; color: #1e293b; }
    table.res-table thead th { position: sticky; top: 0; background: #f1f5f9; color: #334155; font-weight: 700; padding: 5px 8px; border-bottom: 1px solid #cbd5e1; font-size: 11.5px; z-index: 1; }
    /* 通用表头点击排序样式（支持原始矩形 ▬ / 递增 ▲ / 递减 ▼） */
    th.sortable-th { cursor: pointer; user-select: none; transition: background .12s, color .12s; }
    table.res-table thead th.sortable-th:hover,
    table.cap-table thead th.sortable-th:hover { background: #dbeafe; color: #1d4ed8; }
    .log-box thead th.sortable-th:hover { background: #1e3a5f; color: #e2e8f0; }
    .th-sort-wrap { display: inline-flex; align-items: center; gap: 4px; vertical-align: middle; }
    .sort-ico { display: inline-flex; align-items: center; justify-content: center; width: 12px; height: 12px; color: #94a3b8; opacity: 0.78; flex-shrink: 0; transition: color .12s, opacity .12s; }
    .sort-ico svg { width: 10px; height: 10px; fill: currentColor; display: block; }
    th.sortable-th.sort-active { color: #1f6feb !important; }
    th.sortable-th.sort-active .sort-ico { color: #1f6feb; opacity: 1; }
    .log-box thead th.sortable-th.sort-active { color: #38bdf8 !important; }
    .log-box thead th.sortable-th.sort-active .sort-ico { color: #38bdf8; opacity: 1; }
    table.res-table tbody tr { border-bottom: 1px solid #e2e8f0; background: #fff; }
    table.res-table tbody tr:hover { background: #f0f7ff; }
    table.res-table td { padding: 4px 8px; vertical-align: middle; font-family: Consolas, "Microsoft YaHei", monospace; color: #1e293b; }
    .edit-banner { background: #e8f1fe; border: 1px solid #93c5fd; color: #0b2545; padding: 5px 10px; border-radius: 6px; font-size: 12px; margin-bottom: 7px; display: none; align-items: center; justify-content: space-between; gap: 8px; }
    .route-list { margin-top: 8px; font-family: Consolas, monospace; font-size: 12px; color: #334155; display: flex; flex-wrap: wrap; gap: 6px; }
    .route-tag { background: #fff; border: 1px solid #cbd5e1; border-radius: 5px; padding: 2px 8px; display: inline-flex; align-items: center; gap: 6px; }

    /* 接口监控网格 */
    .cnt-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(225px, 1fr)); gap: 8px; margin-top: 10px; }
    .cnt-card { border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px; background: #f8fafc; font-size: 12px; position: relative; }
    .cnt-card.down { background: #fff5f5; border-color: #ffc9c9; }
    .cnt-card.missing { opacity: 0.6; border-style: dashed; }
    .cnt-top { display: flex; justify-content: space-between; align-items: center; gap: 4px; margin-bottom: 4px; }
    .cnt-title { font-weight: 700; color: var(--navy); font-family: Consolas, monospace; font-size: 13px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .cnt-scope { font-size: 11px; color: var(--muted); font-family: Consolas, monospace; }
    .badge-up { background: #d3f9d8; color: #2b8a3e; padding: 1px 6px; border-radius: 99px; font-size: 11px; font-weight: 700; }
    .badge-down { background: #ffe3e3; color: #c92a2a; padding: 1px 6px; border-radius: 99px; font-size: 11px; font-weight: 700; }
    .cnt-pps { font-family: Consolas, monospace; font-size: 14px; font-weight: 700; color: var(--blue); margin: 4px 0 2px; }
    .cnt-bar-bg { height: 5px; background: #e2e8f0; border-radius: 3px; overflow: hidden; margin: 4px 0; }
    .cnt-bar-fill { height: 100%; background: var(--teal); transition: width .25s; }
    .cnt-foot { display: flex; justify-content: space-between; align-items: center; margin-top: 5px; gap: 4px; }
    .cnt-sub { font-family: Consolas, monospace; color: var(--muted); font-size: 11px; }
    .mini-btn { padding: 2px 6px; font-size: 11px; border-radius: 4px; }
    .mini-btn.down-act { color: var(--amber); border-color: #ffd8a8; background: #fff9db; }
    .mini-btn.up-act { color: var(--teal); border-color: #96f2d7; background: #e6fcf5; }
    .mini-btn.cap-act { color: #5f3dc4; border-color: #d0bfff; background: #f3f0ff; font-weight: 600; }
    .mini-btn.cap-act:hover { background: #e5dbff; color: #5f3dc4; border-color: #9775fa; }
    .mini-btn.cap-stop { color: #c92a2a; border-color: #ffa8a8; background: #ffe3e3; font-weight: 700; animation: capPulse 1.3s infinite; }
    .cnt-card.capturing { border-color: #7950f2; box-shadow: 0 0 0 2px rgba(121,80,242,0.18); background: #faf8ff; }
    @keyframes capPulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.62; } }
    .mini-del { border: none; background: transparent; color: #94a3b8; font-size: 14px; padding: 0 4px; line-height: 1; }
    .mini-del:hover { color: var(--red); }

    /* 接口抓包与协议分析器 (Wireshark 风格双栏拆解) */
    .cap-drawer { display: none; margin-top: 12px; border-top: 1.5px dashed #cbd5e1; padding-top: 12px; }
    .cap-drawer.open { display: block; }
    .cap-box { background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 9px; padding: 10px 12px; }
    .cap-preset-bar { display: flex; flex-wrap: wrap; gap: 5px; align-items: center; margin-top: 7px; font-size: 12px; }
    .cap-preset-btn { padding: 2px 8px; font-size: 11.5px; border-radius: 99px; background: #fff; border: 1px solid #cbd5e1; color: #334155; }
    .cap-preset-btn:hover, .cap-preset-btn.active { background: #eef2ff; border-color: #6366f1; color: #4338ca; font-weight: 700; }
    .cap-status-bar { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; margin: 9px 0 7px; padding: 6px 10px; background: #fff; border: 1px solid #e2e8f0; border-radius: 7px; font-size: 12px; }
    .cap-proto-pills { display: flex; flex-wrap: wrap; gap: 5px; align-items: center; }
    .cap-proto-pill { padding: 2px 8px; border-radius: 99px; font-size: 11px; font-family: Consolas, monospace; cursor: pointer; border: 1px solid #cbd5e1; background: #f8fafc; color: #334155; font-weight: 600; }
    .cap-proto-pill.active { background: var(--navy); color: #fff; border-color: var(--navy); }
    .cap-table-wrap { max-height: 245px; min-height: 120px; overflow-y: auto; resize: vertical; border: 1px solid #cbd5e1; border-radius: 7px; background: #fff; }
    table.cap-table { width: 100%; border-collapse: collapse; font-family: Consolas, "Microsoft YaHei", monospace; font-size: 12px; color: #1e293b; }
    table.cap-table thead th { position: sticky; top: 0; background: #e2e8f0; color: #0f172a; font-weight: 700; padding: 5px 8px; border-bottom: 1px solid #cbd5e1; font-size: 11.5px; z-index: 2; white-space: nowrap; }
    table.cap-table tbody tr { border-bottom: 1px solid #edf2f7; cursor: pointer; background: #fff; }
    table.cap-table tbody tr.pkt-lacp { background: #f5f0ff; }
    table.cap-table tbody tr.pkt-arp { background: #fffbeb; }
    table.cap-table tbody tr.pkt-icmp { background: #fff0f6; }
    table.cap-table tbody tr.pkt-routing { background: #e6fcf5; }
    table.cap-table tbody tr.pkt-vxlan { background: #eef2ff; }
    table.cap-table tbody tr.pkt-tcp { background: #eff6ff; }
    table.cap-table tbody tr.pkt-udp { background: #f0f9ff; }
    table.cap-table tbody tr.pkt-l2 { background: #f8fafc; }
    table.cap-table tbody tr:hover { filter: brightness(0.96); }
    table.cap-table tbody tr.selected { background: #1f6feb !important; color: #fff !important; }
    table.cap-table tbody tr.selected td, table.cap-table tbody tr.selected .proto-tag { color: #fff !important; border-color: rgba(255,255,255,0.45) !important; background: transparent !important; }
    table.cap-table td { padding: 3.5px 8px; vertical-align: middle; white-space: nowrap; color: #1e293b; }
    table.cap-table td.col-info { white-space: normal; word-break: break-all; line-height: 1.35; }
    .proto-tag { display: inline-block; padding: 0 6px; border-radius: 4px; font-weight: 700; font-size: 11px; border: 1px solid rgba(0,0,0,0.12); background: rgba(255,255,255,0.7); }
    .cap-detail-grid { display: grid; grid-template-columns: 1.25fr 1fr; gap: 8px; margin-top: 8px; }
    @media (max-width: 960px) { .cap-detail-grid { grid-template-columns: 1fr; } }
    .cap-layer-box { background: #fff; border: 1px solid #cbd5e1; border-radius: 7px; padding: 8px 10px; max-height: 250px; overflow-y: auto; font-size: 12px; }
    .cap-layer-item { margin-bottom: 6px; border: 1px solid #e2e8f0; border-radius: 5px; overflow: hidden; }
    .cap-layer-hdr { background: #f1f5f9; color: #0b2545; font-weight: 700; padding: 4px 8px; cursor: pointer; font-family: Consolas, "Microsoft YaHei", monospace; display: flex; justify-content: space-between; }
    .cap-layer-fields { padding: 5px 10px; font-family: Consolas, "Microsoft YaHei", monospace; color: #334155; font-size: 11.5px; line-height: 1.5; background: #fff; }
    .cap-hex-box { background: #0d1b2a; color: #a5f3fc; border: 1px solid #1e3a5f; border-radius: 7px; padding: 8px 10px; max-height: 250px; overflow-y: auto; font-family: Consolas, "Courier New", monospace; font-size: 11.5px; line-height: 1.45; white-space: pre; margin: 0; }

    /* 发流面板 */
    .tf-status { font-size: 12px; font-family: Consolas, monospace; padding: 3px 10px; border-radius: 99px; background: #f1f5f9; color: var(--muted); }
    .tf-status.running { background: #d3f9d8; color: #2b8a3e; font-weight: 700; }
    .field { display: flex; align-items: center; gap: 5px; }

    /* 日志区 */
    #searchInput { min-width: 300px; flex: 1; font-family: Consolas, "Courier New", monospace; color: #0b2545; background: #f8fafc; }
    #searchInput:focus { outline: none; border-color: var(--blue); background: #fff; }
    .regex-tip { font-size: 12px; color: var(--muted); background: #f8fafc; border: 1px dashed #cbd5e1; border-radius: 6px; padding: 6px 10px; margin-top: 8px; display: flex; flex-wrap: wrap; gap: 12px; align-items: center; }
    .regex-tip code { font-family: Consolas, monospace; color: var(--blue); background: #e8f1fe; padding: 1px 5px; border-radius: 4px; cursor: pointer; }
    .regex-err { color: var(--amber); font-weight: 600; margin-left: auto; }
    .warn-banner { display: none; background: #fff6e6; color: var(--amber); border: 1px solid #ffd8a8; padding: 8px 12px; border-radius: 8px; font-size: 13px; }

    .log-box { background: #0d1b2a; color: #e2e8f0; border-radius: 10px; overflow: hidden; box-shadow: 0 2px 6px rgba(11,37,69,.12); }
    .log-table-wrap { max-height: 56vh; overflow-y: auto; font-family: Consolas, "Courier New", monospace; font-size: 13px; line-height: 1.48; }
    table { width: 100%; border-collapse: collapse; }
    thead th { position: sticky; top: 0; background: #162a42; color: #94a3b8; text-align: left; padding: 7px 10px; font-size: 12px; border-bottom: 1px solid #233b57; z-index: 1; }
    tbody tr { border-bottom: 1px solid rgba(255,255,255,0.04); }
    tbody tr:hover { background: rgba(255,255,255,0.06); }
    td { padding: 4px 10px; vertical-align: top; }
    td.ts { width: 190px; white-space: nowrap; color: #94a3b8; }
    td.tag { width: 205px; white-space: nowrap; color: #7dd3fc; font-weight: 600; }
    td.tag .pid { color: #64748b; font-weight: 400; }
    td.msg { word-break: break-all; white-space: pre-wrap; }
    tr.lv-ok td.msg { color: #6ee7b7; }
    tr.lv-warn { background: rgba(245, 159, 0, 0.08); }
    tr.lv-warn td.msg { color: #fcd34d; }
    tr.lv-err { background: rgba(224, 49, 49, 0.14); }
    tr.lv-err td.msg { color: #fca5a5; font-weight: 600; }
    tr.lv-action { background: rgba(59, 130, 246, 0.24); border-top: 1px solid #3b82f6; border-bottom: 1px solid #3b82f6; }
    tr.lv-action td.tag { color: #c084fc; }
    tr.lv-action td.msg { color: #ffffff; font-weight: 700; }
    mark { background: #f59f00; color: #0b2545; padding: 0 2px; border-radius: 2px; }
    .empty { padding: 28px; text-align: center; color: #94a3b8; font-size: 13px; }

    /* 模板加载冲突/清空确认弹窗 */
    .tpl-modal-mask { display: none; position: fixed; inset: 0; background: rgba(15, 23, 42, 0.52); z-index: 9999; align-items: center; justify-content: center; padding: 16px; }
    .tpl-modal-mask.open { display: flex; }
    .tpl-modal-box { background: #ffffff; border-radius: 12px; max-width: 540px; width: 100%; padding: 18px 20px; box-shadow: 0 20px 45px rgba(15, 23, 42, 0.28); border: 1px solid #cbd5e1; color: #1e293b; }
    .tpl-modal-box h3 { margin: 0 0 10px; font-size: 16px; color: #0b2545; display: flex; align-items: center; gap: 6px; }
    .tpl-modal-desc { font-size: 13px; line-height: 1.6; color: #334155; margin-bottom: 12px; }
    .tpl-modal-conflict { background: #fff7ed; border: 1px solid #fdba74; color: #9a3412; padding: 8px 10px; border-radius: 7px; font-size: 12.5px; margin-bottom: 12px; }
    .tpl-modal-actions { display: flex; flex-direction: column; gap: 8px; }
    .tpl-modal-actions button { padding: 8px 12px; font-size: 13px; font-weight: 600; text-align: left; border-radius: 7px; cursor: pointer; }

    /* 第 10 页签：M-LAG 双活实验 */
    .ml-toolbar { margin-bottom: 8px; }
    .ml-badge { font-size: 12px; padding: 3px 10px; border-radius: 99px; background: #f1f5f9; color: var(--muted); font-weight: 700; }
    .ml-badge.ok { background: #d3f9d8; color: #2b8a3e; }
    .ml-badge.warn { background: #fff3bf; color: #a15c07; }
    .ml-badge.bad { background: #ffe3e3; color: #c92a2a; }
    .ml-ts { font-size: 11px; color: var(--muted); font-family: Consolas, monospace; }
    .ml-box { background: #fff; border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px; margin-bottom: 8px; font-size: 12px; min-width: 0; }
    .ml-box-head { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; font-weight: 700; color: var(--navy); margin-bottom: 6px; font-size: 13px; }
    .ml-hint { font-weight: 400; color: var(--muted); font-size: 11.5px; }
    .ml-err { background: #fff5f5; border: 1px solid #ffa8a8; color: #c92a2a; border-radius: 7px; padding: 7px 10px; margin-bottom: 8px; font-size: 12px; white-space: pre-wrap; }
    .ml-warn-line { margin-top: 6px; color: #a15c07; background: #fff9db; border: 1px solid #ffe066; border-radius: 6px; padding: 4px 8px; }
    .ml-top { display: grid; grid-template-columns: minmax(300px, 1.1fr) 1fr 1fr; gap: 8px; margin-bottom: 8px; }
    .ml-grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-bottom: 8px; }
    @media (max-width: 1180px) { .ml-top, .ml-grid2 { grid-template-columns: 1fr; } }
    .ml-top > .ml-box, .ml-grid2 > .ml-box { margin-bottom: 0; }
    .ml-svg { width: 100%; height: auto; display: block; }
    .ml-svg text { text-anchor: middle; font-family: Consolas, "Microsoft YaHei", monospace; pointer-events: none; }
    .ml-svg text.nm { font-size: 13px; font-weight: 700; fill: #0b2545; }
    .ml-svg text.sub { font-size: 10.5px; fill: #475569; }
    .ml-svg text.lbl { font-size: 10px; fill: #64748b; }
    .ml-svg .ml-node rect { fill: #f8fafc; stroke: #94a3b8; stroke-width: 1.5; }
    .ml-svg .ml-node.active rect { fill: #e6fcf5; stroke: #0e7c66; }
    .ml-svg .ml-node.standby rect { fill: #e7f5ff; stroke: #1c7ed6; }
    .ml-svg .ml-node.off rect { fill: #fff5f5; stroke: #e03131; stroke-dasharray: 5 3; }
    .ml-svg line.ml-link { stroke-width: 3; cursor: pointer; }
    .ml-svg line.ml-link:hover { stroke-width: 6; }
    .ml-svg line.up { stroke: #2f9e44; }
    .ml-svg line.ka.up { stroke: #7048e8; }
    .ml-svg line.down { stroke: #e03131; stroke-dasharray: 6 4; }
    .ml-svg line.idle { stroke: #cbd5e1; cursor: default; }
    .ml-kv { display: grid; grid-template-columns: 96px 1fr; gap: 3px 8px; font-family: Consolas, "Microsoft YaHei", monospace; font-size: 12px; line-height: 1.5; }
    .ml-kv > div:nth-child(odd) { color: var(--muted); }
    .ml-tag { display: inline-block; padding: 0 6px; border-radius: 4px; font-size: 11px; font-weight: 700; line-height: 1.6; }
    .ml-tag.ok { background: #d3f9d8; color: #2b8a3e; }
    .ml-tag.bad { background: #ffe3e3; color: #c92a2a; }
    .ml-tag.warn { background: #fff3bf; color: #a15c07; }
    .ml-tag.info { background: #e7f5ff; color: #1864ab; }
    .ml-tag.mute { background: #f1f5f9; color: #64748b; }
    table.ml-table { width: 100%; border-collapse: collapse; font-size: 12px; color: #1e293b; }
    table.ml-table th { position: sticky; top: 0; z-index: 1; background: #f1f5f9; color: #334155; padding: 4px 6px; text-align: left; font-size: 11.5px; border-bottom: 1px solid #cbd5e1; }
    table.ml-table td { padding: 3px 6px; border-bottom: 1px solid #edf2f7; font-family: Consolas, "Microsoft YaHei", monospace; vertical-align: top; color: #1e293b; word-break: break-all; }
    table.ml-table tbody tr:hover { background: #f8fafc; }
    table.ml-table tr.diff td { background: #fff9db; }
    table.ml-table td.note { color: #a15c07; font-family: "Microsoft YaHei", sans-serif; font-size: 11.5px; word-break: normal; }
    .ml-sc-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(330px, 1fr)); gap: 8px; }
    .ml-sc { border: 1px solid var(--border); border-radius: 7px; padding: 7px 9px; background: #f8fafc; }
    .ml-sc.active { border-color: #f59f00; background: #fff9db; }
    .ml-sc-title { display: flex; justify-content: space-between; align-items: center; gap: 6px; font-weight: 700; color: var(--navy); margin-bottom: 4px; }
    .ml-sc ul { margin: 0; padding-left: 16px; color: #334155; line-height: 1.5; font-size: 11.5px; }
    .ml-job-bar { height: 6px; background: #e2e8f0; border-radius: 3px; overflow: hidden; margin: 5px 0; }
    .ml-job-fill { height: 100%; background: var(--teal); transition: width .3s; }
    .ml-steps { max-height: 150px; overflow-y: auto; font-family: Consolas, "Microsoft YaHei", monospace; font-size: 11.5px; line-height: 1.5; }
    .ml-steps .error { color: #c92a2a; font-weight: 700; }
    .ml-steps .warn { color: #a15c07; }
    .ml-steps .done { color: #2b8a3e; font-weight: 700; }
    .ml-steps .info { color: #64748b; }
    .ml-log { background: #0d1b2a; color: #cbd5e1; border-radius: 6px; padding: 6px 8px; max-height: 300px; overflow: auto; font-family: Consolas, monospace; font-size: 11px; line-height: 1.4; white-space: pre-wrap; word-break: break-all; margin: 0; }
    .ml-events { max-height: 170px; overflow-y: auto; }
    .ml-events div { font-family: Consolas, "Microsoft YaHei", monospace; font-size: 11.5px; padding: 1px 0; color: #334155; }
    .ml-events span.t { color: #94a3b8; margin-right: 8px; }
    .ml-note { background: #f8fafc; border: 1px dashed #cbd5e1; border-radius: 7px; padding: 7px 10px; font-size: 11.5px; color: #475569; line-height: 1.7; }
    .ml-note b { color: var(--navy); }
  </style>
</head>
<body>
  <div class="tpl-modal-mask" id="tplLoadModal">
    <div class="tpl-modal-box">
      <h3 id="tplModalTitle">🚀 加载配置并搭建拓扑</h3>
      <div class="tpl-modal-desc" id="tplModalDesc"></div>
      <div class="tpl-modal-conflict" id="tplModalConflict" style="display:none;"></div>
      <div class="tpl-modal-actions">
        <button id="tplActClearBuild" class="teal" style="background:#0e7c66;color:#fff;border:1px solid #096350;">🧹 清空原有实验节点并全新搭建（推荐 · 自动备份旧拓扑快照）</button>
        <button id="tplActMergeBuild" class="primary" style="background:#eff6ff;color:#1d4ed8;border:1px solid #93c5fd;">保留现有节点，合并搭建（不覆盖同名节点）</button>
        <button id="tplActCancel" style="background:#fff;color:#64748b;border:1px solid #e2e8f0;text-align:center;">取消</button>
      </div>
    </div>
  </div>
  <header>
    <div>
      <h1>WSL & 容器 通用网络实验工作台</h1>
      <div class="sub">
        通用接口速率监控 · 自定义多流发包器 · 实时正则 Syslog
        <span style="margin-left:10px;opacity:.92;">| <a href="/docs/" target="_blank" style="color:white">工作台使用说明</a></span>
      </div>
    </div>
    <div class="header-right">
      <!--COMPONENT_PANEL-->
      <div class="tpl-bar">
        <label for="tplSelect">实验模板</label>
        <select id="tplSelect" style="max-width:min(440px,60vw)">
          <option value="">选择实验或已保存的环境…</option>
          <optgroup label="内置实验">
          <option value="vxlan_dc">模板：数据中心VXLAN（2-Spine × 3-Leaf × 3-Host · ECMP+VNI100）</option>
          <option value="l2_dc_vlan">模板：二层数据中心（双交换机 LACP Trunk + VLAN 10/20）</option>
          <option value="lab_a_multi">模板：实验 A（sw ↔ peer 双线 LAG · 32流负载均衡）</option>
          <option value="lab_a_single">模板：实验 A（单流对照 · 1条流固定走单线）</option>
          <option value="lab_b_vs">实验 B · SONiC ↔ 服务器双链路 LACP · VLAN 20</option>
          <option value="lab_c">实验 C · M-LAG 双活（双 Leaf + Spine + 三台服务器）</option>
          <option value="lldp_vs">LLDP B · 双 SONiC VS 四链路</option>
          </optgroup>
        </select>
        <button id="applyTplBtn" class="primary">搭建 / 恢复</button>
        <button id="delTopoTplBtn" class="danger" disabled>删除模板</button>
      </div>
      <div class="status-pill" id="statusPill">连接中...</div>
    </div>
  </header>

  <main>
    <!-- 0. 实时网络拓扑图 & 在线网络搭建面板 -->
    <section class="panel">
      <div class="panel-head">
        <h2>
          🗺️ 实时网络拓扑与在线搭建
          <span style="font-weight:400;font-size:12px;color:#5c6b7a;">（拖节点任意摆放 · 拖空白背景平移画布 · Ctrl+滚轮缩放 · 右下角可拉高画布）</span>
        </h2>
        <div class="row">
          <label>拓扑分组：</label>
          <select id="topoGroupSel"><option value="all">全部连通组</option></select>
          <label><input type="checkbox" id="hideIdleHostChk" checked> 隐藏无连线 host</label>
          <label title="sonic-vs 容器内未启用、未加入聚合口 / 网桥、也没有 IP 的 EthernetX 口不在节点上显示"><input type="checkbox" id="hideIdleTapChk" checked> 隐藏未用 EthernetX</label>
          <button id="fitViewBtn" title="自动缩放并居中显示当前所有节点">🎯 适配视野</button>
          <button id="zoomOutBtn" title="缩小">➖</button>
          <span id="zoomLabel" style="font-size:12px;font-family:Consolas,monospace;min-width:38px;text-align:center;">100%</span>
          <button id="zoomInBtn" title="放大">➕</button>
          <button id="undoCanvasBtn" disabled title="暂无可回退的画布修改 (快捷键 Ctrl+Z)">↩️ 回退</button>
          <button id="resetLayoutBtn" title="重新自动网格排布节点">📐 自动排布</button>
          <button id="toggleBuilderBtn" class="active">🛠️ 网络搭建工具栏</button>
          <button id="exportTopoBtn" title="将当前 netns / veth / LAG / Bridge / IP / 路由 / FRR 导出为可重放 Shell 脚本">📥 导出 .sh</button>
          <button id="clearTopoBtn" class="danger" title="一键清理实验拓扑节点（清空前会自动生成备份快照，绝不误删 WSL 宿主机网卡）">🗑️ 一键清空拓扑</button>
        </div>
      </div>

      <!-- 拓扑模板保存与加载栏 -->
      <div class="row" style="margin-bottom:10px;padding:7px 10px;background:#f8fafc;border:1px solid var(--border);border-radius:8px;">
        <label style="color:var(--navy);">💾 保存当前拓扑：</label>
        <input type="text" id="saveTplNameInput" placeholder="输入模板名，如 Spine-Leaf 实验" style="width:185px;">
        <label title="勾选后仅保存上方「拓扑分组」当前选中的那一组节点；不勾选则保存当前全部实验节点"><input type="checkbox" id="saveOnlyGroupChk"> 仅存当前分组</label>
        <button id="saveTopoTplBtn" class="primary">💾 保存模板</button>

        <span id="tplResult" role="status" style="white-space:pre-wrap;overflow-wrap:anywhere;flex:1;min-width:200px">保存节点、连线、配置和界面参数，随后从顶部「实验模板」恢复。不会自动启动发流或抓包。</span>
      </div>

      <div class="topo-canvas-wrap" id="topoCanvasWrap">
        <svg id="topoSvg" class="topo-svg"></svg>
      </div>

      <div class="builder-wrap" id="builderWrap">
        <div class="btabs" id="builderTabs">
          <div class="btab-group has-active" data-bgroup="l1">
            <div class="btab-group-title">一 · L1 拓扑底座（节点与连线）</div>
            <div class="btab-group-btns">
              <button data-btab="ns" class="active">1. 📦 节点管理 (netns / 容器)</button>
              <button data-btab="veth">2. 🔌 连线管理 (veth / 端口)</button>
            </div>
          </div>
          <div class="btab-group" data-bgroup="l2">
            <div class="btab-group-title">二 · L2 二层交换与双活协议</div>
            <div class="btab-group-btns">
              <button data-btab="lag">3. 🔗 链路聚合与网桥 (LAG / Bridge)</button>
              <button data-btab="vlan">4. 🏷️ 二层 VLAN 与 MAC 表</button>
              <button data-btab="lldp">5. 🛰️ LLDP 邻居与 TLV</button>
              <button data-btab="mclag">6. 🛡️ M-LAG 双活实验 (sonic-vs)</button>
            </div>
          </div>
          <div class="btab-group" data-bgroup="l3">
            <div class="btab-group-title">三 · L3 三层路由与隧道 Overlay</div>
            <div class="btab-group-btns">
              <button data-btab="ip">7. 🌐 IP 地址 / 静态路由 / ECMP</button>
              <button data-btab="routing">8. 🧭 OSPF / BGP 动态路由</button>
              <button data-btab="ipadv">9. 🧰 高阶网络工具 (ARP / VXLAN / VRF / 策略)</button>
            </div>
          </div>
          <div class="btab-group" data-bgroup="ops">
            <div class="btab-group-title">四 · 诊断、研发与自动化测试</div>
            <div class="btab-group-btns">
              <button data-btab="ping">10. 🏓 Ping 连通性测试</button>
              <button data-btab="cmdlog">11. 📜 控制台与命令日志</button>
              <button data-btab="build">12. 🔧 编译与版本管理</button>
              <button data-btab="issu">13. ♨️ ISSU 无损升级</button>
              <!-- 新功能页签按所属分层放入对应分组；测试中心始终排在最后一组末尾。 -->
              <button data-btab="tests">14. 🧪 自动化测试中心</button>
            </div>
          </div>
        </div>

        <!--TEST_PANEL-->
        <!--LLDP_PANEL-->
        <!--BUILD_PANEL-->
        <!--ISSU_PANEL-->
        <!-- Tab 1: Namespace -->
        <div class="btab-pane active" id="btab-ns">
          <!--DEVICE_PANEL-->
          <div id="recoveryBanner" style="display:none;background:#fff7ed;border:1px solid #fdba74;border-radius:7px;padding:7px 10px;margin-bottom:8px;font-size:12.5px;line-height:1.6;">
            <span id="recoveryText"></span>
            <span class="row" style="margin-top:4px;">
              <button id="recoveryRestoreBtn" class="primary">↺ 按快照一键恢复</button>
              <button id="recoveryDismissBtn">忽略</button>
            </span>
          </div>
          <div class="res-table-wrap">
            <table class="res-table">
              <thead>
                <tr>
                  <th>节点标识</th>
                  <th>类型</th>
                  <th>网口统计与列表</th>
                  <th>已配 IPv4 地址</th>
                  <th>关联依赖 (连线 / 聚合 / 协议进程)</th>
                  <th style="width:175px;">操作</th>
                </tr>
              </thead>
              <tbody id="nsCrudTableBody"></tbody>
            </table>
          </div>
          <div class="edit-banner" id="nsEditBanner">
            <span>✏️ 正在重命名节点 <b id="nsEditOldLabel"></b> ➔ 新名称：<input type="text" id="nsEditNewInput" style="width:140px;font-family:Consolas,monospace;padding:3px 7px;"></span>
            <span class="row">
              <button id="nsSaveRenameBtn" class="primary">保存重命名</button>
              <button id="nsCancelRenameBtn">取消</button>
            </span>
          </div>
          <div class="row">
            <label>新建命名空间：</label>
            <input type="text" id="newNsName" placeholder="例如 r1、leaf1、host1" style="width:160px;font-family:Consolas,monospace;">
            <button id="createNsBtn" class="primary">+ 创建 netns</button>

            <span style="margin:0 10px;color:#cbd5e1;">|</span>
            <label>快捷删除：</label>
            <select id="delNsSel"></select>
            <button id="deleteNsBtn" class="danger">删除选中 netns</button>
          </div>
          <div class="row" style="margin-top:6px;padding-top:6px;border-top:1px dashed #cbd5e1;">
            <label>新建容器节点：</label>
            <input type="text" id="newCtrName" placeholder="例如 leaf3、web1" style="width:120px;font-family:Consolas,monospace;">
            <select id="newCtrKind">
              <option value="sonic">sonic-vs 交换机</option>
              <option value="linux">Linux 主机（服务器 / 路由器）</option>
            </select>
            <label>镜像：</label>
            <select id="newCtrImage" style="min-width:210px;"></select>
            <button id="createCtrBtn" class="primary">+ 创建容器节点</button>
            <span id="ctrBusyInfo" style="font-size:12px;color:#b45309;font-weight:600;"></span>
          </div>
          <div style="font-size:11.5px;color:#64748b;margin-top:4px;line-height:1.6;">
            sonic 节点：先建网络壳 → 第 2 页签连线（端口留空自动分配 eth1、eth2…，依次对应 Ethernet0、Ethernet4…）→ 节点表点「启动 SONiC」（约 20~40 秒）。
            SONiC 启动后再接的线要点「保存并重启」才生效；sonic 节点上的端口 / IP / 路由 / 聚合 / VLAN / VXLAN / BGP / OSPF 一律走 SONiC 的 config 命令、CONFIG_DB 与容器内 vtysh，
            「♨ swss 热重启」只重启 orchagent 与各 cfgmgr，用来验证转发不中断。<br>
            Linux 节点：容器网络经 ip netns 句柄接入，teamd LAG、网桥、FRR、抓包、打流等用法与 netns 节点相同；控制台可选「容器内执行」。<br>
            自建的 netns / 容器节点在每次修改后约 20 秒自动存成模板「🔄 [自动快照]」（存在 Windows 盘上）；WSL 重启后这里会提示按快照一键恢复。
          </div>
        </div>

        <!-- Tab 2: veth 连线与接口 -->
        <div class="btab-pane" id="btab-veth">
          <div class="res-table-wrap">
            <table class="res-table">
              <thead>
                <tr>
                  <th>本端 (节点 / 接口)</th>
                  <th>状态</th>
                  <th>对端 (节点 / 接口) 或类型</th>
                  <th>两端 IPv4 / MTU</th>
                  <th>上层归属依赖 (Master / 子接口)</th>
                  <th style="width:175px;">操作</th>
                </tr>
              </thead>
              <tbody id="vethCrudTableBody"></tbody>
            </table>
          </div>
          <div class="edit-banner" id="vethEditBanner">
            <span class="row">
              ✏️ 修改连线/接口 <b id="vethEditOriginLabel"></b>：
              <label>本端新名：</label><input type="text" id="vethEditNewA" style="width:105px;font-family:Consolas,monospace;padding:3px 6px;">
              <span id="vethEditPeerSpan" class="row">
                <label>对端新名：</label><input type="text" id="vethEditNewB" style="width:105px;font-family:Consolas,monospace;padding:3px 6px;">
              </span>
              <label>MTU：</label><input type="number" id="vethEditMtu" value="1500" min="576" max="9216" style="width:76px;padding:3px 6px;">
              <label>状态：</label>
              <select id="vethEditState" style="padding:3px 6px;">
                <option value="">保持不变</option>
                <option value="up">设为 UP</option>
                <option value="down">设为 DOWN</option>
              </select>
            </span>
            <span class="row">
              <button id="vethSaveEditBtn" class="primary">保存修改</button>
              <button id="vethCancelEditBtn">取消</button>
            </span>
          </div>
          <div class="row" style="margin-bottom:8px;">
            <label id="linkKind">虚拟网线 (veth pair)：</label>
            <select id="vethScopeA"></select>
            <input type="text" id="vethIfA" placeholder="接口A (如 eth0)" value="eth0" style="width:125px;font-family:Consolas,monospace;">
            <span style="font-weight:700;color:#1f6feb;">⟷</span>
            <select id="vethScopeB"></select>
            <input type="text" id="vethIfB" placeholder="接口B (如 eth0)" value="eth0" style="width:125px;font-family:Consolas,monospace;">
            <label title="如果要拿去组 teamd LAG，可取消勾选或交给组 LAG 功能自动先 down"><input type="checkbox" id="vethAutoUp" checked> 立即设为 UP</label>
            <button id="createVethBtn" class="primary">+ 创建连线</button>
            <button id="cancelWire" type="button" hidden>取消编辑</button>
            <datalist id="linkPortsA"></datalist><datalist id="linkPortsB"></datalist>
          </div>
          <div id="linkMessage" role="status" style="font-size:12px;margin-bottom:8px;color:var(--navy)"></div>
          <div id="wirePlans" class="res-table-wrap" hidden></div>
          <!--WIRE_PANEL-->
          <!--ENDPOINT_PLAN-->
          <div class="row">
            <label>快捷删口（veth / bridge / team）：</label>
            <select id="delIfScope"></select>
            <select id="delIfName"></select>
            <button id="deleteIfBtn" class="danger">删除该接口</button>
          </div>
        </div>

        <!-- Tab 3: IP 与三层静态路由 (支持 ECMP 多路径) -->
        <div class="btab-pane" id="btab-ip">
          <div class="row" style="justify-content:space-between;margin-bottom:5px;">
            <span style="font-size:12px;font-weight:700;color:var(--navy);">📋 已配置接口 IPv4 与 三层/ECMP 路由总览表（可点击行右侧直接修改或删除）</span>
            <label><input type="checkbox" id="ipTableAllScopesChk" checked> 显示全部节点（取消勾选则仅看下方当前选中空间）</label>
          </div>
          <div class="res-table-wrap" style="max-height:210px;">
            <table class="res-table">
              <thead>
                <tr>
                  <th>类别</th>
                  <th>所属节点</th>
                  <th>接口 / 目的网段</th>
                  <th>地址明细 / 下一跳 (含 ECMP 多路径)</th>
                  <th>状态 / 协议来源</th>
                  <th style="width:140px;">操作</th>
                </tr>
              </thead>
              <tbody id="ipRouteCrudTableBody"></tbody>
            </table>
          </div>
          <div class="edit-banner" id="ipRouteEditBanner">
            <span id="ipRouteEditLabel">✏️ 正在修改条目...</span>
            <button id="ipRouteCancelEditBtn">退出修改模式</button>
          </div>

          <!-- 区块 ①：接口 IPv4 配置 -->
          <div style="background:#fff;border:1px solid #e2e8f0;border-radius:7px;padding:8px 10px;margin-bottom:8px;">
            <div style="font-size:12px;font-weight:700;color:#1f6feb;margin-bottom:6px;">① 配置网口 IPv4 地址（含 lo 环回口）</div>
            <div class="row">
              <label>所在节点：</label>
              <select id="ipScopeSel"></select>
              <label>目标网口：</label>
              <select id="ipIfaceSel"></select>
              <label>IPv4/掩码：</label>
              <input type="text" id="ipCidrInput" placeholder="如 10.0.1.1/24 或 1.1.1.1/32" value="10.0.1.1/24" style="width:165px;font-family:Consolas,monospace;">
              <button id="ipReplaceBtn" class="primary">设置覆盖 (replace)</button>
              <button id="ipAddBtn">+ 追加多 IP</button>
              <button id="ipFlushBtn" class="danger">清空该口 IP</button>
            </div>
          </div>

          <!-- 区块 ②：三层静态路由 / 默认网关 / ECMP 多路径 -->
          <div style="background:#f0fdf9;border:1px solid #96f2d7;border-radius:7px;padding:8px 10px;">
            <div class="row" style="justify-content:space-between;margin-bottom:6px;">
              <span style="font-size:12.5px;font-weight:700;color:#0e7c66;">② 添加三层静态路由 / 默认网关 (default) / ECMP 多路径路由</span>
              <span style="font-size:11.5px;color:#5c6b7a;">提示：中间路由器节点需开启三层转发（可在「高阶网络工具」页签开启，或勾选下方自动开启转发）</span>
            </div>
            <div class="row">
              <label>目标节点：</label>
              <select id="rtScopeSel"></select>
              <label>目的网段：</label>
              <input type="text" id="rtDstInput" placeholder="如 10.0.2.0/24 或 default" style="width:165px;font-family:Consolas,monospace;">
              <button type="button" class="mini-btn" onclick="document.getElementById('rtDstInput').value='default';document.getElementById('rtViaInput').focus();" title="一键填入默认路由 default (0.0.0.0/0)">填 default</button>
              <label title="填 1 个 IP 为普通单下一跳静态路由；用逗号隔开填多个 IP (如 172.16.1.1, 172.16.2.1) 自动生成 ECMP 等价多路径路由！">下一跳网关 via：</label>
              <input type="text" id="rtViaInput" placeholder="单网关如 10.0.1.254；多路径用逗号隔开" style="width:225px;font-family:Consolas,monospace;">
              <label>出接口(可选)：</label>
              <select id="rtDevSel" style="min-width:110px;"></select>
              <label title="配合「高阶网络工具」页签的 ip rule 策略路由使用，普通静态路由留空即可（默认写入 main 表）">路由表(可选)：</label>
              <input type="text" id="rtTableInput" placeholder="默认 main" style="width:74px;font-family:Consolas,monospace;">
              <label title="若是作为路由器转发跨网段流量，勾选后同时在该 netns 开启 sysctl net.ipv4.ip_forward=1"><input type="checkbox" id="rtEnableFwdChk"> 同时开转发</label>
              <button id="rtAddBtn" class="teal">+ 添加静态路由</button>
            </div>
          </div>
          <div class="route-list" id="routeListBox" style="display:none;"></div>
        </div>

        <!-- Tab 4: 组装 LAG / 网桥 -->
        <div class="btab-pane" id="btab-lag">
          <div class="row" id="teamdVerBar" style="justify-content:space-between;background:#f5f3ff;border:1px solid #d0bfff;border-radius:7px;padding:6px 10px;margin-bottom:8px;font-size:12px;">
            <span id="teamdVerSummary" style="color:#334155;">正在检测 <code>teamd</code> 协议栈二进制版本...</span>
            <span class="row">
              <button type="button" id="toggleTeamdVerBtn" class="mini-btn" style="border-color:#7950f2;color:#5f3dc4;font-weight:700;">⇄ 切换版本</button>
              <a href="/docs/#sec-faq" target="_blank" style="color:#1f6feb;font-weight:600;text-decoration:none;font-size:11.5px;">📖 系统原版找回与日志排坑说明</a>
            </span>
          </div>
          <div class="res-table-wrap">
            <table class="res-table">
              <thead>
                <tr>
                  <th>所在节点</th>
                  <th>聚合口 / 网桥名</th>
                  <th>类型</th>
                  <th>状态</th>
                  <th>当前绑定成员口</th>
                  <th>IPv4 / 上层依赖 (Master/子接口)</th>
                  <th style="width:160px;">操作</th>
                </tr>
              </thead>
              <tbody id="aggCrudTableBody"></tbody>
            </table>
          </div>
          <div class="edit-banner" id="aggEditBanner">
            <span>✏️ 正在修改 <b id="aggEditTargetLabel"></b>（在下方勾选/取消成员口或改 IP 后点击保存修改）</span>
            <button id="aggCancelEditBtn">取消修改（切回新建）</button>
          </div>
          <div class="row" style="margin-bottom:8px;">
            <label>所在空间：</label>
            <select id="aggScopeSel"></select>
            <label>类型：</label>
            <select id="aggKindSel">
              <option value="lag">LACP 聚合口 (teamd)</option>
              <option value="bridge">二层交换网桥 (Linux Bridge)</option>
            </select>
            <label>接口名：</label>
            <input type="text" id="aggNameInput" value="PortChannel0001" style="width:145px;font-family:Consolas,monospace;">
            <span id="lacpExtraFields" class="row">
              <label>lacp_key：</label>
              <input type="number" id="aggKeyInput" value="1001" min="0" max="65535" style="width:78px;">
            </span>
            <label>顺便配 IP(可选)：</label>
            <input type="text" id="aggCidrInput" placeholder="如 10.0.0.1/24" style="width:135px;font-family:Consolas,monospace;">
            <button id="createAggBtn" class="primary">⚡ 一键创建组装</button>
          </div>
          <div class="row">
            <label>勾选成员口：</label>
            <div class="chk-pills" id="aggMembersBox"></div>
          </div>
          <div style="font-size:11.5px;color:#64748b;margin-top:4px;">sonic 节点上建的是 SONiC PortChannel（config portchannel），名字必须是 PortChannel + 数字，成员口可选 ethN 或 EthernetX。
            选「网桥」时建的是 SONiC VLAN：接口名写 VlanN（如 Vlan200），勾选的成员口以 untagged 加入该 VLAN，IP 配在 VlanN 上（SVI）。</div>
          <div id="sonicMclagCard" style="margin-top:10px;padding:8px 10px;border:1px solid #d0bfff;border-radius:7px;background:#faf8ff;">
            <div class="row" style="margin-bottom:6px;">
              <b style="color:#5f3dc4;">M-LAG 跨设备聚合（sonic 节点，iccpd）：</b>
              <label>节点：</label>
              <select id="mclagNodeSel"></select>
              <label>域号：</label>
              <input type="number" id="mclagDomainInput" value="1" min="1" max="4095" style="width:60px;">
              <label>本端 IP：</label>
              <input type="text" id="mclagSrcInput" placeholder="10.0.0.1" style="width:105px;font-family:Consolas,monospace;">
              <label>对端 IP：</label>
              <input type="text" id="mclagPeerInput" placeholder="10.0.0.2" style="width:105px;font-family:Consolas,monospace;">
            </div>
            <div class="row">
              <label>peer-link：</label>
              <input type="text" id="mclagPeerLinkInput" placeholder="PortChannel0002 或 eth3" style="width:150px;font-family:Consolas,monospace;">
              <label>成员 PortChannel：</label>
              <input type="text" id="mclagMembersInput" placeholder="PortChannel0001,PortChannel0003" style="width:220px;font-family:Consolas,monospace;">
              <button id="mclagApplyBtn" class="primary">注入 iccpd 并下发</button>
              <button id="mclagStatusBtn">查看 M-LAG 状态</button>
            </div>
            <div style="font-size:11.5px;color:#64748b;margin-top:4px;">两台 sonic 节点各下发一次（本端 / 对端 IP 互换）；本端 IP 要先配在 peer-link 或 Loopback 上。iccpd 来自 ICCPD_PREFIX（默认 /opt/iccpd-dev），重启 SONiC 后会自动重新注入。</div>
          </div>
        </div>

        <!-- Tab 5: 二层 VLAN 与 MAC 表 -->
        <div class="btab-pane" id="btab-vlan">
          <div class="row" style="margin-bottom:8px;">
            <label style="color:#0b2545;">A. 交换机网桥端口 VLAN (Access / Trunk)：</label>
            <select id="vlScopeSel"></select>
            <label>网桥名：</label>
            <input type="text" id="vlBrName" value="br0" style="width:76px;font-family:Consolas,monospace;">
            <label>端口(含LAG)：</label>
            <select id="vlPortSel"></select>
            <select id="vlModeSel">
              <option value="access">Access 接入模式 (打/剥 PVID)</option>
              <option value="trunk">Trunk 干道模式 (带标签透传多 VLAN)</option>
            </select>
            <span id="vlAccessBox" class="row">
              <label>VLAN ID：</label>
              <input type="number" id="vlAccessVid" value="10" min="1" max="4094" style="width:72px;">
            </span>
            <span id="vlTrunkBox" class="row" style="display:none;">
              <label>允许 VLAN 列表：</label>
              <input type="text" id="vlTrunkList" value="10,20" placeholder="如 10,20,30-35" style="width:115px;font-family:Consolas,monospace;">
            </span>
            <button id="applyBridgeVlanBtn" class="primary">应用端口 VLAN</button>
          </div>

          <div class="row" style="margin-bottom:8px;padding-top:6px;border-top:1px dashed #cbd5e1;">
            <label style="color:#0b2545;">B. 802.1Q 子接口 / SVI 三层网关：</label>
            <label>父接口：</label>
            <select id="subParentSel"></select>
            <label>VLAN ID：</label>
            <input type="number" id="subVidInput" value="10" min="1" max="4094" style="width:72px;">
            <label>IP/掩码(可选)：</label>
            <input type="text" id="subCidrInput" placeholder="如 10.10.0.254/24" style="width:140px;font-family:Consolas,monospace;">
            <button id="createSubifBtn" class="teal">+ 创建 802.1Q 子接口</button>
            <button id="refreshL2Btn" style="margin-left:auto;">🔄 查看该节点 VLAN 与 MAC 转发表 (FDB)</button>
          </div>

          <div style="font-size:11.5px;color:#64748b;">sonic 节点：网桥名不用填，Access / Trunk 直接写 SONiC 的 VLAN_MEMBER（config vlan member）；三层网关选父接口 Bridge 或 VlanN 即建 SVI，选端口 / 聚合口则建三层子接口。</div>
          <div id="l2TableBox" class="route-list" style="margin-top:6px;"></div>
        </div>

        <!-- Tab 6: OSPF / BGP 动态路由 (SONiC 同款 FRR 引擎) -->
        <div class="btab-pane" id="btab-routing">
          <div class="row" style="margin-bottom:8px;padding-bottom:6px;border-bottom:1px solid #e2e8f0;">
            <label style="color:#0b2545;">路由器节点 (netns / 容器)：</label>
            <select id="frrScopeSel"></select>
            <span id="frrDaemonBadges" style="font-size:12px;font-family:Consolas,monospace;padding:2px 8px;border-radius:6px;background:#f1f5f9;color:#5c6b7a;">检测中...</span>
            <button id="frrStartBtn" class="teal">▶ 启动 FRR 引擎</button>
            <button id="frrStopBtn" class="danger">⏹ 停止 FRR</button>
            <button type="button" class="mini-btn" onclick="window.__jumpToNodeRoute(document.getElementById('frrScopeSel').value)" style="border-color:#0e7c66;color:#0e7c66;">↪ 去配静态路由 / 默认网关</button>
            <button id="frrRefreshBtn" style="margin-left:auto;">🔄 刷新邻居状态与配置</button>
          </div>

          <!-- A. OSPF -->
          <div class="row" style="margin-bottom:8px;">
            <label style="color:#a15c07;min-width:68px;">🅰 OSPF：</label>
            <label>Router-ID(可选)：</label>
            <input type="text" id="ospfRidInput" placeholder="如 1.1.1.1" style="width:105px;font-family:Consolas,monospace;">
            <label>宣告网段(可逗号填多个)：</label>
            <input type="text" id="ospfNetInput" placeholder="如 10.0.0.0/16, 1.1.1.1/32" value="10.0.0.0/16" style="width:210px;font-family:Consolas,monospace;">
            <label>Area：</label>
            <input type="text" id="ospfAreaInput" value="0" style="width:52px;font-family:Consolas,monospace;">
            <label title="将某直连口设为 point-to-point 可跳过 40 秒 DR 选举，秒级进入 Full 状态">点对点快收敛口(可选)：</label>
            <input type="text" id="ospfP2pIfInput" placeholder="如 eth0" style="width:76px;font-family:Consolas,monospace;">
            <button id="ospfApplyBtn" class="primary">+ 宣告 OSPF</button>
            <button id="ospfClearBtn" class="danger" title="执行 no router ospf">清除 OSPF</button>
          </div>

          <!-- B. BGP -->
          <div class="row" style="margin-bottom:8px;padding-top:6px;border-top:1px dashed #cbd5e1;">
            <label style="color:#7048e8;min-width:68px;">🅱 BGP：</label>
            <label>本端 AS：</label>
            <input type="number" id="bgpAsnInput" value="65101" min="1" max="4294967295" style="width:82px;">
            <label>Router-ID(可选)：</label>
            <input type="text" id="bgpRidInput" placeholder="如 1.1.1.1" style="width:100px;font-family:Consolas,monospace;">
            <label>邻居 IP：</label>
            <input type="text" id="bgpPeerIpInput" placeholder="如 172.16.1.1" style="width:118px;font-family:Consolas,monospace;">
            <label>对端 AS：</label>
            <input type="number" id="bgpRemoteAsInput" value="65000" min="1" max="4294967295" style="width:82px;">
            <label>宣告网段(可选)：</label>
            <input type="text" id="bgpNetInput" placeholder="如 10.10.1.0/24" style="width:145px;font-family:Consolas,monospace;">
            <label title="开启 maximum-paths 8 与 multipath-relax，自动合成跨 Spine 等价多路径路由"><input type="checkbox" id="bgpEcmpChk" checked> ECMP多路径</label>
            <label title="自动把本节点所有直连网段注入 BGP (redistribute connected)"><input type="checkbox" id="bgpRedistChk"> 重分发直连</label>
            <button id="bgpApplyBtn" class="primary">+ 应用 BGP</button>
            <button id="bgpDelPeerBtn" title="删除上方填写的单个 BGP 邻居">删该邻居</button>
            <button id="bgpClearBtn" class="danger" title="删除整个 router bgp 实例">清除 BGP</button>
          </div>

          <!-- C. 原生 vtysh 交互命令行 -->
          <div class="row" style="margin-bottom:8px;padding-top:6px;border-top:1px dashed #cbd5e1;">
            <label style="color:#0e7c66;">💻 vtysh 终端：</label>
            <input type="text" id="vtyshCmdInput" value="show ip route" placeholder="输入任意交换机/FRR命令，如 show ip ospf neighbor 或 show bgp ipv4 unicast" style="flex:1;min-width:240px;font-family:Consolas,monospace;">
            <button id="runVtyshBtn" class="teal">执行 vtysh</button>
            <button class="vty-quick" data-vcmd="show ip route">查路由表</button>
            <button class="vty-quick" data-vcmd="show ip ospf neighbor detail">OSPF详情</button>
            <button class="vty-quick" data-vcmd="show bgp ipv4 unicast">BGP路由库(RIB)</button>
          </div>

          <!-- D. 实时邻居状态看板与配置预览 -->
          <div id="frrStatusBox" style="background:#fff;border:1px solid #cbd5e1;border-radius:6px;padding:8px 10px;font-size:12px;font-family:Consolas,monospace;"></div>
        </div>

        <!-- Tab 7: 高阶 ip 命令工具箱 (转发开关 / ARP / 隧道 / VRF / 策略路由) -->
        <div class="btab-pane" id="btab-ipadv">
          <div class="row" style="margin-bottom:8px;padding-bottom:6px;border-bottom:1px solid #e2e8f0;">
            <label style="color:#0b2545;">目标空间：</label>
            <select id="advScopeSel"></select>
            <span id="advSysctlBadge" style="font-size:12px;font-family:Consolas,monospace;padding:2px 8px;border-radius:6px;background:#f1f5f9;">加载中...</span>
            <button id="enableL3FwdBtn" class="teal" title="执行 sysctl net.ipv4.ip_forward=1 与 fib_multipath_hash_policy=1">⚡ 一键开启三层路由转发 + ECMP 四层哈希</button>
            <button id="disableL3FwdBtn" title="关闭 ip_forward=0 (模拟纯主机不转发)">关闭三层转发</button>
            <button id="refreshAdvBtn" style="margin-left:auto;">🔄 刷新 ARP 与策略表</button>
          </div>
          <div id="advSonicHint" style="display:none;font-size:11.5px;color:#0e7c66;background:#ecfdf5;border:1px solid #a7f3d0;border-radius:6px;padding:5px 9px;margin-bottom:8px;line-height:1.6;">
            sonic 节点：没有 ASIC，三层转发与 ECMP 哈希就在容器内核里，上面两个开关直接生效。静态 ARP 写 CONFIG_DB NEIGH，只能挂在已配 IP 的三层口上。<br>
            VXLAN：「接口名」是 VTEP 名（一台交换机只有一个），「挂入网桥」填要映射的 VLAN（如 Vlan100），本端 VTEP IP 要先配在本机（如 Loopback0），对端 VTEP 写成头端复制表项，建出的隧道口叫 &lt;VTEP名&gt;-&lt;VLAN号&gt;。
            VRF 名以 Vrf 开头，Dummy 口用 LoopbackN；MAC 只能改在三层口（EthernetX / PortChannelN / VlanN）上。
            策略路由的 table 填数字表号或 VRF 名，优先级默认 2000（SONiC 的 local 表规则在 1001）；在「IP 地址 / 静态路由」页签路由表一栏填同一个表号即可配合使用。
          </div>

          <!-- A. ARP 邻居表 (ip neigh) -->
          <div class="row" style="margin-bottom:8px;">
            <label style="color:#0b2545;">1. ARP 邻居表 (ip neigh)：</label>
            <select id="arpDevSel"></select>
            <input type="text" id="arpIpInput" placeholder="IP 如 10.0.1.2" style="width:125px;font-family:Consolas,monospace;">
            <input type="text" id="arpMacInput" placeholder="MAC 如 02:11:22:33:44:55" style="width:165px;font-family:Consolas,monospace;">
            <button id="arpBindBtn" class="primary">+ 绑定静态 ARP</button>
            <button id="arpFlushBtn" class="danger">清空全部 ARP 缓存</button>
          </div>

          <!-- B. 隧道 / VRF / Dummy / 改 MTU&MAC (ip link) -->
          <div class="row" style="margin-bottom:8px;padding-top:6px;border-top:1px dashed #cbd5e1;">
            <label style="color:#0b2545;">2. 高阶虚拟口 (ip link)：</label>
            <select id="advLinkKindSel">
              <option value="vxlan">🚇 VXLAN 隧道接口 (跨三层大二层)</option>
              <option value="vrf">🗂️ VRF 虚拟路由转发 (多租户路由表隔离)</option>
              <option value="dummy">🔹 Dummy 环回逻辑口 (Router-ID / VIP)</option>
              <option value="mtu_mac">🔧 修改现有网口 MTU / MAC 地址</option>
            </select>

            <span id="advBoxVxlan" class="row">
              <input type="text" id="vxName" value="vxlan10" placeholder="接口名" style="width:86px;font-family:Consolas,monospace;">
              <label>VNI：</label><input type="number" id="vxVni" value="10" min="1" max="16777215" style="width:72px;">
              <label>本端VTEP IP：</label><input type="text" id="vxLocal" placeholder="如 1.1.1.1" style="width:110px;font-family:Consolas,monospace;">
              <label>对端VTEP IP：</label><input type="text" id="vxRemote" placeholder="如 2.2.2.2 或多个逗号分隔" style="width:150px;font-family:Consolas,monospace;">
              <label>挂入网桥(可选)：</label><input type="text" id="vxBridge" placeholder="如 br0" style="width:70px;font-family:Consolas,monospace;">
            </span>

            <span id="advBoxVrf" class="row" style="display:none;">
              <input type="text" id="vrfName" value="vrf-blue" placeholder="VRF名" style="width:92px;font-family:Consolas,monospace;">
              <label>Table号：</label><input type="number" id="vrfTable" value="100" min="1" max="65535" style="width:76px;">
              <label>顺便绑入网口(可选)：</label><select id="vrfBindIfSel"></select>
            </span>

            <span id="advBoxDummy" class="row" style="display:none;">
              <input type="text" id="dmName" value="lo0" placeholder="接口名" style="width:82px;font-family:Consolas,monospace;">
              <label>IP/掩码(可选)：</label><input type="text" id="dmCidr" value="10.255.0.1/32" style="width:140px;font-family:Consolas,monospace;">
            </span>

            <span id="advBoxMtu" class="row" style="display:none;">
              <label>目标口：</label><select id="mtuIfSel"></select>
              <label>MTU：</label><input type="number" id="mtuVal" value="1500" min="576" max="9216" style="width:82px;">
              <label>新MAC(可选)：</label><input type="text" id="macVal" placeholder="留空不改" style="width:155px;font-family:Consolas,monospace;">
            </span>

            <button id="applyAdvLinkBtn" class="primary">执行创建/修改</button>
          </div>

          <!-- C. 策略路由 PBR (ip rule) -->
          <div class="row" style="margin-bottom:8px;padding-top:6px;border-top:1px dashed #cbd5e1;">
            <label style="color:#0b2545;">3. 策略路由 PBR (ip rule)：</label>
            <label>源网段 from：</label><input type="text" id="ruleSrcInput" placeholder="如 10.10.1.0/24" style="width:130px;font-family:Consolas,monospace;">
            <label>目的网段 to(可选)：</label><input type="text" id="ruleDstInput" placeholder="留空为 all" style="width:120px;font-family:Consolas,monospace;">
            <label>入接口 iif(可选)：</label><input type="text" id="ruleIifInput" placeholder="如 eth0" style="width:82px;font-family:Consolas,monospace;">
            <label>查路由表 table：</label><input type="text" id="ruleTableInput" value="100" style="width:68px;font-family:Consolas,monospace;">
            <label>优先级(可选)：</label><input type="number" id="rulePrioInput" value="1000" min="1" max="32765" style="width:76px;">
            <button id="addRuleBtn" class="teal">+ 添加策略规则</button>
          </div>

          <div id="ipAdvTablesBox" class="route-list" style="margin-top:6px;"></div>
        </div>

        <!-- Tab 8: Ping 测试 -->
        <div class="btab-pane" id="btab-ping">
          <div class="row">
            <label>发起空间：</label>
            <select id="pingScopeSel"></select>
            <label>目的 IP：</label>
            <input type="text" id="pingDstInput" value="10.0.0.2" style="width:140px;font-family:Consolas,monospace;">
            <label>源 IP(可选)：</label>
            <input type="text" id="pingSrcInput" placeholder="留空自动" style="width:130px;font-family:Consolas,monospace;">
            <button id="runPingBtn" class="teal">🏓 发送 Ping (3包)</button>
          </div>
        </div>

        <!-- Tab 9: 交互式控制台与全量执行命令持久化日志 -->
        <div class="btab-pane" id="btab-cmdlog">
          <!--OP_PANEL-->
          <div class="row" style="margin-bottom:8px;padding-bottom:8px;border-bottom:1px solid #e2e8f0;">
            <label style="color:#0b2545;">执行空间：</label>
            <select id="cmdLogScopeSel"></select>
            <select id="cmdLogModeSel" title="自动：sonic 节点进容器（show / config / vtysh），其余用节点命名空间 + WSL 工具">
              <option value="auto">自动</option>
              <option value="netns">命名空间（WSL 工具）</option>
              <option value="container">容器内执行</option>
            </select>
            <label style="color:#0b2545;">控制台命令：</label>
            <input type="text" id="cmdLogExecInput" placeholder="输入任意命令回车执行，例如 ip -br addr / ip route show / bridge fdb show" style="flex:1;min-width:260px;font-family:Consolas,monospace;">
            <button id="cmdLogExecBtn" class="teal">▶ 执行并写入日志</button>
          </div>
          <div class="row" style="margin-bottom:8px;font-size:11.5px;">
            <span style="color:#64748b;font-weight:600;">快捷填入：</span>
            <button type="button" class="mini-btn cmd-quick-chip" data-cmd="ip -br addr">ip -br addr</button>
            <button type="button" class="mini-btn cmd-quick-chip" data-cmd="ip -4 route show">ip -4 route show</button>
            <button type="button" class="mini-btn cmd-quick-chip" data-cmd="bridge fdb show">bridge fdb show</button>
            <button type="button" class="mini-btn cmd-quick-chip" data-cmd="bridge vlan show">bridge vlan show</button>
            <button type="button" class="mini-btn cmd-quick-chip" data-cmd="ip -d link show">ip -d link show</button>
            <button type="button" class="mini-btn cmd-quick-chip" data-cmd="teamdctl PortChannel0 state 2>/dev/null || teamdctl po1 state">teamdctl state</button>
            <span style="color:#64748b;font-weight:600;margin-left:8px;" title="执行空间不是 Leaf1 / Leaf2 时会自动切到 docker:Leaf1">M-LAG：</span>
            <button type="button" class="mini-btn cmd-quick-chip" data-scope-pref="docker:Leaf1,docker:Leaf2" data-cmd="mclagdctl -i 1 dump state">mclagdctl state</button>
            <button type="button" class="mini-btn cmd-quick-chip" data-scope-pref="docker:Leaf1,docker:Leaf2" data-cmd="mclagdctl -i 1 dump mac">mclagdctl mac</button>
            <button type="button" class="mini-btn cmd-quick-chip" data-scope-pref="docker:Leaf1,docker:Leaf2" data-cmd="mclagdctl -i 1 dump arp">mclagdctl arp</button>
            <button type="button" class="mini-btn cmd-quick-chip" data-scope-pref="docker:Leaf1,docker:Leaf2" data-cmd="teamdctl PortChannel0001 state">teamdctl PortChannel0001</button>
            <button type="button" class="mini-btn cmd-quick-chip" data-scope-pref="docker:Leaf1,docker:Leaf2" data-cmd="redis-cli -n 6 hgetall 'MCLAG_TABLE|1'">STATE_DB MCLAG_TABLE</button>
            <span style="color:#64748b;font-weight:600;margin-left:8px;" title="执行空间不是 sonic 节点时会自动切到第一个 sonic 节点">SONiC：</span>
            <button type="button" class="mini-btn cmd-quick-chip" data-scope-kind="sonic" data-cmd="show interfaces status">show interfaces status</button>
            <button type="button" class="mini-btn cmd-quick-chip" data-scope-kind="sonic" data-cmd="show interfaces portchannel">show portchannel</button>
            <button type="button" class="mini-btn cmd-quick-chip" data-scope-kind="sonic" data-cmd="show vlan brief">show vlan brief</button>
            <button type="button" class="mini-btn cmd-quick-chip" data-scope-kind="sonic" data-cmd="show ip interfaces">show ip interfaces</button>
            <button type="button" class="mini-btn cmd-quick-chip" data-scope-kind="sonic" data-cmd="show ip route">show ip route</button>
            <button type="button" class="mini-btn cmd-quick-chip" data-scope-kind="sonic" data-cmd="show mac">show mac</button>
            <button type="button" class="mini-btn cmd-quick-chip" data-scope-kind="sonic" data-cmd="show arp">show arp</button>
            <button type="button" class="mini-btn cmd-quick-chip" data-scope-kind="sonic" data-cmd="vtysh -c 'show ip bgp summary'">bgp summary</button>
          </div>
          <div class="row" style="justify-content:space-between;margin-bottom:6px;background:#fff;border:1px solid #cbd5e1;border-radius:6px;padding:6px 10px;">
            <span id="cmdLogPathInfo" style="font-size:12px;font-family:Consolas,'Microsoft YaHei',monospace;color:#0b2545;">📄 日志文件加载中...</span>
            <span class="row">
              <input type="search" id="cmdLogFilterInput" list="cmdLogSuggestions" aria-label="过滤命令或输出关键字" placeholder="🔍 搜索命令/分类/输出（点击右侧或下方提示词）..." style="width:265px;max-width:100%;padding:4px 8px;font-size:12px;font-family:Consolas,'Microsoft YaHei',monospace;">
              <datalist id="cmdLogSuggestions"></datalist>
              <label title="仅显示返回码非 0 的异常命令"><input type="checkbox" id="cmdLogOnlyErrChk"> 仅看报错</label>
              <label title="开启后连每秒后台状态轮询命令 (ip -j link/addr) 也一并写入 log 文件"><input type="checkbox" id="cmdLogPollChk"> 记录后台轮询</label>
              <button type="button" id="cmdLogRefreshBtn" class="mini-btn">🔄 刷新</button>
              <button type="button" id="cmdLogDownloadBtn" class="mini-btn" style="background:#eff6ff;color:#1d4ed8;border-color:#93c5fd;font-weight:700;">⬇️ 下载 .log 文件</button>
              <button type="button" id="cmdLogClearBtn" class="mini-btn danger">🧹 清空日志</button>
            </span>
          </div>
          <div id="cmdLogHints" style="display:flex;flex-wrap:wrap;gap:5px;align-items:center;font-size:11.5px;color:#475569;margin-bottom:7px;padding:4px 8px;background:#f8fafc;border:1px dashed #cbd5e1;border-radius:6px;">
            <span style="font-weight:600;color:#0b2545;">💡 搜索关键词提示（点击筛选，不执行命令）：</span>
          </div>
          <div id="cmdLogListBox" style="background:#0d1b2a;color:#e2e8f0;border-radius:8px;padding:8px 10px;max-height:340px;overflow-y:auto;font-family:Consolas,'Microsoft YaHei',monospace;font-size:12px;line-height:1.45;">
            <div style="color:#94a3b8;text-align:center;padding:18px;">点击上方「🔄 刷新」或执行任意拓扑操作即可查看命令与输出记录</div>
          </div>
        </div>

        <!-- Tab 10: M-LAG 双活（两台 docker-sonic-vs + 注入 iccpd） -->
        <div class="btab-pane" id="btab-mclag">
          <div class="row ml-toolbar">
            <span id="mlLabBadge" class="ml-badge">打开页签后读取状态</span>
            <span class="ml-hint">搭建或重建：顶部「实验模板 → 实验 C」</span>
            <button id="mlRestoreBtn" title="插回全部网线、给断电的 Leaf 上电并补回 BGP 配置">恢复全部故障</button>
            <button id="mlTeardownBtn" class="danger" title="删除 Leaf1 / Leaf2 容器与 Server1-3、Spine 命名空间">🗑️ 拆除实验</button>
            <button id="mlPreflightBtn" title="检查 root、内核模块、docker、sonic-vs 镜像、静态 iccpd、FRR 与内存">🩺 环境检查</button>
            <span style="flex:1;"></span>
            <label title="页签可见时每 4 秒刷新一次，后台任务执行中每 1.5 秒"><input type="checkbox" id="mlAutoChk" checked> 自动刷新</label>
            <label title="同时读取容器内 iccpd / mclagsyncd 最近 80 行日志"><input type="checkbox" id="mlLogsChk"> 含日志</label>
            <button id="mlRefreshBtn" class="mini-btn">🔄 刷新</button>
            <span id="mlTs" class="ml-ts"></span>
          </div>
          <div id="mlErrBox" class="ml-err" style="display:none;"></div>
          <div id="mlPreflightBox" class="ml-box" style="display:none;"></div>
          <div id="mlJobBox" class="ml-box" style="display:none;"></div>
          <div class="ml-top">
            <div class="ml-box">
              <div class="ml-box-head">🗺️ 实验拓扑 <span class="ml-hint">点击连线拔线 / 插线（只操作 Leaf 侧网口）</span></div>
              <svg id="mlTopoSvg" class="ml-svg" viewBox="0 0 640 280"></svg>
            </div>
            <div class="ml-box" id="mlLeaf1Card"></div>
            <div class="ml-box" id="mlLeaf2Card"></div>
          </div>
          <div class="ml-grid2">
            <div class="ml-box" id="mlServerBox"></div>
            <div class="ml-box" id="mlLinksBox"></div>
          </div>
          <div class="ml-box">
            <div class="ml-box-head">⚡ 故障场景 <span class="ml-hint">建议先开始打流再触发，然后对照打流结果和状态对照表的变化；上电与一键恢复在后台执行</span></div>
            <div id="mlScenarioBox" class="ml-sc-grid"></div>
          </div>
          <div class="ml-box">
            <div class="ml-box-head">📈 打流测收敛
              <span class="ml-hint">6 条 UDP 流，每条 4 个子流（源端口不同，会被 bond / ECMP 哈希到不同路径）</span>
              <span style="flex:1;"></span>
              <label>每条流 pps</label>
              <input type="number" id="mlPpsInput" value="200" min="20" max="2000" step="20">
              <button id="mlProbeStartBtn" class="teal">▶ 开始打流</button>
              <button id="mlProbeStopBtn">⏹ 停止</button>
            </div>
            <div id="mlProbeBox"></div>
          </div>
          <div class="ml-box">
            <div class="ml-box-head">🗄️ Leaf1 / Leaf2 状态对照
              <select id="mlDbSel">
                <option value="KEY">关键状态（MCLAG 链路逐层）</option>
                <option value="CONFIG_DB">CONFIG_DB（配置）</option>
                <option value="APPL_DB">APPL_DB（iccpd / mclagsyncd 下发）</option>
                <option value="STATE_DB">STATE_DB（运行状态）</option>
                <option value="ASIC_DB">ASIC_DB（orchagent 写入 SAI）</option>
                <option value="MCLAG">mclagdctl MAC / ARP 同步表</option>
                <option value="KERNEL">内核网口 / FDB / 邻居 / ebtables</option>
                <option value="LOGS">iccpd / mclagsyncd 日志</option>
              </select>
              <label><input type="checkbox" id="mlDiffOnlyChk"> 只看两台不同的行</label>
              <input type="text" id="mlDbFilter" placeholder="过滤表名 / 字段..." style="width:170px;padding:3px 7px;font-size:12px;">
              <span class="ml-hint">黄色行 = 两台取值不同</span>
            </div>
            <div id="mlDbBox" style="max-height:440px;overflow:auto;"></div>
          </div>
          <div class="ml-box">
            <div class="ml-box-head">📝 实验事件</div>
            <div id="mlEventsBox" class="ml-events"></div>
          </div>
          <div class="ml-note">
            <b>sonic-vs 与真机的差异：</b>
            ① 数据面由容器内核网桥转发，vslib 只在 ethX 与 EthernetX tap 之间搬运报文；iccpd 经 mclagsyncd 下发的 peer-link 隔离、traffic_disable、learn_mode、静态 MAC 只写到 ASIC_DB，VS 数据面不执行。
            ② VS 平台在 mclagsyncd 里走 ACL 隔离分支（Broadcom 等真机走 ISOLATION_GROUP），规则依赖 OUT_PORTS 匹配，VS 不支持，STATE_DB 里显示 Inactive；iccpd 自己的 ebtables 隔离需要内核 CONFIG_NF_TABLES_BRIDGE，WSL 默认内核没有开启，所以 Server1 稳态下也可能收到重复的广播 / 未知单播。
            ③ vslib 不把 ethX 失去载波同步给 EthernetX tap，成员口断开要等 LACP 超时（fast rate 1-3 秒）才被 teamd 发现，真机是毫秒级。
            ④ VS 不渲染 bgpd 主模板，Leaf 的 BGP 由工作台经 vtysh 下发，Leaf 重启后自动补回。
            ⑤ 资源：两台 sonic-vs 共约 550 MB 内存，搭建约 70 秒。
          </div>
        </div>
      </div>

      <!-- 统一依赖关系告警与错误提示栏 (常驻可见，任何删除/修改报错直接在此返回给用户) -->
      <div class="topo-err-box" id="topoErrBox">
        <div class="topo-err-head">
          <span id="topoErrTitle">⚠️ 操作被拦截 / 存在依赖关系</span>
          <span class="row">
            <button id="topoErrForceBtn" class="danger" style="display:none;">⚠️ 已知晓依赖，强制连带执行</button>
            <button id="topoErrLogBtn" class="mini-btn" hidden>查看操作日志</button>
            <button id="topoErrCloseBtn" class="mini-btn">× 关闭提示</button>
          </span>
        </div>
        <div class="topo-err-body" id="topoErrBody"></div>
      </div>

      <!-- 统一底层执行命令回显栏 (放在 builderWrap 外层，创建/加载模板也始终可见) -->
      <div class="cmd-echo-wrap" id="cmdEchoWrap">
        <div class="cmd-echo-head">
          <span id="cmdEchoTitle">💻 执行命令回显</span>
          <span class="row">
            <button id="openCmdLogTabBtn" class="mini-btn" style="background:#1e3a5f;color:#fde68a;border-color:#3b82f6;" title="打开控制台与持久化命令日志文件面板">📜 查看完整命令日志 (.log)</button>
            <button id="copyCmdEchoBtn" class="mini-btn" style="background:#1e3a5f;color:#e2e8f0;border-color:#3b82f6;">📋 复制命令</button>
            <button id="hideCmdEchoBtn" class="mini-btn" style="background:#1e3a5f;color:#94a3b8;border-color:#334155;">收起</button>
          </span>
        </div>
        <pre class="cmd-echo" id="cmdEchoBox"></pre>
      </div>
    </section>

    <!-- 1. 通用接口监控面板 -->
    <section class="panel">
      <div class="panel-head">
        <h2>
          📊 接口实时速率与状态监控
          <span style="font-weight:400;font-size:12px;color:#5c6b7a" id="scaleHint"></span>
          <span class="tf-status" id="capHeaderBadge" style="display:none;"></span>
          <button class="mini-btn" id="monitorHostBtn">监控本机网卡</button>
        </h2>
        <div class="row">
          <label>空间：</label>
          <select id="monScopeSel"></select>
          <label>接口：</label>
          <select id="monIfaceSel"></select>
          <button id="addIfaceBtn" class="primary">+ 添加接口</button>
          <button id="addAllScopeBtn">+ 添加该空间全部网口</button>
          <button id="toggleCapDrawerBtn" style="border-color:#7950f2;color:#5f3dc4;background:#f3f0ff;font-weight:700;" title="展开/收起实时抓包与协议报文分析器">🦈 抓包分析台</button>
          <button id="refreshEnvBtn" title="重新扫描 WSL 里的 netns 和 docker 容器">🔄 刷新空间列表</button>
          <button id="clearCardsBtn">清空面板</button>
        </div>
      </div>
      <div id="cntGrid" class="cnt-grid"></div>

      <!-- 接口抓包与多协议报文深度分析抽屉 -->
      <div id="capDrawer" class="cap-drawer">
        <div class="cap-box">
          <div class="row">
            <span style="font-weight:700;color:#0b2545;font-size:13.5px;">🦈 实时抓包与协议报文分析</span>
            <label style="margin-left:6px;">节点空间：</label>
            <select id="capScopeSel"></select>
            <label>抓包网口：</label>
            <select id="capIfaceSel"></select>
            <label>BPF 过滤：</label>
            <input type="text" id="capBpfInput" placeholder="留空抓全部，如 arp / proto 89 / tcp port 179" style="width:235px;font-family:Consolas,monospace;">
            <label>上限：</label>
            <select id="capMaxPktsSel">
              <option value="200">200 包</option>
              <option value="500" selected>500 包</option>
              <option value="1500">1500 包</option>
              <option value="5000">5000 包</option>
            </select>
            <label>限时：</label>
            <select id="capDurSel">
              <option value="30">30 秒</option>
              <option value="60" selected>60 秒</option>
              <option value="180">180 秒</option>
              <option value="300">300 秒</option>
            </select>
            <button id="capStartBtn" class="teal">▶ 开始抓包</button>
            <button id="capStopBtn" class="danger" disabled>⏹ 停止</button>
            <button id="capClearBtn">🧹 清空</button>
            <button id="capDownloadBtn" disabled title="下载标准 .pcap 原文件，可直接用 Windows Wireshark 打开">💾 下载 .pcap</button>
          </div>

          <div class="cap-preset-bar" id="capPresetBar">
            <label>协议快筛模板 (点击填入 BPF)：</label>
            <button type="button" class="cap-preset-btn active" data-bpf="">全部报文</button>
            <button type="button" class="cap-preset-btn" data-bpf="ether proto 0x8809">LACP 聚合协商</button>
            <button type="button" class="cap-preset-btn" data-bpf="arp">ARP 解析</button>
            <button type="button" class="cap-preset-btn" data-bpf="icmp or icmp6">ICMP Ping</button>
            <button type="button" class="cap-preset-btn" data-bpf="vlan">802.1Q VLAN帧</button>
            <button type="button" class="cap-preset-btn" data-bpf="proto 89">OSPF 动态路由</button>
            <button type="button" class="cap-preset-btn" data-bpf="tcp port 179">BGP 对等体(179)</button>
            <button type="button" class="cap-preset-btn" data-bpf="tcp port 8888">M-LAG ICCP(8888)</button>
            <button type="button" class="cap-preset-btn" data-bpf="udp port 4789">VXLAN 隧道(4789)</button>
            <button type="button" class="cap-preset-btn" data-bpf="udp">UDP 实验流</button>
            <button type="button" class="cap-preset-btn" data-bpf="ether proto 0x88cc or stp">LLDP / STP</button>
          </div>

          <div class="cap-status-bar">
            <div>
              <span id="capStatusText" style="font-weight:700;color:#334155;">就绪：可点击上方任意监控卡片上的「🦈抓包」，或在此选择接口开始抓包</span>
              <code id="capCmdHint" style="display:none;margin-left:8px;font-size:11px;background:#f1f5f9;color:#475569;padding:2px 6px;border-radius:4px;"></code>
            </div>
            <div class="row">
              <div class="cap-proto-pills" id="capProtoPills"></div>
              <input type="text" id="capSearchInput" placeholder="二次过滤 IP/MAC/VLAN/摘要..." style="width:185px;padding:3px 7px;font-size:12px;font-family:Consolas,monospace;">
              <label><input type="checkbox" id="capAutoScrollChk" checked> 跟随最新</label>
            </div>
          </div>

          <div class="cap-table-wrap" id="capTableWrap">
            <table class="cap-table">
              <thead>
                <tr>
                  <th style="width:52px;">No.</th>
                  <th style="width:86px;">相对时间(s)</th>
                  <th style="width:105px;">网口 / 方向</th>
                  <th style="width:155px;">源地址 (Src)</th>
                  <th style="width:165px;">目的地址 (Dst)</th>
                  <th style="width:92px;">协议</th>
                  <th style="width:95px;">VLAN / VNI</th>
                  <th style="width:58px;">长度</th>
                  <th>协议报文关键摘要 (点击任意行在下方面板查看分层字段拆解与 Hex 字节流)</th>
                </tr>
              </thead>
              <tbody id="capTableBody">
                <tr><td colspan="9" style="text-align:center;color:#94a3b8;padding:18px;">暂无抓包数据 — 点击监控卡片上的「🦈抓包」或「▶ 开始抓包」即可实时捕获实验报文</td></tr>
              </tbody>
            </table>
          </div>

          <div class="cap-detail-grid" id="capDetailGrid" style="display:none;">
            <div class="cap-layer-box" id="capLayerTree"></div>
            <pre class="cap-hex-box" id="capHexBox"></pre>
          </div>
        </div>
      </div>
    </section>

    <!-- 2. 通用自定义发流器 -->
    <section class="panel">
      <div class="panel-head">
        <h2>
          🚀 通用 UDP 发流器
          <span class="tf-status" id="tfStatusBadge">未运行</span>
        </h2>
        <div class="row">
          <button id="startTrafficBtn" class="teal">▶ 启动 / 应用发流参数</button>
          <button id="stopTrafficBtn" class="danger">⏹ 停止发流</button>
        </div>
      </div>
      <div class="row">
        <div class="field">
          <label>发送端空间：</label>
          <select id="tfTxScope"></select>
        </div>
        <div class="field">
          <label>源 IP(可选)：</label>
          <input type="text" id="tfSrcIp" placeholder="留空自动选路由" style="width:125px;font-family:Consolas,monospace;">
        </div>
        <div class="field">
          <label>目的 IP：</label>
          <input type="text" id="tfDstIp" value="10.0.0.2" style="width:125px;font-family:Consolas,monospace;">
        </div>
        <div class="field">
          <label>目的端口：</label>
          <input type="number" id="tfDstPort" value="10000" min="1" max="65535">
        </div>
        <div class="field" title="变化不同 UDP 源端口的数量：设为 1 可观察单流不分散，设为 32 可观察多流哈希均衡">
          <label>并发流数(源端口数)：</label>
          <input type="number" id="tfFlows" value="32" min="1" max="1024">
        </div>
        <div class="field">
          <label>总速率(pkt/s)：</label>
          <input type="number" id="tfPps" value="200" min="1" max="100000">
        </div>
        <div class="field">
          <label>包大小(B)：</label>
          <input type="number" id="tfSize" value="128" min="16" max="9000">
        </div>
        <div class="field" title="在对端空间自动监听该 UDP 端口静默吃掉流量，防止内核回发 ICMP Port Unreachable 污染反向计数">
          <label>对端吸收器(可选)：</label>
          <select id="tfSinkScope"></select>
        </div>
      </div>
    </section>

    <!-- 3. Syslog 工具栏与实时日志 -->
    <section class="panel" style="padding-bottom:10px;">
      <div class="row" style="margin-bottom:8px;">
        <label>日志源：</label>
        <select id="logSourceSel">
          <option value="wsl">WSL 本机 /var/log/syslog</option>
        </select>

        <label style="margin-left:6px;">正则模板（点击填入下方输入框）：</label>
        <div class="row" id="presetGroup">
          <button data-preset="lag" class="active">LAG / teamd</button>
          <button data-preset="routing">路由 (OSPF/BGP)</button>
          <button data-preset="sonic">SONiC 全组件</button>
          <button data-preset="kernel">内核 / 网口</button>
          <button data-preset="all">全部日志（清空）</button>
        </div>

        <div style="margin-left:auto;" class="row">
          <button class="btn-mark" id="markBtn">⏱ 只看此刻起</button>
          <button id="resetMarkBtn" style="display:none;">取消起点</button>
          <button class="btn-live on" id="liveBtn">● 自动刷新</button>
          <button id="exportBtn">导出 .log</button>
        </div>
      </div>

      <div class="row">
        <label>搜索 / 正则：</label>
        <input type="text" id="searchInput" spellcheck="false" placeholder="支持完整正则，为空表示不过滤...">
        <button id="clearInputBtn">清空</button>
        <label><input type="checkbox" id="hideNoiseChk" checked> 屏蔽 WSL 噪音</label>
        <label><input type="checkbox" id="rotatedChk"> 含 syslog.1</label>
        <select id="limitSel">
          <option value="300">最近 300 条</option>
          <option value="500" selected>最近 500 条</option>
          <option value="1500">最近 1500 条</option>
        </select>
        <label><input type="checkbox" id="autoScrollChk" checked> 自动滚到底部</label>
      </div>

      <div class="regex-tip" id="regexTipBar">
        <span id="summaryText" style="color:#0b2545;font-weight:600;">加载中...</span>
        <span>| 语法示例：</span>
        <span>或 <code data-sample="teamd_PortChannel0001|teamd_pc0">teamd_PortChannel0001|teamd_pc0</code></span>
        <span>状态跳变 <code data-sample="Changed port state.*->">Changed port state.*-&gt;</code></span>
        <span>只看控制与故障 <code data-sample="LINK_CTRL|TRAFFIC_CTRL|went down|unselected|disabling|DOWN">控制动作+断线应对</code></span>
        <span class="regex-err" id="regexHint"></span>
      </div>
    </section>

    <div class="warn-banner" id="warnBanner"></div>

    <div class="log-box">
      <div class="log-table-wrap" id="tableWrap">
        <table>
          <thead>
            <tr>
              <th>时间</th>
              <th>进程 [PID]</th>
              <th>日志内容（紫底=你的链路/发流操作 · 绿=协商UP/入组 · 黄=断线/摘除 · 红=错误）</th>
            </tr>
          </thead>
          <tbody id="logBody"></tbody>
        </table>
      </div>
    </div>
  </main>

<script>
  const PRESET_PATTERNS = {
    lag: "teamd|teammgrd|teamsyncd|tlm_teamd|portchannel|lacp|sw-eth|peer-eth|pc\\d|LAB_ACTION|LINK_CTRL|TRAFFIC_CTRL|TOPO_BUILD|PCAP_CTRL",
    routing: "zebra|ospfd|bgpd|frr|ospf|bgp|ADJCHANGE|Established|LAB_ACTION|LINK_CTRL|TOPO_BUILD|PCAP_CTRL",
    sonic: "teamd|teammgrd|teamsyncd|tlm_teamd|orchagent|syncd|portsyncd|swss|redis|bgpd",
    kernel: "kernel|veth|link|eth\\d|PortChannel",
    all: ""
  };

  const STORAGE_KEY = "sonic_workbench_monitored_v1";
  let envData = { scopes: [], interfaces: {} };
  let monitored = []; // [{scope, ifname}]
  let prevCounters = {}; // {"scope/ifname": {tx, rx, ts}}

  let sinceTs = "";
  let liveOn = true;
  let lastItems = [];
  let lastLogSig = "";

  // DOM 引用
  const monScopeSel = document.getElementById("monScopeSel");
  const monIfaceSel = document.getElementById("monIfaceSel");
  const cntGrid = document.getElementById("cntGrid");
  const scaleHint = document.getElementById("scaleHint");
  const capDrawer = document.getElementById("capDrawer");
  const capScopeSel = document.getElementById("capScopeSel");
  const capIfaceSel = document.getElementById("capIfaceSel");
  const capHeaderBadge = document.getElementById("capHeaderBadge");

  // 实时抓包前端状态缓存
  let capState = {
    sessionId: 0,
    running: false,
    scope: "",
    ifname: "",
    total: 0,
    hasPcap: false,
    protoCounts: {},
    packets: [],
    selectedNo: 0,
    protoFilter: ""
  };
  const tfTxScope = document.getElementById("tfTxScope");
  const tfSinkScope = document.getElementById("tfSinkScope");
  const tfSrcIp = document.getElementById("tfSrcIp");
  const tfDstIp = document.getElementById("tfDstIp");
  const tfDstPort = document.getElementById("tfDstPort");
  const tfFlows = document.getElementById("tfFlows");
  const tfPps = document.getElementById("tfPps");
  const tfSize = document.getElementById("tfSize");
  const tfStatusBadge = document.getElementById("tfStatusBadge");
  const logSourceSel = document.getElementById("logSourceSel");
  const searchInput = document.getElementById("searchInput");
  const regexHint = document.getElementById("regexHint");
  const summaryText = document.getElementById("summaryText");
  const statusPill = document.getElementById("statusPill");
  const warnBanner = document.getElementById("warnBanner");
  const logBody = document.getElementById("logBody");
  const tableWrap = document.getElementById("tableWrap");

  searchInput.value = PRESET_PATTERNS.lag;

  function saveMonitored() {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(monitored));
    if (monitored.length) sessionStorage.removeItem("wbEmptyMonitors");
    else sessionStorage.setItem("wbEmptyMonitors", "1");
  }

  // ==================== 通用表格列点击排序引擎 (原始矩形 ▬ / 递增 ▲ / 递减 ▼) ====================
  const tableSortState = {}; // { [tbodyId]: { colIdx: -1, dir: "none" } }

  const SORT_ICONS = {
    // 原始顺序：水平矩形
    none: `<svg viewBox="0 0 12 12" aria-hidden="true"><rect x="1.5" y="4.6" width="9" height="2.8" rx="0.7"/></svg>`,
    // 递增：向上三角形
    asc: `<svg viewBox="0 0 12 12" aria-hidden="true"><polygon points="6,1.8 11,9.8 1,9.8"/></svg>`,
    // 递减：向下三角形
    desc: `<svg viewBox="0 0 12 12" aria-hidden="true"><polygon points="1,2.2 11,2.2 6,10.2"/></svg>`
  };

  function parseSortableIpNum(str) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?/.exec(str);
    if (!m) return null;
    const o1 = +m[1], o2 = +m[2], o3 = +m[3], o4 = +m[4];
    if (o1 > 255 || o2 > 255 || o3 > 255 || o4 > 255) return null;
    const ipVal = (((o1 * 256 + o2) * 256 + o3) * 256 + o4);
    const pfx = m[5] !== undefined ? (+m[5] / 100) : 0;
    return ipVal + pfx;
  }

  function compareTableCellText(rawA, rawB) {
    const a = (rawA || "").trim();
    const b = (rawB || "").trim();
    const emptyA = !a || a === "-";
    const emptyB = !b || b === "-";
    if (emptyA && emptyB) return 0;
    if (emptyA) return 1;
    if (emptyB) return -1;

    // 1. 纯数值比较 (如 No.、包长、相对时间)
    if (/^-?\d+(?:\.\d+)?$/.test(a) && /^-?\d+(?:\.\d+)?$/.test(b)) {
      return parseFloat(a) - parseFloat(b);
    }

    // 2. IPv4 / CIDR 网段按四段字节数值比较 (保证 10.0.1.2 < 10.0.1.10)
    const ipA = parseSortableIpNum(a);
    const ipB = parseSortableIpNum(b);
    if (ipA !== null && ipB !== null && ipA !== ipB) {
      return ipA - ipB;
    }

    // 3. 自然语言 + 数字感知比较 (如 eth2 < eth10、2口 < 10口)
    return a.localeCompare(b, "zh-CN", { numeric: true, sensitivity: "base" });
  }

  function applyTableSort(tbodyId) {
    const tbody = document.getElementById(tbodyId);
    if (!tbody) return;
    const rows = Array.from(tbody.querySelectorAll("tr"));
    // 跳过只有一行空提示 (colspan) 的情况
    if (rows.length <= 1 && rows[0] && rows[0].children.length === 1 && rows[0].children[0].hasAttribute("colspan")) {
      return;
    }
    rows.forEach((tr, idx) => {
      if (tr.dataset.origIdx === undefined) {
        tr.dataset.origIdx = String(idx);
      }
    });

    const st = tableSortState[tbodyId];
    if (!st || st.dir === "none" || st.colIdx < 0) {
      rows.sort((r1, r2) => (+r1.dataset.origIdx) - (+r2.dataset.origIdx));
    } else {
      const mul = st.dir === "asc" ? 1 : -1;
      rows.sort((r1, r2) => {
        const c1 = r1.children[st.colIdx] ? r1.children[st.colIdx].textContent : "";
        const c2 = r2.children[st.colIdx] ? r2.children[st.colIdx].textContent : "";
        const cmp = compareTableCellText(c1, c2);
        if (cmp !== 0) return cmp * mul;
        return (+r1.dataset.origIdx) - (+r2.dataset.origIdx);
      });
    }

    const frag = document.createDocumentFragment();
    rows.forEach(r => frag.appendChild(r));
    tbody.appendChild(frag);
  }

  function refreshHeaderSortIcons(tableEl, tbodyId) {
    const st = tableSortState[tbodyId] || { colIdx: -1, dir: "none" };
    const ths = tableEl.querySelectorAll("thead tr th");
    ths.forEach((th, idx) => {
      if (!th.classList.contains("sortable-th")) return;
      const ico = th.querySelector(".sort-ico");
      const active = (st.colIdx === idx && st.dir !== "none");
      th.classList.toggle("sort-active", active);
      if (ico) {
        ico.innerHTML = active ? SORT_ICONS[st.dir] : SORT_ICONS.none;
      }
    });
  }

  function initSortableTables() {
    document.querySelectorAll("table").forEach(tableEl => {
      const tbody = tableEl.querySelector("tbody[id]");
      const theadRow = tableEl.querySelector("thead tr");
      if (!tbody || !theadRow) return;
      const tbodyId = tbody.id;
      if (!tableSortState[tbodyId]) {
        tableSortState[tbodyId] = { colIdx: -1, dir: "none" };
      }

      Array.from(theadRow.children).forEach((th, colIdx) => {
        const label = th.textContent.trim();
        // 「操作」按钮列不参与属性排序
        if (!label || label === "操作") return;
        th.classList.add("sortable-th");
        th.title = "点击按「" + label + "」排序（依次切换：递增 ▲ → 递减 ▼ → 原始顺序 ▬）";
        const origHtml = th.innerHTML;
        th.innerHTML = `<span class="th-sort-wrap"><span>${origHtml}</span><span class="sort-ico">${SORT_ICONS.none}</span></span>`;

        th.addEventListener("click", () => {
          const cur = tableSortState[tbodyId];
          let nextDir = "asc";
          if (cur.colIdx === colIdx) {
            nextDir = cur.dir === "none" ? "asc" : (cur.dir === "asc" ? "desc" : "none");
          }
          tableSortState[tbodyId] = {
            colIdx: nextDir === "none" ? -1 : colIdx,
            dir: nextDir
          };
          refreshHeaderSortIcons(tableEl, tbodyId);
          applyTableSort(tbodyId);
        });
      });
    });
  }

  function loadMonitored() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const arr = JSON.parse(raw);
        if (Array.isArray(arr)) monitored = arr;
      }
    } catch (_) {}
  }

  function addMonitorTarget(scope, ifname) {
    if (!scope || !ifname) return;
    if (!monitored.some(x => x.scope === scope && x.ifname === ifname)) {
      monitored.push({ scope, ifname });
      saveMonitored();
    }
  }

  function removeMonitorTarget(scope, ifname) {
    monitored = monitored.filter(x => !(x.scope === scope && x.ifname === ifname));
    saveMonitored();
    fetchCounters();
  }

  // ==================== 环境自动发现 ====================
  async function refreshEnvironment() {
    try {
      const resp = await fetch("/api/discover");
      const data = await resp.json();
      if (!data.ok) return;
      envData = data;

      const prevMonScope = monScopeSel.value;
      const prevCapScope = capScopeSel.value;
      const prevTxScope = tfTxScope.value;
      const prevSinkScope = tfSinkScope.value;
      const prevLogSrc = logSourceSel.value;

      const scopeOpts = data.scopes.map(s => `<option value="${escHtml(s.id)}">${escHtml(s.label)}</option>`).join("");
      monScopeSel.innerHTML = scopeOpts;
      capScopeSel.innerHTML = scopeOpts;
      tfTxScope.innerHTML = scopeOpts;
      tfSinkScope.innerHTML = `<option value="none">不启用吸收器</option>` + scopeOpts;

      if (data.scopes.some(s => s.id === prevMonScope)) monScopeSel.value = prevMonScope;
      if (data.scopes.some(s => s.id === prevCapScope)) capScopeSel.value = prevCapScope;
      else capScopeSel.value = monScopeSel.value;
      if (data.scopes.some(s => s.id === prevTxScope)) tfTxScope.value = prevTxScope;
      if (prevSinkScope && (prevSinkScope === "none" || data.scopes.some(s => s.id === prevSinkScope))) {
        tfSinkScope.value = prevSinkScope;
      }

      // 同步更新日志源下拉框中的容器列表
      const sysLogLabel = data.syslog_path ? `本机系统日志 (${data.syslog_path})` : `本机 /var/log/syslog`;
      let logOpts = `<option value="wsl">${escHtml(sysLogLabel)}</option>`;
      const seenLogSrc = new Set(["wsl"]);
      data.scopes.forEach(s => {
        const src = s.log_source || (s.type === "docker" ? s.id : "");
        if (!src || seenLogSrc.has(src)) return;
        seenLogSrc.add(src);
        const lbl = src.startsWith("node:")
          ? `Linux 节点 ${s.id}（本机 syslog 里该节点的行 + FRR 日志）`
          : `${s.kind === "sonic" ? "sonic " : ""}容器 ${s.id} (/var/log/syslog)`;
        logOpts += `<option value="${escHtml(src)}">${escHtml(lbl)}</option>`;
      });
      if (!data.scopes.some(s => s.id === "docker:vs")) {
        logOpts += `<option value="docker:vs">容器 docker:vs (未运行)</option>`;
      }
      logSourceSel.innerHTML = logOpts;
      if ([...logSourceSel.options].some(o => o.value === prevLogSrc)) logSourceSel.value = prevLogSrc;

      populateIfaceDropdown();
      populateCapIfaceDropdown();
      renderTeamdVerBar();

      // 旧版 B 的浏览器可能还缓存着已移除的 Ethernet12。只在首次发现独立 B 时迁移。
      const standaloneB = !prevTxScope && data.scopes.length === 4 &&
        data.interfaces["docker:vs"]?.some(i => i.ifname === "PortChannel0001") &&
        data.interfaces["netns:sw-srv3"]?.some(i => i.ifname === "bond0") &&
        data.interfaces["netns:sw-srv2"];
      if (standaloneB && !sessionStorage.getItem("wbEmptyMonitors")) {
        const oldPreset = monitored.some(m => m.scope === "docker:vs" && m.ifname === "Ethernet12");
        applyTemplate("lab_b_vs", !monitored.length || oldPreset);
      } else if (monitored.length === 0 && !sessionStorage.getItem("wbEmptyMonitors")) {
        if (data.interfaces["netns:sw"]) {
          applyTemplate("lab_a_multi");
        } else {
          (data.interfaces["host"] || []).filter(i => i.ifname !== "lo").forEach(i => addMonitorTarget("host", i.ifname));
        }
      }
      fetchCounters();
    } catch (_) {}
  }

  function populateIfaceDropdown() {
    const sc = monScopeSel.value;
    const list = envData.interfaces[sc] || [];
    if (!list.length) {
      monIfaceSel.innerHTML = `<option value="">(无可用接口)</option>`;
      return;
    }
    monIfaceSel.innerHTML = list.map(it => {
      const ipStr = it.ips && it.ips.length ? ` [${it.ips.join(", ")}]` : "";
      const st = it.carrier ? "UP" : "DOWN";
      return `<option value="${escHtml(it.ifname)}">${escHtml(it.ifname)} (${st})${escHtml(ipStr)}</option>`;
    }).join("");
  }

  window.__forceReloadLogs = () => {
    lastLogSig = "";
    fetchLogs(true);
  };

  function renderTeamdVerBar() {
    const info = envData && envData.teamd_info;
    const sumEl = document.getElementById("teamdVerSummary");
    const btn = document.getElementById("toggleTeamdVerBtn");
    if (!info || !sumEl || !btn) return;

    const sysTag = info.system_exists
      ? `<span style="color:#0e7c66;">系统原装 <code>${escHtml(info.system_bin)}</code> 完好保留</span>`
      : `<span style="color:#c92a2a;">未找到系统 ${escHtml(info.system_bin)}（可执行 apt install --reinstall libteam-utils 恢复）</span>`;

    if (info.is_custom_active) {
      sumEl.innerHTML = `🔧 新建 LAG 当前调用：<b style="color:#5f3dc4;">自编译私有版</b> (<code>${escHtml(info.active_bin)}</code>) · ${sysTag}`;
      btn.textContent = "⇄ 切换为系统原装 teamd";
      btn.disabled = !info.system_exists;
    } else {
      const hasCustomTip = info.custom_exists
        ? `（检测到自编译版 <code>${escHtml(info.custom_bin)}</code> 可随时切回）`
        : `（尚未编译私有版）`;
      sumEl.innerHTML = `📦 新建 LAG 当前调用：<b style="color:#0b2545;">系统原装版</b> (<code>${escHtml(info.active_bin)}</code>) ${hasCustomTip}`;
      btn.textContent = "⇄ 切换为自编译 teamd";
      btn.disabled = !info.custom_exists;
    }
  }

  document.getElementById("toggleTeamdVerBtn").addEventListener("click", async () => {
    const info = envData && envData.teamd_info;
    if (!info) return;
    const targetCustom = !info.is_custom_active;
    try {
      const resp = await fetch("/api/topo/teamd-mode", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ use_custom: targetCustom })
      });
      const res = await resp.json();
      if (!res.ok) return alert("切换失败: " + (res.error || ""));
      envData.teamd_info = res;
      envData.active_teamd = res.active_bin;
      renderTeamdVerBar();
      lastCrudSig = "";
      renderCrudTables();
      showCmdEcho(
        `✅ 已切换新建 LAG 默认使用的 teamd -> ${res.is_custom_active ? '自编译私有版' : '系统原装版'}`,
        [
          `# 已同步写入本地配置 lab.env: USE_CUSTOM_TEAMD=${res.is_custom_active ? 'auto' : 'false'}`,
          `# 当前生效二进制: ${res.active_bin}`,
          `# 说明：已在运行中的旧 LAG 进程保持原状态不断流；如需让旧 LAG 切换版本，重建对应聚合口即可。`
        ]
      );
    } catch (e) {
      alert("请求异常: " + e);
    }
  });

  function populateCapIfaceDropdown() {
    const sc = capScopeSel.value;
    const prevIf = capIfaceSel.value;
    const list = envData.interfaces[sc] || [];
    let html = `<option value="any">any (该空间全部网口汇总抓包)</option>`;
    html += list.map(it => {
      const ipStr = it.ips && it.ips.length ? ` [${it.ips.join(", ")}]` : "";
      const st = it.carrier ? "UP" : "DOWN";
      return `<option value="${escHtml(it.ifname)}">${escHtml(it.ifname)} (${st})${escHtml(ipStr)}</option>`;
    }).join("");
    capIfaceSel.innerHTML = html;
    if (prevIf && [...capIfaceSel.options].some(o => o.value === prevIf)) {
      capIfaceSel.value = prevIf;
    }
  }

  monScopeSel.addEventListener("change", populateIfaceDropdown);
  capScopeSel.addEventListener("change", populateCapIfaceDropdown);
  document.getElementById("refreshEnvBtn").addEventListener("click", refreshEnvironment);

  document.getElementById("addIfaceBtn").addEventListener("click", () => {
    addMonitorTarget(monScopeSel.value, monIfaceSel.value);
    fetchCounters();
  });

  document.getElementById("addAllScopeBtn").addEventListener("click", () => {
    const sc = monScopeSel.value;
    (envData.interfaces[sc] || []).filter(i => i.ifname !== "lo").forEach(i => addMonitorTarget(sc, i.ifname));
    fetchCounters();
  });

  document.getElementById("clearCardsBtn").addEventListener("click", () => {
    monitored = [];
    saveMonitored();
    fetchCounters();
  });

  // 实验部署完成后再填充配套的监控、发流与日志参数。
  function applyTemplate(tplId, resetMonitors = true) {
    if (!tplId) return;
    if (tplId === "lab_a_multi" || tplId === "lab_a_single") {
      monitored = [
        { scope: "netns:sw", ifname: "PortChannel0001" },
        { scope: "netns:sw", ifname: "sw-eth0" },
        { scope: "netns:sw", ifname: "sw-eth1" },
        { scope: "netns:peer", ifname: "pc0" },
        { scope: "netns:peer", ifname: "peer-eth0" },
        { scope: "netns:peer", ifname: "peer-eth1" }
      ];
      saveMonitored();
      if ([...tfTxScope.options].some(o => o.value === "netns:sw")) tfTxScope.value = "netns:sw";
      if ([...tfSinkScope.options].some(o => o.value === "netns:peer")) tfSinkScope.value = "netns:peer";
      tfSrcIp.value = "10.0.0.1";
      tfDstIp.value = "10.0.0.2";
      tfDstPort.value = "10000";
      tfFlows.value = tplId === "lab_a_single" ? "1" : "32";
      tfPps.value = "200";
      tfSize.value = "128";
      logSourceSel.value = "wsl";
      searchInput.value = PRESET_PATTERNS.lag;
      syncPresetActiveState();
    } else if (tplId === "lldp_vs") {
      if (resetMonitors) {
        monitored = ["docker:lldp1","docker:lldp2"].flatMap(scope =>
          ["eth1","eth2","eth3","eth4"].map(ifname => ({scope,ifname})));
        saveMonitored();
      }
      activateBuilderTab("lldp");
    } else if (tplId === "lab_b_vs") {
      if (resetMonitors) {
        monitored = [
          ...["bond0", "eth0", "eth1"].map(ifname => ({scope: "netns:sw-srv3", ifname})),
          ...["PortChannel0001", "Ethernet0", "Ethernet4", "Ethernet8"].map(ifname => ({scope: "docker:vs", ifname})),
          {scope: "netns:sw-srv2", ifname: "eth0"}
        ];
        saveMonitored();
      }
      tfTxScope.value = "netns:sw-srv3";
      tfSinkScope.value = "netns:sw-srv2";
      tfSrcIp.value = "10.20.0.3";
      tfDstIp.value = "10.20.0.2";
      tfDstPort.value = "10000";
      tfFlows.value = "32";
      tfPps.value = "200";
      tfSize.value = "128";
      logSourceSel.value = "docker:vs";
      searchInput.value = PRESET_PATTERNS.sonic;
      syncPresetActiveState();
    } else if (tplId === "lab_c") {
      monitored = ["Leaf1", "Leaf2"].flatMap(leaf =>
        ["PortChannel0001", "Ethernet20"].map(ifname => ({scope: "docker:" + leaf, ifname})));
      monitored.push({scope: "netns:Server1", ifname: "bond0"});
      saveMonitored();
      tfTxScope.value = "netns:Server1";
      tfSinkScope.value = "netns:Server2";
      tfSrcIp.value = "10.100.0.11";
      tfDstIp.value = "10.100.0.12";
      tfDstPort.value = "10000";
      tfFlows.value = "32";
      tfPps.value = "200";
      tfSize.value = "128";
      logSourceSel.value = "docker:Leaf1";
      searchInput.value = PRESET_PATTERNS.sonic;
      syncPresetActiveState();
    } else if (tplId === "vxlan_dc") {
      monitored = [
        { scope: "netns:host1", ifname: "host1-eth0" },
        { scope: "netns:leaf1", ifname: "vxlan100" },
        { scope: "netns:leaf1", ifname: "l1-s1" },
        { scope: "netns:leaf1", ifname: "l1-s2" },
        { scope: "netns:leaf3", ifname: "vxlan100" },
        { scope: "netns:host3", ifname: "host3-eth0" },
        { scope: "netns:host2", ifname: "host2-eth0" }
      ];
      saveMonitored();
      if ([...tfTxScope.options].some(o => o.value === "netns:host1")) tfTxScope.value = "netns:host1";
      if ([...tfSinkScope.options].some(o => o.value === "netns:host3")) tfSinkScope.value = "netns:host3";
      tfSrcIp.value = "10.100.0.1";
      tfDstIp.value = "10.100.0.3";
      tfDstPort.value = "10000";
      tfFlows.value = "32";
      tfPps.value = "200";
      tfSize.value = "128";
      const pSel = document.getElementById("pingScopeSel");
      const pDst = document.getElementById("pingDstInput");
      if (pSel && [...pSel.options].some(o => o.value === "netns:host1")) pSel.value = "netns:host1";
      if (pDst) pDst.value = "10.100.0.3";
      logSourceSel.value = "wsl";
      searchInput.value = PRESET_PATTERNS.routing;
      syncPresetActiveState();
    } else if (tplId === "l2_dc_vlan") {
      monitored = [
        { scope: "netns:sw1", ifname: "sw1-po1" },
        { scope: "netns:sw1", ifname: "sw1-p0" },
        { scope: "netns:sw1", ifname: "sw1-p1" },
        { scope: "netns:sw1", ifname: "sw1-ac10" },
        { scope: "netns:sw2", ifname: "sw2-po1" },
        { scope: "netns:h3", ifname: "h3-eth0" }
      ];
      saveMonitored();
      if ([...tfTxScope.options].some(o => o.value === "netns:h1")) tfTxScope.value = "netns:h1";
      if ([...tfSinkScope.options].some(o => o.value === "netns:h3")) tfSinkScope.value = "netns:h3";
      tfSrcIp.value = "10.10.0.1";
      tfDstIp.value = "10.10.0.2";
      tfDstPort.value = "10000";
      tfFlows.value = "32";
      tfPps.value = "200";
      tfSize.value = "128";
      logSourceSel.value = "wsl";
      searchInput.value = PRESET_PATTERNS.lag;
      syncPresetActiveState();
    } else if (tplId === "host_only") {
      monitored = [];
      (envData.interfaces["host"] || []).filter(i => i.ifname !== "lo")
        .forEach(i => monitored.push({ scope: "host", ifname: i.ifname }));
      saveMonitored();
    }
    fetchCounters();
    lastLogSig = "";
    fetchLogs(true);
  }

  const BUILTIN_TPL_SPECS = {
    lldp_vs: {
      backend: "lldp_vs", uiTpl: "lldp_vs", title: "LLDP B · 双 SONiC VS 四链路",
      nodes: ["lldp1", "lldp2"],
      positions: {"docker:lldp1": {x:180,y:200}, "docker:lldp2": {x:640,y:200}}
    },
    lab_b_vs: {
      backend: "lab_b_vs", uiTpl: "lab_b_vs", title: "实验 B · SONiC",
      nodes: ["vs", "sw-srv2", "sw-srv3"],
      positions: {
        "docker:vs": {x: 455, y: 20},
        "netns:sw-srv3": {x: 130, y: 340}, "netns:sw-srv2": {x: 780, y: 340}
      }
    },
    lab_c: {
      backend: "lab_c", uiTpl: "lab_c", title: "实验 C · M-LAG 双活",
      nodes: ["Leaf1", "Leaf2", "Spine", "Server1", "Server2", "Server3"],
      positions: {
        "netns:Spine": {x: 440, y: 10},
        "docker:Leaf1": {x: 180, y: 220}, "docker:Leaf2": {x: 700, y: 220},
        "netns:Server2": {x: 20, y: 560}, "netns:Server1": {x: 440, y: 560}, "netns:Server3": {x: 860, y: 560}
      }
    },
    vxlan_dc: {
      backend: "vxlan_dc",
      uiTpl: "vxlan_dc",
      title: "数据中心 2-Spine × 3-Leaf × 3-Host 跨三层 ECMP + VXLAN (VNI 100)",
      nodes: ["spine1", "spine2", "leaf1", "leaf2", "leaf3", "host1", "host2", "host3"],
      minCanvasHeight: 540,
      positions: {
        "netns:spine1": { x: 245, y: 20 },
        "netns:spine2": { x: 715, y: 20 },
        "netns:leaf1":  { x: 20,  y: 295 },
        "netns:leaf2":  { x: 480, y: 295 },
        "netns:leaf3":  { x: 940, y: 295 },
        "netns:host1":  { x: 20,  y: 595 },
        "netns:host2":  { x: 480, y: 595 },
        "netns:host3":  { x: 940, y: 595 }
      }
    },
    l2_dc_vlan: {
      backend: "l2_dc_vlan",
      uiTpl: "l2_dc_vlan",
      title: "二层双交换机 LACP Trunk + VLAN 10/20 四服务器拓扑",
      nodes: ["sw1", "sw2", "h1", "h2", "h3", "h4"],
      positions: {
        "netns:h1":  { x: 24,   y: 20 },
        "netns:h2":  { x: 24,   y: 155 },
        "netns:sw1": { x: 345,  y: 24 },
        "netns:sw2": { x: 695,  y: 24 },
        "netns:h3":  { x: 1045, y: 20 },
        "netns:h4":  { x: 1045, y: 155 }
      }
    },
    lab_a_multi: {
      backend: "lab_a",
      uiTpl: "lab_a_multi",
      title: "实验 A 双线 LACP 聚合拓扑 (32 流负载均衡)",
      nodes: ["sw", "peer"],
      positions: {
        "netns:sw":   { x: 180, y: 36 },
        "netns:peer": { x: 650, y: 36 }
      }
    },
    lab_a_single: {
      backend: "lab_a",
      uiTpl: "lab_a_single",
      title: "实验 A 双线 LACP 聚合拓扑 (单流哈希对照)",
      nodes: ["sw", "peer"],
      positions: {
        "netns:sw":   { x: 180, y: 36 },
        "netns:peer": { x: 650, y: 36 }
      }
    }
  };

  let cachedSavedTemplates = [];

  function askTemplateLoadMode({ title, targetNodes = [], backup = false }) {
    const existingNs = (topoData.nodes || []).filter(n => n.type === "netns" || n.managed || n.id === "docker:Leaf1" || n.id === "docker:Leaf2").map(n => n.name);
    if (!existingNs.length) {
      return Promise.resolve("merge"); // 当前空白环境，直接搭建无需弹窗
    }
    return new Promise(resolve => {
      const modal = document.getElementById("tplLoadModal");
      const titleEl = document.getElementById("tplModalTitle");
      const descEl = document.getElementById("tplModalDesc");
      const confEl = document.getElementById("tplModalConflict");
      const btnClear = document.getElementById("tplActClearBuild");
      const btnMerge = document.getElementById("tplActMergeBuild");
      const btnCancel = document.getElementById("tplActCancel");

      titleEl.textContent = `🚀 加载《${title}》`;
      descEl.innerHTML = `已有 ${existingNs.length} 个实验节点：<code>${escHtml(existingNs.join(", "))}</code>。<br>` +
        (backup ? "恢复清空前备份时不会再次备份，请先保存当前环境。" : "清空后搭建会先备份当前环境。实验 C 按标准配置重建，不保留故障。");
      btnClear.textContent = backup ? "清空后恢复（不再备份）" : "备份并清空后搭建";
      const conflicts = targetNodes.filter(nm => existingNs.includes(nm));
      if (conflicts.length > 0) {
        confEl.style.display = "block";
        confEl.innerHTML = `⚠️ <b>存在同名节点冲突</b>：<code>${escHtml(conflicts.join(", "))}</code>。建议选择「清空原有实验节点并全新搭建」，避免旧连线或旧配置残留干扰！`;
      } else {
        confEl.style.display = "none";
      }
      btnMerge.disabled = conflicts.length > 0;
      modal.classList.add("open");

      const finish = (choice) => {
        modal.classList.remove("open");
        btnClear.onclick = btnMerge.onclick = btnCancel.onclick = modal.onclick = null;
        resolve(choice);
      };
      btnClear.onclick = () => finish("clear");
      btnMerge.onclick = () => finish("merge");
      btnCancel.onclick = () => finish("cancel");
      modal.onclick = (ev) => { if (ev.target === modal) finish("cancel"); };
    });
  }

  const tplSelect = document.getElementById("tplSelect");
  const deployBtn = document.getElementById("applyTplBtn");
  function templateStatus(text, failed = false) {
    const el = document.getElementById("tplResult");
    el.style.color = failed ? "#b91c1c" : "#0e615b";
    el.textContent = text;
  }
  function syncTemplateActions() {
    document.getElementById("delTopoTplBtn").disabled = tplSelect.disabled || !tplSelect.value.startsWith("saved:");
  }
  tplSelect.addEventListener("change", () => {
    syncTemplateActions();
    const meta = cachedSavedTemplates.find(t => "saved:" + t.id === tplSelect.value);
    window.componentPanel?.check(BUILTIN_TPL_SPECS[tplSelect.value]?.backend ||
      (meta ? (meta.lab_c ? "lab_c" : "custom") : "all"), meta?.images || []);
  });
  document.getElementById("monitorHostBtn").onclick = () => {
    document.getElementById("hideIdleHostChk").checked = false;
    document.getElementById("topoGroupSel").value = "all";
    fitTopoToView(true);
    applyTemplate("host_only");
  };

  async function waitForLabC(job) {
    mlJobHidden = 0;
    document.getElementById("builderWrap").style.display = "block";
    activateBuilderTab("mclag");
    const deadline = Date.now() + 420000;
    while (job.running) {
      if (Date.now() > deadline) throw new Error("等待超时，请到「M-LAG 双活实验」页签确认后台进度，勿重复搭建");
      templateStatus(`M-LAG 正在搭建，已记录 ${(job.steps || []).length} 个步骤，详见「M-LAG 双活实验」页签。`);
      await new Promise(resolve => setTimeout(resolve, 2000));
      const st = await (await fetch("/api/mclag/status")).json();
      if (!st.job || st.job.started_at !== job.started_at) throw new Error("任务已变更，请查看「M-LAG 双活实验」页签");
      job = st.job;
    }
    await mlRefresh(true);
    if (job.exit_code !== 0) throw new Error(`M-LAG 搭建或验证失败：${String(job.log_tail || "").slice(-600)}` +
      (job.op_id ? `\n操作编号：${job.op_id}` : ""));
  }

  deployBtn.onclick = async () => {
    const key = tplSelect.value;
    const spec = BUILTIN_TPL_SPECS[key];
    const meta = cachedSavedTemplates.find(t => "saved:" + t.id === key);
    if (!spec && !meta) return templateStatus("请先选择实验模板。", true);
    const title = spec ? spec.title : meta.name;
    const targets = spec ? spec.nodes : (meta.node_ids || []).map(id => id.split(":")[1]);
    const btns = [deployBtn, tplSelect, document.getElementById("saveTopoTplBtn"), document.getElementById("clearTopoBtn")];
    btns.forEach(el => el.disabled = true);
    syncTemplateActions();
    try {
      if (window.componentPanel && !await window.componentPanel.require(
        spec?.backend || (meta?.lab_c ? "lab_c" : "custom"), meta?.images || [])) {
        return templateStatus("请先复检所需组件，再重新搭建。当前拓扑未改动。", true);
      }
      await fetchTopology();
      const mode = await askTemplateLoadMode({title, targetNodes: targets, backup: meta?.id === "_auto_backup_before_clear"});
      if (mode === "cancel") return;
      const clear = mode === "clear";
      hideTopoError();
      deployBtn.textContent = "搭建中…";
      templateStatus(`正在搭建《${title}》…${key === "lab_b_vs" ? " 启动 SONiC，等待双端 LACP 协商并验证 VLAN 20，约 1 分钟。" : ""}`);
      const res = await postJson(spec ? "/api/template/init" : "/api/topo/templates/load", {
        ...(spec ? {template: spec.backend} : {id: meta.id}),
        clear_first: clear, current_ui_state: captureCurrentUiState()
      });
      if (res.job) await waitForLabC(res.job);
      if (clear) nodePositions = {};
      document.getElementById("topoGroupSel").value = "all";
      if (spec) {
        Object.assign(nodePositions, spec.positions);
        savePositions();
        const canvas = document.getElementById("topoCanvasWrap");
        if (spec.minCanvasHeight > canvas.clientHeight) canvas.style.height = spec.minCanvasHeight + "px";
      }
      await refreshSavedTemplates();
      await refreshEnvironment();
      if (spec) {
        if (clear) { setTestCases([]); endpointPanel.restore(); }
        applyTemplate(spec.uiTpl);
      }
      else applyRestoredUiState(res.ui_state, {merge: mode === "merge"});
      await refreshPhysicalDevices();
      await fetchTopology();
      if (spec || !res.ui_state?.viewTransform) fitTopoToView(true);
      const tip = key === "lab_b_vs" ? " 双端 LACP 各选中两口，VLAN 20 已互通。可从 srv3 经 bond0 向 srv2 发流。" :
        res.job ? " 可在「M-LAG 双活实验」页签查看双活状态、探测和故障场景。" : "";
      templateStatus(`✓ 《${title}》已就绪。${tip}`);
      showCmdEcho(`已搭建《${title}》`, res.cmds || res.output);
      lastLogSig = "";
      fetchLogs(true);
    } catch (err) {
      templateStatus(`《${title}》失败：${err.message}（可在「控制台与命令日志」页签查看命令日志）`, true);
      showTopoError(`搭建《${title}》失败`, err.message);
      await refreshSavedTemplates();
      await fetchTopology();
    } finally {
      btns.forEach(el => el.disabled = false);
      deployBtn.textContent = "搭建 / 恢复";
      syncTemplateActions();
    }
  };

  // ==================== 实时读取计数与一键 Up/Down ====================
  async function fetchCounters() {
    if (!monitored.length) {
      cntGrid.innerHTML = `<div class="empty" style="grid-column:1/-1;background:#f8fafc;border-radius:8px;padding:18px;">尚未添加监控接口。请从上方「空间 / 接口」下拉菜单添加，或在右上角选择一个快速模板。</div>`;
      scaleHint.textContent = "";
      return;
    }
    const q = monitored.map(x => `${x.scope}/${x.ifname}`).join(",");
    try {
      const resp = await fetch("/api/counters?targets=" + encodeURIComponent(q));
      const data = await resp.json();
      if (!data.ok) return;

      updateTrafficBadge(data.traffic);

      const nowTs = data.ts;
      const computed = data.items.map(it => {
        const key = `${it.scope}/${it.ifname}`;
        const prev = prevCounters[key];
        let txPps = 0, rxPps = 0;
        if (it.exists && prev && prev.exists) {
          const dt = Math.max(nowTs - prev.ts, 0.2);
          txPps = Math.max(0, (it.tx - prev.tx) / dt);
          rxPps = Math.max(0, (it.rx - prev.rx) / dt);
        }
        if (it.exists) {
          prevCounters[key] = { tx: it.tx, rx: it.rx, ts: nowTs, exists: true };
        }
        return { ...it, txPps, rxPps, peak: Math.max(txPps, rxPps) };
      });

      // 动态自适应进度条满刻度
      const configuredPps = (data.traffic && data.traffic.running && data.traffic.config) ? data.traffic.config.pps : 0;
      const maxObserved = Math.max(10, configuredPps, ...computed.map(c => c.peak));
      scaleHint.textContent = `（1秒刷新 · 进度条满刻度自适应: ${Math.round(maxObserved)} pkt/s）`;

      cntGrid.innerHTML = computed.map(it => {
        if (!it.exists) {
          return `<div class="cnt-card missing">
            <div class="cnt-top">
              <span class="cnt-title">${escHtml(it.ifname)}</span>
              <button class="mini-del" onclick="window.__delCard('${escHtml(it.scope)}','${escHtml(it.ifname)}')" title="移除">×</button>
            </div>
            <div class="cnt-scope">${escHtml(it.scope)}</div>
            <div style="color:#c92a2a;margin-top:8px;">接口不存在或空间未启动</div>
          </div>`;
        }
        const pct = Math.min(100, Math.round((it.peak / maxObserved) * 100));
        const badge = it.carrier
          ? `<span class="badge-up">UP</span>`
          : `<span class="badge-down">${it.admin_up ? "NO-CARRIER" : "ADMIN-DOWN"}</span>`;
        const isCapHere = capState.running && capState.scope === it.scope && (capState.ifname === it.ifname || capState.ifname === "any");
        const cardCls = (it.carrier ? "cnt-card" : "cnt-card down") + (isCapHere ? " capturing" : "");
        const toggleBtn = it.admin_up
          ? `<button class="mini-btn down-act" onclick="window.__setLink('${escHtml(it.scope)}','${escHtml(it.ifname)}','down')" title="执行 ip link set down">设为 Down</button>`
          : `<button class="mini-btn up-act" onclick="window.__setLink('${escHtml(it.scope)}','${escHtml(it.ifname)}','up')" title="执行 ip link set up">设为 Up</button>`;
        const capBtn = (capState.running && capState.scope === it.scope && capState.ifname === it.ifname)
          ? `<button class="mini-btn cap-stop" onclick="window.__quickCapCard('${escHtml(it.scope)}','${escHtml(it.ifname)}')" title="点击停止该接口抓包并查看报文">⏹ 抓包(${capState.total})</button>`
          : `<button class="mini-btn cap-act" onclick="window.__quickCapCard('${escHtml(it.scope)}','${escHtml(it.ifname)}')" title="一键抓取并解析该网口上的协议与数据报文">🦈 抓包</button>`;

        return `<div class="${cardCls}">
          <div class="cnt-top">
            <span class="cnt-title" title="${escHtml(it.scope)} / ${escHtml(it.ifname)}">${escHtml(it.ifname)}</span>
            <div style="display:flex;align-items:center;gap:4px;">
              ${badge}
              <button class="mini-del" onclick="window.__delCard('${escHtml(it.scope)}','${escHtml(it.ifname)}')" title="移除监控">×</button>
            </div>
          </div>
          <div class="cnt-scope">${escHtml(it.scope)}</div>
          <div class="cnt-pps">TX ${it.txPps.toFixed(0)}/s · RX ${it.rxPps.toFixed(0)}/s</div>
          <div class="cnt-bar-bg"><div class="cnt-bar-fill" style="width:${pct}%"></div></div>
          <div class="cnt-foot">
            <span class="cnt-sub">T:${it.tx} R:${it.rx} D:${it.drop}</span>
            <span style="display:inline-flex;gap:3px;align-items:center;">${capBtn}${toggleBtn}</span>
          </div>
        </div>`;
      }).join("");
    } catch (_) {}
  }

  // ==================== 实时抓包与协议报文分析器 ====================
  document.getElementById("toggleCapDrawerBtn").addEventListener("click", () => {
    capDrawer.classList.toggle("open");
  });

  document.getElementById("capPresetBar").addEventListener("click", (e) => {
    const btn = e.target.closest(".cap-preset-btn");
    if (!btn) return;
    document.querySelectorAll(".cap-preset-btn").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById("capBpfInput").value = btn.getAttribute("data-bpf") || "";
  });

  window.__quickCapCard = async (scope, ifname) => {
    capDrawer.classList.add("open");
    if (capState.running && capState.scope === scope && capState.ifname === ifname) {
      await stopPacketCapture();
      capDrawer.scrollIntoView({ behavior: "smooth", block: "nearest" });
      return;
    }
    if ([...capScopeSel.options].some(o => o.value === scope)) {
      capScopeSel.value = scope;
      populateCapIfaceDropdown();
    }
    if ([...capIfaceSel.options].some(o => o.value === ifname)) {
      capIfaceSel.value = ifname;
    }
    await startPacketCapture();
    capDrawer.scrollIntoView({ behavior: "smooth", block: "nearest" });
  };

  async function startPacketCapture() {
    const scope = capScopeSel.value;
    const ifname = capIfaceSel.value;
    if (!scope || !ifname) return alert("请先选择抓包节点空间与接口");

    const bpf = document.getElementById("capBpfInput").value.trim();
    const maxPkts = parseInt(document.getElementById("capMaxPktsSel").value || "500", 10);
    const durSec = parseInt(document.getElementById("capDurSel").value || "60", 10);

    const startBtn = document.getElementById("capStartBtn");
    startBtn.disabled = true;
    try {
      const resp = await fetch("/api/capture/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          scope,
          ifname,
          bpf_filter: bpf,
          max_packets: maxPkts,
          duration_sec: durSec
        })
      });
      const data = await resp.json();
      if (!data.ok) {
        alert("启动抓包失败：\n" + (data.error || "未知错误"));
        startBtn.disabled = false;
        return;
      }
      capState = {
        sessionId: data.session_id,
        running: true,
        scope,
        ifname,
        total: 0,
        hasPcap: false,
        protoCounts: {},
        packets: [],
        selectedNo: 0,
        protoFilter: ""
      };
      document.getElementById("capDetailGrid").style.display = "none";
      renderCapPacketTable();
      renderCapProtoPills();
      await pollCaptureStatus();
      fetchCounters();
      lastLogSig = "";
      fetchLogs(true);
    } catch (err) {
      alert("抓包请求异常: " + err);
      startBtn.disabled = false;
    }
  }

  async function stopPacketCapture() {
    try {
      await fetch("/api/capture/stop", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}"
      });
      await pollCaptureStatus();
      fetchCounters();
      lastLogSig = "";
      fetchLogs(true);
    } catch (_) {}
  }

  async function clearPacketCapture() {
    try {
      await fetch("/api/capture/clear", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}"
      });
    } catch (_) {}
    capState = {
      sessionId: 0,
      running: false,
      scope: "",
      ifname: "",
      total: 0,
      hasPcap: false,
      protoCounts: {},
      packets: [],
      selectedNo: 0,
      protoFilter: ""
    };
    document.getElementById("capStatusText").textContent = "已清空抓包缓存 — 可随时重新开始抓包";
    document.getElementById("capCmdHint").style.display = "none";
    document.getElementById("capStartBtn").disabled = false;
    document.getElementById("capStopBtn").disabled = true;
    document.getElementById("capDownloadBtn").disabled = true;
    capHeaderBadge.style.display = "none";
    document.getElementById("capDetailGrid").style.display = "none";
    renderCapProtoPills();
    renderCapPacketTable();
    fetchCounters();
  }

  document.getElementById("capStartBtn").addEventListener("click", startPacketCapture);
  document.getElementById("capStopBtn").addEventListener("click", stopPacketCapture);
  document.getElementById("capClearBtn").addEventListener("click", clearPacketCapture);
  document.getElementById("capDownloadBtn").addEventListener("click", () => {
    window.location.href = "/api/capture/download?t=" + Date.now();
  });
  document.getElementById("capSearchInput").addEventListener("input", renderCapPacketTable);

  function fmtCapBytes(n) {
    if (!n || n < 1024) return (n || 0) + " B";
    if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
    return (n / 1048576).toFixed(2) + " MB";
  }

  async function pollCaptureStatus() {
    try {
      const afterIdx = capState.packets.length;
      const resp = await fetch("/api/capture/status?after_idx=" + afterIdx);
      const st = await resp.json();
      if (!st.ok) return;

      // 若后端开启了新会话（如多标签页切换），重置本地列表重新同步
      if (st.session_id !== capState.sessionId) {
        capState.sessionId = st.session_id;
        capState.packets = [];
        capState.selectedNo = 0;
        if (st.session_id > 0 && afterIdx > 0) {
          return pollCaptureStatus();
        }
      }

      const prevRunning = capState.running;
      capState.running = !!st.running;
      capState.scope = st.scope || "";
      capState.ifname = st.ifname || "";
      capState.total = st.total_packets || 0;
      capState.hasPcap = !!st.has_pcap;
      capState.protoCounts = st.proto_counts || {};

      document.getElementById("capStartBtn").disabled = capState.running;
      document.getElementById("capStopBtn").disabled = !capState.running;
      document.getElementById("capDownloadBtn").disabled = !capState.hasPcap;

      const cmdHint = document.getElementById("capCmdHint");
      if (st.cmd) {
        cmdHint.textContent = st.cmd;
        cmdHint.style.display = "inline-block";
      } else {
        cmdHint.style.display = "none";
      }

      const statusEl = document.getElementById("capStatusText");
      if (capState.running) {
        statusEl.innerHTML = `<span style="color:#0e7c66;">● 正在抓包 <b>${escHtml(st.scope)}/${escHtml(st.ifname)}</b></span> · 已运行 ${st.elapsed_sec}s / ${st.duration_sec}s · 已捕获 <b>${st.total_packets}</b> / ${st.max_packets} 包 (${fmtCapBytes(st.file_bytes)})`;
        capHeaderBadge.style.display = "inline-block";
        capHeaderBadge.className = "tf-status running";
        capHeaderBadge.textContent = `🦈 抓包中: ${st.scope}/${st.ifname} (${st.total_packets}包)`;
      } else if (st.session_id > 0) {
        statusEl.innerHTML = `<span style="color:#5f3dc4;">⏹ 抓包已完成 (${escHtml(st.stop_reason || '已停止')})</span> · 目标 <b>${escHtml(st.scope)}/${escHtml(st.ifname)}</b> · 共 <b>${st.total_packets}</b> 包 (${fmtCapBytes(st.file_bytes)})`;
        capHeaderBadge.style.display = "inline-block";
        capHeaderBadge.className = "tf-status";
        capHeaderBadge.textContent = `🦈 最近抓包: ${st.total_packets}包`;
      } else {
        capHeaderBadge.style.display = "none";
      }

      const incoming = st.new_packets || [];
      if (incoming.length > 0) {
        capState.packets.push(...incoming);
        renderCapProtoPills();
        renderCapPacketTable();
        // 自动选中首个捕获到的包，立刻展示下方的协议树和 Hex 面板
        if (!capState.selectedNo && capState.packets.length > 0) {
          window.__selectCapPkt(capState.packets[0].no);
        }
        if (document.getElementById("capAutoScrollChk").checked && (!tableSortState.capTableBody || tableSortState.capTableBody.dir === "none")) {
          const wrap = document.getElementById("capTableWrap");
          wrap.scrollTop = wrap.scrollHeight;
        }
      } else if (prevRunning !== capState.running) {
        renderCapProtoPills();
        fetchCounters();
      }
    } catch (_) {}
  }

  function renderCapProtoPills() {
    const box = document.getElementById("capProtoPills");
    const entries = Object.entries(capState.protoCounts || {}).sort((a, b) => b[1] - a[1]);
    if (!entries.length) {
      box.innerHTML = "";
      return;
    }
    let html = `<span class="cap-proto-pill ${capState.protoFilter === '' ? 'active' : ''}" onclick="window.__setCapProtoFilter('')">全部 (${capState.packets.length})</span>`;
    entries.forEach(([proto, cnt]) => {
      const act = capState.protoFilter === proto ? "active" : "";
      html += `<span class="cap-proto-pill ${act}" onclick="window.__setCapProtoFilter('${escHtml(proto)}')">${escHtml(proto)} (${cnt})</span>`;
    });
    box.innerHTML = html;
  }

  window.__setCapProtoFilter = (proto) => {
    capState.protoFilter = proto;
    renderCapProtoPills();
    renderCapPacketTable();
  };

  function renderCapPacketTable() {
    const tbody = document.getElementById("capTableBody");
    const kw = (document.getElementById("capSearchInput").value || "").trim().toLowerCase();
    const pFilter = capState.protoFilter;

    const filtered = capState.packets.filter(p => {
      if (pFilter && p.proto !== pFilter) return false;
      if (!kw) return true;
      const hay = `${p.no} ${p.iface} ${p.dir} ${p.src} ${p.dst} ${p.proto} ${p.vlan} ${p.info}`.toLowerCase();
      return hay.includes(kw);
    });

    if (!filtered.length) {
      const msg = capState.packets.length
        ? "当前协议/关键字过滤条件下无匹配报文"
        : (capState.running ? "⏳ 正在监听网卡报文，请触发实验流量（如 Ping / 发流 / 断线触发 LACP 或路由收敛）..." : "暂无抓包数据 — 点击监控卡片上的「🦈抓包」或「▶ 开始抓包」即可实时捕获实验报文");
      tbody.innerHTML = `<tr><td colspan="9" style="text-align:center;color:#94a3b8;padding:18px;">${msg}</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered.map(p => {
      const selCls = p.no === capState.selectedNo ? " selected" : "";
      const dirBadge = p.dir ? `<span style="color:${p.dir === 'TX' ? '#0e7c66' : '#1f6feb'};font-weight:700;">${escHtml(p.dir)}</span> ` : "";
      return `<tr class="pkt-${escHtml(p.color || 'other')}${selCls}" data-pktno="${p.no}" onclick="window.__selectCapPkt(${p.no})">
        <td>${p.no}</td>
        <td>${p.ts_rel.toFixed(6)}</td>
        <td>${dirBadge}${escHtml(p.iface || '-')}</td>
        <td>${escHtml(p.src)}</td>
        <td>${escHtml(p.dst)}</td>
        <td><span class="proto-tag">${escHtml(p.proto)}</span></td>
        <td>${escHtml(p.vlan || '-')}</td>
        <td>${p.len}</td>
        <td class="col-info">${escHtml(p.info)}</td>
      </tr>`;
    }).join("");
    applyTableSort("capTableBody");
  }

  window.__selectCapPkt = (pktNo) => {
    capState.selectedNo = pktNo;
    document.querySelectorAll("#capTableBody tr").forEach(tr => {
      tr.classList.toggle("selected", parseInt(tr.getAttribute("data-pktno") || "0", 10) === pktNo);
    });
    const pkt = capState.packets.find(x => x.no === pktNo);
    const grid = document.getElementById("capDetailGrid");
    if (!pkt) {
      grid.style.display = "none";
      return;
    }
    grid.style.display = "grid";
    const treeEl = document.getElementById("capLayerTree");
    treeEl.innerHTML = (pkt.layers || []).map((ly, idx) => `
      <div class="cap-layer-item">
        <div class="cap-layer-hdr" onclick="this.nextElementSibling.style.display = this.nextElementSibling.style.display === 'none' ? 'block' : 'none'">
          <span>▾ ${escHtml(ly.title)}</span>
          <span style="font-size:10.5px;color:#64748b;">Layer ${idx + 1}</span>
        </div>
        <div class="cap-layer-fields">
          ${(ly.fields || []).map(f => `<div>• ${escHtml(f)}</div>`).join("")}
        </div>
      </div>
    `).join("");
    document.getElementById("capHexBox").textContent = pkt.hex || "";
  };

  window.__delCard = (scope, ifname) => removeMonitorTarget(scope, ifname);
  window.__setLink = async (scope, ifname, state) => {
    try {
      const resp = await fetch("/api/link", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scope, ifname, state })
      });
      const data = await resp.json();
      if (!data.ok) alert("操作失败: " + (data.error || ""));
      setTimeout(() => { fetchCounters(); lastLogSig = ""; fetchLogs(true); }, 250);
    } catch (e) {
      alert("请求异常: " + e);
    }
  };

  // ==================== 发流器控制 ====================
  function updateTrafficBadge(tf) {
    if (tf && tf.running && tf.config) {
      const c = tf.config;
      tfStatusBadge.className = "tf-status running";
      tfStatusBadge.textContent = `运行中 (${tf.uptime_sec}s): ${c.tx_scope} -> ${c.dst_ip}:${c.dst_port} · ${c.flows}流 · ${c.pps} pkt/s`;
    } else {
      tfStatusBadge.className = "tf-status";
      tfStatusBadge.textContent = "未运行";
    }
  }

  document.getElementById("startTrafficBtn").addEventListener("click", async () => {
    const payload = {
      tx_scope: tfTxScope.value,
      sink_scope: tfSinkScope.value,
      src_ip: tfSrcIp.value.trim(),
      dst_ip: tfDstIp.value.trim(),
      dst_port: parseInt(tfDstPort.value || "10000", 10),
      flows: parseInt(tfFlows.value || "32", 10),
      pps: parseInt(tfPps.value || "200", 10),
      size: parseInt(tfSize.value || "128", 10)
    };
    try {
      const resp = await fetch("/api/traffic/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      const data = await resp.json();
      if (!data.ok) alert("启动发流失败: " + (data.error || ""));
      else updateTrafficBadge(data);
      lastLogSig = "";
      fetchLogs(true);
    } catch (e) {
      alert("请求失败: " + e);
    }
  });

  document.getElementById("stopTrafficBtn").addEventListener("click", async () => {
    await fetch("/api/traffic/stop", { method: "POST" });
    fetchCounters();
    lastLogSig = "";
    fetchLogs(true);
  });

  // ==================== Syslog 渲染与高亮 ====================
  function escHtml(s) {
    return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }

  function highlight(text, pattern) {
    if (!pattern) return escHtml(text);
    const trimmed = pattern.replace(/^\|+|\|+$/g, "");
    if (!trimmed) return escHtml(text);
    let re;
    try { re = new RegExp(trimmed, "gi"); }
    catch (_) {
      try { re = new RegExp(trimmed.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi"); }
      catch (__) { return escHtml(text); }
    }
    let out = "", lastIdx = 0, m, guard = 0;
    while ((m = re.exec(text)) !== null && guard < 200) {
      guard++;
      if (m[0].length === 0) { re.lastIndex++; continue; }
      out += escHtml(text.slice(lastIdx, m.index));
      out += "<mark>" + escHtml(m[0]) + "</mark>";
      lastIdx = m.index + m[0].length;
    }
    out += escHtml(text.slice(lastIdx));
    return out;
  }

  function syncPresetActiveState() {
    const val = searchInput.value.trim();
    document.querySelectorAll("#presetGroup button").forEach(b => {
      b.classList.toggle("active", PRESET_PATTERNS[b.dataset.preset] === val);
    });
  }

  async function fetchLogs(forceScroll = false) {
    const q = searchInput.value.trim();
    const params = new URLSearchParams({
      source: logSourceSel.value,
      preset: "custom",
      q: q,
      hide_noise: document.getElementById("hideNoiseChk").checked ? "1" : "0",
      rotated: document.getElementById("rotatedChk").checked ? "1" : "0",
      limit: document.getElementById("limitSel").value,
      since_ts: sinceTs
    });

    try {
      const resp = await fetch("/api/logs?" + params.toString());
      const data = await resp.json();
      statusPill.textContent = (liveOn ? "LIVE · " : "PAUSED · ") + data.server_time;
      regexHint.textContent = data.regex_hint || "";

      if (data.warning) {
        warnBanner.style.display = "block";
        warnBanner.textContent = data.warning;
      } else {
        warnBanner.style.display = "none";
      }

      const markInfo = sinceTs ? ` (起点 ≥ ${sinceTs})` : "";
      summaryText.textContent = `匹配 ${data.matched} / ${data.scanned} 行${markInfo}`;

      const sig = data.returned + ":" + (data.items.length ? data.items[data.items.length - 1].raw : "") + ":" + q;
      if (sig === lastLogSig && !forceScroll) return;
      lastLogSig = sig;
      lastItems = data.items;

      if (!data.items.length) {
        const rotChecked = document.getElementById("rotatedChk").checked;
        let extraHint = "";
        if (q && !rotChecked) {
          extraHint = `<div style="margin-top:6px;color:#93c5fd;font-size:12px;">` +
            `💡 提示：昨日或更早的日志可能已被系统自动轮转进 <code>syslog.1</code>（且 LACP 状态机自定义埋点如 <code>[MY-LACP]</code> 仅在端口 Down/Up 状态跳变时输出）。 ` +
            `<button type="button" class="mini-btn" style="background:#1f6feb;color:#fff;border-color:#3b82f6;margin-left:4px;" onclick="document.getElementById('rotatedChk').checked=true;window.__forceReloadLogs();">📂 一键勾选「含 syslog.1」重查</button>` +
            `</div>`;
        }
        logBody.innerHTML = `<tr><td colspan="3" class="empty">当前筛选无匹配日志${extraHint}</td></tr>`;
        return;
      }

      logBody.innerHTML = data.items.map(it => {
        const pidPart = it.pid ? `<span class="pid">[${escHtml(it.pid)}]</span>` : "";
        return `<tr class="lv-${it.level}">
          <td class="ts">${escHtml(it.ts)}</td>
          <td class="tag">${highlight(it.tag, q)}${pidPart}</td>
          <td class="msg">${highlight(it.msg, q)}</td>
        </tr>`;
      }).join("");
      applyTableSort("logBody");

      if ((document.getElementById("autoScrollChk").checked || forceScroll) && (!tableSortState.logBody || tableSortState.logBody.dir === "none")) {
        tableWrap.scrollTop = tableWrap.scrollHeight;
      }
    } catch (_) {
      statusPill.textContent = "服务未连接";
    }
  }

  document.getElementById("presetGroup").addEventListener("click", e => {
    const btn = e.target.closest("button[data-preset]");
    if (!btn) return;
    searchInput.value = PRESET_PATTERNS[btn.dataset.preset] ?? "";
    syncPresetActiveState();
    lastLogSig = "";
    fetchLogs(true);
  });

  document.getElementById("regexTipBar").addEventListener("click", e => {
    const codeEl = e.target.closest("code[data-sample]");
    if (!codeEl) return;
    searchInput.value = codeEl.dataset.sample;
    syncPresetActiveState();
    lastLogSig = "";
    fetchLogs(true);
  });

  document.getElementById("clearInputBtn").addEventListener("click", () => {
    searchInput.value = "";
    syncPresetActiveState();
    lastLogSig = "";
    fetchLogs(true);
  });

  [logSourceSel, document.getElementById("hideNoiseChk"), document.getElementById("rotatedChk"), document.getElementById("limitSel")].forEach(el => {
    el.addEventListener("change", () => { lastLogSig = ""; fetchLogs(true); });
  });

  let debounceTimer = null;
  searchInput.addEventListener("input", () => {
    syncPresetActiveState();
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(() => { lastLogSig = ""; fetchLogs(false); }, 220);
  });

  document.getElementById("markBtn").addEventListener("click", () => {
    const now = new Date();
    const pad = n => String(n).padStart(2, "0");
    sinceTs = `${now.getFullYear()}-${pad(now.getMonth()+1)}-${pad(now.getDate())} ${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
    document.getElementById("resetMarkBtn").style.display = "inline-block";
    lastLogSig = "";
    fetchLogs(true);
  });

  document.getElementById("resetMarkBtn").addEventListener("click", () => {
    sinceTs = "";
    document.getElementById("resetMarkBtn").style.display = "none";
    lastLogSig = "";
    fetchLogs(true);
  });

  document.getElementById("liveBtn").addEventListener("click", (e) => {
    liveOn = !liveOn;
    e.target.classList.toggle("on", liveOn);
    e.target.textContent = liveOn ? "● 自动刷新" : "⏸ 已暂停";
  });

  document.getElementById("exportBtn").addEventListener("click", () => {
    const content = lastItems.map(i => i.raw).join("\n") + "\n";
    const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `workbench-syslog-${Date.now()}.log`;
    a.click();
  });

  // ==================== 实时拓扑渲染与在线网络搭建 ====================
  const POS_STORAGE_KEY = "sonic_workbench_node_pos_v1";
  const UNDO_STORAGE_KEY = "sonic_workbench_canvas_undo_v1";
  const MAX_CANVAS_UNDO = 30;
  let topoData = { nodes: [], links: [] };
  let prevTopoStats = {}; // {"node/ifname": {tx, rx, ts}}
  let liveLinkPps = {};   // {"node/ifname": pps}
  let nodePositions = {}; // {"nodeId": {x, y}}
  let canvasUndoStack = []; // [{positions, view, label}]
  let viewTransform = { x: 0, y: 0, scale: 1 };
  let hasInitialFit = false;
  let selectedTopoIface = ""; // "scope/ifname"
  let draggingNode = null;
  let panningCanvas = null;

  try {
    const savedPos = localStorage.getItem(POS_STORAGE_KEY);
    if (savedPos) nodePositions = JSON.parse(savedPos) || {};
  } catch (_) {}

  try {
    const savedUndo = sessionStorage.getItem(UNDO_STORAGE_KEY);
    if (savedUndo) canvasUndoStack = JSON.parse(savedUndo) || [];
  } catch (_) {}

  function savePositions() {
    localStorage.setItem(POS_STORAGE_KEY, JSON.stringify(nodePositions));
  }

  function syncUndoStorageAndBtn() {
    try { sessionStorage.setItem(UNDO_STORAGE_KEY, JSON.stringify(canvasUndoStack)); } catch (_) {}
    const btn = document.getElementById("undoCanvasBtn");
    if (!btn) return;
    const cnt = canvasUndoStack.length;
    btn.disabled = cnt === 0;
    btn.textContent = cnt > 0 ? `↩️ 回退 (${cnt})` : "↩️ 回退";
    if (cnt > 0) {
      const last = canvasUndoStack[cnt - 1];
      btn.title = `返回上一次修改：${last.label || "节点移动"}（快捷键 Ctrl+Z，可连续回退 ${cnt} 步）`;
    } else {
      btn.title = "暂无可回退的画布修改 (快捷键 Ctrl+Z)";
    }
  }

  function pushCanvasHistory(snapshotPositions, snapshotView, label) {
    canvasUndoStack.push({
      positions: snapshotPositions,
      view: snapshotView || null,
      label: label || "画布修改"
    });
    if (canvasUndoStack.length > MAX_CANVAS_UNDO) {
      canvasUndoStack.shift();
    }
    syncUndoStorageAndBtn();
  }

  function undoCanvasChange() {
    if (!canvasUndoStack.length) return;
    const prev = canvasUndoStack.pop();
    nodePositions = JSON.parse(JSON.stringify(prev.positions || {}));
    if (prev.view) {
      viewTransform = { ...prev.view };
    }
    savePositions();
    syncUndoStorageAndBtn();
    renderTopologySvg();
  }

  let pendingForceAction = null;
  let lastCrudSig = "";

  function showCmdEcho(title, cmdsOrText) {
    const wrap = document.getElementById("cmdEchoWrap");
    const headTitle = document.getElementById("cmdEchoTitle");
    const box = document.getElementById("cmdEchoBox");
    wrap.style.display = "block";
    headTitle.textContent = `💻 ${title}`;
    const body = Array.isArray(cmdsOrText)
      ? cmdsOrText.map(c => String(c).startsWith("#") ? c : "$ " + c).join("\n")
      : String(cmdsOrText || "");
    box.textContent = body;
    if (document.getElementById("btab-cmdlog")?.classList.contains("active")) {
      loadCmdLogEntries();
    }
  }

  document.getElementById("openCmdLogTabBtn").addEventListener("click", () => {
    activateBuilderTab("cmdlog");
    document.getElementById("btab-cmdlog")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  });

  document.getElementById("hideCmdEchoBtn").addEventListener("click", () => {
    document.getElementById("cmdEchoWrap").style.display = "none";
  });
  document.getElementById("copyCmdEchoBtn").addEventListener("click", async (e) => {
    const txt = document.getElementById("cmdEchoBox").textContent || "";
    try {
      await navigator.clipboard.writeText(txt.replace(/^\$ /gm, ""));
      const old = e.target.textContent;
      e.target.textContent = "✅ 已复制";
      setTimeout(() => { e.target.textContent = old; }, 1200);
    } catch (_) {}
  });

  function hideTopoError() {
    document.getElementById("topoErrBox").style.display = "none";
    pendingForceAction = null;
  }

  function showTopoError(title, msg, forceCallback = null) {
    const box = document.getElementById("topoErrBox");
    const op = String(msg).match(/操作编号：([a-f0-9]{16})/);
    const logBtn = document.getElementById("topoErrLogBtn");
    logBtn.hidden = !op;
    logBtn.onclick = op ? () => window.workbenchOps.open(op[1]) : null;
    document.getElementById("topoErrTitle").textContent = `⚠️ ${title}`;
    document.getElementById("topoErrBody").textContent = msg;
    const fBtn = document.getElementById("topoErrForceBtn");
    if (forceCallback) {
      pendingForceAction = forceCallback;
      fBtn.style.display = "inline-block";
    } else {
      pendingForceAction = null;
      fBtn.style.display = "none";
    }
    box.style.display = "block";
    box.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  document.getElementById("topoErrCloseBtn").addEventListener("click", hideTopoError);
  document.getElementById("topoErrForceBtn").addEventListener("click", async () => {
    if (!pendingForceAction) return;
    const fn = pendingForceAction;
    hideTopoError();
    await fn();
  });

  async function postJson(url, payload) {
    const resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const data = await resp.json();
    if (!data.ok) {
      const id = resp.headers?.get("X-Operation-ID");
      const err = new Error((data.error || "操作失败") + (id ? `\n操作编号：${id}` : ""));
      err.apiData = data;
      throw err;
    }
    return data;
  }

  async function runTopoMutation(title, url, payload, onSuccessExtra = null) {
    try {
      const res = await postJson(url, payload);
      hideTopoError();
      await afterTopoChange(title, res);
      if (onSuccessExtra) await onSuccessExtra(res);
      return true;
    } catch (err) {
      const d = err.apiData || {};
      const errHeader = d.has_dependency ? `${title} — 检测到依赖关系冲突` : `${title} — 执行报错`;
      const forceCb = d.can_force
        ? async () => { await runTopoMutation(title + " (强制级联执行)", url, { ...payload, force: true }, onSuccessExtra); }
        : null;
      showTopoError(errHeader, err.message, forceCb);
      return false;
    }
  }

  async function fetchTopology() {
    try {
      const resp = await fetch("/api/topo");
      const data = await resp.json();
      if (!data.ok) return;
      const now = Date.now() / 1000;
      data.nodes.forEach(n => {
        n.ifaces.forEach(it => {
          const k = `${n.id}/${it.ifname}`;
          const prev = prevTopoStats[k];
          if (prev) {
            const dt = Math.max(now - prev.ts, 0.25);
            const pps = Math.max(0, (it.tx - prev.tx) / dt, (it.rx - prev.rx) / dt);
            liveLinkPps[k] = pps;
          }
          prevTopoStats[k] = { tx: it.tx, rx: it.rx, ts: now };
        });
      });
      topoData = data;
      renderTopologySvg();
      syncBuilderDropdowns();
      renderCrudTables();
    } catch (_) {}
  }

  function isIdleSonicTap(i) {
    return i.kind === "tun" && /^Ethernet\d+$/.test(i.ifname) && !i.admin_up && !i.master && !(i.ips || []).length;
  }

  function buildNodeDisplayRows(node) {
    if (node.type === "physical") return node.ifaces;
    // 支持多层递归归属：bridge -> PortChannel(team) -> 物理口，以及父接口 -> 802.1Q 子接口
    const hideTap = document.getElementById("hideIdleTapChk").checked;
    const ifaces = hideTap ? node.ifaces.filter(i => !isIdleSonicTap(i)) : node.ifaces;
    const byName = {};
    ifaces.forEach(i => { byName[i.ifname] = i; });
    const childrenMap = {};
    const roots = [];

    ifaces.forEach(i => {
      const parent = i.master || i.parent_link || "";
      if (parent && byName[parent] && parent !== i.ifname) {
        (childrenMap[parent] = childrenMap[parent] || []).push(i);
      } else {
        roots.push(i);
      }
    });

    // 让 bridge/team/vrf 排在前面
    roots.sort((a, b) => {
      const wa = (a.kind === "bridge" || a.kind === "team" || a.kind === "vrf") ? 0 : 1;
      const wb = (b.kind === "bridge" || b.kind === "team" || b.kind === "vrf") ? 0 : 1;
      return wa - wb;
    });

    const rows = [];
    function walk(item, depth) {
      const isMaster = item.kind === "bridge" || item.kind === "team" || item.kind === "vrf";
      rows.push({ ...item, depth, isMaster });
      (childrenMap[item.ifname] || []).forEach(ch => walk(ch, depth + 1));
    }
    roots.forEach(r => walk(r, 0));
    return rows;
  }

  function computeConnectedComponents(nodes, links) {
    const adj = {};
    nodes.forEach(n => { adj[n.id] = []; });
    links.forEach(lk => {
      if (adj[lk.a.node] && adj[lk.b.node]) {
        adj[lk.a.node].push(lk.b.node);
        adj[lk.b.node].push(lk.a.node);
      }
    });
    const visited = new Set();
    const groups = [];
    nodes.forEach(n => {
      if (visited.has(n.id)) return;
      const comp = [];
      const q = [n.id];
      visited.add(n.id);
      while (q.length) {
        const cur = q.shift();
        comp.push(cur);
        (adj[cur] || []).forEach(nb => {
          if (!visited.has(nb)) { visited.add(nb); q.push(nb); }
        });
      }
      groups.push(comp);
    });
    return groups;
  }

  // Render planned endpoints only in the canvas, never in local action selectors.
  let physicalPlans = [];
  function plannedNodes() {
    if (wireDiscovery.actual()) return wireDiscovery.graph().nodes;
    return physicalPlans.map(d => ({
      id:d.id, type:"physical", label:d.label, links:d.links, peers:physicalPeers(d),
      status:d.missing ? "身份冲突" : !d.alias ? "离线规划" :
        (d.simulated ? "模拟 SSH" : "真机只读") + (d.verified ? "" : "·待核验"),
      ifaces:[...new Set([...Object.values(d.ports), ...physicalPeers(d).keys()])]
        .map(ifname => ({ifname, planned:true}))
    }));
  }
  function renderTopologySvg() {
    const svg = document.getElementById("topoSvg");
    const hideHost = document.getElementById("hideIdleHostChk").checked;
    const groupSel = document.getElementById("topoGroupSel");
    const linkedNodes = new Set();
    topoData.links.forEach(lk => { linkedNodes.add(lk.a.node); linkedNodes.add(lk.b.node); });

    const baseNodes = topoData.nodes.filter(n => {
      if (n.id === "host" && hideHost && !linkedNodes.has("host") && topoData.nodes.length > 1) return false;
      return true;
    });

    // 更新连通拓扑组下拉框（比如你的 Spine/Leaf 组 vs 二层 sw1/sw2 组）
    const comps = computeConnectedComponents(baseNodes, topoData.links);
    const prevGrp = groupSel.value;
    let grpOpts = `<option value="all">全部拓扑 (${baseNodes.length + physicalPlans.length}节点)</option>`;
    const compMap = {};
    comps.forEach((cIds, idx) => {
      const key = cIds.slice().sort().join(",");
      compMap[key] = new Set(cIds);
      const shortNames = cIds.slice(0, 3).map(x => x.replace(/^netns:/, "")).join(", ") + (cIds.length > 3 ? "..." : "");
      grpOpts += `<option value="${escHtml(key)}">拓扑组 ${idx + 1}: ${escHtml(shortNames)} (${cIds.length}节点)</option>`;
    });
    groupSel.innerHTML = grpOpts;
    if ([...groupSel.options].some(o => o.value === prevGrp)) groupSel.value = prevGrp;

    const activeSet = compMap[groupSel.value] || null;
    const visibleNodes = activeSet ? baseNodes.filter(n => activeSet.has(n.id)) : baseNodes;
    if (!activeSet) visibleNodes.push(...plannedNodes());

    if (!visibleNodes.length) {
      svg.removeAttribute("viewBox");
      svg.innerHTML = `<text x="50%" y="50%" text-anchor="middle" fill="#64748b" font-size="13">暂无可显示的拓扑节点（取消勾选“隐藏无连线 host”或在下方新建 netns）</text>`;
      return;
    }

    const NODE_W = 276;
    const HDR_H = 32;
    const ROW_H = 26;
    const PAD_B = 10;

    // 计算每个节点尺寸与防重叠默认网格坐标（无左右/上下边界空气墙限制）
    const boxes = {};
    const cols = Math.max(2, Math.min(4, visibleNodes.length));
    let curRowY = 24;
    let rowMaxH = 0;
    visibleNodes.forEach((n, idx) => {
      const col = idx % cols;
      if (col === 0 && idx > 0) {
        curRowY += rowMaxH + 36;
        rowMaxH = 0;
      }
      const rows = buildNodeDisplayRows(n);
      const h = HDR_H + Math.max(1, rows.length) * ROW_H + PAD_B;
      rowMaxH = Math.max(rowMaxH, h);
      if (!nodePositions[n.id]) {
        if (BUILTIN_TPL_SPECS.vxlan_dc.positions[n.id] && visibleNodes.some(v => v.id === "netns:spine1") && visibleNodes.some(v => v.id === "netns:leaf3")) {
          nodePositions[n.id] = { ...BUILTIN_TPL_SPECS.vxlan_dc.positions[n.id] };
        } else {
          nodePositions[n.id] = { x: 24 + col * 340, y: curRowY };
        }
      }
      boxes[n.id] = { node: n, rows, w: NODE_W, h, x: nodePositions[n.id].x, y: nodePositions[n.id].y };
    });

    svg.removeAttribute("viewBox");
    document.getElementById("zoomLabel").textContent = Math.round(viewTransform.scale * 100) + "%";

    // 记录每个接口行的上下中心 Y
    const ifaceAnchor = {};
    Object.values(boxes).forEach(b => {
      b.rows.forEach((r, idx) => {
        ifaceAnchor[`${b.node.id}/${r.ifname}`] = {
          box: b,
          cy: b.y + HDR_H + idx * ROW_H + ROW_H / 2
        };
      });
    });

    let htmlParts = [`<g id="topoViewport" transform="translate(${viewTransform.x},${viewTransform.y}) scale(${viewTransform.scale})">`];
    for (const n of visibleNodes.filter(n => n.type === "physical")) {
      for (const link of n.links) {
        const src = ifaceAnchor[`${n.id}/${link.port}`];
        const dst = ifaceAnchor[link.local] || ifaceAnchor[`netns:${link.local}`] || ifaceAnchor[`docker:${link.local}`];
        if (!src || !dst || src.box === dst.box) continue;
        const left = src.box.x < dst.box.x;
        htmlParts.push(`<line x1="${src.box.x + (left ? NODE_W : 0)}" y1="${src.cy}" x2="${dst.box.x + (left ? 0 : NODE_W)}" y2="${dst.cy}" stroke="${link.color || "#b7791f"}" stroke-width="2" stroke-dasharray="${link.color && !link.dashed ? "none" : "5 5"}"><title>${escHtml(link.title || "计划接线，未验证物理载波")}</title></line>`);
      }
    }

    // 1. 先画底层 veth 连线（自动识别「上下分层 Spine-Leaf-Host Clos 纵向连线」与「左右并排横向连线」）
    const vertBottomBuckets = {};
    const vertTopBuckets = {};
    topoData.links.forEach((lk, lIdx) => {
      const ancA = ifaceAnchor[`${lk.a.node}/${lk.a.ifname}`];
      const ancB = ifaceAnchor[`${lk.b.node}/${lk.b.ifname}`];
      if (!ancA || !ancB || ancA.box.node.id === ancB.box.node.id) return;
      const bA = ancA.box, bB = ancB.box;
      if (bA.y + bA.h + 25 <= bB.y) {
        (vertBottomBuckets[bA.node.id] = vertBottomBuckets[bA.node.id] || []).push({ lIdx, peerX: bB.x + bB.w / 2, id: lk.id });
        (vertTopBuckets[bB.node.id] = vertTopBuckets[bB.node.id] || []).push({ lIdx, peerX: bA.x + bA.w / 2, id: lk.id });
      } else if (bB.y + bB.h + 25 <= bA.y) {
        (vertBottomBuckets[bB.node.id] = vertBottomBuckets[bB.node.id] || []).push({ lIdx, peerX: bA.x + bA.w / 2, id: lk.id });
        (vertTopBuckets[bA.node.id] = vertTopBuckets[bA.node.id] || []).push({ lIdx, peerX: bB.x + bB.w / 2, id: lk.id });
      }
    });
    const vertBottomX = {}, vertTopX = {};
    const assignEdgeSlots = (buckets, outMap) => {
      Object.entries(buckets).forEach(([nid, arr]) => {
        const bx = boxes[nid];
        if (!bx) return;
        arr.sort((u, v) => (u.peerX - v.peerX) || u.id.localeCompare(v.id));
        const cnt = arr.length;
        arr.forEach((it, i) => {
          if (cnt === 1) outMap[it.lIdx] = bx.x + bx.w / 2;
          else {
            const pad = 54;
            outMap[it.lIdx] = bx.x + pad + ((bx.w - pad * 2) * i) / (cnt - 1);
          }
        });
      });
    };
    assignEdgeSlots(vertBottomBuckets, vertBottomX);
    assignEdgeSlots(vertTopBuckets, vertTopX);

    topoData.links.forEach((lk, lIdx) => {
      const ancA = ifaceAnchor[`${lk.a.node}/${lk.a.ifname}`];
      const ancB = ifaceAnchor[`${lk.b.node}/${lk.b.ifname}`];
      if (!ancA || !ancB) return;

      const bA = ancA.box, bB = ancB.box;
      const aAboveB = (bA.node.id !== bB.node.id) && (bA.y + bA.h + 25 <= bB.y);
      const bAboveA = (bA.node.id !== bB.node.id) && (bB.y + bB.h + 25 <= bA.y);
      const isVerticalTier = aAboveB || bAboveA;

      let x1, y1, x2, y2, c1x, c1y, c2x, c2y, topIfName = "", botIfName = "";
      if (isVerticalTier) {
        if (aAboveB) {
          x1 = vertBottomX[lIdx] ?? (bA.x + bA.w / 2);
          y1 = bA.y + bA.h;
          x2 = vertTopX[lIdx] ?? (bB.x + bB.w / 2);
          y2 = bB.y;
          topIfName = lk.a.ifname;
          botIfName = lk.b.ifname;
        } else {
          x1 = vertBottomX[lIdx] ?? (bB.x + bB.w / 2);
          y1 = bB.y + bB.h;
          x2 = vertTopX[lIdx] ?? (bA.x + bA.w / 2);
          y2 = bA.y;
          topIfName = lk.b.ifname;
          botIfName = lk.a.ifname;
        }
        const spanY = Math.max(28, (y2 - y1) * 0.45);
        c1x = x1; c1y = y1 + spanY;
        c2x = x2; c2y = y2 - spanY;
      } else {
        if (bA.node.id === bB.node.id) {
          x1 = bA.x + bA.w;
          x2 = bB.x + bB.w;
          c1x = x1 + 55; c2x = x2 + 55;
        } else if (bA.x <= bB.x) {
          x1 = bA.x + bA.w;
          x2 = bB.x;
          const span = Math.max(45, (x2 - x1) * 0.45);
          c1x = x1 + span; c2x = x2 - span;
        } else {
          x1 = bA.x;
          x2 = bB.x + bB.w;
          const span = Math.max(45, (x1 - x2) * 0.45);
          c1x = x1 - span; c2x = x2 + span;
        }
        y1 = ancA.cy + (lIdx % 2 === 0 ? -2 : 2);
        y2 = ancB.cy + (lIdx % 2 === 0 ? -2 : 2);
        c1y = y1; c2y = y2;
      }
      const pathD = `M ${x1} ${y1} C ${c1x} ${c1y}, ${c2x} ${c2y}, ${x2} ${y2}`;

      const pps = Math.max(liveLinkPps[`${lk.a.node}/${lk.a.ifname}`] || 0, liveLinkPps[`${lk.b.node}/${lk.b.ifname}`] || 0);
      const stroke = lk.up ? (pps > 2 ? "#0ca678" : "#2b8a3e") : "#e03131";
      const width = lk.up ? (pps > 2 ? 3.2 : 2.2) : 2;
      const dash = lk.up ? "" : `stroke-dasharray="6,4"`;

      htmlParts.push(`<path d="${pathD}" fill="none" stroke="${stroke}" stroke-width="${width}" ${dash} opacity="0.9"/>`);
      htmlParts.push(`<circle cx="${x1}" cy="${y1}" r="4" fill="${stroke}"/>`);
      htmlParts.push(`<circle cx="${x2}" cy="${y2}" r="4" fill="${stroke}"/>`);

      if (isVerticalTier) {
        htmlParts.push(`<text x="${x1}" y="${y1 + 12}" text-anchor="middle" font-size="9.5" font-weight="600" fill="#475569" font-family="Consolas,monospace">${escHtml(topIfName)}</text>`);
        htmlParts.push(`<text x="${x2}" y="${y2 - 5}" text-anchor="middle" font-size="9.5" font-weight="600" fill="#475569" font-family="Consolas,monospace">${escHtml(botIfName)}</text>`);
      }

      // 连线中点状态或实时速率胶囊（纵向多连线时错开 t 采样点防胶囊重叠）
      const tMid = isVerticalTier ? (0.36 + (lIdx % 3) * 0.14) : 0.5;
      const mt = 1 - tMid;
      const mx = mt*mt*mt*x1 + 3*mt*mt*tMid*c1x + 3*mt*tMid*tMid*c2x + tMid*tMid*tMid*x2;
      const my = mt*mt*mt*y1 + 3*mt*mt*tMid*c1y + 3*mt*tMid*tMid*c2y + tMid*tMid*tMid*y2 + (isVerticalTier ? 0 : (lIdx % 2 === 0 ? -7 : 9));
      if (!lk.up) {
        htmlParts.push(`<rect x="${mx - 28}" y="${my - 9}" width="56" height="17" rx="8" fill="#ffe3e3" stroke="#ffa8a8"/>`);
        htmlParts.push(`<text x="${mx}" y="${my + 3}" text-anchor="middle" font-size="10" font-weight="700" fill="#c92a2a" font-family="Consolas,monospace">✕ DOWN</text>`);
      } else if (pps >= 1) {
        const lbl = `${Math.round(pps)} pkt/s`;
        const bw = Math.max(62, lbl.length * 6.5 + 14);
        htmlParts.push(`<rect x="${mx - bw/2}" y="${my - 9}" width="${bw}" height="17" rx="8" fill="#e6fcf5" stroke="#63e6be"/>`);
        htmlParts.push(`<text x="${mx}" y="${my + 3}" text-anchor="middle" font-size="10" font-weight="700" fill="#087f5b" font-family="Consolas,monospace">${lbl}</text>`);
      }
    });

    // 1.5 画跨三层 VXLAN Overlay 逻辑隧道虚线（支持双 Leaf 点对点及 3+ Leaf 同 VNI 大二层串联总线）
    const vxByVni = {};
    visibleNodes.forEach(n => {
      (n.ifaces || []).forEach(ifc => {
        if (ifc.kind === "vxlan" && ifc.vlan_id && ifaceAnchor[`${n.id}/${ifc.ifname}`]) {
          (vxByVni[ifc.vlan_id] = vxByVni[ifc.vlan_id] || []).push({
            nodeId: n.id,
            ifname: ifc.ifname,
            vni: ifc.vlan_id,
            local: ifc.vxlan_local || "",
            remote: ifc.vxlan_remote || "",
            fdbDsts: ifc.vxlan_fdb_dsts || [],
            up: !!ifc.admin_up,
            anc: ifaceAnchor[`${n.id}/${ifc.ifname}`]
          });
        }
      });
    });
    Object.values(vxByVni).forEach(group => {
      if (group.length < 2) return;
      group.sort((u, v) => (u.anc.box.x - v.anc.box.x) || (u.anc.box.y - v.anc.box.y));
      for (let k = 0; k < group.length - 1; k++) {
        const a = group[k], b = group[k + 1];
        if (a.nodeId === b.nodeId) continue;
        if (group.length === 2) {
          const staticMatch = a.remote && b.local && a.remote === b.local && (!b.remote || b.remote === a.local);
          const fdbMatch = (a.fdbDsts.includes(b.local) || b.fdbDsts.includes(a.local));
          const evpnMatch = !a.remote && !b.remote;
          if (!staticMatch && !fdbMatch && !evpnMatch) continue;
        }
        const ancA = a.anc, ancB = b.anc;
        const leftToRight = ancA.box.x <= ancB.box.x;
        const x1 = leftToRight ? (ancA.box.x + ancA.box.w) : ancA.box.x;
        const x2 = leftToRight ? ancB.box.x : (ancB.box.x + ancB.box.w);
        const y1 = ancA.cy, y2 = ancB.cy;
        const avgY = (y1 + y2) / 2;
        const minSpanX = Math.min(x1, x2), maxSpanX = Math.max(x1, x2);

        // 检查两台相邻 VTEP 中间是否有同排阻挡节点
        let midBoxBlocking = false;
        let midBlockedAbove = false;
        Object.values(boxes).forEach(mb => {
          if (mb.node.id === a.nodeId || mb.node.id === b.nodeId) return;
          const mbCenterX = mb.x + mb.w / 2;
          if (mbCenterX > minSpanX - 20 && mbCenterX < maxSpanX + 20) {
            if (avgY >= mb.y - 25 && avgY <= mb.y + mb.h + 25) {
              midBoxBlocking = true;
              if ((mb.y + mb.h / 2) < avgY) midBlockedAbove = true;
            }
          }
        });

        const arcMag = midBoxBlocking
          ? Math.min(95, Math.max(52, Math.abs(x2 - x1) * 0.14))
          : 22;
        const c1x = x1 + (x2 - x1) * 0.3;
        const c2x = x1 + (x2 - x1) * 0.7;
        const c1y = midBoxBlocking
          ? (midBlockedAbove ? (Math.max(y1, y2) + arcMag) : (Math.min(y1, y2) - arcMag))
          : (avgY - arcMag);
        const c2y = c1y;
        const vxPath = `M ${x1} ${y1} C ${c1x} ${c1y}, ${c2x} ${c2y}, ${x2} ${y2}`;
        const vxUp = a.up && b.up;
        const vxPps = Math.max(liveLinkPps[`${a.nodeId}/${a.ifname}`] || 0, liveLinkPps[`${b.nodeId}/${b.ifname}`] || 0);
        const vxStroke = vxUp ? "#6366f1" : "#94a3b8";

        htmlParts.push(`<path d="${vxPath}" fill="none" stroke="${vxStroke}" stroke-width="${vxPps >= 1 ? 3.0 : 2.3}" stroke-dasharray="8,5" opacity="0.92"/>`);
        htmlParts.push(`<circle cx="${x1}" cy="${y1}" r="4.2" fill="${vxStroke}"/>`);
        htmlParts.push(`<circle cx="${x2}" cy="${y2}" r="4.2" fill="${vxStroke}"/>`);

        const mx = 0.125 * x1 + 0.375 * c1x + 0.375 * c2x + 0.125 * x2;
        const my = 0.125 * y1 + 0.375 * c1y + 0.375 * c2y + 0.125 * y2;
        const rateSuffix = vxPps >= 1 ? ` · ${Math.round(vxPps)}p/s` : "";
        const vxLbl = `🚇 VXLAN VNI ${a.vni}${rateSuffix}`;
        const bw = Math.max(114, vxLbl.length * 6.6 + 18);
        htmlParts.push(`<rect x="${mx - bw/2}" y="${my - 10}" width="${bw}" height="19" rx="9" fill="#eef2ff" stroke="#818cf8" stroke-width="1.25"/>`);
        htmlParts.push(`<text x="${mx}" y="${my + 3.2}" text-anchor="middle" font-size="10" font-weight="700" fill="#4338ca" font-family="Consolas,monospace">${escHtml(vxLbl)}</text>`);
      }
    });

    // 2. 画每个节点框与内部接口行
    Object.values(boxes).forEach(b => {
      const n = b.node;
      const hdrColor = n.kind === "sonic" ? "#5f3dc4" : (n.type === "docker" ? "#0e7c66" : (n.type === "netns" ? "#0b2545" : "#475569"));
      const aliasTxt = n.aliases && n.aliases.length ? ` (+${n.aliases.join(",")})` : "";
      const pendingSet = new Set(n.pending_eths || []);

      const frrOn = n.frr && (n.frr.zebra || n.frr.ospfd || n.frr.bgpd);
      htmlParts.push(`<g transform="translate(${b.x},${b.y})">`);
      htmlParts.push(`<rect width="${b.w}" height="${b.h}" rx="9" fill="#ffffff" stroke="#cbd5e1" stroke-width="1.5"/>`);
      htmlParts.push(`<g class="topo-node-hdr" data-node="${escHtml(n.id)}">`);
      htmlParts.push(`<rect width="${b.w}" height="${HDR_H}" rx="9" fill="${hdrColor}"/>`);
      htmlParts.push(`<rect y="${HDR_H - 9}" width="${b.w}" height="9" fill="${hdrColor}"/>`);
      const caption = n.type === "physical" ? `${n.status} · ${n.label.slice(0,12)}` : n.id + aliasTxt;
      htmlParts.push(`<text x="12" y="20" fill="#ffffff" font-size="13" font-weight="700" font-family="Consolas,monospace">${escHtml(caption)}</text>`);
      if (frrOn) {
        htmlParts.push(`<rect x="${b.w - 46}" y="7" width="36" height="17" rx="5" fill="#12b886"/>`);
        htmlParts.push(`<text x="${b.w - 28}" y="19" text-anchor="middle" fill="#ffffff" font-size="10" font-weight="700" font-family="Consolas,monospace">FRR</text>`);
      }
      let badge = "";
      if (n.managed && n.kind === "sonic") {
        if (n.state === "created") badge = "未启动";
        else if (n.state === "starting") badge = "启动中";
        else if (pendingSet.size) badge = `待重启 ${pendingSet.size}`;
      }
      if (badge) {
        const bw = badge.length * 11 + 12;
        const bx = b.w - (frrOn ? 52 : 10) - bw;
        htmlParts.push(`<rect x="${bx}" y="7" width="${bw}" height="17" rx="5" fill="#f59f00"/>`);
        htmlParts.push(`<text x="${bx + bw / 2}" y="19" text-anchor="middle" fill="#ffffff" font-size="10" font-weight="700">${escHtml(badge)}</text>`);
      }
      htmlParts.push(`</g>`);

      if (n.type === "physical") {
        const labels = b.rows.map(r => `${r.ifname} ⇢ ${n.peers.get(r.ifname) || "未规划对端"}`);
        if (!labels.length) labels.push(wireDiscovery.actual() ? "暂无邻居数据" : "请在第 2 页签规划接线");
        labels.forEach((text, i) => htmlParts.push(`<text x="10" y="${HDR_H+18+i*ROW_H}" fill="#975a16" font-size="12">${escHtml(text.slice(0,36))}</text>`));
      } else if (!b.rows.length) {
        htmlParts.push(`<text x="${b.w/2}" y="${HDR_H + 18}" text-anchor="middle" fill="#94a3b8" font-size="11">(无非回环网口)</text>`);
      } else {
        b.rows.forEach((r, idx) => {
          const ry = HDR_H + idx * ROW_H + 3;
          const fullKey = `${n.id}/${r.ifname}`;
          const isSel = selectedTopoIface === fullKey;
          const rowBg = isSel ? "#dbeafe" : (r.isMaster ? "#fff9db" : "#f8fafc");
          const rowStroke = isSel ? "#1f6feb" : (r.isMaster ? "#fcc419" : "#e2e8f0");
          const dotColor = r.carrier ? "#2b8a3e" : "#e03131";
          const depth = r.depth || 0;
          const padLeft = 15 + depth * 11;
          const iconMap = { team: "🔗", bridge: "🌉", vlan: "🏷️", vxlan: "🚇", vrf: "🗂️", loopback: "🎯", dummy: "🔹" };
          const icon = iconMap[r.kind] || "";
          const branch = depth > 0 ? "└ " : "";
          let rightTag = "";
          let rightColor = "#1f6feb";
          if (r.ips && r.ips.length) {
            rightTag = r.vlan_summary ? `${r.vlan_summary} ${r.ips[0]}` : r.ips[0];
          } else if (r.vlan_summary) {
            rightTag = r.vlan_summary;
            rightColor = r.vlan_summary.startsWith("Access") ? "#0e7c66" : "#7048e8";
          } else if (r.isMaster) {
            rightTag = `[${r.kind}]`;
            rightColor = "#a15c07";
          }
          if (pendingSet.has(r.ifname)) {
            rightTag = rightTag ? `待重启 ${rightTag}` : "待重启";
            rightColor = "#e8590c";
          }
          const ethM = n.kind === "sonic" && n.type === "docker" ? /^eth(\d+)$/.exec(r.ifname) : null;
          const aliasShort = r.alias ? (r.alias.length > 10 ? r.alias.slice(0, 9) + "…" : r.alias) : "";
          const portTxt = (ethM && +ethM[1] >= 1 ? ` · Ethernet${4 * (+ethM[1] - 1)}` : "") + (aliasShort ? ` “${aliasShort}”` : "");

          htmlParts.push(`<g class="topo-iface-row" onclick="window.__selectTopoIface('${escHtml(n.id)}','${escHtml(r.ifname)}')">`);
          if (r.alias) htmlParts.push(`<title>${escHtml(r.ifname)}：${escHtml(r.alias)}</title>`);
          htmlParts.push(`<rect class="if-bg" x="7" y="${ry}" width="${b.w - 14}" height="${ROW_H - 4}" rx="5" fill="${rowBg}" stroke="${rowStroke}"/>`);
          htmlParts.push(`<circle cx="${padLeft}" cy="${ry + (ROW_H - 4)/2}" r="4" fill="${dotColor}"/>`);
          htmlParts.push(`<text x="${padLeft + 8}" y="${ry + 15}" fill="#0f172a" font-size="11.2" font-weight="${r.isMaster ? '700' : '600'}" font-family="Consolas,monospace">${escHtml(branch + icon + r.ifname)}${portTxt ? `<tspan fill="#7048e8" font-size="10" font-weight="600">${escHtml(portTxt)}</tspan>` : ""}</text>`);
          if (rightTag) {
            htmlParts.push(`<text x="${b.w - 12}" y="${ry + 15}" text-anchor="end" fill="${rightColor}" font-size="10.5" font-weight="600" font-family="Consolas,monospace">${escHtml(rightTag)}</text>`);
          }
          htmlParts.push(`</g>`);
        });
      }
      htmlParts.push(`</g>`);
    });

    htmlParts.push(`</g>`);
    svg.innerHTML = htmlParts.join("");

    if (!hasInitialFit && Object.keys(boxes).length > 0) {
      hasInitialFit = true;
      fitTopoToView(false);
    }
  }

  function fitTopoToView(rerender = true) {
    const wrap = document.getElementById("topoCanvasWrap");
    const svg = document.getElementById("topoSvg");
    const hideHost = document.getElementById("hideIdleHostChk").checked;
    const groupSel = document.getElementById("topoGroupSel");
    const linkedNodes = new Set();
    topoData.links.forEach(lk => { linkedNodes.add(lk.a.node); linkedNodes.add(lk.b.node); });
    const baseNodes = topoData.nodes.filter(n => !(n.id === "host" && hideHost && !linkedNodes.has("host") && topoData.nodes.length > 1));
    const comps = computeConnectedComponents(baseNodes, topoData.links);
    const compMap = {};
    comps.forEach(cIds => { compMap[cIds.slice().sort().join(",")] = new Set(cIds); });
    const activeSet = compMap[groupSel.value] || null;
    const vis = activeSet ? baseNodes.filter(n => activeSet.has(n.id)) : baseNodes;
    if (!activeSet) vis.push(...plannedNodes());
    if (!vis.length) return;

    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    vis.forEach(n => {
      const pos = nodePositions[n.id] || { x: 24, y: 24 };
      const h = 32 + Math.max(1, buildNodeDisplayRows(n).length) * 26 + 10;
      const hasVx = (n.ifaces || []).some(i => i.kind === "vxlan");
      minX = Math.min(minX, pos.x);
      minY = Math.min(minY, pos.y - (hasVx ? 46 : 0));
      maxX = Math.max(maxX, pos.x + 276);
      maxY = Math.max(maxY, pos.y + h + (hasVx ? 46 : 0));
    });

    const cw = wrap.clientWidth || 1000;
    const ch = wrap.clientHeight || 380;
    const contentW = Math.max(100, maxX - minX);
    const contentH = Math.max(80, maxY - minY);
    const pad = 32;
    const scale = Math.min(1.05, Math.max(0.35, Math.min((cw - pad * 2) / contentW, (ch - pad * 2) / contentH)));
    viewTransform.scale = Math.round(scale * 100) / 100;
    viewTransform.x = Math.round((cw - contentW * viewTransform.scale) / 2 - minX * viewTransform.scale);
    viewTransform.y = Math.round(Math.max(16, (ch - contentH * viewTransform.scale) / 2) - minY * viewTransform.scale);
    if (rerender) renderTopologySvg();
    else {
      const vp = svg.querySelector("#topoViewport");
      if (vp) vp.setAttribute("transform", `translate(${viewTransform.x},${viewTransform.y}) scale(${viewTransform.scale})`);
      document.getElementById("zoomLabel").textContent = Math.round(viewTransform.scale * 100) + "%";
    }
  }

  function adjustZoom(delta, centerClientX, centerClientY) {
    const wrap = document.getElementById("topoCanvasWrap");
    const rect = wrap.getBoundingClientRect();
    const cx = centerClientX !== undefined ? (centerClientX - rect.left) : rect.width / 2;
    const cy = centerClientY !== undefined ? (centerClientY - rect.top) : rect.height / 2;
    const oldS = viewTransform.scale;
    const newS = Math.min(2.2, Math.max(0.3, Math.round((oldS + delta) * 100) / 100));
    if (newS === oldS) return;
    viewTransform.x = Math.round(cx - (cx - viewTransform.x) * (newS / oldS));
    viewTransform.y = Math.round(cy - (cy - viewTransform.y) * (newS / oldS));
    viewTransform.scale = newS;
    renderTopologySvg();
  }

  // SVG 无限画布：拖节点无任何空气墙限制 + 拖空白背景自由平移 + Ctrl+滚轮缩放
  (function initSvgDrag() {
    const wrap = document.getElementById("topoCanvasWrap");
    const svg = document.getElementById("topoSvg");
    svg.addEventListener("mousedown", e => {
      if (e.button !== 0) return;
      const hdr = e.target.closest(".topo-node-hdr");
      if (hdr) {
        const nodeId = hdr.dataset.node;
        if (!nodePositions[nodeId]) return;
        draggingNode = {
          id: nodeId,
          startX: e.clientX,
          startY: e.clientY,
          origX: nodePositions[nodeId].x,
          origY: nodePositions[nodeId].y,
          beforeSnapshot: JSON.parse(JSON.stringify(nodePositions))
        };
        e.preventDefault();
        return;
      }
      // 点击接口行时不触发平移
      if (e.target.closest(".topo-iface-row")) return;
      panningCanvas = {
        startX: e.clientX,
        startY: e.clientY,
        origPanX: viewTransform.x,
        origPanY: viewTransform.y
      };
      wrap.classList.add("panning");
      e.preventDefault();
    });

    window.addEventListener("mousemove", e => {
      if (draggingNode) {
        const dx = (e.clientX - draggingNode.startX) / viewTransform.scale;
        const dy = (e.clientY - draggingNode.startY) / viewTransform.scale;
        // 彻底取消 Math.max(10, ...) 左/上边界限制，全画布任意方向自由拖放！
        nodePositions[draggingNode.id] = {
          x: Math.round(draggingNode.origX + dx),
          y: Math.round(draggingNode.origY + dy)
        };
        renderTopologySvg();
      } else if (panningCanvas) {
        viewTransform.x = Math.round(panningCanvas.origPanX + (e.clientX - panningCanvas.startX));
        viewTransform.y = Math.round(panningCanvas.origPanY + (e.clientY - panningCanvas.startY));
        const vp = svg.querySelector("#topoViewport");
        if (vp) vp.setAttribute("transform", `translate(${viewTransform.x},${viewTransform.y}) scale(${viewTransform.scale})`);
      }
    });

    window.addEventListener("mouseup", () => {
      if (draggingNode) {
        const cur = nodePositions[draggingNode.id];
        if (cur && (cur.x !== draggingNode.origX || cur.y !== draggingNode.origY)) {
          pushCanvasHistory(draggingNode.beforeSnapshot, null, `移动 ${draggingNode.id}`);
        }
        savePositions();
        draggingNode = null;
      }
      if (panningCanvas) {
        panningCanvas = null;
        wrap.classList.remove("panning");
      }
    });

    wrap.addEventListener("wheel", e => {
      if (!e.ctrlKey && !e.metaKey) return;
      e.preventDefault();
      adjustZoom(e.deltaY < 0 ? 0.1 : -0.1, e.clientX, e.clientY);
    }, { passive: false });
  })();

  window.__selectTopoIface = (scope, ifname) => {
    selectedTopoIface = `${scope}/${ifname}`;
    renderTopologySvg();
    // 自动切到「3. IP 地址与静态路由」页签并选中该接口，方便直接改 IP
    activateBuilderTab("ip");
    const ipSc = document.getElementById("ipScopeSel");
    const ipIf = document.getElementById("ipIfaceSel");
    if ([...ipSc.options].some(o => o.value === scope)) {
      ipSc.value = scope;
      syncBuilderIfaceSelect(ipSc, ipIf, true);
      if ([...ipIf.options].some(o => o.value === ifname)) ipIf.value = ifname;
      renderRouteList();
    }
    const delSc = document.getElementById("delIfScope");
    const delIf = document.getElementById("delIfName");
    if ([...delSc.options].some(o => o.value === scope)) {
      delSc.value = scope;
      syncBuilderIfaceSelect(delSc, delIf, false);
      if ([...delIf.options].some(o => o.value === ifname)) delIf.value = ifname;
    }
  };

  function syncBuilderTabGroups() {
    document.querySelectorAll("#builderTabs .btab-group").forEach(g => {
      g.classList.toggle("has-active", !!g.querySelector("button[data-btab].active"));
    });
  }

  function activateBuilderTab(tabId) {
    document.getElementById("builderWrap").style.display = "block";
    document.getElementById("toggleBuilderBtn").classList.add("active");
    document.querySelectorAll("#builderTabs button").forEach(b => b.classList.toggle("active", b.dataset.btab === tabId));
    syncBuilderTabGroups();
    document.querySelectorAll(".btab-pane").forEach(p => p.classList.toggle("active", p.id === "btab-" + tabId));
    if (tabId === "vlan") loadL2Tables();
    else if (tabId === "routing") loadFrrStatus();
    else if (tabId === "ipadv") loadIpAdvTables();
    else if (tabId === "cmdlog") loadCmdLogEntries();
    else if (tabId === "mclag") mlRefresh(true);
    else if (tabId === "lldp") llPanel.refresh();
    else if (tabId === "build") buildTabOpen();
    else if (tabId === "issu") issuTabOpen();
    else if (tabId === "tests") testTabOpen();
  }

  const builderTabs = document.getElementById("builderTabs");
  const lastTabBucket = builderTabs.querySelector(".btab-group:last-child .btab-group-btns") || builderTabs;
  const testsTabBtn = builderTabs.querySelector('[data-btab="tests"]');
  if (testsTabBtn) lastTabBucket.append(testsTabBtn);
  builderTabs.querySelectorAll("button[data-btab]").forEach((button, index) => {
    button.textContent = `${index + 1}. ${button.textContent.replace(/^\d+\.\s*/, "")}`;
  });
  syncBuilderTabGroups();
  builderTabs.addEventListener("click", e => {
    const btn = e.target.closest("button[data-btab]");
    if (btn) activateBuilderTab(btn.dataset.btab);
  });

  document.getElementById("toggleBuilderBtn").addEventListener("click", e => {
    const wrap = document.getElementById("builderWrap");
    const show = wrap.style.display === "none";
    wrap.style.display = show ? "block" : "none";
    e.target.classList.toggle("active", show);
  });

  document.getElementById("hideIdleHostChk").addEventListener("change", () => { renderTopologySvg(); fitTopoToView(); });
  document.getElementById("hideIdleTapChk").addEventListener("change", () => renderTopologySvg());
  document.getElementById("topoGroupSel").addEventListener("change", () => { renderTopologySvg(); fitTopoToView(); });
  document.getElementById("fitViewBtn").addEventListener("click", () => fitTopoToView(true));
  document.getElementById("zoomInBtn").addEventListener("click", () => adjustZoom(0.15));
  document.getElementById("zoomOutBtn").addEventListener("click", () => adjustZoom(-0.15));
  document.getElementById("undoCanvasBtn").addEventListener("click", () => undoCanvasChange());
  document.getElementById("resetLayoutBtn").addEventListener("click", () => {
    if (Object.keys(nodePositions).length > 0) {
      pushCanvasHistory(
        JSON.parse(JSON.stringify(nodePositions)),
        { ...viewTransform },
        "自动排布"
      );
    }
    nodePositions = {};
    localStorage.removeItem(POS_STORAGE_KEY);
    renderTopologySvg();
    fitTopoToView(true);
  });

  window.addEventListener("keydown", e => {
    if ((e.ctrlKey || e.metaKey) && !e.shiftKey && (e.key === "z" || e.key === "Z")) {
      const tag = (e.target && e.target.tagName) || "";
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || (e.target && e.target.isContentEditable)) return;
      if (canvasUndoStack.length > 0) {
        e.preventDefault();
        undoCanvasChange();
      }
    }
  });

  document.getElementById("exportTopoBtn").addEventListener("click", () => {
    window.location.href = "/api/topo/export";
  });

  function syncBuilderIfaceSelect(scopeSelEl, ifaceSelEl, includeLo = false) {
    const sc = scopeSelEl.value;
    const node = topoData.nodes.find(n => n.id === sc);
    let ifs = node ? [...node.ifaces] : [];
    if (includeLo && !ifs.some(i => i.ifname === "lo")) {
      ifs.push({ ifname: "lo", ips: ["回环/Router-ID"] });
    }
    if (!ifs.length) {
      ifaceSelEl.innerHTML = `<option value="">(无网口)</option>`;
      return;
    }
    const prev = ifaceSelEl.value;
    ifaceSelEl.innerHTML = ifs.map(i => {
      const ipTxt = i.ips && i.ips.length ? ` (${i.ips.join(",")})` : "";
      return `<option value="${escHtml(i.ifname)}">${escHtml(i.ifname + ipTxt)}</option>`;
    }).join("");
    if (ifs.some(i => i.ifname === prev)) ifaceSelEl.value = prev;
  }

  function renderAggMemberCheckboxes(overrideCheckedSet = null) {
    const sc = document.getElementById("aggScopeSel").value;
    const node = topoData.nodes.find(n => n.id === sc);
    const box = document.getElementById("aggMembersBox");
    if (!node) { box.innerHTML = ""; return; }
    const sonic = node.kind === "sonic" && node.type === "docker";
    const isBridge = document.getElementById("aggKindSel").value === "bridge";
    // sonic 节点只列 SONiC 端口：PortChannel 成员只能是 EthernetX，VLAN 成员还可以是 PortChannelN
    const candidates = sonic
      ? node.ifaces.filter(i => /^Ethernet\d+$/.test(i.ifname) || (isBridge && /^PortChannel\d+$/.test(i.ifname)))
      : node.ifaces.filter(i => i.kind !== "team" && i.kind !== "bridge" && i.kind !== "loopback");
    if (!candidates.length) {
      box.innerHTML = `<span style="font-size:12px;color:#94a3b8;">该空间暂无可用成员网口（请先在步骤 2 拉 veth 连线）</span>`;
      return;
    }
    const prevChecked = overrideCheckedSet || new Set([...box.querySelectorAll("input:checked")].map(c => c.value));
    box.innerHTML = candidates.map(i => {
      const chk = prevChecked.has(i.ifname) ? "checked" : "";
      const mInfo = sonic && i.master === "Bridge" ? ` [${i.vlan_summary || "VLAN"}]` : (i.master ? ` [已属:${i.master}]` : "");
      return `<label class="chk-pill"><input type="checkbox" value="${escHtml(i.ifname)}" ${chk}> ${escHtml(i.ifname + mInfo)}</label>`;
    }).join("");
  }

  function renderRouteList() {
    const sc = document.getElementById("ipScopeSel").value;
    const node = topoData.nodes.find(n => n.id === sc);
    const box = document.getElementById("routeListBox");
    if (!node || !node.routes || !node.routes.length) {
      box.innerHTML = `<span style="color:#94a3b8;">当前空间暂无 IPv4 路由条目</span>`;
      return;
    }
    box.innerHTML = `<span style="color:#5c6b7a;font-weight:600;">当前内核路由表：</span>` + node.routes.map(r => {
      const nhs = r.nexthops || [];
      let pathTxt = "";
      if (nhs.length > 0) {
        const parts = nhs.map(h => `${h.gateway ? "via " + h.gateway : ""}${h.dev ? "@" + h.dev : ""}`);
        pathTxt = ` [ECMP×${nhs.length}: ${parts.join(" | ")}]`;
      } else {
        pathTxt = (r.gateway ? ` via ${r.gateway}` : "") + (r.dev ? ` dev ${r.dev}` : "");
      }
      let badge = "";
      let tagStyle = "";
      if (r.type === "bgp") {
        badge = `<b style="color:#7048e8;">[BGP]</b> `;
        tagStyle = `style="border-color:#d0bfff;background:#f3f0ff;"`;
      } else if (r.type === "ospf") {
        badge = `<b style="color:#d9480f;">[OSPF]</b> `;
        tagStyle = `style="border-color:#ffd8a8;background:#fff9db;"`;
      } else if (r.type === "static") {
        badge = `<b style="color:#0e7c66;">[静态]</b> `;
      }
      const delBtn = r.type === "static"
        ? `<button class="mini-del" onclick="window.__delRoute('${escHtml(sc)}','${escHtml(r.dst)}')" title="删除该静态路由">×</button>`
        : "";
      return `<span class="route-tag" ${tagStyle}>${badge}${escHtml(r.dst + pathTxt)}${delBtn}</span>`;
    }).join("");
  }

  function nodeOptLabel(n) {
    if (n.kind === "sonic") {
      const st = n.managed && n.state === "created" ? "，SONiC 未启动" : (n.managed && n.state === "starting" ? "，启动中" : "");
      return `${n.id}（sonic${st}）`;
    }
    if (n.kind === "linux") return `${n.id}（Linux 容器）`;
    return n.id;
  }

  function syncBuilderDropdowns() {
    syncLinkChoices();
    const scopes = topoData.nodes.map(n => n.id);
    if (!scopes.length) return;
    const opts = topoData.nodes.map(n => `<option value="${escHtml(n.id)}">${escHtml(nodeOptLabel(n))}</option>`).join("");

    ["delIfScope", "ipScopeSel", "rtScopeSel", "aggScopeSel", "vlScopeSel", "advScopeSel", "pingScopeSel", "cmdLogScopeSel"].forEach(id => {
      const el = document.getElementById(id);
      if (!el) return;
      const prev = el.value;
      el.innerHTML = opts;
      if (scopes.includes(prev)) el.value = prev;
    });

    // 删除 netns 与 FRR 路由器节点下拉框只列 netns 类型
    const delNsSel = document.getElementById("delNsSel");
    const prevDelNs = delNsSel.value;
    const nsNodes = topoData.nodes.filter(n => n.type === "netns");
    delNsSel.innerHTML = nsNodes.length
      ? nsNodes.map(n => `<option value="${escHtml(n.name)}">${escHtml(n.id)}</option>`).join("")
      : `<option value="">(无自定义 netns)</option>`;
    if (nsNodes.some(n => n.name === prevDelNs)) delNsSel.value = prevDelNs;

    const frrSel = document.getElementById("frrScopeSel");
    if (frrSel) {
      const prevFrr = frrSel.value;
      const frrNodes = topoData.nodes.filter(n => n.type === "netns" || (n.managed && n.kind === "linux") || n.kind === "sonic");
      frrSel.innerHTML = frrNodes.length
        ? frrNodes.map(n => {
            const on = n.frr && (n.frr.zebra || n.frr.ospfd || n.frr.bgpd) ? " [FRR运行中]" : "";
            return `<option value="${escHtml(n.id)}">${escHtml(nodeOptLabel(n) + on)}</option>`;
          }).join("")
        : `<option value="">(请先在步骤1创建 netns 或容器节点)</option>`;
      if (frrNodes.some(n => n.id === prevFrr)) frrSel.value = prevFrr;
    }

    const mclagSel = document.getElementById("mclagNodeSel");
    if (mclagSel) {
      const prevMc = mclagSel.value;
      const sonicNodes = topoData.nodes.filter(n => n.kind === "sonic" && n.type === "docker");
      mclagSel.innerHTML = sonicNodes.length
        ? sonicNodes.map(n => `<option value="${escHtml(n.id)}">${escHtml(nodeOptLabel(n))}</option>`).join("")
        : `<option value="">(没有 sonic 节点)</option>`;
      if (sonicNodes.some(n => n.id === prevMc)) mclagSel.value = prevMc;
    }

    syncBuilderIfaceSelect(document.getElementById("delIfScope"), document.getElementById("delIfName"), false);
    syncBuilderIfaceSelect(document.getElementById("ipScopeSel"), document.getElementById("ipIfaceSel"), true);
    syncRouteDevSelect();
    syncVlanTabSelects();
    syncIpAdvSelects();
    renderAggMemberCheckboxes();
    renderRouteList();
  }

  function syncVlanTabSelects() {
    const sc = document.getElementById("vlScopeSel").value;
    const node = topoData.nodes.find(n => n.id === sc);
    const ifs = node ? node.ifaces : [];
    const portCandidates = ifs.filter(i => i.kind !== "bridge" && i.kind !== "vlan" && i.slave_kind !== "team");
    const vlPortSel = document.getElementById("vlPortSel");
    const prevP = vlPortSel.value;
    vlPortSel.innerHTML = portCandidates.length
      ? portCandidates.map(i => `<option value="${escHtml(i.ifname)}">${escHtml(i.ifname + (i.vlan_summary ? " [" + i.vlan_summary + "]" : ""))}</option>`).join("")
      : `<option value="">(无可用端口)</option>`;
    if (portCandidates.some(i => i.ifname === prevP)) vlPortSel.value = prevP;

    const subCandidates = ifs.filter(i => i.kind !== "vlan");
    const subSel = document.getElementById("subParentSel");
    const prevS = subSel.value;
    subSel.innerHTML = subCandidates.length
      ? subCandidates.map(i => `<option value="${escHtml(i.ifname)}">${escHtml(i.ifname)}</option>`).join("")
      : `<option value="">(无父接口)</option>`;
    if (subCandidates.some(i => i.ifname === prevS)) subSel.value = prevS;
  }

  function syncRouteDevSelect() {
    const rtSc = document.getElementById("rtScopeSel");
    const devSel = document.getElementById("rtDevSel");
    if (!rtSc || !devSel) return;
    const prev = devSel.value;
    const node = topoData.nodes.find(n => n.id === rtSc.value);
    const ifs = node ? node.ifaces.filter(i => i.ifname !== "lo") : [];
    let html = `<option value="">(自动按下一跳推导)</option>`;
    html += ifs.map(i => {
      const ipTxt = i.ips && i.ips.length ? ` [${i.ips[0]}]` : "";
      return `<option value="${escHtml(i.ifname)}">${escHtml(i.ifname + ipTxt)}</option>`;
    }).join("");
    devSel.innerHTML = html;
    if (prev && [...devSel.options].some(o => o.value === prev)) {
      devSel.value = prev;
    }
  }

  document.getElementById("delIfScope").addEventListener("change", () => {
    syncBuilderIfaceSelect(document.getElementById("delIfScope"), document.getElementById("delIfName"), false);
  });
  document.getElementById("ipScopeSel").addEventListener("change", () => {
    syncBuilderIfaceSelect(document.getElementById("ipScopeSel"), document.getElementById("ipIfaceSel"), true);
    // 若未处于路由修改态，让静态路由的目标节点跟随一起切换更顺手
    if (!routeEditState) {
      document.getElementById("rtScopeSel").value = document.getElementById("ipScopeSel").value;
      syncRouteDevSelect();
    }
    renderRouteList();
  });
  document.getElementById("rtScopeSel").addEventListener("change", () => {
    syncRouteDevSelect();
  });
  document.getElementById("aggScopeSel").addEventListener("change", () => renderAggMemberCheckboxes());
  document.getElementById("vlScopeSel").addEventListener("change", () => {
    syncVlanTabSelects();
    loadL2Tables();
  });
  document.getElementById("vlModeSel").addEventListener("change", e => {
    const isAcc = e.target.value === "access";
    document.getElementById("vlAccessBox").style.display = isAcc ? "inline-flex" : "none";
    document.getElementById("vlTrunkBox").style.display = isAcc ? "none" : "inline-flex";
  });

  async function loadL2Tables() {
    const sc = document.getElementById("vlScopeSel").value;
    const box = document.getElementById("l2TableBox");
    if (!sc) return;
    try {
      const resp = await fetch("/api/topo/l2?scope=" + encodeURIComponent(sc));
      const data = await resp.json();
      if (!data.ok) return;
      const vStr = (data.vlans || []).map(v => {
        const items = (v.vlans || []).map(x => {
          const fl = (x.flags || []).includes("Egress Untagged") ? "U" : "T";
          const pv = (x.flags || []).includes("PVID") ? "*" : "";
          return `${x.vlan}${fl}${pv}`;
        }).join(",");
        return `<span class="route-tag"><b>${escHtml(v.ifname)}</b>: ${escHtml(items || "无")}</span>`;
      }).join(" ");

      const fStr = (data.fdb || []).map(f => {
        const vl = f.vlan ? ` [V${f.vlan}]` : "";
        return `<span class="route-tag" style="border-color:#96f2d7;background:#e6fcf5;">MAC ${escHtml(f.mac)} ➔ <b>${escHtml(f.ifname)}</b>${escHtml(vl)}</span>`;
      }).join(" ");

      box.innerHTML = `<div style="width:100%;margin-bottom:4px;"><span style="color:#5c6b7a;font-weight:600;">端口 VLAN 表 (U=剥标签 T=带标签 *=PVID)：</span> ${vStr || '<span style="color:#94a3b8;">暂无桥接端口</span>'}</div>`
        + `<div style="width:100%;"><span style="color:#0e7c66;font-weight:600;">交换机动态 MAC 转发表 (FDB)：</span> ${fStr || '<span style="color:#94a3b8;">暂无动态学习到的主机 MAC（发流或 Ping 后自动学习）</span>'}</div>`;
    } catch (_) {}
  }

  document.getElementById("refreshL2Btn").addEventListener("click", loadL2Tables);

  document.getElementById("applyBridgeVlanBtn").addEventListener("click", async () => {
    const scope = document.getElementById("vlScopeSel").value;
    const br_name = document.getElementById("vlBrName").value.trim() || "br0";
    const ifname = document.getElementById("vlPortSel").value;
    const mode = document.getElementById("vlModeSel").value;
    if (!ifname) return alert("请选择要配置的端口");
    try {
      const res = await postJson("/api/topo/vlan/port", {
        scope,
        br_name,
        ifname,
        mode,
        access_vid: parseInt(document.getElementById("vlAccessVid").value || "10", 10),
        trunk_vlans: document.getElementById("vlTrunkList").value.trim()
      });
      await afterTopoChange(`已配置 ${scope}/${ifname} 二层 ${mode.toUpperCase()} VLAN`, res);
      await loadL2Tables();
    } catch (e) { alert(e.message); }
  });

  document.getElementById("createSubifBtn").addEventListener("click", async () => {
    const scope = document.getElementById("vlScopeSel").value;
    const parent_if = document.getElementById("subParentSel").value;
    const vlan_id = parseInt(document.getElementById("subVidInput").value || "10", 10);
    const cidr = document.getElementById("subCidrInput").value.trim();
    if (!parent_if) return alert("请选择父接口");
    try {
      const res = await postJson("/api/topo/vlan/subif", { scope, parent_if, vlan_id, cidr });
      await afterTopoChange(`已创建 802.1Q 子接口 ${parent_if}.${vlan_id}`, res);
    } catch (e) { alert(e.message); }
  });
  document.getElementById("aggKindSel").addEventListener("change", e => {
    const isLag = e.target.value === "lag";
    const node = topoData.nodes.find(n => n.id === document.getElementById("aggScopeSel").value);
    document.getElementById("lacpExtraFields").style.display = isLag ? "inline-flex" : "none";
    document.getElementById("aggNameInput").value = isLag ? "PortChannel0001" : (node && node.kind === "sonic" ? "Vlan200" : "br0");
    renderAggMemberCheckboxes();
  });

  // sonic 节点的「网桥」是 VlanN：成员是 VLAN 里 untagged 的口（内核里都挂在 vlanmgrd 的 Bridge 下）
  function aggMembersOf(n, name) {
    const m = /^Vlan(\d+)$/.exec(name);
    if (n.kind === "sonic" && m) {
      const vid = parseInt(m[1], 10);
      return n.ifaces.filter(i => i.master === "Bridge" &&
        (i.bridge_vlans || []).some(b => b.vlan === vid && (b.flags || []).includes("Egress Untagged"))).map(i => i.ifname);
    }
    return n.ifaces.filter(i => i.master === name).map(i => i.ifname);
  }

  // ==================== Tab 1~4 元素总览表格 + 修改/删除与依赖检查 ====================
  let nsEditState = null;       // { oldName }
  let vethEditState = null;     // { scopeA, ifA, scopeB, ifB }
  let ipEditState = null;       // { scope, ifname, oldCidr }
  let routeEditState = null;    // { scope, oldDst }
  let aggEditState = null;      // { scope, kind, name }

  function renderCrudTables() {
    const showAllIp = document.getElementById("ipTableAllScopesChk").checked;
    const curIpSc = document.getElementById("ipScopeSel").value;
    const sig = JSON.stringify({
      nodes: topoData.nodes.map(n => [n.id, n.frr, n.routes, n.kind, n.state, n.pending_eths, n.ifaces.map(i => [i.ifname, i.kind, i.master, i.parent_link, i.carrier, i.admin_up, i.mtu, i.ips, i.vlan_summary])]),
      links: topoData.links.map(l => [l.id, l.up]),
      showAllIp,
      curIpSc
    });
    if (sig === lastCrudSig) return;
    lastCrudSig = sig;

    renderNsCrudTable();
    renderVethCrudTable();
    renderIpRouteCrudTable();
    renderAggCrudTable();
  }

  document.getElementById("ipTableAllScopesChk").addEventListener("change", () => { lastCrudSig = ""; renderCrudTables(); });
  document.getElementById("ipScopeSel").addEventListener("change", () => { lastCrudSig = ""; renderCrudTables(); });

  // --- 1. 节点总览表 (Tab 1) ---
  function renderNsCrudTable() {
    const tbody = document.getElementById("nsCrudTableBody");
    if (!tbody) return;
    const rows = topoData.nodes.map(n => {
      const upCnt = n.ifaces.filter(i => i.carrier).length;
      const ifNames = n.ifaces.slice(0, 4).map(i => i.ifname).join(", ") + (n.ifaces.length > 4 ? "..." : "");
      const allIps = [];
      n.ifaces.forEach(i => (i.ips || []).forEach(ip => allIps.push(`${i.ifname}:${ip}`)));
      const ipTxt = allIps.length ? allIps.slice(0, 3).join(", ") + (allIps.length > 3 ? ` (+${allIps.length - 3})` : "") : "-";

      const extLinks = topoData.links.filter(l => (l.a.node === n.id && l.b.node !== n.id) || (l.b.node === n.id && l.a.node !== n.id)).length;
      const lags = n.ifaces.filter(i => i.kind === "team").map(i => i.ifname);
      const brs = n.ifaces.filter(i => i.kind === "bridge").map(i => i.ifname);
      const frrOn = n.frr && (n.frr.zebra || n.frr.ospfd || n.frr.bgpd);
      const depTags = [];
      if (extLinks) depTags.push(`${extLinks}条跨节点线`);
      if (lags.length) depTags.push(`LAG:${lags.join(",")}`);
      if (brs.length) depTags.push(`网桥:${brs.join(",")}`);
      if (frrOn) depTags.push("FRR路由进程");
      const depHtml = depTags.length ? `<span style="color:#a15c07;">${escHtml(depTags.join(" · "))}</span>` : `<span style="color:#94a3b8;">无外部依赖</span>`;

      const isNetns = n.type === "netns";
      const nm = escHtml(n.name);
      const ipBtns = `<button class="mini-btn" onclick="window.__jumpToNodeIp('${escHtml(n.id)}')">➕配IP</button> ` +
        `<button class="mini-btn" onclick="window.__jumpToNodeRoute('${escHtml(n.id)}')">➕静态路由</button>`;
      const ctrDel = `<button class="mini-btn danger" onclick="window.__ctrAction('${nm}','delete')">🗑️删除</button>`;
      const warmBtn = `<button class="mini-btn" style="border-color:#c2255c;color:#c2255c;" title="只重启 orchagent 与各 cfgmgr，syncd / teamd / FRR 与转发面不动" onclick="window.__ctrAction('${nm}','warm_restart')">♨ swss 热重启</button>`;
      const pending = n.pending_eths || [];
      let actHtml;
      if (isNetns) {
        actHtml = `<button class="mini-btn" onclick="window.__startNsRename('${nm}')">✏️改名</button> ` + ipBtns + " " +
          `<button class="mini-btn danger" onclick="window.__delNsFromTable('${nm}')">🗑️删除</button>`;
      } else if (n.managed && n.kind === "sonic") {
        if (n.state === "created") {
          actHtml = `<button class="mini-btn" style="border-color:#0e7c66;color:#0e7c66;font-weight:700;" onclick="window.__ctrAction('${nm}','start')">▶ 启动 SONiC</button> ` + ctrDel;
        } else if (n.state === "starting") {
          actHtml = `<span style="color:#b45309;font-weight:600;">SONiC 启动中…</span> ` + ctrDel;
        } else {
          const rsStyle = pending.length ? ` style="border-color:#e8590c;color:#e8590c;font-weight:700;"` : "";
          actHtml = ipBtns + ` <button class="mini-btn"${rsStyle} onclick="window.__ctrAction('${nm}','restart')">💾 保存并重启</button> ` + warmBtn + " " + ctrDel;
        }
      } else if (n.managed) {
        actHtml = ipBtns + " " + ctrDel;
      } else if (n.kind === "sonic") {
        actHtml = ipBtns + " " + warmBtn;
      } else {
        actHtml = ipBtns;
      }
      const kindTxt = { host: "WSL 本机", netns: "netns", linux: "Linux 容器", sonic: n.managed ? "sonic-vs 交换机" : "sonic 容器（外部）", docker: "外部容器" }[n.kind] || n.type;
      let stateTxt = "";
      if (n.managed && n.kind === "sonic") {
        stateTxt = n.state === "created" ? "网络壳已建，SONiC 未启动" : (n.state === "starting" ? "SONiC 启动中" : "SONiC 运行中");
        if (pending.length) stateTxt += `；待重启生效：${pending.join(",")}`;
      }
      const typeCell = escHtml(kindTxt) + (n.image && !isNetns ? `<br><span style="color:#64748b;font-size:11px;">${escHtml(n.image)}</span>` : "") +
        (stateTxt ? `<br><span style="color:${pending.length || n.state !== "ready" ? "#b45309" : "#2b8a3e"};font-size:11px;font-weight:600;">${escHtml(stateTxt)}</span>` : "");

      return `<tr>
        <td><b>${escHtml(n.id)}</b></td>
        <td>${typeCell}</td>
        <td>${n.ifaces.length}口 (${upCnt} UP) <span style="color:#64748b;">${escHtml(ifNames)}</span></td>
        <td>${escHtml(ipTxt)}</td>
        <td>${depHtml}</td>
        <td>${actHtml}</td>
      </tr>`;
    });
    tbody.innerHTML = rows.join("") || `<tr><td colspan="6" style="text-align:center;color:#94a3b8;">暂无节点</td></tr>`;
    applyTableSort("nsCrudTableBody");
  }

  window.__jumpToNodeIp = (scope) => {
    activateBuilderTab("ip");
    const ipSc = document.getElementById("ipScopeSel");
    if ([...ipSc.options].some(o => o.value === scope)) {
      ipSc.value = scope;
      document.getElementById("rtScopeSel").value = scope;
      syncBuilderIfaceSelect(ipSc, document.getElementById("ipIfaceSel"), true);
      syncRouteDevSelect();
      lastCrudSig = "";
      renderCrudTables();
      document.getElementById("ipCidrInput").focus();
    }
  };

  window.__jumpToNodeRoute = (scope) => {
    activateBuilderTab("ip");
    const rtSc = document.getElementById("rtScopeSel");
    if (scope && [...rtSc.options].some(o => o.value === scope)) {
      rtSc.value = scope;
      document.getElementById("ipScopeSel").value = scope;
      syncBuilderIfaceSelect(document.getElementById("ipScopeSel"), document.getElementById("ipIfaceSel"), true);
      syncRouteDevSelect();
      lastCrudSig = "";
      renderCrudTables();
    }
    document.getElementById("rtDstInput").focus();
  };

  window.__startNsRename = (oldName) => {
    nsEditState = { oldName };
    document.getElementById("nsEditOldLabel").textContent = "netns:" + oldName;
    const inp = document.getElementById("nsEditNewInput");
    inp.value = oldName;
    document.getElementById("nsEditBanner").style.display = "flex";
    inp.focus();
  };

  document.getElementById("nsCancelRenameBtn").addEventListener("click", () => {
    nsEditState = null;
    document.getElementById("nsEditBanner").style.display = "none";
  });

  document.getElementById("nsSaveRenameBtn").addEventListener("click", async () => {
    if (!nsEditState) return;
    const newName = document.getElementById("nsEditNewInput").value.trim();
    if (!newName) return alert("请输入新名称");
    const oldId = "netns:" + nsEditState.oldName;
    const newId = "netns:" + newName;
    const ok = await runTopoMutation(
      `重命名节点 ${oldId} -> ${newId}`,
      "/api/topo/netns",
      { action: "rename", name: nsEditState.oldName, new_name: newName },
      () => {
        if (nodePositions[oldId]) {
          nodePositions[newId] = nodePositions[oldId];
          delete nodePositions[oldId];
          savePositions();
        }
        nsEditState = null;
        document.getElementById("nsEditBanner").style.display = "none";
      }
    );
    if (ok) renderTopologySvg();
  });

  window.__delNsFromTable = async (name) => {
    await runTopoMutation(`删除节点 netns:${name}`, "/api/topo/netns", { action: "del", name });
  };

  // --- 2. 连线 (veth) 与独立接口表 (Tab 2) ---
  function renderVethCrudTable() {
    const tbody = document.getElementById("vethCrudTableBody");
    if (!tbody) return;
    const pairedSet = new Set();
    const rows = [];

    const findIfObj = (sc, ifn) => {
      const nd = topoData.nodes.find(x => x.id === sc);
      return nd ? nd.ifaces.find(i => i.ifname === ifn) : null;
    };
    const buildIfDep = (sc, ifObj) => {
      if (!ifObj) return [];
      const d = [];
      if (ifObj.master) d.push(`${sc}/${ifObj.ifname}➔master:${ifObj.master}`);
      const nd = topoData.nodes.find(x => x.id === sc);
      if (nd) {
        const subs = nd.ifaces.filter(x => x.parent_link === ifObj.ifname).map(x => x.ifname);
        if (subs.length) d.push(`子接口:${subs.join(",")}`);
      }
      return d;
    };

    topoData.links.forEach(lk => {
      pairedSet.add(`${lk.a.node}/${lk.a.ifname}`);
      pairedSet.add(`${lk.b.node}/${lk.b.ifname}`);
      const objA = findIfObj(lk.a.node, lk.a.ifname);
      const objB = findIfObj(lk.b.node, lk.b.ifname);
      const stHtml = lk.up ? `<span class="badge-up">UP</span>` : `<span class="badge-down">DOWN</span>`;
      const ipA = (lk.a.ips || []).join(",") || "-";
      const ipB = (lk.b.ips || []).join(",") || "-";
      const mtu = objA ? objA.mtu : 1500;
      const deps = [...buildIfDep(lk.a.node, objA), ...buildIfDep(lk.b.node, objB)];
      const depHtml = deps.length ? `<span style="color:#a15c07;">${escHtml(deps.join(" · "))}</span>` : `<span style="color:#94a3b8;">无上层绑定</span>`;
      const nextSt = lk.a.admin_up ? "down" : "up";

      rows.push(`<tr>
        <td><b>${escHtml(lk.a.node)}</b> / <code>${escHtml(lk.a.ifname)}</code></td>
        <td>${stHtml}</td>
        <td>⟷ <b>${escHtml(lk.b.node)}</b> / <code>${escHtml(lk.b.ifname)}</code></td>
        <td>A:${escHtml(ipA)} | B:${escHtml(ipB)} <span style="color:#64748b;">(MTU ${mtu})</span></td>
        <td>${depHtml}</td>
        <td>
          <button class="mini-btn" onclick="window.__toggleLinkQuick('${escHtml(lk.a.node)}','${escHtml(lk.a.ifname)}','${nextSt}')">${lk.a.admin_up ? '断线' : '恢复'}</button>
          <button class="mini-btn" onclick="window.__startVethEdit('${escHtml(lk.a.node)}','${escHtml(lk.a.ifname)}','${escHtml(lk.b.node)}','${escHtml(lk.b.ifname)}',${mtu})">✏️修改</button>
          <button class="mini-btn danger" onclick="window.__delIfaceFromTable('${escHtml(lk.a.node)}','${escHtml(lk.a.ifname)}')">🗑️删除</button>
        </td>
      </tr>`);
    });

    const protSet = new Set((envData && envData.protected_host_ifaces) || ["lo", "eth0", "docker0"]);
    // 补充展示未成对的独立虚拟接口 (如 vlan 子接口 / vxlan / dummy / vrf，排除受保护宿主机接口与已在 Tab4 管理的 bridge/team)
    topoData.nodes.forEach(n => {
      n.ifaces.forEach(i => {
        if (pairedSet.has(`${n.id}/${i.ifname}`)) return;
        if (i.kind === "bridge" || i.kind === "team" || i.kind === "loopback") return;
        if (n.id === "host" && protSet.has(i.ifname)) return;
        const stHtml = i.carrier ? `<span class="badge-up">UP</span>` : `<span class="badge-down">DOWN</span>`;
        const deps = buildIfDep(n.id, i);
        const depHtml = deps.length ? `<span style="color:#a15c07;">${escHtml(deps.join(" · "))}</span>` : `<span style="color:#94a3b8;">独立接口</span>`;
        rows.push(`<tr>
          <td><b>${escHtml(n.id)}</b> / <code>${escHtml(i.ifname)}</code></td>
          <td>${stHtml}</td>
          <td><span style="color:#64748b;">[${escHtml(i.kind)}] ${escHtml(i.vlan_summary || "")}</span></td>
          <td>${escHtml((i.ips || []).join(",") || "-")} <span style="color:#64748b;">(MTU ${i.mtu})</span></td>
          <td>${depHtml}</td>
          <td>
            <button class="mini-btn" onclick="window.__startVethEdit('${escHtml(n.id)}','${escHtml(i.ifname)}','','',${i.mtu})">✏️修改</button>
            <button class="mini-btn danger" onclick="window.__delIfaceFromTable('${escHtml(n.id)}','${escHtml(i.ifname)}')">🗑️删除</button>
          </td>
        </tr>`);
      });
    });

    tbody.innerHTML = rows.join("") || `<tr><td colspan="6" style="text-align:center;color:#94a3b8;">暂无自定义虚拟连线</td></tr>`;
    applyTableSort("vethCrudTableBody");
  }

  window.__toggleLinkQuick = async (scope, ifname, state) => {
    await runTopoMutation(`链路控制 ${scope}/${ifname} -> ${state.toUpperCase()}`, "/api/link", { scope, ifname, state });
  };

  window.__startVethEdit = (scopeA, ifA, scopeB, ifB, mtu) => {
    vethEditState = { scopeA, ifA, scopeB, ifB };
    document.getElementById("vethEditOriginLabel").textContent = scopeB ? `${scopeA}/${ifA} ⟷ ${scopeB}/${ifB}` : `${scopeA}/${ifA}`;
    document.getElementById("vethEditNewA").value = ifA;
    const peerSpan = document.getElementById("vethEditPeerSpan");
    if (scopeB && ifB) {
      peerSpan.style.display = "inline-flex";
      document.getElementById("vethEditNewB").value = ifB;
    } else {
      peerSpan.style.display = "none";
      document.getElementById("vethEditNewB").value = "";
    }
    document.getElementById("vethEditMtu").value = mtu || 1500;
    document.getElementById("vethEditState").value = "";
    document.getElementById("vethEditBanner").style.display = "flex";
  };

  document.getElementById("vethCancelEditBtn").addEventListener("click", () => {
    vethEditState = null;
    document.getElementById("vethEditBanner").style.display = "none";
  });

  document.getElementById("vethSaveEditBtn").addEventListener("click", async () => {
    if (!vethEditState) return;
    const ok = await runTopoMutation(
      `修改连线/接口 ${vethEditState.scopeA}/${vethEditState.ifA}`,
      "/api/topo/iface/update",
      {
        scope: vethEditState.scopeA,
        ifname: vethEditState.ifA,
        new_name: document.getElementById("vethEditNewA").value.trim(),
        peer_scope: vethEditState.scopeB || "",
        peer_ifname: vethEditState.ifB || "",
        peer_new_name: document.getElementById("vethEditNewB").value.trim(),
        mtu: parseInt(document.getElementById("vethEditMtu").value || "1500", 10),
        admin_state: document.getElementById("vethEditState").value
      },
      () => {
        vethEditState = null;
        document.getElementById("vethEditBanner").style.display = "none";
      }
    );
    if (ok) renderTopologySvg();
  });

  window.__delIfaceFromTable = async (scope, ifname) => {
    await runTopoMutation(`删除接口 ${scope}/${ifname}`, "/api/topo/iface/del", { scope, ifname });
  };

  // --- 3. IP 与三层/ECMP 路由明细表 (Tab 3) ---
  function renderIpRouteCrudTable() {
    const tbody = document.getElementById("ipRouteCrudTableBody");
    if (!tbody) return;
    const showAll = document.getElementById("ipTableAllScopesChk").checked;
    const curSc = document.getElementById("ipScopeSel").value;
    const targetNodes = showAll ? topoData.nodes : topoData.nodes.filter(n => n.id === curSc);
    const rows = [];

    const protIpSet = new Set((envData && envData.protected_host_ifaces) || ["lo", "eth0", "docker0"]);
    // A. 接口 IPv4 条目
    targetNodes.forEach(n => {
      n.ifaces.forEach(i => {
        (i.ips || []).forEach(cidr => {
          const stHtml = i.carrier ? `<span class="badge-up">UP</span>` : `<span class="badge-down">DOWN</span>`;
          const protect = (n.id === "host" && protIpSet.has(i.ifname));
          const actHtml = protect
            ? `<span style="color:#94a3b8;font-size:11px;">宿主机保护</span>`
            : `<button class="mini-btn" onclick="window.__startIpEdit('${escHtml(n.id)}','${escHtml(i.ifname)}','${escHtml(cidr)}')">✏️修改</button> ` +
              `<button class="mini-btn danger" onclick="window.__delSingleIp('${escHtml(n.id)}','${escHtml(i.ifname)}','${escHtml(cidr)}')">🗑️删除</button>`;
          rows.push(`<tr>
            <td><span style="color:#1f6feb;font-weight:700;">接口 IP</span></td>
            <td><b>${escHtml(n.id)}</b></td>
            <td><code>${escHtml(i.ifname)}</code> ${i.vlan_summary ? `<span style="color:#64748b;">[${escHtml(i.vlan_summary)}]</span>` : ""}</td>
            <td><b>${escHtml(cidr)}</b></td>
            <td>${stHtml}</td>
            <td>${actHtml}</td>
          </tr>`);
        });
      });
    });

    // B. 路由与 ECMP 多路径条目
    targetNodes.forEach(n => {
      if (showAll && n.id === "host" && topoData.nodes.length > 1) return;
      (n.routes || []).forEach(r => {
        const nhs = r.nexthops || [];
        let nhTxt = "";
        let viaJoin = "";
        if (nhs.length > 0) {
          nhTxt = `<b style="color:#0e7c66;">ECMP×${nhs.length}</b>: ` + nhs.map(h => `${h.gateway ? "via " + escHtml(h.gateway) : ""}${h.dev ? "@" + escHtml(h.dev) : ""}`).join(" | ");
          viaJoin = nhs.map(h => h.gateway).filter(Boolean).join(", ");
        } else {
          nhTxt = escHtml((r.gateway ? `via ${r.gateway} ` : "直连网段 ") + (r.dev ? `dev ${r.dev}` : ""));
          viaJoin = r.gateway || "";
        }
        const protoColor = r.type === "bgp" ? "#7048e8" : (r.type === "ospf" ? "#d9480f" : (r.type === "static" ? "#0e7c66" : "#64748b"));
        const typeLabel = nhs.length > 1 && r.type === "static" ? "ECMP静态" : r.type.toUpperCase();

        rows.push(`<tr>
          <td><span style="color:#0e7c66;font-weight:700;">三层路由</span></td>
          <td><b>${escHtml(n.id)}</b></td>
          <td><b>${escHtml(r.dst)}</b></td>
          <td>${nhTxt}</td>
          <td><b style="color:${protoColor};">[${escHtml(typeLabel)}]</b></td>
          <td>
            <button class="mini-btn" onclick="window.__startRouteEdit('${escHtml(n.id)}','${escHtml(r.dst)}','${escHtml(viaJoin)}','${escHtml(r.dev || '')}','${escHtml(r.type)}')">✏️修改</button>
            <button class="mini-btn danger" onclick="window.__delRoute('${escHtml(n.id)}','${escHtml(r.dst)}','${escHtml(r.type)}','${escHtml(r.dev || '')}')">🗑️删除</button>
          </td>
        </tr>`);
      });
    });

    tbody.innerHTML = rows.join("") || `<tr><td colspan="6" style="text-align:center;color:#94a3b8;">当前节点暂无已配置的 IPv4 地址或路由</td></tr>`;
    applyTableSort("ipRouteCrudTableBody");
  }

  function exitIpRouteEditMode() {
    ipEditState = null;
    routeEditState = null;
    document.getElementById("ipRouteEditBanner").style.display = "none";
    document.getElementById("ipReplaceBtn").textContent = "设置覆盖 (replace)";
    document.getElementById("rtAddBtn").textContent = "+ 添加静态路由";
  }
  document.getElementById("ipRouteCancelEditBtn").addEventListener("click", exitIpRouteEditMode);

  window.__startIpEdit = (scope, ifname, oldCidr) => {
    routeEditState = null;
    ipEditState = { scope, ifname, oldCidr };
    const ipSc = document.getElementById("ipScopeSel");
    const ipIf = document.getElementById("ipIfaceSel");
    ipSc.value = scope;
    syncBuilderIfaceSelect(ipSc, ipIf, true);
    ipIf.value = ifname;
    const inp = document.getElementById("ipCidrInput");
    inp.value = oldCidr;
    document.getElementById("ipReplaceBtn").textContent = "💾 保存修改 IP";
    document.getElementById("ipRouteEditLabel").textContent = `✏️ 正在修改接口地址 ${scope}/${ifname} (原地址 ${oldCidr}) — 修改下方 IPv4/掩码后点击「💾 保存修改 IP」`;
    document.getElementById("ipRouteEditBanner").style.display = "flex";
    inp.focus();
  };

  window.__delSingleIp = async (scope, ifname, cidr) => {
    await runTopoMutation(`删除 IP ${scope}/${ifname} (${cidr})`, "/api/topo/ip", { scope, ifname, action: "del", cidr });
  };

  window.__startRouteEdit = (scope, dst, viaJoin, dev, rtype) => {
    if (rtype === "connected") {
      showTopoError(
        "直连路由不支持直接修改",
        `路由 ${dst} 是内核根据接口 ${dev} 上的 IPv4 地址自动生成的直连路由 (proto kernel)。\n如需更改该网段，请在同表的「接口 IP」行点击修改对应网口的 IP 地址。`
      );
      return;
    }
    ipEditState = null;
    routeEditState = { scope, oldDst: dst };
    document.getElementById("rtScopeSel").value = scope;
    syncRouteDevSelect();
    document.getElementById("rtDstInput").value = dst;
    document.getElementById("rtViaInput").value = viaJoin;
    const devVal = viaJoin.includes(",") ? "" : dev;
    document.getElementById("rtDevSel").value = [...document.getElementById("rtDevSel").options].some(o => o.value === devVal) ? devVal : "";
    document.getElementById("rtAddBtn").textContent = "💾 保存路由修改";
    const dynTip = (rtype === "bgp" || rtype === "ospf") ? `（注：原路由为 ${rtype.toUpperCase()} 动态学习，保存后将添加更高优先级的静态路由覆盖）` : "";
    document.getElementById("ipRouteEditLabel").textContent = `✏️ 正在修改 ${scope} 的路由 ${dst} ${dynTip}`;
    document.getElementById("ipRouteEditBanner").style.display = "flex";
    document.getElementById("rtViaInput").focus();
  };

  // --- 4. LACP LAG / 网桥总览表 (Tab 4) ---
  function renderAggCrudTable() {
    const tbody = document.getElementById("aggCrudTableBody");
    if (!tbody) return;
    const rows = [];
    topoData.nodes.forEach(n => {
      const sonic = n.kind === "sonic" && n.type === "docker";
      n.ifaces.filter(i => i.kind === "team" || (sonic ? /^Vlan\d+$/.test(i.ifname) : i.kind === "bridge")).forEach(agg => {
        const members = aggMembersOf(n, agg.ifname);
        const subs = n.ifaces.filter(s => s.parent_link === agg.ifname).map(s => s.ifname);
        const stHtml = agg.carrier ? `<span class="badge-up">UP</span>` : `<span class="badge-down">DOWN</span>`;
        let verBadge = "";
        if (agg.kind === "team" && envData && envData.teamd_info && envData.teamd_info.running_lags) {
          const rInfo = envData.teamd_info.running_lags[agg.ifname];
          if (rInfo) {
            verBadge = rInfo.is_custom
              ? ` <span style="background:#f3f0ff;color:#5f3dc4;border:1px solid #d0bfff;border-radius:4px;padding:0 4px;font-size:10.5px;" title="PID=${rInfo.pid} EXE=${escHtml(rInfo.exe)}">🔧自编译</span>`
              : ` <span style="background:#f1f5f9;color:#475569;border:1px solid #cbd5e1;border-radius:4px;padding:0 4px;font-size:10.5px;" title="PID=${rInfo.pid} EXE=${escHtml(rInfo.exe)}">📦系统版</span>`;
          }
        }
        const kLabel = (agg.kind === "team" ? "🔗 LACP 聚合口" : (sonic ? "🌉 VLAN（SONiC 网桥）" : "🌉 二层网桥")) + verBadge;
        const deps = [];
        if (agg.ips && agg.ips.length) deps.push(`IP:${agg.ips.join(",")}`);
        if (agg.master) deps.push(`上层归属:${agg.master}`);
        if (agg.vlan_summary) deps.push(agg.vlan_summary);
        if (subs.length) deps.push(`子接口:${subs.join(",")}`);

        rows.push(`<tr>
          <td><b>${escHtml(n.id)}</b></td>
          <td><code><b>${escHtml(agg.ifname)}</b></code></td>
          <td>${kLabel}</td>
          <td>${stHtml}</td>
          <td>${members.length ? escHtml(members.join(", ")) : '<span style="color:#94a3b8;">(无成员口)</span>'}</td>
          <td>${deps.length ? `<span style="color:#a15c07;">${escHtml(deps.join(" · "))}</span>` : '<span style="color:#94a3b8;">无上层依赖</span>'}</td>
          <td>
            <button class="mini-btn" onclick="window.__startAggEdit('${escHtml(n.id)}','${agg.kind === 'team' ? 'lag' : 'bridge'}','${escHtml(agg.ifname)}','${escHtml((agg.ips || [])[0] || '')}')">✏️修改</button>
            <button class="mini-btn danger" onclick="window.__delIfaceFromTable('${escHtml(n.id)}','${escHtml(agg.ifname)}')">🗑️删除</button>
          </td>
        </tr>`);
      });
    });
    tbody.innerHTML = rows.join("") || `<tr><td colspan="7" style="text-align:center;color:#94a3b8;">当前暂无 LACP 聚合口或交换网桥</td></tr>`;
    applyTableSort("aggCrudTableBody");
  }

  function exitAggEditMode() {
    aggEditState = null;
    document.getElementById("aggEditBanner").style.display = "none";
    document.getElementById("aggNameInput").disabled = false;
    document.getElementById("aggKindSel").disabled = false;
    document.getElementById("aggScopeSel").disabled = false;
    document.getElementById("createAggBtn").textContent = "⚡ 一键创建组装";
  }
  document.getElementById("aggCancelEditBtn").addEventListener("click", exitAggEditMode);

  window.__startAggEdit = (scope, kind, name, cidr) => {
    aggEditState = { scope, kind, name };
    const scSel = document.getElementById("aggScopeSel");
    const kindSel = document.getElementById("aggKindSel");
    scSel.value = scope;
    kindSel.value = kind;
    document.getElementById("lacpExtraFields").style.display = kind === "lag" ? "inline-flex" : "none";
    document.getElementById("aggNameInput").value = name;
    document.getElementById("aggCidrInput").value = cidr || "";
    scSel.disabled = true;
    kindSel.disabled = true;
    document.getElementById("aggNameInput").disabled = true;

    const node = topoData.nodes.find(n => n.id === scope);
    const curMembers = new Set(node ? aggMembersOf(node, name) : []);
    renderAggMemberCheckboxes(curMembers);

    document.getElementById("aggEditTargetLabel").textContent = `${scope}/${name} (${kind === 'lag' ? 'LACP LAG' : 'Bridge'})`;
    document.getElementById("aggEditBanner").style.display = "flex";
    document.getElementById("createAggBtn").textContent = "💾 保存成员/IP修改";
  };

  async function afterTopoChange(title, res) {
    if (res && res.cmds) showCmdEcho(title, res.cmds);
    await refreshEnvironment();
    await fetchTopology();
    lastLogSig = "";
    fetchLogs(true);
  }

  // 按钮动作绑定
  document.getElementById("createNsBtn").addEventListener("click", async () => {
    const name = document.getElementById("newNsName").value.trim();
    if (!name) return alert("请输入新命名空间名称");
    await runTopoMutation(`创建节点 netns:${name}`, "/api/topo/netns", { action: "add", name }, () => {
      document.getElementById("newNsName").value = "";
    });
  });

  document.getElementById("deleteNsBtn").addEventListener("click", async () => {
    const name = document.getElementById("delNsSel").value;
    if (!name) return;
    await runTopoMutation(`删除节点 netns:${name}`, "/api/topo/netns", { action: "del", name });
  });

  // --- 容器节点（sonic-vs 交换机 / Linux 主机） ---
  let ctrImages = [];
  let ctrDefaultSonic = "docker-sonic-vs:latest";
  let ctrBusyMsg = "";

  function fillCtrImageSel(resetPick = false) {
    const kind = document.getElementById("newCtrKind").value;
    const sel = document.getElementById("newCtrImage");
    const prev = resetPick ? "" : sel.value;
    const list = kind === "sonic"
      ? ctrImages.filter(i => i.sonic)
      : ctrImages.filter(i => !i.sonic).concat(ctrImages.filter(i => i.sonic));
    sel.innerHTML = list.length
      ? list.map(i => `<option value="${escHtml(i.ref)}">${escHtml(i.ref + (i.size ? "  (" + i.size + ")" : ""))}</option>`).join("")
      : `<option value="">${kind === "sonic" ? "(本机没有 docker-sonic-vs 镜像)" : "(本机没有镜像，先 docker pull debian)"}</option>`;
    if (prev && list.some(i => i.ref === prev)) sel.value = prev;
    else if (kind === "sonic" && list.some(i => i.ref === ctrDefaultSonic)) sel.value = ctrDefaultSonic;
  }

  async function loadCtrImages() {
    try {
      const resp = await fetch("/api/topo/images");
      const data = await resp.json();
      if (!data.ok) return;
      ctrImages = data.images || [];
      ctrDefaultSonic = data.default_sonic || ctrDefaultSonic;
      fillCtrImageSel();
    } catch (_) {}
  }
  document.getElementById("newCtrKind").addEventListener("change", () => fillCtrImageSel(true));
  document.getElementById("cp-panel").addEventListener("close", loadCtrImages);
  loadCtrImages();

  async function withCtrBusy(msg, fn) {
    if (ctrBusyMsg) return alert(`${ctrBusyMsg}，请等它完成`);
    const info = document.getElementById("ctrBusyInfo");
    const btn = document.getElementById("createCtrBtn");
    ctrBusyMsg = msg;
    btn.disabled = true;
    const t0 = Date.now();
    info.textContent = `⏳ ${msg}`;
    const timer = setInterval(() => { info.textContent = `⏳ ${msg}（${Math.round((Date.now() - t0) / 1000)}s）`; }, 1000);
    try {
      return await fn();
    } finally {
      clearInterval(timer);
      ctrBusyMsg = "";
      info.textContent = "";
      btn.disabled = false;
    }
  }

  async function checkRecovery() {
    const box = document.getElementById("recoveryBanner");
    try {
      const st = await (await fetch("/api/topo/recovery")).json();
      if (!st.needed) { box.style.display = "none"; return; }
      const why = st.rebooted ? "WSL 重启过" : `容器节点被停掉了（${st.stopped.join("、")}）`;
      document.getElementById("recoveryText").innerHTML =
        `🔄 检测到${escHtml(why)}：自动快照（${escHtml(st.saved_at)}）里有 <b>${st.missing.length}</b> 个节点不在了：${escHtml(st.missing.join("、"))}。<br>` +
        `一键恢复按快照重建这些节点（连线、IP、路由、FRR、SONiC 配置），其它节点不动；每台 sonic 节点约 30~60 秒。`;
      box.style.display = "block";
    } catch (_) {}
  }
  document.getElementById("recoveryRestoreBtn").addEventListener("click", async () => {
    if (!confirm("按自动快照重建不在了的节点？快照里仍在运行的节点也会按快照重建一遍。")) return;
    await withCtrBusy("正在按自动快照恢复拓扑", () => runTopoMutation("WSL 重启恢复", "/api/topo/recovery", { action: "restore" }));
    checkRecovery();
  });
  document.getElementById("recoveryDismissBtn").addEventListener("click", async () => {
    try {
      const res = await postJson("/api/topo/recovery", { action: "dismiss" });
      showCmdEcho("已忽略自动快照", res.cmds);
    } catch (e) { alert(e.message); }
    checkRecovery();
  });
  checkRecovery();

  document.getElementById("createCtrBtn").addEventListener("click", async () => {
    const name = document.getElementById("newCtrName").value.trim();
    const kind = document.getElementById("newCtrKind").value;
    const image = document.getElementById("newCtrImage").value;
    if (!name) return alert("请输入容器节点名");
    if (!image && kind === "sonic") return window.componentPanel.open("sonic");
    if (!image) return alert("请先由管理员导入可信的 Linux 主机镜像，再刷新镜像列表。");
    if (!await window.componentPanel.require(kind === "sonic" ? "sonic" : "custom", [image])) return;
    await withCtrBusy(`正在创建 docker:${name}`, () => runTopoMutation(
      `创建容器节点 docker:${name}（${kind === "sonic" ? "sonic-vs 交换机" : "Linux 主机"}）`,
      "/api/topo/container", { action: "create", name, kind, image },
      () => { document.getElementById("newCtrName").value = ""; }));
  });

  window.__ctrAction = async (name, action) => {
    if (action === "restart" && !confirm(`先 config save 再重启 docker:${name} 的 SONiC？\n约 30~60 秒，期间该节点不转发；重启后新接的线才生效。`)) return;
    if (action === "delete" && !confirm(`删除容器节点 docker:${name}？\n还有连线或 FRR 时会先列出依赖，可再选强制删除。`)) return;
    if (action === "warm_restart" && !confirm(`对 docker:${name} 做 swss 热重启？\n只重启 orchagent 与各 cfgmgr，syncd、teamd、FRR 与转发面不动，期间 ping 不应丢包（约 10~30 秒）。\n结果对比热重启前后的 ASIC_DB 对象数与各进程 restore_count。`)) return;
    const titles = {
      start: `启动 SONiC：docker:${name}`,
      restart: `保存并重启 SONiC：docker:${name}`,
      warm_restart: `swss 热重启：docker:${name}`,
      delete: `删除容器节点 docker:${name}`
    };
    const busy = {
      start: `正在启动 docker:${name} 的 SONiC（约 20~40 秒）`,
      restart: `正在保存并重启 docker:${name}`,
      warm_restart: `正在对 docker:${name} 做 swss 热重启`,
      delete: `正在删除 docker:${name}`
    };
    await withCtrBusy(busy[action], () => runTopoMutation(titles[action], "/api/topo/container", { action, name }));
  };

  function mclagPayload(action) {
    return {
      scope: document.getElementById("mclagNodeSel").value,
      action,
      domain: parseInt(document.getElementById("mclagDomainInput").value || "1", 10),
      src_ip: document.getElementById("mclagSrcInput").value.trim(),
      peer_ip: document.getElementById("mclagPeerInput").value.trim(),
      peer_link: document.getElementById("mclagPeerLinkInput").value.trim(),
      members: document.getElementById("mclagMembersInput").value.trim()
    };
  }
  document.getElementById("mclagApplyBtn").addEventListener("click", async () => {
    const p = mclagPayload("apply");
    if (!p.scope) return alert("没有可用的 sonic 节点");
    if (!p.src_ip || !p.peer_ip || !p.peer_link) return alert("请填写本端 IP、对端 IP 和 peer-link");
    await runTopoMutation(`M-LAG 下发 ${p.scope} 域 ${p.domain}`, "/api/topo/sonic/mclag", p);
  });
  document.getElementById("mclagStatusBtn").addEventListener("click", async () => {
    const p = mclagPayload("status");
    if (!p.scope) return alert("没有可用的 sonic 节点");
    try {
      const res = await postJson("/api/topo/sonic/mclag", p);
      showCmdEcho(`M-LAG 状态 ${p.scope} 域 ${p.domain}`, res.output || "(无输出)");
    } catch (err) {
      alert(err.message);
    }
  });

  function nextSonicEth(scope, exclude) {
    const n = topoData.nodes.find(x => x.id === scope);
    if (!n || n.kind !== "sonic" || n.type !== "docker") return null;
    const used = new Set(n.ifaces.map(i => i.ifname));
    for (let k = 1; k <= 32; k++) {
      if (!used.has(`eth${k}`) && `eth${k}` !== exclude) return `eth${k}`;
    }
    return "";
  }
  function autoFillVethIf(side) {
    const scA = document.getElementById("vethScopeA").value;
    const scB = document.getElementById("vethScopeB").value;
    const inA = document.getElementById("vethIfA");
    const inB = document.getElementById("vethIfB");
    const mine = side === "A" ? [scA, inA] : [scB, inB];
    const other = side === "A" ? inB : inA;
    const v = nextSonicEth(mine[0], scA === scB ? other.value.trim() : "");
    if (v !== null) mine[1].value = v;
  }
  document.getElementById("createVethBtn").addEventListener("click", async () => {
    if (isPhysicalLink() || editingWire) return savePhysicalLink();
    await runTopoMutation("创建 veth 连线", "/api/topo/veth", {
      scope_a: document.getElementById("vethScopeA").value,
      if_a: document.getElementById("vethIfA").value.trim(),
      scope_b: document.getElementById("vethScopeB").value,
      if_b: document.getElementById("vethIfB").value.trim(),
      auto_up: document.getElementById("vethAutoUp").checked
    }, () => { autoFillVethIf("A"); autoFillVethIf("B"); });
  });

  document.getElementById("deleteIfBtn").addEventListener("click", async () => {
    const scope = document.getElementById("delIfScope").value;
    const ifname = document.getElementById("delIfName").value;
    if (!ifname) return;
    await runTopoMutation(`删除接口 ${scope}/${ifname}`, "/api/topo/iface/del", { scope, ifname });
  });

  async function doIpAction(action) {
    const scope = document.getElementById("ipScopeSel").value;
    const ifname = document.getElementById("ipIfaceSel").value;
    const cidr = document.getElementById("ipCidrInput").value.trim();
    if (!ifname) return alert("请选择接口");
    let finalAction = action;
    let oldCidr = "";
    if (action === "replace" && ipEditState && ipEditState.scope === scope && ipEditState.ifname === ifname) {
      finalAction = "update";
      oldCidr = ipEditState.oldCidr;
    }
    await runTopoMutation(
      `IP 配置 (${scope}/${ifname})`,
      "/api/topo/ip",
      { scope, ifname, action: finalAction, cidr, old_cidr: oldCidr },
      () => exitIpRouteEditMode()
    );
  }
  document.getElementById("ipReplaceBtn").addEventListener("click", () => doIpAction("replace"));
  document.getElementById("ipAddBtn").addEventListener("click", () => doIpAction("add"));
  document.getElementById("ipFlushBtn").addEventListener("click", () => doIpAction("flush"));

  document.getElementById("rtAddBtn").addEventListener("click", async () => {
    const scope = document.getElementById("rtScopeSel").value;
    const rawVia = document.getElementById("rtViaInput").value.trim();
    const rawDev = document.getElementById("rtDevSel").value;
    const rawTbl = document.getElementById("rtTableInput").value.trim();
    const enableFwd = document.getElementById("rtEnableFwdChk").checked;
    const viaParts = rawVia.split(/[,\s]+/).map(s => s.trim()).filter(Boolean);
    const isUpdate = routeEditState && routeEditState.scope === scope;
    const payload = {
      scope,
      action: isUpdate ? "update" : "replace",
      old_dst: isUpdate ? routeEditState.oldDst : "",
      dst: document.getElementById("rtDstInput").value.trim(),
      table: rawTbl
    };
    if (viaParts.length > 1) {
      payload.nexthops = viaParts.map(v => ({ via: v, dev: rawDev, weight: 1 }));
    } else {
      payload.via = viaParts[0] || "";
      payload.dev = rawDev;
    }
    const ok = await runTopoMutation(
      viaParts.length > 1 ? `配置 ECMP 等价多路径静态路由 (${viaParts.length} 下一跳)` : `配置静态路由 (${scope})`,
      "/api/topo/route",
      payload,
      () => exitIpRouteEditMode()
    );
    if (ok && enableFwd && scope !== "host") {
      try {
        await postJson("/api/topo/sysctl", { scope, ip_forward: true, ecmp_l4_hash: viaParts.length > 1 });
      } catch (_) {}
    }
  });

  window.__delRoute = async (scope, dst, rtype = "static", dev = "") => {
    await runTopoMutation(`删除路由 ${scope}: ${dst}`, "/api/topo/route", {
      scope,
      action: "del",
      dst,
      dev,
      route_type: rtype
    });
  };

  document.getElementById("createAggBtn").addEventListener("click", async () => {
    const scope = document.getElementById("aggScopeSel").value;
    const kind = document.getElementById("aggKindSel").value;
    const name = document.getElementById("aggNameInput").value.trim();
    const cidr = document.getElementById("aggCidrInput").value.trim();
    const key = parseInt(document.getElementById("aggKeyInput").value || "1001", 10);
    const members = [...document.querySelectorAll("#aggMembersBox input:checked")].map(c => c.value);

    if (aggEditState) {
      await runTopoMutation(
        `修改 ${scope}/${aggEditState.name} 成员与地址`,
        "/api/topo/agg/update",
        { scope: aggEditState.scope, kind: aggEditState.kind, name: aggEditState.name, members, lacp_key: key, cidr },
        () => exitAggEditMode()
      );
      return;
    }

    if (kind === "lag") {
      await runTopoMutation(`组装 LACP LAG ${scope}/${name}`, "/api/topo/lag", { scope, lag_name: name, members, lacp_key: key, cidr });
    } else {
      await runTopoMutation(`创建二层网桥 ${scope}/${name}`, "/api/topo/bridge", { scope, br_name: name, members, cidr });
    }
  });

  document.getElementById("runPingBtn").addEventListener("click", async (e) => {
    const btn = e.target;
    btn.disabled = true;
    btn.textContent = "Ping 测试中...";
    try {
      const res = await postJson("/api/topo/ping", {
        scope: document.getElementById("pingScopeSel").value,
        target_ip: document.getElementById("pingDstInput").value.trim(),
        src_ip: document.getElementById("pingSrcInput").value.trim(),
        count: 3
      });
      showCmdEcho(res.reachable ? "✅ Ping 连通成功" : "❌ Ping 未通 (100% 丢包)", `$ ${res.cmd}\n${res.output}`);
    } catch (err) {
      alert(err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "🏓 发送 Ping (3包)";
    }
  });

  // ==================== Tab 9: 交互式控制台与命令持久化日志 ====================
  let cmdLogRequest = 0;
  function syncCmdLogHintActive() {
    const cur = (document.getElementById("cmdLogFilterInput")?.value || "").trim().toLowerCase();
    document.querySelectorAll("#cmdLogHints button[data-kw]").forEach(btn => {
      const kw = (btn.dataset.kw || "").toLowerCase();
      const active = kw ? cur === kw : !cur;
      btn.style.background = active ? "#1e3a5f" : "";
      btn.style.color = active ? "#fde68a" : "";
      btn.style.borderColor = active ? "#3b82f6" : "";
    });
  }

  async function loadCmdLogEntries() {
    const request = ++cmdLogRequest;
    const box = document.getElementById("cmdLogListBox");
    const infoEl = document.getElementById("cmdLogPathInfo");
    if (!box || !infoEl) return;
    syncCmdLogHintActive();
    const kw = (document.getElementById("cmdLogFilterInput")?.value || "").trim();
    const onlyErr = !!document.getElementById("cmdLogOnlyErrChk")?.checked;
    try {
      const qs = new URLSearchParams({ limit: "200", q: kw, only_err: onlyErr ? "1" : "0" });
      const resp = await fetch("/api/cmdlog?" + qs.toString());
      const data = await resp.json();
      if (!data.ok || request !== cmdLogRequest) return;

      const kb = ((data.size_bytes || 0) / 1024).toFixed(1);
      const maxMb = Math.round((data.max_bytes || 20971520) / 1048576);
      const entryKb = Math.round((data.entry_budget_bytes || 262144) / 1024);
      const rotNote = data.rotated_bytes
        ? `已轮转 .1 (${(data.rotated_bytes / 1024).toFixed(1)} KB)`
        : `上限 ${maxMb} MB 自动轮转 .1`;
      const scopeNote = data.partial ? "检索末尾 2 MB" : "全文件检索";
      infoEl.innerHTML = `📄 <b>持久化日志：</b><span style="color:#1d4ed8;">${escHtml(data.path || "")}</span> <span style="color:#64748b;">(${kb} KB · ${rotNote} · 单条上限 ${entryKb} KB · ${scopeNote} · 匹配 ${data.total_matched || 0} 条，显示最新 ${(data.items || []).length} 条)</span>`;
      const pollChk = document.getElementById("cmdLogPollChk");
      if (pollChk) pollChk.checked = !!data.log_polling;

      const items = data.items || [];
      if (!items.length) {
        box.innerHTML = `<div style="color:#94a3b8;text-align:center;padding:20px;">暂无匹配的控制台命令记录（所有拓扑操作、模板构建、抓包/发流、Ping 与上方自定义命令均会自动写入此日志文件）</div>`;
        return;
      }

      box.innerHTML = items.map(it => {
        const isErr = it.rc !== 0 && it.rc !== "BG";
        const rcBadge = it.rc === "BG"
          ? `<span style="background:#1e3a5f;color:#93c5fd;padding:1px 6px;border-radius:4px;font-size:11px;">后台进程</span>`
          : isErr
            ? `<span style="background:#7f1d1d;color:#fecaca;padding:1px 6px;border-radius:4px;font-size:11px;font-weight:700;">rc=${escHtml(String(it.rc))}</span>`
            : `<span style="background:#064e3b;color:#6ee7b7;padding:1px 6px;border-radius:4px;font-size:11px;">rc=0</span>`;
        const outHtml = it.output
          ? `<pre style="margin:5px 0 0;padding:6px 8px;background:#07111d;border-left:2.5px solid ${isErr ? '#ef4444' : '#334155'};color:${isErr ? '#fca5a5' : '#cbd5e1'};white-space:pre-wrap;word-break:break-all;font-family:inherit;font-size:11.5px;max-height:190px;overflow-y:auto;">${escHtml(it.output)}</pre>`
          : `<div style="color:#64748b;font-size:11px;margin-top:2px;">(无输出)</div>`;
        return `<div style="border-bottom:1px solid #1e293b;padding:7px 4px;">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:3px;">
            <span>
              <span style="color:#94a3b8;">[${escHtml(it.ts)}]</span>
              <span style="color:#38bdf8;font-weight:700;margin:0 6px;">[${escHtml(it.category)}]</span>
              ${it.op_id ? `<span style="color:#94a3b8">${escHtml(it.op_id)}</span>` : ""}
              ${rcBadge}
              <span style="color:#64748b;font-size:11px;margin-left:6px;">${Number(it.duration_ms || 0).toFixed(1)}ms</span>
            </span>
          </div>
          <div style="color:#7ee0c6;font-weight:700;white-space:pre-wrap;word-break:break-all;">$ ${escHtml(it.cmd)}</div>
          ${outHtml}
        </div>`;
      }).join("");
    } catch (_) {}
  }

  async function execCustomConsoleCmd() {
    const scope = document.getElementById("cmdLogScopeSel").value || "host";
    const inp = document.getElementById("cmdLogExecInput");
    const cmd = (inp.value || "").trim();
    if (!cmd) return alert("请输入要执行的控制台命令");
    const btn = document.getElementById("cmdLogExecBtn");
    btn.disabled = true;
    btn.textContent = "执行中...";
    try {
      const mode = document.getElementById("cmdLogModeSel").value || "auto";
      const res = await postJson("/api/cmdlog/exec", { scope, cmd, timeout: 15, mode });
      const title = res.rc === 0
        ? `✅ 控制台命令执行完成 (${scope}, ${res.duration_ms}ms)`
        : `⚠️ 控制台命令返回非零 rc=${res.rc} (${scope}, ${res.duration_ms}ms)`;
      showCmdEcho(title, `$ ${res.cmd}\n${res.output}`);
      await loadCmdLogEntries();
      await loadTopology();
    } catch (err) {
      alert(err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "▶ 执行并写入日志";
    }
  }

  document.getElementById("cmdLogExecBtn").addEventListener("click", execCustomConsoleCmd);
  document.getElementById("cmdLogExecInput").addEventListener("keydown", e => {
    if (e.key === "Enter") {
      e.preventDefault();
      execCustomConsoleCmd();
    }
  });
  document.querySelectorAll(".cmd-quick-chip").forEach(btn => {
    btn.addEventListener("click", () => {
      const inp = document.getElementById("cmdLogExecInput");
      inp.value = btn.dataset.cmd || "";
      const prefs = (btn.dataset.scopePref || "").split(",").filter(Boolean);
      const scSel = document.getElementById("cmdLogScopeSel");
      if (prefs.length && !prefs.includes(scSel.value)) {
        const hit = prefs.find(p => [...scSel.options].some(o => o.value === p));
        if (hit) scSel.value = hit;
      }
      if (btn.dataset.scopeKind) {
        const isKind = id => topoData.nodes.some(n => n.id === id && n.kind === btn.dataset.scopeKind && n.type === "docker");
        if (!isKind(scSel.value)) {
          const hit = [...scSel.options].find(o => isKind(o.value));
          if (hit) scSel.value = hit.value;
        }
      }
      inp.focus();
    });
  });
  document.getElementById("cmdLogRefreshBtn").addEventListener("click", loadCmdLogEntries);
  const cmdLogFilter = document.getElementById("cmdLogFilterInput");
  let cmdLogTimer;
  cmdLogFilter.addEventListener("input", () => {
    ++cmdLogRequest;
    syncCmdLogHintActive();
    clearTimeout(cmdLogTimer);
    cmdLogTimer = setTimeout(loadCmdLogEntries, 250);
  });
  for (const [word, hint] of [
    ["docker exec", "容器内执行的命令"],
    ["SONIC_CFG", "SONiC 配置下发记录"],
    ["config portchannel", "LACP 聚合口配置"],
    ["config vlan", "VLAN 配置"],
    ["sonic-cfggen", "JSON 批量写库 / 查询"],
    ["sonic-db-cli", "SONiC 数据库读写"],
    ["redis-cli", "底层 Redis 查询"],
    ["vtysh", "FRR BGP / OSPF 路由"],
    ["lldpcli", "LLDP 邻居与定时器"],
    ["teamdctl", "LACP 状态查询"],
    ["ip netns", "Linux 命名空间命令"],
    ["MCLAG", "M-LAG 双活实验操作"],
    ["APP_BUILD", "组件编译与热更"],
    ["IMAGE_BUILD", "VS 镜像打包"],
    ["ISSU", "ISSU 无损升级"],
    ["", "✖ 全部（清除筛选）"],
  ]) {
    if (word) document.getElementById("cmdLogSuggestions")?.append(new Option(hint, word));
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "mini-btn";
    btn.dataset.kw = word;
    btn.textContent = word || hint;
    btn.title = `${hint}${word ? `（过滤关键字: ${word}）` : ""}`;
    btn.addEventListener("click", () => {
      clearTimeout(cmdLogTimer);
      cmdLogFilter.value = word;
      loadCmdLogEntries();
    });
    document.getElementById("cmdLogHints")?.append(btn);
  }
  syncCmdLogHintActive();
  document.getElementById("cmdLogOnlyErrChk").addEventListener("change", loadCmdLogEntries);
  document.getElementById("cmdLogPollChk").addEventListener("change", async (e) => {
    try {
      await postJson("/api/cmdlog/config", { log_polling: e.target.checked });
      await loadCmdLogEntries();
    } catch (err) {
      alert(err.message);
    }
  });
  document.getElementById("cmdLogDownloadBtn").addEventListener("click", () => {
    window.location.href = "/api/cmdlog/download?t=" + Date.now();
  });
  document.getElementById("cmdLogClearBtn").addEventListener("click", async () => {
    if (!confirm("确定清空当前 console-commands.log 吗？（不会删除 .1 轮转备份）")) return;
    try {
      await postJson("/api/cmdlog/clear", {});
      await loadCmdLogEntries();
    } catch (err) {
      alert(err.message);
    }
  });

  // ==================== Tab 6: OSPF / BGP 动态路由 (FRR) ====================
  async function loadFrrStatus() {
    const sc = document.getElementById("frrScopeSel").value;
    const badge = document.getElementById("frrDaemonBadges");
    const box = document.getElementById("frrStatusBox");
    if (!sc) {
      badge.textContent = "未选择节点";
      box.innerHTML = `<span style="color:#94a3b8;">请先在步骤 1 创建至少一个 netns 路由器节点</span>`;
      return;
    }
    try {
      const resp = await fetch("/api/topo/frr?scope=" + encodeURIComponent(sc));
      const data = await resp.json();
      if (!data.ok) return;
      const d = data.daemons || {};
      const dot = ok => ok ? `<b style="color:#2b8a3e;">●</b>` : `<span style="color:#94a3b8;">○</span>`;
      badge.innerHTML = `${dot(d.zebra)} zebra &nbsp; ${dot(d.ospfd)} ospfd &nbsp; ${dot(d.bgpd)} bgpd`;

      if (!data.running) {
        box.innerHTML = `<span style="color:#64748b;">${escHtml(data.running_config || "FRR 未启动")}</span>`;
        return;
      }

      const ospfHtml = (data.ospf_neighbors || []).length
        ? data.ospf_neighbors.map(n => {
            const full = String(n.state).toLowerCase().includes("full");
            const bg = full ? "#e6fcf5" : "#fff9db";
            const bd = full ? "#63e6be" : "#ffd8a8";
            return `<span class="route-tag" style="background:${bg};border-color:${bd};"><b>OSPF邻居 ${escHtml(n.router_id)}</b> [${escHtml(n.state)}] via ${escHtml(n.address)} (${escHtml(n.iface)}) up=${escHtml(n.uptime)}</span>`;
          }).join(" ")
        : `<span style="color:#94a3b8;">暂无 OSPF 邻居（请确保直连两端网段都宣告进同一 Area）</span>`;

      const bgpHead = data.bgp_asn ? `(本端 AS ${data.bgp_asn}, Router-ID ${escHtml(data.bgp_router_id || "-")}) ` : "";
      const bgpHtml = (data.bgp_peers || []).length
        ? data.bgp_peers.map(p => {
            const est = p.state === "Established";
            const bg = est ? "#f3f0ff" : "#fff5f5";
            const bd = est ? "#b197fc" : "#ffc9c9";
            const stTxt = est ? `<b style="color:#2b8a3e;">Established (收${p.pfx_rcd}/发${p.pfx_snt}条)</b>` : `<b style="color:#c92a2a;">${escHtml(p.state)}</b>`;
            return `<span class="route-tag" style="background:${bg};border-color:${bd};"><b>Peer ${escHtml(p.peer)}</b> (AS ${p.remote_as}) ➔ ${stTxt} up=${escHtml(p.uptime || "-")}</span>`;
          }).join(" ")
        : `<span style="color:#94a3b8;">暂无 BGP 邻居会话</span>`;

      box.innerHTML =
        `<div style="margin-bottom:5px;"><span style="color:#d9480f;font-weight:700;">🅰 OSPF 邻居状态：</span>${ospfHtml}</div>` +
        `<div style="margin-bottom:5px;"><span style="color:#7048e8;font-weight:700;">🅱 BGP 邻居状态 ${escHtml(bgpHead)}：</span>${bgpHtml}</div>` +
        `<details style="margin-top:6px;"><summary style="cursor:pointer;color:#1f6feb;font-weight:600;">📄 展开查看当前节点 FRR running-config</summary>` +
        `<pre style="margin:6px 0 0;padding:8px;background:#0d1b2a;color:#e2e8f0;border-radius:6px;max-height:180px;overflow:auto;">${escHtml(data.running_config || "")}</pre></details>`;
    } catch (_) {}
  }

  document.getElementById("frrScopeSel").addEventListener("change", loadFrrStatus);
  document.getElementById("frrRefreshBtn").addEventListener("click", loadFrrStatus);

  document.getElementById("frrStartBtn").addEventListener("click", async () => {
    const scope = document.getElementById("frrScopeSel").value;
    if (!scope) return;
    try {
      const res = await postJson("/api/topo/frr/ctrl", { scope, action: "start" });
      await afterTopoChange(`已启动 ${scope} 的 FRR (zebra/ospfd/bgpd)`, res);
      await loadFrrStatus();
    } catch (e) { alert(e.message); }
  });

  document.getElementById("frrStopBtn").addEventListener("click", async () => {
    const scope = document.getElementById("frrScopeSel").value;
    if (!scope) return;
    try {
      const res = await postJson("/api/topo/frr/ctrl", { scope, action: "stop" });
      await afterTopoChange(`已停止 ${scope} 的 FRR 路由引擎`, res);
      await loadFrrStatus();
    } catch (e) { alert(e.message); }
  });

  document.getElementById("ospfApplyBtn").addEventListener("click", async () => {
    const scope = document.getElementById("frrScopeSel").value;
    if (!scope) return alert("请选择 netns 路由器节点");
    try {
      const res = await postJson("/api/topo/frr/ospf", {
        scope,
        action: "add",
        router_id: document.getElementById("ospfRidInput").value.trim(),
        network_cidr: document.getElementById("ospfNetInput").value.trim(),
        area: document.getElementById("ospfAreaInput").value.trim() || "0",
        p2p_if: document.getElementById("ospfP2pIfInput").value.trim()
      });
      await afterTopoChange(`已下发 ${scope} OSPF 配置`, res);
      await loadFrrStatus();
    } catch (e) { alert(e.message); }
  });

  document.getElementById("ospfClearBtn").addEventListener("click", async () => {
    const scope = document.getElementById("frrScopeSel").value;
    if (!scope) return;
    try {
      const res = await postJson("/api/topo/frr/ospf", { scope, action: "clear" });
      await afterTopoChange(`已清除 ${scope} OSPF 配置`, res);
      await loadFrrStatus();
    } catch (e) { alert(e.message); }
  });

  async function doBgpAction(action) {
    const scope = document.getElementById("frrScopeSel").value;
    if (!scope) return alert("请选择 netns 路由器节点");
    try {
      const res = await postJson("/api/topo/frr/bgp", {
        scope,
        action,
        asn: parseInt(document.getElementById("bgpAsnInput").value || "65101", 10),
        router_id: document.getElementById("bgpRidInput").value.trim(),
        neighbor_ip: document.getElementById("bgpPeerIpInput").value.trim(),
        remote_as: parseInt(document.getElementById("bgpRemoteAsInput").value || "65000", 10),
        network_cidr: document.getElementById("bgpNetInput").value.trim(),
        ecmp_relax: document.getElementById("bgpEcmpChk").checked,
        redistribute_connected: document.getElementById("bgpRedistChk").checked
      });
      await afterTopoChange(`已更新 ${scope} BGP 配置`, res);
      await loadFrrStatus();
    } catch (e) { alert(e.message); }
  }
  document.getElementById("bgpApplyBtn").addEventListener("click", () => doBgpAction("add"));
  document.getElementById("bgpDelPeerBtn").addEventListener("click", () => doBgpAction("del_peer"));
  document.getElementById("bgpClearBtn").addEventListener("click", () => doBgpAction("clear"));

  async function execVtyshCmd(rawCmd) {
    const scope = document.getElementById("frrScopeSel").value;
    if (!scope) return alert("请选择 netns 路由器节点");
    try {
      const res = await postJson("/api/topo/frr/vtysh", { scope, cli: rawCmd });
      showCmdEcho(`${scope} vtysh 回显`, res.output);
      await fetchTopology();
      await loadFrrStatus();
    } catch (e) { alert(e.message); }
  }
  document.getElementById("runVtyshBtn").addEventListener("click", () => {
    execVtyshCmd(document.getElementById("vtyshCmdInput").value);
  });
  document.getElementById("vtyshCmdInput").addEventListener("keydown", e => {
    if (e.key === "Enter") execVtyshCmd(e.target.value);
  });
  document.querySelectorAll(".vty-quick").forEach(btn => {
    btn.addEventListener("click", () => {
      document.getElementById("vtyshCmdInput").value = btn.dataset.vcmd;
      execVtyshCmd(btn.dataset.vcmd);
    });
  });

  // ==================== Tab 7: 高阶 ip 命令工具箱 ====================
  function syncIpAdvSelects() {
    const scEl = document.getElementById("advScopeSel");
    if (!scEl) return;
    syncBuilderIfaceSelect(scEl, document.getElementById("arpDevSel"), false);
    syncBuilderIfaceSelect(scEl, document.getElementById("mtuIfSel"), false);
    const node = topoData.nodes.find(n => n.id === scEl.value);
    const ifs = node ? node.ifaces.filter(i => i.kind !== "vrf") : [];
    const bindSel = document.getElementById("vrfBindIfSel");
    const prev = bindSel.value;
    bindSel.innerHTML = `<option value="">(暂不绑口)</option>` + ifs.map(i => `<option value="${escHtml(i.ifname)}">${escHtml(i.ifname)}</option>`).join("");
    if (ifs.some(i => i.ifname === prev)) bindSel.value = prev;
    const sonic = !!(node && node.kind === "sonic");
    document.getElementById("advSonicHint").style.display = sonic ? "block" : "none";
    document.getElementById("vxName").placeholder = sonic ? "VTEP 名" : "接口名";
    document.getElementById("vxBridge").placeholder = sonic ? "如 Vlan100" : "如 br0";
    // 只换还是默认值的输入框，用户填过的不动
    for (const [id, linuxVal, sonicVal] of [["vrfName", "vrf-blue", "VrfBlue"], ["dmName", "lo0", "Loopback0"], ["rulePrioInput", "1000", "2000"]]) {
      const el = document.getElementById(id);
      if (el.value === (sonic ? linuxVal : sonicVal)) el.value = sonic ? sonicVal : linuxVal;
    }
  }

  async function loadIpAdvTables() {
    const sc = document.getElementById("advScopeSel").value;
    const badge = document.getElementById("advSysctlBadge");
    const box = document.getElementById("ipAdvTablesBox");
    if (!sc) return;
    try {
      const resp = await fetch("/api/topo/ip-adv?scope=" + encodeURIComponent(sc));
      const data = await resp.json();
      if (!data.ok) return;
      const fw = data.sysctls && data.sysctls.ip_forward === 1;
      const l4 = data.sysctls && data.sysctls.ecmp_l4_hash === 1;
      badge.innerHTML = `三层转发: <b style="color:${fw ? '#2b8a3e' : '#c92a2a'}">${fw ? 'ON(1)' : 'OFF(0)'}</b> · ECMP四层哈希: <b style="color:${l4 ? '#2b8a3e' : '#a15c07'}">${l4 ? 'L4(1)' : 'L3(0)'}</b>`;

      const arpHtml = (data.neighs || []).length
        ? data.neighs.map(n => {
            const ok = n.state === "REACHABLE" || n.state === "PERMANENT";
            const bd = ok ? "#63e6be" : "#cbd5e1";
            return `<span class="route-tag" style="border-color:${bd};"><b>${escHtml(n.ip)}</b> ➔ ${escHtml(n.mac || "(未解析)")} @${escHtml(n.dev)} [${escHtml(n.state)}]` +
              `<button class="mini-del" onclick="window.__delNeigh('${escHtml(sc)}','${escHtml(n.ip)}','${escHtml(n.dev)}')" title="删除该 ARP 条目">×</button></span>`;
          }).join(" ")
        : `<span style="color:#94a3b8;">当前 ARP 缓存为空（Ping 通信后自动学习）</span>`;

      const ruleHtml = (data.rules || []).map(r => {
        const core = !!r.core;
        const cond = `from ${r.src}${r.dst && r.dst !== 'all' ? ' to ' + r.dst : ''}${r.iif ? ' iif ' + r.iif : ''}`;
        const del = !core ? `<button class="mini-del" onclick="window.__delRule('${escHtml(sc)}',${r.priority})" title="删除该策略规则">×</button>` : "";
        return `<span class="route-tag" style="${core ? 'opacity:0.75;' : 'border-color:#91a7ff;background:#edf2ff;'}"><b>#${r.priority}</b>: ${escHtml(cond)} ➔ <b>table ${escHtml(r.table)}</b>${del}</span>`;
      }).join(" ");

      const tblHtml = (data.table_routes || []).length
        ? data.table_routes.map(r => {
            const del = r.proto !== "kernel"
              ? `<button class="mini-del" onclick="window.__delTableRoute('${escHtml(sc)}','${escHtml(r.dst)}','${escHtml(r.table)}')" title="删除该路由">×</button>` : "";
            const vrf = r.vrf && r.vrf !== r.table ? ` (${escHtml(r.vrf)})` : "";
            return `<span class="route-tag" style="border-color:#b197fc;"><b>table ${escHtml(r.table)}</b>${vrf}: ${escHtml(r.dst)}` +
              `${r.via ? ' via ' + escHtml(r.via) : ''}${r.dev ? ' dev ' + escHtml(r.dev) : ''} <span style="color:#94a3b8;">[${escHtml(r.proto || '-')}]</span>${del}</span>`;
          }).join(" ")
        : `<span style="color:#94a3b8;">无（在「IP 地址 / 静态路由」页签「路由表」一栏填表号或 VRF 名即可写入）</span>`;

      box.innerHTML =
        `<div style="width:100%;margin-bottom:4px;"><span style="color:#0b2545;font-weight:600;">ARP 邻居表 (ip neigh)：</span> ${arpHtml}</div>` +
        `<div style="width:100%;margin-bottom:4px;"><span style="color:#1f6feb;font-weight:600;">策略路由规则链 (ip rule)：</span> ${ruleHtml}</div>` +
        `<div style="width:100%;"><span style="color:#7048e8;font-weight:600;">非 main 表路由（自定义表 / VRF）：</span> ${tblHtml}</div>`;
    } catch (_) {}
  }

  window.__delTableRoute = async (scope, dst, table) => {
    try {
      const res = await postJson("/api/topo/route", { scope, action: "del", dst, table, route_type: "static" });
      showCmdEcho(`已删除 table ${table} 的路由 ${dst}`, res.cmds);
      await loadIpAdvTables();
    } catch (e) { alert(e.message); }
  };

  document.getElementById("advScopeSel").addEventListener("change", () => {
    syncIpAdvSelects();
    loadIpAdvTables();
  });
  document.getElementById("refreshAdvBtn").addEventListener("click", loadIpAdvTables);

  document.getElementById("advLinkKindSel").addEventListener("change", e => {
    const k = e.target.value;
    document.getElementById("advBoxVxlan").style.display = k === "vxlan" ? "inline-flex" : "none";
    document.getElementById("advBoxVrf").style.display = k === "vrf" ? "inline-flex" : "none";
    document.getElementById("advBoxDummy").style.display = k === "dummy" ? "inline-flex" : "none";
    document.getElementById("advBoxMtu").style.display = k === "mtu_mac" ? "inline-flex" : "none";
  });

  document.getElementById("enableL3FwdBtn").addEventListener("click", async () => {
    const scope = document.getElementById("advScopeSel").value;
    try {
      const res = await postJson("/api/topo/sysctl", { scope, ip_forward: true, ecmp_l4_hash: true });
      showCmdEcho(`${scope} 已开启三层路由转发与 ECMP 四层哈希`, res.cmds);
      await loadIpAdvTables();
    } catch (e) { alert(e.message); }
  });

  document.getElementById("disableL3FwdBtn").addEventListener("click", async () => {
    const scope = document.getElementById("advScopeSel").value;
    try {
      const res = await postJson("/api/topo/sysctl", { scope, ip_forward: false, ecmp_l4_hash: false });
      showCmdEcho(`${scope} 已关闭三层路由转发`, res.cmds);
      await loadIpAdvTables();
    } catch (e) { alert(e.message); }
  });

  document.getElementById("arpBindBtn").addEventListener("click", async () => {
    const scope = document.getElementById("advScopeSel").value;
    try {
      const res = await postJson("/api/topo/neigh", {
        scope,
        action: "replace",
        dev: document.getElementById("arpDevSel").value,
        ip: document.getElementById("arpIpInput").value.trim(),
        mac: document.getElementById("arpMacInput").value.trim()
      });
      showCmdEcho("已绑定静态 ARP", res.cmds);
      await loadIpAdvTables();
    } catch (e) { alert(e.message); }
  });

  document.getElementById("arpFlushBtn").addEventListener("click", async () => {
    const scope = document.getElementById("advScopeSel").value;
    try {
      const res = await postJson("/api/topo/neigh", { scope, action: "flush" });
      showCmdEcho(`已清空 ${scope} ARP 表`, res.cmds);
      await loadIpAdvTables();
    } catch (e) { alert(e.message); }
  });

  window.__delNeigh = async (scope, ip, dev) => {
    try {
      const res = await postJson("/api/topo/neigh", { scope, action: "del", ip, dev });
      showCmdEcho("已删除 ARP 条目", res.cmds);
      await loadIpAdvTables();
    } catch (e) { alert(e.message); }
  };

  document.getElementById("applyAdvLinkBtn").addEventListener("click", async () => {
    const scope = document.getElementById("advScopeSel").value;
    const kind = document.getElementById("advLinkKindSel").value;
    let payload = { scope, kind };
    if (kind === "vxlan") {
      payload = {
        ...payload,
        ifname: document.getElementById("vxName").value.trim(),
        vni: parseInt(document.getElementById("vxVni").value || "10", 10),
        local_ip: document.getElementById("vxLocal").value.trim(),
        remote_ip: document.getElementById("vxRemote").value.trim(),
        bridge: document.getElementById("vxBridge").value.trim()
      };
    } else if (kind === "vrf") {
      payload = {
        ...payload,
        ifname: document.getElementById("vrfName").value.trim(),
        table_id: parseInt(document.getElementById("vrfTable").value || "100", 10),
        bind_if: document.getElementById("vrfBindIfSel").value
      };
    } else if (kind === "dummy") {
      payload = {
        ...payload,
        ifname: document.getElementById("dmName").value.trim(),
        cidr: document.getElementById("dmCidr").value.trim()
      };
    } else if (kind === "mtu_mac") {
      payload = {
        ...payload,
        ifname: document.getElementById("mtuIfSel").value,
        mtu: parseInt(document.getElementById("mtuVal").value || "1500", 10),
        mac: document.getElementById("macVal").value.trim()
      };
    }
    try {
      const res = await postJson("/api/topo/adv-link", payload);
      await afterTopoChange(`已执行高阶链路配置 (${kind})`, res);
    } catch (e) { alert(e.message); }
  });

  document.getElementById("addRuleBtn").addEventListener("click", async () => {
    const scope = document.getElementById("advScopeSel").value;
    try {
      const res = await postJson("/api/topo/rule", {
        scope,
        action: "add",
        src: document.getElementById("ruleSrcInput").value.trim(),
        dst: document.getElementById("ruleDstInput").value.trim(),
        iif: document.getElementById("ruleIifInput").value.trim(),
        table: document.getElementById("ruleTableInput").value.trim() || "100",
        priority: parseInt(document.getElementById("rulePrioInput").value || "1000", 10)
      });
      showCmdEcho(`已添加策略路由规则 (${scope})`, res.cmds);
      await loadIpAdvTables();
    } catch (e) { alert(e.message); }
  });

  window.__delRule = async (scope, priority) => {
    try {
      const res = await postJson("/api/topo/rule", { scope, action: "del", priority });
      showCmdEcho("已删除策略路由规则", res.cmds);
      await loadIpAdvTables();
    } catch (e) { alert(e.message); }
  };

  // ==================== 自定义拓扑模板保存/加载 与 一键清空拓扑 ====================
  function captureCurrentUiState() {
    return {
      endpointPlan: endpointPanel.snapshot(),
      testCases: getTestCases(),
      controls: Object.fromEntries(["logSourceSel", "searchInput", "hideNoiseChk", "rotatedChk", "limitSel",
        "capScopeSel", "capIfaceSel", "capBpfInput", "capMaxPktsSel", "capDurSel", "capSearchInput",
        "hideIdleHostChk", "hideIdleTapChk"].map(id => {
          const el = document.getElementById(id);
          return [id, el.type === "checkbox" ? el.checked : el.value];
        })),
      canvasHeight: document.getElementById("topoCanvasWrap").clientHeight,
      nodePositions: Object.fromEntries(Object.entries(nodePositions || {}).filter(([id]) => !id.startsWith("neighbor:")).map(([id,p]) => [id,{...p}])),
      viewTransform: { ...viewTransform },
      monitored: JSON.parse(JSON.stringify(monitored || [])),
      trafficForm: {
        tx_scope: tfTxScope.value,
        sink_scope: tfSinkScope.value,
        src_ip: tfSrcIp.value,
        dst_ip: tfDstIp.value,
        dst_port: tfDstPort.value,
        flows: tfFlows.value,
        pps: tfPps.value,
        size: tfSize.value
      }
    };
  }

  function applyRestoredUiState(ui, {merge = false} = {}) {
    if (!merge || ui?.endpointPlan) endpointPanel.restore(ui?.endpointPlan || []);
    setTestCases(ui?.testCases || []);
    if (!ui || typeof ui !== "object") return;
    if (ui.nodePositions && Object.keys(ui.nodePositions).length > 0) {
      if (Object.keys(nodePositions).length > 0) {
        pushCanvasHistory(JSON.parse(JSON.stringify(nodePositions)), { ...viewTransform }, "加载模板前");
      }
      nodePositions = { ...nodePositions, ...ui.nodePositions };
      savePositions();
    }
    if (ui.viewTransform && typeof ui.viewTransform.scale === "number") {
      viewTransform = { ...ui.viewTransform };
    }
    if (ui.canvasHeight > 0) document.getElementById("topoCanvasWrap").style.height = Number(ui.canvasHeight) + "px";
    if (ui.controls) {
      for (const id of Object.keys(captureCurrentUiState().controls)) {
        if (!(id in ui.controls)) continue;
        const el = document.getElementById(id);
        if (el.type === "checkbox") el.checked = !!ui.controls[id];
        else if (!el.options || [...el.options].some(o => o.value === ui.controls[id])) el.value = ui.controls[id];
        if (id === "capScopeSel") populateCapIfaceDropdown();
      }
      syncPresetActiveState();
    }
    if (Array.isArray(ui.monitored)) {
      monitored = ui.monitored;
      saveMonitored();
      fetchCounters();
    }
    if (ui.trafficForm) {
      const tf = ui.trafficForm;
      if (tf.src_ip !== undefined) tfSrcIp.value = tf.src_ip;
      if (tf.dst_ip !== undefined) tfDstIp.value = tf.dst_ip;
      if (tf.dst_port) tfDstPort.value = tf.dst_port;
      if (tf.flows) tfFlows.value = tf.flows;
      if (tf.pps) tfPps.value = tf.pps;
      if (tf.size) tfSize.value = tf.size;
      if (tf.tx_scope && [...tfTxScope.options].some(o => o.value === tf.tx_scope)) tfTxScope.value = tf.tx_scope;
      if (tf.sink_scope && [...tfSinkScope.options].some(o => o.value === tf.sink_scope)) tfSinkScope.value = tf.sink_scope;
    }
  }

  async function refreshSavedTemplates(selectIdAfter = "") {
    try {
      const resp = await fetch("/api/topo/templates");
      const data = await resp.json();
      if (!data.ok) throw new Error(data.error || "读取失败");
      const list = data.templates || [];
      cachedSavedTemplates = list;
      const prev = selectIdAfter ? "saved:" + selectIdAfter : tplSelect.value;
      tplSelect.querySelectorAll("optgroup[data-custom-tpls]").forEach(g => g.remove());
      for (const backup of [false, true]) {
        const group = document.createElement("optgroup");
        group.label = backup ? "自动备份与快照" : "我的实验";
        group.dataset.customTpls = "1";
        for (const t of list.filter(t => !!t.is_auto_backup === backup)) {
          const planned = (t.physical_count ? ` + ${t.physical_count} 物理引用` : "") +
            (t.endpoint_count ? ` + ${t.endpoint_count} 模拟口` : "");
          group.appendChild(new Option(`${t.name} · ${t.node_count} 节点 / ${t.link_count} 线${planned}`, "saved:" + t.id));
        }
        if (group.children.length) tplSelect.appendChild(group);
      }
      tplSelect.value = prev;
      syncTemplateActions();
    } catch (err) { templateStatus("读取模板列表失败：" + err.message, true); }
  }

  document.getElementById("saveTopoTplBtn").addEventListener("click", async (e) => {
    const nameInput = document.getElementById("saveTplNameInput");
    const name = nameInput.value.trim();
    if (!name) {
      nameInput.focus();
      return alert("请先输入要保存的模板名称（例如：Spine-Leaf OSPF 实验）");
    }
    const onlyGrp = document.getElementById("saveOnlyGroupChk").checked;
    const grpVal = document.getElementById("topoGroupSel").value;
    let onlyNodes = null;
    if (onlyGrp && (!grpVal || grpVal === "all")) return templateStatus("请先选择一个具体的拓扑分组。", true);
    if (cachedSavedTemplates.some(t => !t.is_auto_backup && t.name === name) &&
        !confirm(`已存在《${name}》，确定覆盖吗？`)) return;
    if (onlyGrp && grpVal && grpVal !== "all") {
      onlyNodes = grpVal.split(",").filter(Boolean);
    }
    const btn = e.target;
    btn.disabled = true;
    btn.textContent = "保存中...";
    deployBtn.disabled = true;
    templateStatus("正在读取节点配置与界面参数…");
    try {
      const res = await postJson("/api/topo/templates/save", {
        name,
        only_nodes: onlyNodes,
        ui_state: captureCurrentUiState()
      });
      await refreshSavedTemplates(res.id);
      hideTopoError();
      templateStatus(`✓ 已保存《${res.name}》：${res.node_count} 个节点、${res.link_count} 条连线。` +
        (res.physical_count ? ` 另含 ${res.physical_count} 个物理引用（仅规划）。` : "") +
        (res.endpoint_count ? ` 含 ${res.endpoint_count} 个模拟口。` : "") +
        (res.lab_c ? " 实验 C 部分按标准配置重建，不保存运行中的故障及临时改动。" : ""));
      const headerLine = `# 模板《${res.name}》(${res.node_count}节点 / ${res.link_count}连线) 已保存至: ${res.sh_path}`;
      showCmdEcho(`✅ 已保存拓扑模板《${res.name}》（生成的重建命令明细）`, [headerLine, ...(res.cmds || [])]);
      lastLogSig = "";
      fetchLogs(true);
    } catch (err) {
      templateStatus("保存失败：" + err.message, true);
      showTopoError("保存模板失败", err.message);
    } finally {
      deployBtn.disabled = false;
      btn.disabled = false;
      btn.textContent = "💾 保存模板";
    }
  });

  document.getElementById("delTopoTplBtn").addEventListener("click", async () => {
    const sel = tplSelect;
    if (!sel.value.startsWith("saved:")) return;
    const tid = sel.value.slice(6);
    const txt = sel.options[sel.selectedIndex] ? sel.options[sel.selectedIndex].textContent : tid;
    if (!confirm(`确定要永久删除模板「${txt}」吗？`)) return;
    try {
      await postJson("/api/topo/templates/delete", { id: tid });
      await refreshSavedTemplates();
      showCmdEcho("已删除模板", `已移除模板 ${txt}`);
    } catch (err) {
      alert("删除失败: " + err.message);
    }
  });

  document.getElementById("clearTopoBtn").addEventListener("click", async (e) => {
    const grpSel = document.getElementById("topoGroupSel");
    const grpVal = grpSel.value;
    let onlyNodes = null;
    let msg = "确定要【一键清空全部实验拓扑】吗？\n\n• 将停止发流并清理所有自定义 netns 节点、veth、LAG 与 FRR 进程\n• 若已搭建 M-LAG 实验（「M-LAG 双活实验」页签），会一并拆除 Leaf1 / Leaf2 容器\n• 不会影响 WSL 本机 eth0/docker0 及其它 Docker 容器\n• 系统会在清空前自动保存一份「[自动备份] 上次清空前快照」，随时可一键恢复！";
    if (grpVal && grpVal !== "all") {
      const grpTxt = grpSel.options[grpSel.selectedIndex] ? grpSel.options[grpSel.selectedIndex].textContent : grpVal;
      const onlyCurrent = confirm(`当前你选中了分组「${grpTxt}」。\n\n点击【确定】仅清空该分组节点（保留其它拓扑组）；\n点击【取消】放弃本次操作（如需清空全部，请先把拓扑分组切回“全部拓扑”）。`);
      if (!onlyCurrent) return;
      onlyNodes = grpVal.split(",").filter(Boolean);
    } else {
      if (!confirm(msg)) return;
    }

    const btn = e.target;
    btn.disabled = true;
    btn.textContent = "清空中...";
    try {
      const res = await postJson("/api/topo/clear", {
        only_nodes: onlyNodes,
        ui_state: captureCurrentUiState()
      });
      if (!onlyNodes) {
        setTestCases([]);
        endpointPanel.restore();
        await refreshPhysicalDevices();
        if (Object.keys(nodePositions).length > 0) {
          pushCanvasHistory(JSON.parse(JSON.stringify(nodePositions)), { ...viewTransform }, "清空拓扑前");
        }
        nodePositions = {};
        localStorage.removeItem(POS_STORAGE_KEY);
      }
      document.getElementById("topoGroupSel").value = "all";
      await refreshSavedTemplates();
      await refreshEnvironment();
      await fetchTopology();
      templateStatus(`已清空 ${res.removed_count} 个节点。` + (res.backed_up ? "可从顶部「自动备份与快照」恢复。" : ""));
      showCmdEcho(
        `🗑️ 已清空 ${res.removed_count} 个实验节点` + (res.backed_up ? "（已自动生成清空前备份快照）" : ""),
        res.cmds
      );
      lastLogSig = "";
      fetchLogs(true);
    } catch (err) {
      alert("清空失败: " + err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "🗑️ 一键清空拓扑";
    }
  });

  // ==================== 第 10 页签：M-LAG 双活实验（两台 docker-sonic-vs + iccpd） ====================
  const ML_LEAVES = ["Leaf1", "Leaf2"];
  const ML_JOB_NAMES = { setup: "搭建实验", teardown: "拆除实验", restore: "一键恢复", power_on: "Leaf 上电恢复" };
  const ML_ROLE_NAMES = { mclag: "M-LAG 成员", peerlink: "peer-link", keepalive: "keepalive", orphan: "单归", uplink: "上联" };
  const ML_NODE_GEO = {
    Spine: [320, 30, 150, 34], Leaf1: [170, 130, 150, 46], Leaf2: [470, 130, 150, 46],
    Server2: [70, 250, 116, 34], Server1: [320, 250, 124, 34], Server3: [570, 250, 116, 34],
  };
  const ML_LINK_GEO = {
    "Leaf1/eth6": [195, 107, 290, 47], "Leaf2/eth6": [445, 107, 350, 47],
    "Leaf1/eth2": [245, 120, 395, 120], "Leaf1/eth3": [245, 131, 395, 131], "Leaf1/eth5": [245, 145, 395, 145],
    "Leaf1/eth1": [210, 153, 298, 233], "Leaf2/eth1": [430, 153, 342, 233],
    "Leaf1/eth4": [125, 153, 80, 233], "Leaf2/eth4": [515, 153, 560, 233],
  };
  let mlState = null;
  let mlTimer = null;
  let mlBusy = false;
  let mlSeq = 0;
  let mlShownSeq = 0;
  let mlLastJobRunning = false;
  let mlJobHidden = 0;

  function mlE(v) { return v === undefined || v === null ? "" : escHtml(v); }
  function mlTag(text, cls) { return `<span class="ml-tag ${cls}">${mlE(text)}</span>`; }
  function mlSetHtml(el, html) {
    if (el._mlHtml === html) return false;
    el._mlHtml = html;
    el.innerHTML = html;
    return true;
  }
  function mlInvalidate() {
    document.querySelectorAll("#btab-mclag [id^='ml']").forEach(el => { el._mlHtml = null; });
  }
  function mlDur(sec) {
    sec = Math.max(0, Math.round(sec || 0));
    if (sec < 60) return `${sec} 秒`;
    if (sec < 3600) return `${Math.floor(sec / 60)} 分 ${sec % 60} 秒`;
    return `${Math.floor(sec / 3600)} 时 ${Math.floor(sec % 3600 / 60)} 分`;
  }
  function mlDid(st) { return (st.topology && st.topology.domain_id) || 1; }
  function mlLeafData(st, leaf) { const d = (st.leaves || {})[leaf]; return d && !d.error ? d : null; }
  function mlSess(st, leaf) {
    const d = mlLeafData(st, leaf);
    return d ? ((d.db.STATE_DB || {})[`MCLAG_TABLE|${mlDid(st)}`] || {}).oper_status || "" : "";
  }
  function mlRole(st, leaf) { const d = mlLeafData(st, leaf); return d ? (d.mclag.state || {}).Role || "" : ""; }
  function mlMacOwner(st, mac) {
    const m = String(mac || "").toLowerCase();
    const hit = Object.entries((st.topology || {}).leaves || {}).find(([, cfg]) => String(cfg.sys_mac).toLowerCase() === m);
    return hit ? hit[0] : "";
  }
  function mlMacName(st, mac) {
    if (!mac || mac === "00:00:00:00:00:00") return "无（未收到 LACPDU）";
    const owner = mlMacOwner(st, mac);
    return owner ? `${mac}（${owner} 系统 MAC）` : mac;
  }
  function mlLeafByIp(st, ip) {
    const hit = Object.entries((st.topology || {}).leaves || {}).find(([, cfg]) => String(cfg.uplink || "").split("/")[0] === ip);
    return hit ? hit[0] : "";
  }

  function mlTabActive() {
    return document.getElementById("btab-mclag").classList.contains("active")
      && document.getElementById("builderWrap").style.display !== "none";
  }

  function mlSchedule() {
    clearTimeout(mlTimer);
    if (!document.getElementById("mlAutoChk").checked) return;
    const fast = !!(mlState && mlState.job && mlState.job.running);
    mlTimer = setTimeout(() => {
      if (mlTabActive() && liveOn) mlRefresh();
      else mlSchedule();
    }, fast ? 1500 : 4000);
  }

  async function mlRefresh(force = false) {
    if (mlBusy && !force) return;
    mlBusy = true;
    const seq = ++mlSeq;
    try {
      const logs = document.getElementById("mlLogsChk").checked ? 1 : 0;
      const st = await (await fetch(`/api/mclag/status?logs=${logs}`)).json();
      if (seq < mlShownSeq) return;
      mlShownSeq = seq;
      mlState = st;
      mlRender(st);
    } catch (err) {
      const box = document.getElementById("mlErrBox");
      box.textContent = "读取 M-LAG 状态失败: " + err.message;
      box.style.display = "block";
    } finally {
      mlBusy = false;
      mlSchedule();
    }
  }

  function mlRender(st) {
    const err = document.getElementById("mlErrBox");
    if (st.ok === false && st.error) {
      err.textContent = "读取 M-LAG 状态失败: " + st.error;
      err.style.display = "block";
    } else {
      err.style.display = "none";
    }
    document.getElementById("mlTs").textContent = st.ts ? "更新于 " + new Date(st.ts * 1000).toLocaleTimeString() : "";
    const job = st.job || {};
    if (mlLastJobRunning && !job.running) { fetchTopology(); refreshEnvironment(); }
    mlLastJobRunning = !!job.running;
    mlRenderBadge(st);
    mlRenderJob(job);
    mlRenderTopo(st);
    ML_LEAVES.forEach(leaf => mlRenderLeafCard(st, leaf));
    mlRenderServers(st);
    mlRenderLinks(st);
    mlRenderScenarios(st);
    mlRenderProbe(st);
    mlRenderDb();
    mlRenderEvents(st.events || []);
    const busy = !!job.running;
    document.getElementById("mlRestoreBtn").disabled = busy || !st.present;
    document.getElementById("mlTeardownBtn").disabled = busy || !st.present;
    document.getElementById("mlProbeStartBtn").disabled = !st.present;
    document.getElementById("mlProbeStopBtn").disabled = !(st.probe && st.probe.running);
  }

  function mlRenderBadge(st) {
    const b = document.getElementById("mlLabBadge");
    const job = st.job || {};
    let cls = "", txt = "实验未搭建";
    if (job.running) {
      cls = "warn";
      txt = `${ML_JOB_NAMES[job.kind] || job.kind} 进行中...`;
    } else if (st.present) {
      const off = ML_LEAVES.filter(l => !((st.containers || {})[l] || {}).running);
      const sessUp = ML_LEAVES.every(l => mlSess(st, l) === "up");
      const linkDown = (st.links || []).some(lk => !lk.up);
      if (off.length) { cls = "bad"; txt = `${off.join("、")} 已断电`; }
      else if (!sessUp) { cls = "bad"; txt = "ICCP 会话未建立"; }
      else if (linkDown) { cls = "warn"; txt = "ICCP 会话正常 · 有链路断开"; }
      else { cls = "ok"; txt = "运行中 · ICCP 会话正常"; }
    }
    b.className = "ml-badge " + cls;
    b.textContent = txt;
  }

  function mlRenderJob(job) {
    const box = document.getElementById("mlJobBox");
    if (!job.kind || (!job.running && mlJobHidden === job.started_at)) { box.style.display = "none"; return; }
    const steps = job.steps || [];
    const last = steps[steps.length - 1] || {};
    const total = Math.max(0, ...steps.map(s => s.total || 0));
    const cur = Math.max(0, ...steps.map(s => s.step || 0));
    const failed = !job.running && (job.exit_code !== 0 || last.level === "error");
    const pct = job.running ? (total ? Math.round(100 * Math.max(cur - 1, 0) / total) : 5) : 100;
    const endTs = job.running ? Date.now() / 1000 : (last.ts || Date.now() / 1000);
    const stateTxt = job.running ? `第 ${cur}/${total || "?"} 步` : failed ? "失败" : "完成";
    const smoke = (last.result && last.result.smoke) || [];
    let h = `<div class="ml-box-head">${job.running ? "⏳" : failed ? "❌" : "✅"} ${mlE(ML_JOB_NAMES[job.kind] || job.kind)}：${stateTxt}
        <span class="ml-hint">用时 ${mlDur(endTs - (job.started_at || endTs))}</span>
        ${job.running ? "" : '<span style="flex:1;"></span><button class="mini-btn" data-ml-hide-job="1">× 收起</button>'}</div>
      <div class="ml-job-bar"><div class="ml-job-fill" style="width:${pct}%;${failed ? "background:#e03131;" : ""}"></div></div>
      <div class="ml-steps">${steps.map(s => `<div class="${mlE(s.level)}">${s.level === "step" ? `(${s.step}/${s.total}) ` : "· "}${mlE(s.msg)}</div>`).join("")}</div>`;
    if (smoke.length) {
      h += `<div style="margin-top:4px;">冒烟测试：${smoke.map(x => `${mlE(x.from)} → ${mlE(x.to)} ${x.ok ? mlTag("通", "ok") : mlTag("不通", "bad")}`).join(" · ")}</div>`;
    }
    if (failed && job.log_tail) {
      h += `<details open style="margin-top:4px;"><summary>脚本输出尾部</summary><pre class="ml-log">${mlE(job.log_tail)}</pre></details>`;
    }
    box.style.display = "block";
    if (mlSetHtml(box, h)) {
      const s = box.querySelector(".ml-steps");
      if (s) s.scrollTop = s.scrollHeight;
    }
  }

  function mlRenderTopo(st) {
    const topo = st.topology || {};
    const links = (st.links && st.links.length) ? st.links : (topo.links || []).map(l => ({ ...l, up: null }));
    let h = "";
    links.forEach(lk => {
      const g = ML_LINK_GEO[`${lk.leaf}/${lk.leaf_if}`];
      if (!g) return;
      const cls = lk.up === null ? "idle" : lk.up ? "up" : "down";
      const tip = `${lk.leaf} ${lk.port} ↔ ${lk.peer} ${lk.peer_port || lk.peer_if}（${ML_ROLE_NAMES[lk.role] || lk.role}）`
        + (lk.up === null ? "" : lk.leaf_admin_up ? "，点击拔线" : "，点击插线");
      h += `<line class="ml-link ${cls}${lk.role === "keepalive" ? " ka" : ""}" x1="${g[0]}" y1="${g[1]}" x2="${g[2]}" y2="${g[3]}"
        data-leaf="${mlE(lk.leaf)}" data-eth="${mlE(lk.leaf_if)}" data-admin-up="${lk.leaf_admin_up ? 1 : 0}"><title>${mlE(tip)}</title></line>`;
    });
    h += `<text class="lbl" x="320" y="114">peer-link ${mlE(topo.peer_link || "")}</text>
      <text class="lbl" x="320" y="160">keepalive（ICCP）</text>
      <text class="lbl" x="320" y="196">M-LAG 口</text>
      <text class="lbl" x="320" y="208">${mlE(topo.mclag_po || "")}</text>
      <text class="lbl" x="225" y="72">eBGP</text><text class="lbl" x="415" y="72">eBGP</text>`;
    Object.entries(ML_NODE_GEO).forEach(([name, [cx, cy, w, hh]]) => {
      const isLeaf = name.startsWith("Leaf");
      let cls = "", sub = "";
      if (name === "Spine") sub = `FRR · AS ${(topo.spine || {}).asn || ""}`;
      else if (!isLeaf) sub = String((topo.servers || {})[name] || "").split("/")[0] + (name === "Server1" ? " · bond0" : "");
      else if (!st.present) sub = "docker-sonic-vs";
      else if (!((st.containers || {})[name] || {}).running) { cls = "off"; sub = "已断电"; }
      else {
        const role = mlRole(st, name);
        cls = role === "Active" ? "active" : role === "Standby" ? "standby" : "";
        sub = `${role || "角色未定"} · 会话 ${mlSess(st, name) || "-"}`;
      }
      h += `<g class="ml-node ${cls}"><rect x="${cx - w / 2}" y="${cy - hh / 2}" width="${w}" height="${hh}" rx="7"></rect>
        <text class="nm" x="${cx}" y="${cy - (isLeaf ? 4 : 3)}">${name}</text>
        <text class="sub" x="${cx}" y="${cy + (isLeaf ? 13 : 11)}">${mlE(sub)}</text></g>`;
    });
    mlSetHtml(document.getElementById("mlTopoSvg"), h);
  }

  function mlRenderLeafCard(st, leaf) {
    const box = document.getElementById(`ml${leaf}Card`);
    const c = (st.containers || {})[leaf];
    const head = `<div class="ml-box-head">🖧 ${leaf} <span class="ml-hint">docker-sonic-vs + iccpd</span>`;
    if (!st.present || !c) {
      mlSetHtml(box, `${head}</div><div class="ml-hint">请在顶部「实验模板」选择实验 C，点击「搭建 / 恢复」。</div>`);
      return;
    }
    if (!c.running) {
      mlSetHtml(box, `${head} ${mlTag("已断电", "bad")}</div><div class="ml-hint">容器已停止（${mlE(c.status)}）。网口仍由网络壳容器 ${leaf}-net 保持 up，对端只能靠 LACP、BGP 和 ICCP 超时发现故障。在「断电 / 上电」场景点上电，或点「一键恢复」。</div>`);
      return;
    }
    const raw = (st.leaves || {})[leaf];
    if (!raw || raw.error) {
      mlSetHtml(box, `${head}</div><div class="ml-err">${mlE(raw ? raw.error : "未取到状态")}</div>`);
      return;
    }
    const d = raw, topo = st.topology || {}, did = mlDid(st);
    const ms = d.mclag.state || {};
    const appl = d.db.APPL_DB || {}, state = d.db.STATE_DB || {};
    const po = topo.mclag_po || "PortChannel0001";
    const vif = `Vlan${topo.vlan || 100}`;
    const role = ms.Role || "";
    const ka = ms["The MCLAG's keepalive is"] || "-";
    const mt = state[`MCLAG_TABLE|${did}`] || {};
    const lag = appl[`LAG_TABLE:${po}`] || {};
    const owner = mlMacOwner(st, mt.system_mac);
    const gwMac = (appl[`INTF_TABLE:${vif}`] || {}).mac_addr || "";
    const gwOwner = mlMacOwner(st, gwMac);
    const iso = "ACL_TABLE_TABLE:mclag" in appl;
    const rule = appl["ACL_RULE_TABLE:mclag:mclag"] || {};
    const ruleSt = (state["ACL_RULE_TABLE|mclag|mclag"] || {}).status || "";
    const pcMac = ((d.links || []).find(x => x.ifname === po) || {}).mac || "-";
    const lacp = Object.entries(((d.lacp || {})[po] || {}).ports || {})
      .map(([p, v]) => `${mlE(p)} ${v.selected ? mlTag("selected", "ok") : mlTag("未选中", "bad")} 对端 ${mlE(mlMacName(st, v.partner_system))}`)
      .join("<br>") || "-";
    const bgp = Object.entries(d.bgp || {})
      .map(([p, v]) => `${mlE(p)} ${mlTag(v.state || "-", v.state === "Established" ? "ok" : "bad")} 前缀 ${mlE(v.pfx_rcd ?? "-")}`)
      .join("<br>") || mlTag("无邻居", "bad");
    const procs = ["iccpd", "mclagsyncd", "teamsyncd", "bgpd"]
      .map(p => { const v = (d.procs || {})[p]; return `${p} ${v ? mlDur(v.uptime_s) : mlTag("未运行", "bad")}`; })
      .join(" · ");
    const gwTxt = gwMac && gwMac !== "00:00:00:00:00:00"
      ? `MAC ${mlE(gwMac)}${gwOwner && gwOwner !== leaf ? ` <span class="ml-hint">（沿用 ${gwOwner}）</span>` : ""}`
      : "使用本机系统 MAC";
    mlSetHtml(box, `${head} ${role ? mlTag(role, role === "Active" ? "ok" : "info") : mlTag("角色未定", "mute")}</div>
      <div class="ml-kv">
        <div>keepalive</div><div>${mlTag(ka, ka === "OK" ? "ok" : "bad")} ${mlE(ms["Local Ip"] || "-")} → ${mlE(ms["Peer Ip"] || "-")}</div>
        <div>ICCP 会话</div><div>${mlTag(mt.oper_status || "-", mt.oper_status === "up" ? "ok" : "bad")} <span class="ml-hint">STATE_DB MCLAG_TABLE</span></div>
        <div>系统 MAC</div><div>${mlE(mt.system_mac || "-")}${owner ? ` <span class="ml-hint">（${owner === leaf ? "本机" : "沿用 " + owner}）</span>` : ""}</div>
        <div>${mlE(vif)} 网关</div><div>${mlE(topo.gateway || "")} · ${gwTxt}</div>
        <div>${mlE(po)}</div><div>${mlTag(lag.oper_status || "-", lag.oper_status === "up" ? "ok" : "bad")} traffic_disable=${mlE(lag.traffic_disable ?? "-")} · MAC ${mlE(pcMac)}</div>
        <div>LACP 成员</div><div>${lacp}</div>
        <div>peer-link 隔离</div><div>${iso ? mlTag("开启", "ok") : mlTag("解除", "warn")} OUT_PORTS ${mlE(rule.OUT_PORTS || "-")} · STATE ${mlTag(ruleSt || "-", ruleSt === "Active" ? "ok" : "mute")}</div>
        <div>同步表</div><div>MAC ${(d.mclag.mac || []).length} 条 · ARP ${(d.mclag.arp || []).length} 条</div>
        <div>BGP</div><div>${bgp}</div>
        <div>进程运行</div><div>${procs}</div>
      </div>`);
  }

  function mlRenderServers(st) {
    const box = document.getElementById("mlServerBox");
    const topo = st.topology || {};
    if (!st.present) {
      mlSetHtml(box, '<div class="ml-box-head">🖥️ Server1 双归与 Spine 路由</div><div class="ml-hint">实验未搭建</div>');
      return;
    }
    const bond = ((st.servers || {}).Server1 || {}).bond || {};
    const slaves = Object.entries(bond.slaves || {});
    const upAggs = new Set(slaves.filter(([, s]) => s.mii === "up").map(([, s]) => String(s.aggregator)));
    const leafOf = ifn => ((topo.links || []).find(l => l.peer === "Server1" && l.peer_if === ifn) || {}).leaf || "?";
    let h = `<div class="ml-box-head">🖥️ Server1 bond0（802.3ad 双归） <span class="ml-hint">在用聚合组 ${mlE(bond.active_aggregator ?? "-")}</span></div>
      <table class="ml-table"><thead><tr><th>成员</th><th>链路</th><th>聚合组</th><th>LACP 对端</th><th>转发</th></tr></thead><tbody>`;
    slaves.forEach(([n, s]) => {
      const inUse = s.mii === "up" && bond.active_aggregator != null && s.aggregator === bond.active_aggregator;
      h += `<tr><td>${mlE(n)} → ${mlE(leafOf(n))}</td><td>${mlTag(s.mii || "-", s.mii === "up" ? "ok" : "bad")}</td><td>${mlE(s.aggregator ?? "-")}</td>
        <td>${mlE(mlMacName(st, s.partner_mac))}</td><td>${inUse ? mlTag("转发中", "ok") : mlTag("不转发", "warn")}</td></tr>`;
    });
    h += "</tbody></table>";
    if (upAggs.size > 1) {
      h += `<div class="ml-warn-line">两条成员不在同一聚合组：两台 Leaf 宣告的 LACP 系统 MAC 不一致（ICCP 会话断开后 Standby 回退自身 MAC），bond0 只用聚合组 ${mlE(bond.active_aggregator)}，另一条成员不转发</div>`;
    }
    const sp = st.spine || {};
    const nh = sp.ecmp || [];
    h += `<div class="ml-box-head" style="margin-top:8px;">🌐 Spine（FRR，AS ${mlE((topo.spine || {}).asn || "")}）</div><div class="ml-kv">`;
    Object.entries(sp.bgp || {}).forEach(([peer, v]) => {
      h += `<div>BGP ${mlE(mlLeafByIp(st, peer) || peer)}</div><div>${mlTag(v.state || "-", v.state === "Established" ? "ok" : "bad")} ${mlE(peer)} · 收到前缀 ${mlE(v.pfx_rcd ?? "-")} · ${mlE(v.uptime || "")}</div>`;
    });
    const nhTxt = nh.length ? nh.map(g => `${mlE(g)}（${mlE(mlLeafByIp(st, g) || "?")}）`).join(" + ") : mlTag("无路由", "bad");
    const nhTag = nh.length > 1 ? mlTag("ECMP 等价", "ok") : nh.length === 1 ? mlTag("单路径", "warn") : "";
    h += `<div>Vlan${mlE(topo.vlan || 100)} 网段</div><div>${nhTxt} ${nhTag}</div></div>`;
    mlSetHtml(box, h);
  }

  function mlRenderLinks(st) {
    const box = document.getElementById("mlLinksBox");
    let h = `<div class="ml-box-head">🔌 链路 <span class="ml-hint">拔线 = Leaf 侧网口 admin down，对端随之失去载波</span></div>`;
    if (!st.present) { mlSetHtml(box, h + '<div class="ml-hint">实验未搭建</div>'); return; }
    const busy = !!(st.job && st.job.running);
    h += `<table class="ml-table"><thead><tr><th>用途</th><th>Leaf 端口</th><th>对端</th><th>状态</th><th></th></tr></thead><tbody>`;
    (st.links || []).forEach(lk => {
      h += `<tr><td>${mlE(ML_ROLE_NAMES[lk.role] || lk.role)}</td><td>${mlE(lk.leaf)} ${mlE(lk.port)} <span class="ml-hint">${mlE(lk.leaf_if)}</span></td>
        <td>${mlE(lk.peer)} ${mlE(lk.peer_port)}</td>
        <td>${lk.up ? mlTag("up", "ok") : mlTag(lk.leaf_admin_up ? "down" : "已拔线", "bad")}</td>
        <td><button class="mini-btn ${lk.leaf_admin_up ? "down-act" : "up-act"}" data-ml-link="${mlE(lk.leaf)}/${mlE(lk.leaf_if)}" data-up="${lk.leaf_admin_up ? 0 : 1}" ${busy ? "disabled" : ""}>${lk.leaf_admin_up ? "✂ 拔线" : "🔌 插线"}</button></td></tr>`;
    });
    mlSetHtml(box, h + "</tbody></table>");
  }

  function mlRenderScenarios(st) {
    const box = document.getElementById("mlScenarioBox");
    const dis = !st.present || (st.job && st.job.running) ? "disabled" : "";
    mlSetHtml(box, (st.scenarios || []).map(sc => {
      const trig = sc.kind === "power" ? "⚡ 断电" : sc.kind === "iccpd" ? "🔄 重启" : "✂ 触发";
      const back = sc.kind === "iccpd" ? ""
        : `<button class="mini-btn up-act" data-ml-sc="${mlE(sc.id)}" data-restore="1" ${dis}>${sc.kind === "power" ? "🔌 上电" : "↩ 恢复"}</button>`;
      return `<div class="ml-sc ${sc.active ? "active" : ""}">
        <div class="ml-sc-title"><span>${mlE(sc.title)} ${sc.active ? mlTag("故障中", "warn") : ""}</span>
          <span class="row"><button class="mini-btn down-act" data-ml-sc="${mlE(sc.id)}" data-restore="0" ${dis}>${trig}</button>${back}</span></div>
        <ul>${(sc.expect || []).map(x => `<li>${mlE(x)}</li>`).join("")}</ul></div>`;
    }).join(""));
  }

  function mlRenderProbe(st) {
    const box = document.getElementById("mlProbeBox");
    const pr = st.probe || {};
    const flows = pr.flows || [];
    const hasData = flows.some(f => f.stats && f.stats.rx !== undefined);
    if (!pr.running && !hasData) {
      mlSetHtml(box, '<div class="ml-hint">未在打流。开始后按序号统计每条流的丢包、重复和最长中断时间。</div>');
      return;
    }
    const head = pr.running
      ? mlTag("打流中", "ok") + ` 已运行 ${mlDur(Date.now() / 1000 - (pr.started || Date.now() / 1000))} · 每条流 ${mlE(pr.pps)} pps × ${mlE(pr.subflows)} 个子流`
      : mlTag("已停止，以下为上次结果", "mute");
    let h = `<div class="ml-hint" style="margin-bottom:4px;">${head} · 丢包按序号跳号统计，要等后续报文到达才计入；子流超过 0.5 秒没收到报文显示为「断流」</div>
      <table class="ml-table"><thead><tr><th>流</th><th>收包</th><th>丢包</th><th>重复</th><th>最长中断</th><th>当前</th><th>最近中断（子流 / 丢包 / 时长）</th></tr></thead><tbody>`;
    flows.forEach(f => {
      const s = f.stats || {};
      const subs = s.flows || [];
      const dead = pr.running ? subs.filter(x => (x.last_rx_age_ms || 0) > 500).length : 0;
      const noRx = pr.running && !s.rx;
      const cur = !pr.running ? "-" : noRx ? mlTag("未收到报文", "bad") : dead ? mlTag(`断流 ${dead}/${subs.length}`, "bad") : mlTag("正常", "ok");
      const ev = (s.events || []).slice(-3).reverse()
        .map(x => `${new Date(x.ts * 1000).toLocaleTimeString()} #${mlE(x.flow)} 丢 ${mlE(x.lost)} / ${mlE(x.gap_ms)} ms`).join("<br>");
      h += `<tr class="${dead || noRx ? "diff" : ""}"><td>${mlE(f.title)}</td><td>${mlE(s.rx ?? 0)}</td>
        <td>${s.lost ? `<b style="color:#c92a2a;">${mlE(s.lost)}</b>` : 0}</td><td>${s.dup ? `<b style="color:#a15c07;">${mlE(s.dup)}</b>` : 0}</td>
        <td>${s.max_gap_ms ? mlE(s.max_gap_ms) + " ms" : "-"}</td><td>${cur}</td><td style="font-size:11px;">${ev || "-"}</td></tr>`;
    });
    mlSetHtml(box, h + "</tbody></table>");
  }

  function mlFields(obj) {
    if (!obj) return undefined;
    return Object.keys(obj).sort().map(f => `${f}=${obj[f]}`).join("\n") || "（空）";
  }
  function mlPick(obj, fields) {
    if (!obj) return undefined;
    return fields.map(f => `${f}=${obj[f] ?? "-"}`).join("  ");
  }
  function mlMapRows(L, grp, getMap) {
    const maps = L.map(d => (d ? getMap(d) : null));
    const keys = new Set();
    maps.forEach(m => m && Object.keys(m).forEach(k => keys.add(k)));
    return [...keys].sort().map(k => ({ grp, key: k, a: maps[0] ? maps[0][k] : undefined, b: maps[1] ? maps[1][k] : undefined }));
  }
  function mlTableRows(L, db) {
    return mlMapRows(L, "", d => {
      const out = {};
      Object.entries(d.db[db] || {}).forEach(([k, v]) => { out[k] = mlFields(v); });
      return out;
    }).map(r => {
      const i = r.key.search(/[:|]/);
      return { ...r, grp: i > 0 ? r.key.slice(0, i) : r.key, key: i > 0 ? r.key.slice(i + 1) : "" };
    });
  }
  function mlAsicRows(L) {
    const A = d => d.db.ASIC_DB || {};
    return [
      ...mlMapRows(L, "ROUTER_INTERFACE", d => Object.fromEntries((A(d).rifs || []).map(r => [r.name, `${r.type} src_mac=${r.src_mac || "（默认）"}`]))),
      ...mlMapRows(L, "LAG_MEMBER", d => Object.fromEntries((A(d).lag_members || []).map(m => [`${m.lag} / ${m.port}`, `ingress_disable=${m.ingress_disable} egress_disable=${m.egress_disable}`]))),
      ...mlMapRows(L, "FDB_ENTRY", d => Object.fromEntries((A(d).fdb || []).map(f => [`${f.mac} vlan ${f.vlan}`, `${f.port} · ${f.type}`]))),
      ...mlMapRows(L, "NEIGHBOR_ENTRY", d => Object.fromEntries((A(d).neighbors || []).map(n => [`${n.ip} @ ${n.rif}`, n.mac]))),
      ...mlMapRows(L, "ROUTE_ENTRY", d => Object.fromEntries((A(d).routes || []).map(r => [r, "已下发"]))),
      ...mlMapRows(L, "ISOLATION_GROUP", d => ({ "组数 / 成员": `${A(d).isolation_groups ?? 0} / ${(A(d).isolation_members || []).map(m => m.port).join(", ") || "无"}` })),
      ...mlMapRows(L, "ACL_ENTRY（OUT_PORTS）", d => ({ "条目数": String((A(d).acl_out_port_entries || []).length) })),
    ];
  }
  function mlSyncRows(L) {
    return [
      ...mlMapRows(L, "MAC", d => Object.fromEntries((d.mclag.mac || []).map(m => [`${m.mac} vlan ${m.vid}`,
        `${m.type} · ${m.dev}${m.origin_dev && m.origin_dev !== m.dev ? " · 来源 " + m.origin_dev : ""}`]))),
      ...mlMapRows(L, "ARP", d => Object.fromEntries((d.mclag.arp || []).map(a => [a.ip, `${a.mac} · ${a.dev}${a.flag ? " · " + a.flag : ""}`]))),
    ];
  }
  function mlKernelRows(L) {
    return [
      ...mlMapRows(L, "网口", d => Object.fromEntries((d.links || []).map(x => [x.ifname,
        `${x.up ? (x.lower_up ? "UP" : "UP 无载波") : "DOWN"} · ${x.mac}${x.master ? " · master " + x.master : ""}`]))),
      ...mlMapRows(L, "bridge fdb", d => Object.fromEntries((d.kernel.fdb || []).map(f => [f.mac, `${f.dev}${(f.flags || []).length ? " · " + f.flags.join(",") : ""}`]))),
      ...mlMapRows(L, "ARP 邻居", d => Object.fromEntries((d.kernel.neigh || []).map(n => [n.ip, `${n.mac} · ${n.state}`]))),
      ...mlMapRows(L, "ebtables FORWARD", d => ({ "规则": (d.kernel.ebtables || []).join("\n") || "（无）" })),
    ];
  }
  function mlKeyRows(st, L) {
    const topo = st.topology || {}, did = mlDid(st);
    const po = topo.mclag_po || "PortChannel0001", pl = topo.peer_link || "PortChannel0010";
    const vif = `Vlan${topo.vlan || 100}`;
    const db = (d, name) => d.db[name] || {};
    const asic = d => d.db.ASIC_DB || {};
    const count = (obj, prefix) => `${Object.keys(obj).filter(k => k.startsWith(prefix)).length} 条`;
    const ifMac = (d, ifn) => ((d.links || []).find(x => x.ifname === ifn) || {}).mac;
    const defs = [
      ["CONFIG_DB", `MCLAG_DOMAIN|${did}`, d => mlPick(db(d, "CONFIG_DB")[`MCLAG_DOMAIN|${did}`], ["source_ip", "peer_ip", "peer_link"]), "config mclag add 写入"],
      ["CONFIG_DB", `MCLAG_INTERFACE|${did}|${po}`, d => mlFields(db(d, "CONFIG_DB")[`MCLAG_INTERFACE|${did}|${po}`]), "config mclag member add 写入"],
      ["iccpd", "mclagdctl dump state", d => {
        const s = d.mclag.state || {};
        return `${s.Role || "-"} · keepalive ${s["The MCLAG's keepalive is"] || "-"} · sync ${s["MCLAG info sync is"] || "-"}`;
      }, "keepalive 地址小的一端为 Active"],
      ["STATE_DB", `MCLAG_TABLE|${did}`, d => mlPick(db(d, "STATE_DB")[`MCLAG_TABLE|${did}`], ["oper_status", "role", "system_mac"]), "Standby 沿用 Active 的系统 MAC"],
      ["STATE_DB", `MCLAG_LOCAL_INTF_TABLE|${po}`, d => mlFields(db(d, "STATE_DB")[`MCLAG_LOCAL_INTF_TABLE|${po}`]), "port_isolate_peer_link=true：该口要隔离来自 peer-link 的 BUM"],
      ["STATE_DB", `MCLAG_REMOTE_INTF_TABLE|${did}|${po}`, d => mlPick(db(d, "STATE_DB")[`MCLAG_REMOTE_INTF_TABLE|${did}|${po}`], ["oper_status"]), "对端同名 M-LAG 口的状态，down 时本端解除隔离"],
      ["APPL_DB", `LAG_TABLE:${po}`, d => mlPick(db(d, "APPL_DB")[`LAG_TABLE:${po}`], ["oper_status", "traffic_disable"]), "traffic_disable 只落到 ASIC_DB"],
      ["APPL_DB", `LAG_TABLE:${pl}`, d => mlPick(db(d, "APPL_DB")[`LAG_TABLE:${pl}`], ["oper_status", "learn_mode"]), "iccpd 关闭 peer-link 的 MAC 学习；VS 内核网桥仍会学习"],
      ["APPL_DB", `INTF_TABLE:${vif}`, d => mlPick(db(d, "APPL_DB")[`INTF_TABLE:${vif}`], ["mac_addr"]), "全 0 表示用系统 MAC；Standby 改成 Active 的 MAC，两台网关同 MAC"],
      ["APPL_DB", "ACL_TABLE_TABLE:mclag", d => mlPick(db(d, "APPL_DB")["ACL_TABLE_TABLE:mclag"], ["type", "ports"]) ?? "（已删除，隔离解除）", "VS 走 mclagsyncd 的 ACL 隔离分支"],
      ["APPL_DB", "ACL_RULE_TABLE:mclag:mclag", d => mlFields(db(d, "APPL_DB")["ACL_RULE_TABLE:mclag:mclag"]), "解除隔离时 mclagsyncd 只删表，规则键残留"],
      ["STATE_DB", "ACL_RULE_TABLE|mclag|mclag", d => mlPick(db(d, "STATE_DB")["ACL_RULE_TABLE|mclag|mclag"], ["status"]), "VS 不支持 OUT_PORTS 匹配，显示 Inactive"],
      ["APPL_DB", "MCLAG_FDB_TABLE", d => count(db(d, "APPL_DB"), "MCLAG_FDB_TABLE:"), "iccpd 下发的对端 MAC"],
      ["STATE_DB", "MCLAG_REMOTE_FDB_TABLE", d => count(db(d, "STATE_DB"), "MCLAG_REMOTE_FDB_TABLE|"), "从对端同步来的 MAC"],
      ["ASIC_DB", `ROUTER_INTERFACE ${vif}`, d => ((asic(d).rifs || []).find(r => r.name === vif) || {}).src_mac || "（无）", "网关 MAC 在 SAI 中的取值"],
      ["ASIC_DB", `LAG_MEMBER ${po}`, d => (asic(d).lag_members || []).filter(m => m.lag === po)
        .map(m => `${m.port} in/eg_disable=${m.ingress_disable}/${m.egress_disable}`).join("\n") || "（无成员）", "traffic_disable 落到成员口的收发开关"],
      ["ASIC_DB", "FDB_ENTRY", d => { const f = asic(d).fdb || []; return `${f.length} 条（static ${f.filter(x => x.type === "static").length}）`; }, ""],
      ["ASIC_DB", "ISOLATION_GROUP / ACL OUT_PORTS", d => `${asic(d).isolation_groups ?? 0} / ${(asic(d).acl_out_port_entries || []).length}`, "VS 中均为 0，隔离没有进入 SAI"],
      ["内核", `${po} MAC`, d => ifMac(d, po) || "（无）", "LACP 系统 MAC，Standby 改为 Active 的 MAC"],
      ["内核", `${vif} MAC`, d => ifMac(d, vif) || "（无）", "VS 数据面实际使用的网关 MAC"],
      ["内核", "bridge fdb / ARP", d => `${(d.kernel.fdb || []).length} 条 / ${(d.kernel.neigh || []).length} 条`, ""],
      ["内核", "ebtables FORWARD", d => `${(d.kernel.ebtables || []).length} 条`, "iccpd 的内核隔离；WSL 内核缺 nf_tables bridge 时为 0"],
    ];
    return defs.map(([grp, key, fn, note]) => ({ grp, key, a: L[0] ? fn(L[0]) : undefined, b: L[1] ? fn(L[1]) : undefined, note }));
  }

  function mlRenderDb() {
    const box = document.getElementById("mlDbBox");
    const st = mlState;
    if (!st || !st.present) { mlSetHtml(box, '<div class="ml-hint">实验未搭建</div>'); return; }
    const view = document.getElementById("mlDbSel").value;
    const diffOnly = document.getElementById("mlDiffOnlyChk").checked;
    const flt = document.getElementById("mlDbFilter").value.trim().toLowerCase();
    const L = ML_LEAVES.map(l => mlLeafData(st, l));
    if (view === "LOGS") {
      if (!document.getElementById("mlLogsChk").checked) {
        mlSetHtml(box, '<div class="ml-hint">勾选上方「含日志」后会随状态一起读取 iccpd / mclagsyncd 日志</div>');
        return;
      }
      mlSetHtml(box, `<div class="ml-grid2" style="margin-bottom:0;">${ML_LEAVES.map((l, i) => {
        const lines = ((L[i] && L[i].logs) || []).filter(x => !flt || x.toLowerCase().includes(flt));
        return `<div><div class="ml-box-head">${l}</div><pre class="ml-log">${mlE(lines.join("\n") || "（无日志）")}</pre></div>`;
      }).join("")}</div>`);
      return;
    }
    const rows = view === "KEY" ? mlKeyRows(st, L) : view === "ASIC_DB" ? mlAsicRows(L) : view === "MCLAG" ? mlSyncRows(L)
      : view === "KERNEL" ? mlKernelRows(L) : mlTableRows(L, view);
    const shown = rows.filter(r => (!diffOnly || r.a !== r.b)
      && (!flt || `${r.grp} ${r.key} ${r.a ?? ""} ${r.b ?? ""}`.toLowerCase().includes(flt)));
    const cell = v => (v === undefined ? '<span class="ml-hint">（无）</span>' : mlE(v).replace(/\n/g, "<br>"));
    const isKey = view === "KEY";
    let h = `<table class="ml-table"><thead><tr><th>${isKey ? "层" : "表 / 类别"}</th><th>键</th><th>Leaf1</th><th>Leaf2</th>${isKey ? "<th>说明</th>" : ""}</tr></thead><tbody>`;
    shown.forEach(r => {
      h += `<tr class="${r.a !== r.b ? "diff" : ""}"><td>${mlE(r.grp)}</td><td>${mlE(r.key)}</td><td>${cell(r.a)}</td><td>${cell(r.b)}</td>${isKey ? `<td class="note">${mlE(r.note || "")}</td>` : ""}</tr>`;
    });
    if (!shown.length) h += `<tr><td colspan="${isKey ? 5 : 4}" class="ml-hint">没有匹配的行</td></tr>`;
    mlSetHtml(box, h + `</tbody></table><div class="ml-hint" style="margin-top:4px;">共 ${rows.length} 行，显示 ${shown.length} 行</div>`);
  }

  function mlRenderEvents(evs) {
    mlSetHtml(document.getElementById("mlEventsBox"), evs.length
      ? evs.slice().reverse().map(e => `<div><span class="t">${new Date(e.ts * 1000).toLocaleTimeString()}</span>${mlE(e.msg)}</div>`).join("")
      : '<div class="ml-hint">暂无事件</div>');
  }

  async function mlToggleLink(leaf, eth, up) {
    try {
      const res = await postJson("/api/mclag/link", { leaf, eth, up });
      showCmdEcho(`M-LAG 实验：${up ? "插回" : "拔掉"} ${leaf} ${eth} 的网线`, res.cmds || []);
    } catch (err) {
      showTopoError("M-LAG 链路操作失败", err.message);
    }
    mlInvalidate();
    mlRefresh(true);
  }

  async function mlLabAction(action, confirmMsg) {
    if (confirmMsg && !confirm(confirmMsg)) return;
    try {
      await postJson("/api/mclag/lab", { action });
      mlJobHidden = 0;
      showCmdEcho(`M-LAG 实验：${ML_JOB_NAMES[action]}（后台执行）`,
        `# python3 scripts/mclag_vs_lab.py ${action}\n# 进度见「M-LAG 双活实验」页签上方，执行的命令写入「控制台与命令日志」页签`);
    } catch (err) {
      showTopoError(`M-LAG ${ML_JOB_NAMES[action]}失败`, err.message);
    }
    mlInvalidate();
    mlRefresh(true);
  }

  document.getElementById("mlRestoreBtn").addEventListener("click", () => mlLabAction("restore", ""));
  document.getElementById("mlTeardownBtn").addEventListener("click", () => mlLabAction("teardown",
    "确定拆除 M-LAG 实验？将删除 Leaf1 / Leaf2 容器和 Server1-3、Spine 命名空间。"));
  document.getElementById("mlPreflightBtn").addEventListener("click", async e => {
    const btn = e.currentTarget;
    const box = document.getElementById("mlPreflightBox");
    btn.disabled = true;
    box.style.display = "block";
    box.innerHTML = '<div class="ml-hint">检查中...</div>';
    try {
      const res = await (await fetch("/api/mclag/preflight")).json();
      if (!res.ok) throw new Error(res.error || "检查失败");
      box.innerHTML = `<div class="ml-box-head">🩺 环境检查：${res.ready ? mlTag("可以搭建", "ok") : mlTag("有必需项未通过", "bad")}
          <button class="mini-btn" data-ml-components="1">检查与准备实验 C 组件</button>
          <span class="ml-hint">搭建前请先完成组件复检，服务与内核变更需手动执行。</span>
          <span style="flex:1;"></span><button class="mini-btn" data-ml-hide-pf="1">× 收起</button></div>
        <table class="ml-table"><tbody>${res.checks.map(c => `<tr><td style="width:24px;">${c.ok ? "✅" : c.required ? "❌" : "⚠️"}</td>
          <td>${mlE(c.msg)}</td><td>${c.ok ? "" : `<code>${mlE(c.fix)}</code>`}</td></tr>`).join("")}</tbody></table>`;
    } catch (err) {
      box.innerHTML = `<div class="ml-err">${mlE(err.message)}</div>`;
    } finally {
      btn.disabled = false;
    }
  });
  document.getElementById("mlPreflightBox").addEventListener("click", e => {
    if (e.target.closest("[data-ml-components]")) window.componentPanel.open("lab_c");
    if (e.target.closest("[data-ml-hide-pf]")) document.getElementById("mlPreflightBox").style.display = "none";
  });
  document.getElementById("mlJobBox").addEventListener("click", e => {
    if (!e.target.closest("[data-ml-hide-job]")) return;
    mlJobHidden = (mlState && mlState.job && mlState.job.started_at) || 0;
    document.getElementById("mlJobBox").style.display = "none";
  });
  document.getElementById("mlTopoSvg").addEventListener("click", e => {
    const ln = e.target.closest("line.ml-link");
    if (!ln || ln.classList.contains("idle")) return;
    mlToggleLink(ln.dataset.leaf, ln.dataset.eth, ln.dataset.adminUp !== "1");
  });
  document.getElementById("mlLinksBox").addEventListener("click", e => {
    const b = e.target.closest("button[data-ml-link]");
    if (!b) return;
    const [leaf, eth] = b.dataset.mlLink.split("/");
    b.disabled = true;
    mlToggleLink(leaf, eth, b.dataset.up === "1");
  });
  document.getElementById("mlScenarioBox").addEventListener("click", async e => {
    const b = e.target.closest("button[data-ml-sc]");
    if (!b) return;
    const sid = b.dataset.mlSc;
    const sc = ((mlState && mlState.scenarios) || []).find(x => x.id === sid) || { title: sid };
    const restore = b.dataset.restore === "1";
    b.disabled = true;
    try {
      const res = await postJson("/api/mclag/scenario", { id: sid, restore });
      showCmdEcho(`M-LAG 场景：${restore ? "恢复" : "触发"}「${sc.title}」` + (res.job ? "（后台执行）" : ""),
        res.job ? `# python3 scripts/mclag_vs_lab.py scenario ${sid} --restore\n# 进度见「M-LAG 双活实验」页签上方` : (res.cmds || []));
    } catch (err) {
      showTopoError("M-LAG 场景执行失败", err.message);
    }
    mlJobHidden = 0;
    mlInvalidate();
    mlRefresh(true);
  });
  document.getElementById("mlProbeStartBtn").addEventListener("click", async () => {
    try {
      const res = await postJson("/api/mclag/probe", { action: "start", pps: Number(document.getElementById("mlPpsInput").value) || 200 });
      showCmdEcho("M-LAG 打流已开始", `# 6 条流 × ${res.subflows} 个子流，每条 ${res.pps} pps（traffic-gen.py --seq，命令写入「控制台与命令日志」页签）`);
    } catch (err) {
      showTopoError("开始打流失败", err.message);
    }
    mlRefresh(true);
  });
  document.getElementById("mlProbeStopBtn").addEventListener("click", async () => {
    try {
      await postJson("/api/mclag/probe", { action: "stop" });
    } catch (err) {
      showTopoError("停止打流失败", err.message);
    }
    mlRefresh(true);
  });
  document.getElementById("mlRefreshBtn").addEventListener("click", () => { mlInvalidate(); mlRefresh(true); });
  document.getElementById("mlAutoChk").addEventListener("change", () => mlSchedule());
  document.getElementById("mlLogsChk").addEventListener("change", () => mlRefresh(true));
  document.getElementById("mlDbSel").addEventListener("change", e => {
    const logsChk = document.getElementById("mlLogsChk");
    if (e.target.value === "LOGS" && !logsChk.checked) {
      logsChk.checked = true;
      mlRefresh(true);
    } else {
      mlRenderDb();
    }
  });
  document.getElementById("mlDiffOnlyChk").addEventListener("change", mlRenderDb);
  document.getElementById("mlDbFilter").addEventListener("input", mlRenderDb);

  /*WIRE_JS*/
  /*DEVICE_JS*/
  /*ENDPOINT_JS*/
  /*OP_JS*/
  /*COMPONENT_JS*/
  /*TEST_JS*/
  /*LLDP_JS*/
  /*BUILD_JS*/
  /*ISSU_JS*/
  // 启动加载
  initSortableTables();
  syncUndoStorageAndBtn();
  loadMonitored();
  refreshSavedTemplates();
  refreshEnvironment();
  fetchTopology();
  fetchLogs(true);
  pollCaptureStatus();
  setInterval(() => { if (liveOn) fetchCounters(); }, 1000);
  setInterval(() => { if (liveOn) fetchTopology(); }, 2000);
  setInterval(() => { if (liveOn) fetchLogs(false); }, 1500);
  setInterval(() => {
    if (capState.running || capDrawer.classList.contains("open")) {
      pollCaptureStatus();
    }
  }, 800);
  setInterval(() => {
    if (!liveOn) return;
    const routingPane = document.getElementById("btab-routing");
    if (routingPane && routingPane.classList.contains("active")) loadFrrStatus();
  }, 3000);
</script>
</body>
</html>
"""


with open(os.path.join(SCRIPT_DIR, "lab_test_panel.html"), encoding="utf-8") as panel_file:
    panel_markup, panel_script = panel_file.read().split("<!--TEST_JS-->")
INDEX_HTML = INDEX_HTML.replace("<!--TEST_PANEL-->", panel_markup).replace("/*TEST_JS*/", panel_script)
with open(os.path.join(SCRIPT_DIR, "lldp_panel.html"), encoding="utf-8") as panel_file:
    ll_markup, ll_script = panel_file.read().split("<!--LLDP_JS-->")
INDEX_HTML = INDEX_HTML.replace("<!--LLDP_PANEL-->", ll_markup).replace("/*LLDP_JS*/", ll_script)
with open(os.path.join(SCRIPT_DIR, "build_panel.html"), encoding="utf-8") as panel_file:
    ab_markup, ab_script = panel_file.read().split("<!--BUILD_JS-->")
INDEX_HTML = INDEX_HTML.replace("<!--BUILD_PANEL-->", ab_markup).replace("/*BUILD_JS*/", ab_script)
with open(os.path.join(SCRIPT_DIR, "issu_panel.html"), encoding="utf-8") as panel_file:
    issu_markup, issu_script = panel_file.read().split("<!--ISSU_JS-->")
INDEX_HTML = INDEX_HTML.replace("<!--ISSU_PANEL-->", issu_markup).replace("/*ISSU_JS*/", issu_script)


with open(os.path.join(SCRIPT_DIR, "device_panel.html"), encoding="utf-8") as panel_file:
    device_markup, device_script = panel_file.read().split("<!--DEVICE_JS-->")
INDEX_HTML = INDEX_HTML.replace("<!--DEVICE_PANEL-->", device_markup).replace("/*DEVICE_JS*/", device_script)
with open(os.path.join(SCRIPT_DIR, "physical_topology.html"), encoding="utf-8") as panel_file:
    wire_markup, wire_script = panel_file.read().split("<!--WIRE_JS-->")
INDEX_HTML = INDEX_HTML.replace("<!--WIRE_PANEL-->", wire_markup).replace("/*WIRE_JS*/", wire_script)
with open(os.path.join(SCRIPT_DIR, "endpoint_panel.html"), encoding="utf-8") as panel_file:
    ep_markup, ep_script = panel_file.read().split("<!--ENDPOINT_JS-->")
ep_plan, ep_center = ep_markup.split("<!--ENDPOINT_CENTER-->")
INDEX_HTML = INDEX_HTML.replace("<!--ENDPOINT_PLAN-->", ep_plan).replace("<!--ENDPOINT_CENTER-->", ep_center)
INDEX_HTML = INDEX_HTML.replace("/*ENDPOINT_JS*/", ep_script)
with open(os.path.join(SCRIPT_DIR, "op_panel.html"), encoding="utf-8") as panel_file:
    op_markup, op_script = panel_file.read().split("<!--OP_JS-->")
INDEX_HTML = INDEX_HTML.replace("<!--OP_PANEL-->", op_markup).replace("/*OP_JS*/", op_script)
with open(os.path.join(SCRIPT_DIR, "component_panel.html"), encoding="utf-8") as panel_file:
    component_markup, component_script = panel_file.read().split("<!--COMPONENT_JS-->")
INDEX_HTML = INDEX_HTML.replace("<!--COMPONENT_PANEL-->", component_markup).replace("/*COMPONENT_JS*/", component_script)


class WorkbenchHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send_json(self, data: dict, status: int = HTTPStatus.OK):
        op_id = cmd_logger.operation_id.get()
        if op_id and isinstance(data, dict):
            job = data.get("job")
            failed = status >= 400 or data.get("ok") is False or data.get("rc", 0) not in (0, "BG", None)
            result = ("rejected" if status in (403, 409) else "failed") if failed else "success"
            if not failed and isinstance(job, dict) and job.get("running"):
                result = "accepted"
            code = data.get("code")
            if failed and not code:
                code = "MISSING_IMAGE" if "缺少本地镜像" in str(data.get("error")) else (
                    "DEPENDENCY" if data.get("has_dependency") else "FAILED")
            self.op_result = dict(result=result, status=int(status), code=code, rc=data.get("rc"),
                                  job_id=job.get("id") if isinstance(job, dict) else None)
        payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        if op_id:
            self.send_header("X-Operation-ID", op_id)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _read_json_body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8"))

    def do_GET(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        if parsed.path in ("/", "/index.html"):
            body = INDEX_HTML.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif parsed.path == "/api/components":
            if not self._local_device_request():
                return self._send_json(dict(ok=False, error="请从本机同源访问组件管理"), 403)
            try:
                self._send_json(self.server.components.inspect(params))
            except ValueError as exc:
                self._send_json(dict(ok=False, error=str(exc)), 400)
            except (OSError, subprocess.SubprocessError):
                self._send_json(dict(ok=False, error="本机组件检查失败，请检查工具与目录权限"), 503)
        elif parsed.path in ("/api/oplog", "/api/oplog/export"):
            if not self._local_device_request():
                return self._send_json(dict(ok=False, error="请从本机同源访问操作日志"), 403)
            journal = self.server.ops
            report = journal.query(params)
            if parsed.path == "/api/oplog":
                return self._send_json(report)
            raw = b"".join((json.dumps(it) + "\n").encode() for it in report["items"])
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Content-Disposition", 'attachment; filename="workbench-ops.jsonl"')
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            journal.write("oplog/export", "success")
        elif parsed.path == "/api/devices":
            if not self._local_device_request():
                self._send_json({"ok": False, "error": "请从本机 localhost 访问设备管理"}, 403)
                return
            self._send_json(self.server.devices.status())
        elif parsed.path == "/api/tests/status":
            self._send_json(self.server.tests.status(assess_catalog=params.get("assess") == ["1"]))
        elif parsed.path == "/api/issu/status":
            try:
                self._send_json(ISSU_JOBS.status())
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
        elif parsed.path == "/api/app-build/status":
            try:
                app_id = params.get("app", ["iccpd"])[0] or "iccpd"
                inc_targets = params.get("targets", ["1"])[0] != "0"
                inc_images = params.get("images", ["1"])[0] != "0"
                self._send_json(APP_BUILDS.status(app_id, include_targets=inc_targets, include_images=inc_images))
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, HTTPStatus.BAD_REQUEST)
        elif parsed.path == "/api/app-build/diff":
            try:
                app_id = params.get("app", ["iccpd"])[0] or "iccpd"
                patch_name = params.get("patch", [""])[0].strip()
                res = sonic_app_build.read_patch(app_id, patch_name) if patch_name else sonic_app_build.get_source_diff(app_id)
                self._send_json(res)
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, HTTPStatus.BAD_REQUEST)
        elif parsed.path == "/api/discover":
            self._send_json(discover_environment())
        elif parsed.path == "/api/counters":
            self._send_json(query_custom_counters(params))
        elif parsed.path == "/api/logs":
            self._send_json(query_logs(params))
        elif parsed.path == "/api/traffic/status":
            self._send_json({"ok": True, **TRAFFIC_MGR.status()})
        elif parsed.path == "/api/capture/status":
            after_idx = int(params.get("after_idx", ["0"])[0] or 0)
            self._send_json(PCAP_MGR.status(after_idx=after_idx))
        elif parsed.path == "/api/capture/download":
            try:
                fname, pcap_bytes = PCAP_MGR.get_pcap_download()
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/vnd.tcpdump.pcap")
                self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
                self.send_header("Content-Length", str(len(pcap_bytes)))
                self.end_headers()
                self.wfile.write(pcap_bytes)
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, HTTPStatus.NOT_FOUND)
        elif parsed.path == "/api/topo":
            self._send_json(topo_builder.discover_topology())
        elif parsed.path == "/api/topo/l2":
            sc = params.get("scope", ["host"])[0]
            self._send_json(topo_builder.query_l2_tables(sc))
        elif parsed.path == "/api/topo/ip-adv":
            sc = params.get("scope", ["host"])[0]
            self._send_json(topo_builder.query_ip_adv(sc))
        elif parsed.path == "/api/topo/frr":
            sc = params.get("scope", [""])[0]
            self._send_json(topo_builder.query_frr_status(sc))
        elif parsed.path == "/api/topo/templates":
            self._send_json(topo_builder.list_saved_templates())
        elif parsed.path == "/api/topo/images":
            self._send_json(topo_builder.list_container_images())
        elif parsed.path == "/api/topo/recovery":
            try:
                self._send_json(topo_builder.recovery_status())
            except Exception as e:
                self._send_json({"ok": False, "needed": False, "error": str(e)})
        elif parsed.path == "/api/mclag/status":
            self._send_json(mclag_status(params.get("logs", ["0"])[0] == "1"))
        elif parsed.path == "/api/mclag/preflight":
            try:
                res = mclag_lab.preflight(fix=False, required_only=True)
                self._send_json({"ok": True, "ready": res["ok"], "checks": res["checks"]})
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)})
        elif parsed.path == "/api/cmdlog":
            lim = int(params.get("limit", ["200"])[0] or 200)
            kw = params.get("q", [""])[0]
            only_err = params.get("only_err", ["0"])[0] == "1"
            self._send_json(cmd_logger.query_entries(limit=lim, keyword=kw, only_err=only_err))
        elif parsed.path == "/api/cmdlog/download":
            fname, raw_bytes = cmd_logger.read_raw_log()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
            self.send_header("Content-Length", str(len(raw_bytes)))
            self.end_headers()
            self.wfile.write(raw_bytes)
        elif parsed.path == "/api/topo/export":
            script_body = topo_builder.export_topology_script().encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/x-shellscript; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="sonic-lab-topology.sh"')
            self.send_header("Content-Length", str(len(script_body)))
            self.end_headers()
            self.wfile.write(script_body)
        elif parsed.path in ("/docs", "/portal"):
            self.send_response(HTTPStatus.FOUND)
            self.send_header("Location", "/docs/")
            self.end_headers()
        elif parsed.path in ("/README.md", "/lab.env.example"):
            root_file = os.path.realpath(os.path.join(SCRIPT_DIR, "..", parsed.path.lstrip("/")))
            if not os.path.isfile(root_file):
                self.send_error(HTTPStatus.NOT_FOUND, "File Not Found")
                return
            with open(root_file, "rb") as fp:
                raw_bytes = fp.read()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(raw_bytes)))
            self.end_headers()
            self.wfile.write(raw_bytes)
        elif parsed.path.startswith("/docs/"):
            docs_dir = os.path.realpath(os.path.join(SCRIPT_DIR, "..", "docs"))
            rel_name = parsed.path[len("/docs/"):].lstrip("/") or "index.html"
            target = os.path.realpath(os.path.join(docs_dir, rel_name))
            if not (target.startswith(docs_dir + os.sep) and os.path.isfile(target)):
                self.send_error(HTTPStatus.NOT_FOUND, "Doc Not Found")
                return
            ext = os.path.splitext(target)[1].lower()
            ctype_map = {
                ".html": "text/html; charset=utf-8",
                ".md": "text/plain; charset=utf-8",
                ".css": "text/css; charset=utf-8",
                ".xml": "application/xml; charset=utf-8",
            }
            ctype = ctype_map.get(ext, "application/octet-stream")
            with open(target, "rb") as fp:
                doc_bytes = fp.read()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
            self.send_header("Content-Length", str(len(doc_bytes)))
            self.end_headers()
            self.wfile.write(doc_bytes)
        else:
            self.send_error(HTTPStatus.NOT_FOUND, "Not Found")

    def _local_device_request(self):
        host = self.headers.get("Host", "").lower()
        return (self.client_address[0] in ("127.0.0.1", "::1")
                and host in {f"{addr}:{self.server.server_port}" for addr in ("127.0.0.1", "localhost", "[::1]")}
                and self.headers.get("Origin", "http://" + host) == "http://" + host
                and self.headers.get("Sec-Fetch-Site", "same-origin") in ("same-origin", "none"))

    def _components_busy(self):
        return hasattr(self.server, "components") and self.server.components.status().get("running")

    def _components_post(self, path):
        if not self._local_device_request():
            return self._send_json(dict(ok=False, error="仅允许本机同源组件请求"), 403)
        try:
            if self.headers.get_content_type() != "application/json" or not 0 < int(self.headers.get("Content-Length", 0)) <= 65536:
                raise ValueError("需要不超过 64 KiB 的 JSON")
            body = self._read_json_body()
            if not isinstance(body, dict):
                raise ValueError("需要 JSON 对象")
            manager, tests = self.server.components, self.server.tests
            if path == "/api/components/cancel":
                job = manager.cancel(body)
            elif path == "/api/components/start":
                with tests.lock:
                    if (tests.inflight or tests.pending.exists() or tests.job.get("running")
                            or self._components_busy() or TEMPLATE_LOCK.locked() or MCLAG_JOBS.running()
                            or APP_BUILDS.running() or ISSU_JOBS.running()):
                        return self._send_json(dict(ok=False, error="工作台忙或有待恢复的测试备份，请稍后复检"), 409)
                    job = manager.start(body)
            else:
                raise ValueError("未知组件操作")
        except (ValueError, RecursionError) as exc:
            return self._send_json(dict(ok=False, error=str(exc)), 400)
        except RuntimeError:
            return self._send_json(dict(ok=False, error="暂时无法启动准备任务"), 503)
        self._send_json(dict(ok=True, job=job))

    def _devices_post(self, path):
        if not self._local_device_request():
            self._send_json({"ok": False, "error": "仅允许本机同源设备请求"}, 403)
            return
        try:
            if self.headers.get_content_type() != "application/json" or int(self.headers.get("Content-Length", 0)) > 65536:
                raise ValueError("请发送不超过 64 KiB 的 JSON")
            body = self._read_json_body()
            if not isinstance(body, dict):
                raise ValueError("需要 JSON 对象")
            if path in ("/api/tests/endpoints/inspect", "/api/tests/endpoints/simulate"):
                self._send_json(self.server.tests.endpoints(path.rsplit("/", 1)[1], body))
                return
            match = re.fullmatch(r"/api/devices/(physical:[a-z0-9_-]+)/(verify|query|bind|detach|wire)", path)
            if not match and path != "/api/devices":
                raise ValueError("未知设备操作")
            key, action = match.groups() if match else ("", "register")
            devices, tests = self.server.devices, self.server.tests
            if action in ("query", "verify"):
                op = "get_version" if action == "verify" else body["operation"]
                result = devices.query(key, body["revision"], op, body.get("params"), verify=action == "verify")
            else:
                with tests.lock:
                    if (self._components_busy() or tests.inflight or tests.job.get("running") or ISSU_JOBS.running()
                            or MCLAG_JOBS.running() or APP_BUILDS.running() or tests.pending.exists()):
                        raise device_registry.DeviceError("工作台忙或有待恢复任务，暂不能变更设备")
                    result = devices.change(action, key, body)
        except Exception as exc:
            code = getattr(exc, "code", "INVALID")
            status = {"INVALID": 400, "NOT_FOUND": 404, "CONFLICT": 409, "TIMEOUT": 504}.get(code, 502)
            self._send_json({"ok": False, "data": None, "code": code,
                             "error": str(exc) if not isinstance(exc, OSError) else "设备服务不可用",
                             "retryable": status == 504}, status)
        else:
            self._send_json(result)

    def do_POST(self):
        path = urlparse(self.path).path
        journal = getattr(self.server, "ops", None)
        if not journal or path == "/api/lldp/status":
            return self._post(path)
        with op_logger.operation(journal, op_logger.route(path)):
            started = time.monotonic()
            self.op_result = dict(result="failed", code="NO_RESPONSE")
            try:
                return self._post(path)
            finally:
                op_logger.event(**self.op_result, ms=int((time.monotonic() - started) * 1000))

    def _post(self, path):
        if path.startswith("/api/components/"):
            return self._components_post(path)
        if path == "/api/devices" or path.startswith(("/api/devices/", "/api/tests/endpoints/")):
            self._devices_post(path)
            return
        tests = self.server.tests
        if path.startswith(("/api/tests/", "/api/issu/")):
            try:
                if self.headers.get_content_type() != "application/json":
                    raise ValueError("需要 JSON 请求")
                body = self._read_json_body()
                if not isinstance(body, dict):
                    raise ValueError("需要 JSON 对象")
                action = path.split("/", 3)[-1]
                if path.startswith("/api/tests/"):
                    if action == "start" and self.server.devices.has_bindings() and not self._local_device_request():
                        raise ValueError("有物理绑定时仅允许本机同源测试")
                    with tests.lock:
                        if action != "stop" and self._components_busy():
                            return self._send_json(dict(ok=False, error="请等待组件准备完成"), 409)
                        result = tests.request(action, body)
                elif action == "start":
                    # Serialize admission with test starts and the inflight counter.
                    with tests.lock:
                        if self.server.devices.has_bindings():
                            raise ValueError("存在物理绑定，禁止 ISSU 升级")
                        if (self._components_busy() or tests.pending.exists() or tests.job.get("running") or tests.inflight
                                or TEMPLATE_LOCK.locked() or MCLAG_JOBS.running()
                                or APP_BUILDS.running() or ISSU_JOBS.running()):
                            self._send_json({"ok": False, "error": "工作台正忙或有待恢复的测试备份，无法启动 ISSU"},
                                            HTTPStatus.CONFLICT)
                            return
                        tests._idle()
                        result = ISSU_JOBS.request(action, body)
                elif action in ("preflight", "stop", "resume"):
                    result = ISSU_JOBS.request(action, body)
                else:
                    raise ValueError("未知 ISSU 操作")
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
            else:
                self._send_json(result)
            return
        with tests.lock:
            if self._components_busy() and path not in ("/api/lldp/status", "/api/traffic/stop", "/api/capture/stop"):
                return self._send_json(dict(ok=False, error="请等待组件准备完成"), 409)
            if self.server.devices.has_bindings():
                if path.startswith("/api/mclag/") or path in ("/api/template/init", "/api/topo/recovery"):
                    self._send_json({"ok": False, "error": "请先解除物理绑定再执行专用编排或自动重建"}, 409)
                    return
                if path in ("/api/topo/clear", "/api/topo/templates/load") and not self._local_device_request():
                    self._send_json({"ok": False, "error": "仅允许本机操作物理引用"}, 403)
                    return
            if ISSU_JOBS.running() and path != "/api/lldp/status":
                self._send_json({"ok": False, "error": "ISSU 升级中，请等待任务结束"}, HTTPStatus.CONFLICT)
                return
            internal = tests.internal(self)
            if tests.job.get("running") and tests.job["mode"] != "read" and not internal:
                self._send_json({"ok": False, "error": "测试运行中，请先在自动化测试中心停止测试"}, HTTPStatus.CONFLICT)
                return
            tests.inflight += 1
        try:
            self._dispatch_post(path)
        finally:
            with tests.lock:
                tests.inflight -= 1

    def _dispatch_post(self, path):
        exclusive = path.startswith("/api/topo/templates/") or path in (
            "/api/template/init", "/api/topo/clear", "/api/topo/recovery", "/api/mclag/lab")
        if exclusive and (MCLAG_JOBS.running() or APP_BUILDS.running() or not TEMPLATE_LOCK.acquire(blocking=False)):
            self._send_json({"ok": False, "error": "已有模板、编译部署或 M-LAG 任务正在执行，请等待完成。"}, HTTPStatus.CONFLICT)
            return
        mutating = path in ("/api/link", "/api/template/init", "/api/cmdlog/exec") or (
            path.startswith("/api/topo/") and path not in SNAPSHOT_IGNORED_POSTS)
        if mutating:
            topo_builder.note_mutation(True)
        try:
            self._handle_post()
        finally:
            if exclusive:
                TEMPLATE_LOCK.release()
            if mutating:
                topo_builder.note_mutation(False)

    def _handle_post(self):
        parsed = urlparse(self.path)
        try:
            body = self._read_json_body()
            if parsed.path == "/api/lldp/status":
                self._send_json(lldp_lab.status())
            elif parsed.path == "/api/app-build/build":
                self._send_json({"ok": True, "job": APP_BUILDS.start_async("build", body)["job"]})
            elif parsed.path == "/api/app-build/deploy":
                self._send_json({"ok": True, "job": APP_BUILDS.start_async("deploy", body)["job"]})
            elif parsed.path == "/api/app-build/rollback":
                self._send_json({"ok": True, "job": APP_BUILDS.start_async("rollback", body)["job"]})
            elif parsed.path == "/api/app-build/image":
                act = str(body.get("action") or "build")
                if act == "delete":
                    self._send_json(sonic_app_build.delete_custom_image(str(body.get("image") or "")))
                else:
                    self._send_json({"ok": True, "job": APP_BUILDS.start_async("image", body)["job"]})
            elif parsed.path == "/api/app-build/patch":
                app_id = str(body.get("app") or "iccpd")
                act = str(body.get("action") or "")
                if act == "save":
                    self._send_json(sonic_app_build.save_patch(app_id, str(body.get("name") or "")))
                elif act == "delete":
                    self._send_json(sonic_app_build.delete_patch(app_id, str(body.get("name") or "")))
                else:
                    raise ValueError(f"未知补丁操作: {act}")
            elif parsed.path == "/api/topo/lldp":
                self._send_json(lldp_lab.configure(body))
            elif parsed.path == "/api/traffic/start":
                self._send_json(TRAFFIC_MGR.start(body))
            elif parsed.path == "/api/traffic/stop":
                self._send_json(TRAFFIC_MGR.stop())
            elif parsed.path == "/api/capture/start":
                self._send_json(PCAP_MGR.start(body))
            elif parsed.path == "/api/capture/stop":
                self._send_json(PCAP_MGR.stop())
            elif parsed.path == "/api/capture/clear":
                self._send_json(PCAP_MGR.clear())
            elif parsed.path == "/api/link":
                res = set_link_state(
                    str(body.get("scope", "")),
                    str(body.get("ifname", "")),
                    str(body.get("state", "")),
                )
                self._send_json(res)
            elif parsed.path == "/api/template/init":
                scene = str(body.get("template", ""))
                if body.get("clear_first") and scene in ("lab_a", "l2_dc_vlan", "vxlan_dc", "lab_b_vs", "lldp_vs"):
                    missing = [r["label"] for r in component_manager.catalog(scene) if r["state"] != "ready"]
                    if missing:
                        return self._send_json(dict(ok=False, code="DEPENDENCY",
                            error="当前拓扑未改动。请在顶部组件管理复检：" + "、".join(missing)), 409)
                self._send_json(run_template_init(
                    scene,
                    clear_first=bool(body.get("clear_first", False)),
                    current_ui_state=body.get("current_ui_state") if isinstance(body.get("current_ui_state"), dict) else None,
                ))
            elif parsed.path == "/api/topo/netns":
                act = str(body.get("action", "add"))
                nm = str(body.get("name", ""))
                if act == "add":
                    self._send_json(topo_builder.create_netns(nm))
                elif act == "rename":
                    self._send_json(topo_builder.rename_netns(nm, str(body.get("new_name", ""))))
                else:
                    self._send_json(topo_builder.delete_netns(nm, force=bool(body.get("force", False))))
            elif parsed.path == "/api/topo/container":
                act = str(body.get("action", ""))
                nm = str(body.get("name", ""))
                if act == "create":
                    self._send_json(topo_builder.create_container_node(nm, str(body.get("kind", "")), str(body.get("image", ""))))
                elif act == "start":
                    self._send_json(topo_builder.start_container_node(nm))
                elif act == "restart":
                    self._send_json(topo_builder.restart_container_node(nm))
                elif act == "warm_restart":
                    self._send_json(topo_builder.warm_restart_container_node(nm))
                elif act == "delete":
                    self._send_json(topo_builder.delete_container_node(nm, force=bool(body.get("force", False))))
                else:
                    raise ValueError(f"未知的容器节点操作: {act}")
            elif parsed.path == "/api/topo/sonic/mclag":
                mem = body.get("members") or []
                if isinstance(mem, str):
                    mem = [x for x in re.split(r"[,\s]+", mem) if x]
                self._send_json(topo_builder.sonic_mclag(
                    str(body.get("scope", "")),
                    str(body.get("action", "apply")),
                    int(body.get("domain", 1) or 1),
                    str(body.get("src_ip", "")),
                    str(body.get("peer_ip", "")),
                    str(body.get("peer_link", "")),
                    [str(m) for m in mem],
                ))
            elif parsed.path == "/api/topo/veth":
                self._send_json(topo_builder.create_veth_link(
                    str(body.get("scope_a", "")),
                    str(body.get("if_a", "")),
                    str(body.get("scope_b", "")),
                    str(body.get("if_b", "")),
                    bool(body.get("auto_up", True)),
                ))
            elif parsed.path == "/api/topo/iface/update":
                self._send_json(topo_builder.update_interface(
                    str(body.get("scope", "")),
                    str(body.get("ifname", "")),
                    new_name=str(body.get("new_name", "")),
                    mtu=int(body.get("mtu") or 0),
                    admin_state=str(body.get("admin_state", "")),
                    peer_scope=str(body.get("peer_scope", "")),
                    peer_ifname=str(body.get("peer_ifname", "")),
                    peer_new_name=str(body.get("peer_new_name", "")),
                ))
            elif parsed.path == "/api/topo/iface/del":
                self._send_json(topo_builder.delete_interface(
                    str(body.get("scope", "")),
                    str(body.get("ifname", "")),
                    force=bool(body.get("force", False)),
                ))
            elif parsed.path == "/api/topo/ip":
                self._send_json(topo_builder.config_ip(
                    str(body.get("scope", "")),
                    str(body.get("ifname", "")),
                    str(body.get("action", "replace")),
                    str(body.get("cidr", "")),
                    old_cidr=str(body.get("old_cidr", "")),
                    force=bool(body.get("force", False)),
                ))
            elif parsed.path == "/api/topo/route":
                self._send_json(topo_builder.config_route(
                    str(body.get("scope", "")),
                    str(body.get("action", "replace")),
                    str(body.get("dst", "")),
                    str(body.get("via", "")),
                    str(body.get("dev", "")),
                    table=str(body.get("table", "")),
                    nexthops=body.get("nexthops"),
                    route_type=str(body.get("route_type", "static")),
                    old_dst=str(body.get("old_dst", "")),
                    force=bool(body.get("force", False)),
                ))
            elif parsed.path == "/api/topo/lag":
                self._send_json(topo_builder.create_lag_bond(
                    str(body.get("scope", "")),
                    str(body.get("lag_name", "")),
                    list(body.get("members", [])),
                    int(body.get("lacp_key", 1001)),
                    cidr=str(body.get("cidr", "")),
                ))
            elif parsed.path == "/api/topo/bridge":
                self._send_json(topo_builder.create_linux_bridge(
                    str(body.get("scope", "")),
                    str(body.get("br_name", "")),
                    list(body.get("members", [])),
                    cidr=str(body.get("cidr", "")),
                ))
            elif parsed.path == "/api/topo/agg/update":
                self._send_json(topo_builder.update_agg_interface(
                    str(body.get("scope", "")),
                    str(body.get("kind", "")),
                    str(body.get("name", "")),
                    list(body.get("members", [])),
                    lacp_key=int(body.get("lacp_key", 1001)),
                    cidr=str(body.get("cidr", "")),
                ))
            elif parsed.path == "/api/topo/vlan/port":
                self._send_json(topo_builder.config_bridge_vlan_port(
                    str(body.get("scope", "")),
                    str(body.get("br_name", "br0")),
                    str(body.get("ifname", "")),
                    str(body.get("mode", "access")),
                    int(body.get("access_vid", 10)),
                    str(body.get("trunk_vlans", "10,20")),
                ))
            elif parsed.path == "/api/topo/vlan/subif":
                self._send_json(topo_builder.create_vlan_subinterface(
                    str(body.get("scope", "")),
                    str(body.get("parent_if", "")),
                    int(body.get("vlan_id", 10)),
                    str(body.get("subif_name", "")),
                    str(body.get("cidr", "")),
                ))
            elif parsed.path == "/api/topo/ping":
                self._send_json(topo_builder.run_ping_test(
                    str(body.get("scope", "")),
                    str(body.get("target_ip", "")),
                    int(body.get("count", 3)),
                    str(body.get("src_ip", "")),
                ))
            elif parsed.path == "/api/topo/sysctl":
                self._send_json(topo_builder.config_sysctl_router(
                    str(body.get("scope", "")),
                    bool(body.get("ip_forward", True)),
                    bool(body.get("ecmp_l4_hash", True)),
                ))
            elif parsed.path == "/api/topo/neigh":
                self._send_json(topo_builder.config_neigh(
                    str(body.get("scope", "")),
                    str(body.get("action", "replace")),
                    str(body.get("ip", "")),
                    str(body.get("mac", "")),
                    str(body.get("dev", "")),
                ))
            elif parsed.path == "/api/topo/adv-link":
                self._send_json(topo_builder.create_adv_link(
                    str(body.get("scope", "")),
                    str(body.get("kind", "")),
                    body,
                ))
            elif parsed.path == "/api/topo/rule":
                self._send_json(topo_builder.config_ip_rule(
                    str(body.get("scope", "")),
                    str(body.get("action", "add")),
                    str(body.get("src", "")),
                    str(body.get("dst", "")),
                    str(body.get("iif", "")),
                    str(body.get("table", "100")),
                    int(body.get("priority", 0)),
                ))
            elif parsed.path == "/api/topo/frr/ctrl":
                sc = str(body.get("scope", ""))
                act = str(body.get("action", "start"))
                self._send_json(topo_builder.ensure_frr_running(sc) if act == "start" else topo_builder.stop_frr(sc))
            elif parsed.path == "/api/topo/frr/ospf":
                self._send_json(topo_builder.config_frr_ospf(
                    str(body.get("scope", "")),
                    str(body.get("action", "add")),
                    str(body.get("router_id", "")),
                    str(body.get("network_cidr", "")),
                    str(body.get("area", "0")),
                    str(body.get("p2p_if", "")),
                ))
            elif parsed.path == "/api/topo/frr/bgp":
                self._send_json(topo_builder.config_frr_bgp(
                    str(body.get("scope", "")),
                    str(body.get("action", "add")),
                    int(body.get("asn", 65101)),
                    str(body.get("router_id", "")),
                    str(body.get("neighbor_ip", "")),
                    int(body.get("remote_as", 65000)),
                    str(body.get("network_cidr", "")),
                    str(body.get("update_source", "")),
                    bool(body.get("ecmp_relax", True)),
                    bool(body.get("redistribute_connected", False)),
                ))
            elif parsed.path == "/api/topo/frr/vtysh":
                self._send_json(topo_builder.run_frr_vtysh(
                    str(body.get("scope", "")),
                    str(body.get("cli", "")),
                ))
            elif parsed.path == "/api/topo/teamd-mode":
                use_custom = bool(body.get("use_custom", True))
                res = lab_config.switch_teamd_version(use_custom)
                cmd_logger.log_command(
                    f"# 切换默认 teamd 版本 -> USE_CUSTOM_TEAMD={'auto' if use_custom else 'false'}",
                    returncode=0,
                    stdout=f"当前生效二进制: {res.get('active_bin', '')}",
                    category="TEAMD_CFG",
                )
                self._send_json(res)
            elif parsed.path == "/api/cmdlog/exec":
                self._send_json(topo_builder.run_console_cmd(
                    str(body.get("scope", "host")),
                    str(body.get("cmd", "")),
                    float(body.get("timeout", 15.0)),
                    str(body.get("mode", "auto")),
                ))
            elif parsed.path == "/api/cmdlog/clear":
                self._send_json(cmd_logger.clear_log())
            elif parsed.path == "/api/cmdlog/config":
                self._send_json(cmd_logger.set_log_polling(
                    bool(body.get("log_polling", False)),
                ))
            elif parsed.path == "/api/topo/templates/save":
                if self.server.tests.internal(self) and str(body.get("name", "")).startswith("lab-nodes-smoke"):
                    body["name"] += "-" + self.server.tests.job["id"]
                lab_test_center.validate_custom((body.get("ui_state") or {}).get("testCases", []))
                ui = dict(body.get("ui_state") or {})
                ui["device_bindings"] = [] if body.get("only_nodes") else self.server.devices.snapshot()
                self._send_json(topo_builder.save_topology_template(
                    str(body.get("name", "")),
                    only_nodes=body.get("only_nodes"),
                    ui_state=ui,
                ))
            elif parsed.path == "/api/topo/templates/load":
                clear_first = bool(body.get("clear_first", True))
                res = topo_builder.load_topology_template(
                    str(body.get("id", "")),
                    clear_first=clear_first,
                    current_ui_state=dict(body.get("current_ui_state") or {}, device_bindings=self.server.devices.snapshot()),
                    clear_fn=clear_experiment,
                    devices=self.server.devices if self._local_device_request() else None,
                )
                if res.get("lab_c"):
                    res["job"] = mclag_lab_action("setup")["job"]
                self._send_json(res)
            elif parsed.path == "/api/topo/templates/delete":
                self._send_json(topo_builder.delete_topology_template(
                    str(body.get("id", "")),
                ))
            elif parsed.path == "/api/topo/recovery":
                self._send_json(topo_builder.recover_topology(str(body.get("action", ""))))
            elif parsed.path == "/api/topo/clear":
                only_nodes = body.get("only_nodes")
                ui = dict(body.get("ui_state") or {}, device_bindings=self.server.devices.snapshot())
                res = clear_experiment(
                    only_nodes=only_nodes,
                    auto_backup=body.get("auto_backup", True) is not False,
                    ui_state=ui,
                )
                if not only_nodes:
                    self.server.devices.restore([], True)
                self._send_json(res)
            elif parsed.path == "/api/mclag/lab":
                self._send_json(mclag_lab_action(str(body.get("action", ""))))
            elif parsed.path == "/api/mclag/scenario":
                self._send_json(mclag_scenario(str(body.get("id", "")), bool(body.get("restore", False))))
            elif parsed.path == "/api/mclag/link":
                mclag_require_lab()
                self._send_json(mclag_lab.toggle_link(
                    str(body.get("leaf", "")),
                    str(body.get("eth", "")),
                    bool(body.get("up", True)),
                ))
            elif parsed.path == "/api/mclag/probe":
                self._send_json(mclag_probe(str(body.get("action", "")), body.get("pps", 200)))
            else:
                self._send_json({"ok": False, "error": "未知接口"}, HTTPStatus.NOT_FOUND)
        except topo_builder.DependencyError as de:
            self._send_json({
                "ok": False,
                "error": str(de),
                "has_dependency": True,
                "can_force": de.can_force,
                "deps": de.deps,
            }, HTTPStatus.BAD_REQUEST)
        except Exception as e:
            self._send_json({"ok": False, "error": str(e)}, HTTPStatus.BAD_REQUEST)


def main():
    default_host = lab_config.get_str("LAB_WEB_HOST", "127.0.0.1")
    default_port = lab_config.get_int("LAB_WEB_PORT", 8765)
    parser = argparse.ArgumentParser(description="Linux / WSL & 容器 通用网络实验工作台")
    parser.add_argument("--host", default=default_host, help=f"监听地址 (默认读取 lab.env: {default_host})")
    parser.add_argument("--port", type=int, default=default_port, help=f"监听端口 (默认读取 lab.env: {default_port})")
    args = parser.parse_args()

    plat_str = "Windows WSL2" if lab_config.is_wsl() else "Native Linux"
    prot_ifs = ", ".join(sorted(lab_config.get_protected_host_ifaces()))
    server = ThreadingHTTPServer((args.host, args.port), WorkbenchHandler)
    server.ops = op_logger.Journal()
    server.components = component_manager.Manager(APP_BUILDS._file_lock)
    server.tests = lab_test_center.Center(sys.modules[__name__], server.server_port)
    server.tests.components = server.components
    server.devices = device_registry.Registry(allow_ssh=server.server_address[0] == "127.0.0.1")
    server.tests.devices = server.devices
    APP_BUILDS.tests = server.tests
    topo_builder.SNAPSHOT_EXCLUDE = set(MCLAG_NODE_IDS)
    threading.Thread(target=topo_builder.snapshot_worker, name="auto-snapshot", daemon=True).start()
    print("============================================================")
    print(f" 通用网络实验工作台已启动！ [{plat_str}]")
    print(f" 浏览器访问地址 : http://127.0.0.1:{args.port}")
    print(f" 当前使用 teamd : {ACTIVE_TEAMD_BIN}")
    print(f" 保护宿主机网卡 : {prot_ifs}")
    print(f" 命令审计日志   : {cmd_logger.resolve_cmd_log_path()}")
    print(f" 工作台操作日志 : {server.ops.path}")
    print("============================================================")
    server.ops.startup()
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        TRAFFIC_MGR.stop()
        PCAP_MGR.stop()
        print("\n已停止。")
    finally:
        server.ops.write("service", "stop")
        server.server_close()


if __name__ == "__main__":
    main()
