#!/usr/bin/env python3
"""
实验 C：双 docker-sonic-vs M-LAG（MCLAG）实验编排
  Leaf1 / Leaf2：docker-sonic-vs + 注入静态编译的 iccpd（mclagsyncd 为镜像自带），每台配一个网络壳容器持有网口，
                 Leaf 重启时网口不丢
  Server1：bond0（802.3ad）双归两台 Leaf；Server2 / Server3：分别单归 Leaf1 / Leaf2
  Spine：netns + FRR，与两台 Leaf 跑 eBGP，Vlan100 网段在 Spine 上形成 ECMP
用法（WSL root）：
  python3 scripts/mclag_vs_lab.py preflight
  python3 scripts/mclag_vs_lab.py setup [--progress FILE]
  python3 scripts/mclag_vs_lab.py status
  python3 scripts/mclag_vs_lab.py scenario <id> [--restore] [--progress FILE]
  python3 scripts/mclag_vs_lab.py restore [--progress FILE]
  python3 scripts/mclag_vs_lab.py probe start|stop|status
  python3 scripts/mclag_vs_lab.py teardown [--progress FILE]
"""

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)
import cmd_logger
import lab_config
import net_topo_builder as topo

IMAGE = lab_config.get_str("MCLAG_VS_IMAGE", "docker-sonic-vs:latest")
ICCPD_PREFIX = lab_config.get_str("ICCPD_PREFIX", "/opt/iccpd-dev")
SONIC_VS_CACHE_DIR = lab_config.get_str("SONIC_VS_CACHE_DIR", "/var/tmp/sonic")
LABEL = "sonic-lab.mclag"
STATE_DIR = "/run/sonic-lab-mclag"
DUMP_SCRIPT = os.path.join(_THIS_DIR, "mclag-vs-dump.py")
DUMP_IN_CONTAINER = "/usr/local/bin/mclag-vs-dump.py"
TRAFFIC_GEN = os.path.join(_THIS_DIR, "traffic-gen.py")
REQUIRED_MODULES = ["bridge", "8021q", "bonding", "dummy", "tun"]

DOMAIN_ID = 1
VLAN_ID = 100
VLAN_IF = f"Vlan{VLAN_ID}"
GATEWAY_IP = "10.100.0.1"
GATEWAY_CIDR = "10.100.0.1/24"
VLAN_SUBNET = "10.100.0.0/24"
MCLAG_PO = "PortChannel0001"
PEER_LINK = "PortChannel0010"
SPINE = "Spine"
SPINE_ASN = 65100
SPINE_LO = "172.16.0.1"
SPINE_ADDRS = {"eth1": "10.1.1.1/31", "eth2": "10.1.2.1/31"}

LEAVES = {
    "Leaf1": {"holder": "Leaf1-net", "sys_mac": "52:54:00:01:00:00", "asn": 65001, "router_id": "10.255.0.1",
              "ka_ip": "192.168.255.1", "peer_ka_ip": "192.168.255.2", "uplink": "10.1.1.0/31", "spine_ip": "10.1.1.1"},
    "Leaf2": {"holder": "Leaf2-net", "sys_mac": "52:54:00:02:00:00", "asn": 65002, "router_id": "10.255.0.2",
              "ka_ip": "192.168.255.2", "peer_ka_ip": "192.168.255.1", "uplink": "10.1.2.0/31", "spine_ip": "10.1.2.1"},
}
SERVERS = {"Server1": "10.100.0.11/24", "Server2": "10.100.0.12/24", "Server3": "10.100.0.13/24"}
LAB_NETNS = ["Server1", "Server2", "Server3", SPINE]

# (Leaf, Leaf 侧网口, 对端类型, 对端名, 对端网口, 角色)；sonic-vs 内 ethN 对应 Ethernet(4*(N-1))
LINKS = [
    ("Leaf1", "eth1", "netns", "Server1", "eth0", "mclag"),
    ("Leaf2", "eth1", "netns", "Server1", "eth1", "mclag"),
    ("Leaf1", "eth2", "leaf", "Leaf2", "eth2", "peerlink"),
    ("Leaf1", "eth3", "leaf", "Leaf2", "eth3", "peerlink"),
    ("Leaf1", "eth4", "netns", "Server2", "eth0", "orphan"),
    ("Leaf2", "eth4", "netns", "Server3", "eth0", "orphan"),
    ("Leaf1", "eth5", "leaf", "Leaf2", "eth5", "keepalive"),
    ("Leaf1", "eth6", "netns", SPINE, "eth1", "uplink"),
    ("Leaf2", "eth6", "netns", SPINE, "eth2", "uplink"),
]

SUPERVISOR_CONF = """[program:mclagsyncd]
command=/usr/bin/mclagsyncd
priority=40
autostart=false
autorestart=true
stdout_logfile=NONE
stdout_syslog=true
stderr_logfile=NONE
stderr_syslog=true
dependent_startup=true
dependent_startup_wait_for=orchagent:running

[program:iccpd]
command=/usr/bin/iccpd
priority=41
autostart=false
autorestart=true
stdout_logfile=NONE
stdout_syslog=true
stderr_logfile=NONE
stderr_syslog=true
dependent_startup=true
dependent_startup_wait_for=mclagsyncd:running
"""

SCENARIOS = {
    "member_down": {
        "title": "双归成员口断开（Leaf1 Ethernet0）",
        "kind": "links", "links": [("Leaf1", "eth1")],
        "expect": [
            "Server1 bond0 的 miimon 立即摘除 eth0，Server1 发出的流量无损切到 eth1 → Leaf2",
            "VS 差异：vslib 不把 ethX 失去载波同步给 Ethernet0 tap，Leaf1 的 teamd 靠 LACP 超时（fast rate，1-3 秒）"
            "才把 PortChannel0001 判为 down，这段时间 Server2 / Spine 发往 Server1 的流量在 Leaf1 黑洞（真机为毫秒级）",
            "Leaf1 上报后 Leaf2 立即解除 peer-link 到 PortChannel0001 的隔离：mclagsyncd 删除 APPL_DB 的 ACL_TABLE_TABLE:mclag"
            "（规则键残留）；Leaf1 清掉 PortChannel0001 上的 MAC，去 Server1 的流量经 peer-link 绕到 Leaf2",
        ],
    },
    "peerlink_down": {
        "title": "peer-link 断开（Ethernet4 + Ethernet8）",
        "kind": "links", "links": [("Leaf1", "eth2"), ("Leaf1", "eth3")],
        "expect": [
            "ICCP 会话跑在 keepalive 直连地址上，会话保持；iccpd 删除指向 peer-link 的 MAC（源码 mlacp_peerlink_down_handler）",
            "SONiC 不会因 peer-link 断开而关闭 Standby 的 MCLAG 口，Server1 经本地成员到达的目的地照常互通",
            "凡是路径要经过 peer-link 的都会中断：Server2 与 Server3 之间、Server1 被 bond 哈希到另一台 Leaf 去单归服务器的子流，"
            "以及被哈希到另一台 Leaf 的 ARP 应答（会让 Server2 → Server1 整体中断数秒）",
        ],
    },
    "keepalive_down": {
        "title": "keepalive 链路断开（双主）",
        "kind": "links", "links": [("Leaf1", "eth5")],
        "expect": [
            "peer-link 仍通，但 ICCP 会话跑在 keepalive 直连地址上，约 15 秒（session_timeout）后会话超时断开",
            "Standby（Leaf2）把 PortChannel0001 和 Vlan100 的 MAC 回退为自身系统 MAC；Server1 收到两个不同的 LACP 系统 ID，"
            "bond0 分裂成两个聚合组、只保留一个在用",
            "恢复后会话重建，Leaf2 再次采用 Leaf1 的 MAC，Server1 再经历一次 LACP 重协商",
        ],
    },
    "dual_down": {
        "title": "peer-link 与 keepalive 同时断开",
        "kind": "links", "links": [("Leaf1", "eth2"), ("Leaf1", "eth3"), ("Leaf1", "eth5")],
        "expect": [
            "会话超时后的表现与 keepalive 断开相同（Leaf2 回退 MAC、bond0 分裂）",
            "同时 Server2 与 Server3 之间的二层互通也中断",
        ],
    },
    "uplink_down": {
        "title": "Leaf1 上联断开（Ethernet20）",
        "kind": "links", "links": [("Leaf1", "eth6")],
        "expect": [
            "Leaf1 的 BGP 邻居随接口 down 立即断开，Spine 撤销经 Leaf1 的等价路径，南向流量全部改走 Leaf2",
            "Server1 北向流量若哈希到 Leaf1，Leaf1 已没有去 172.16.0.1 的路由而被丢弃："
            "本实验没有配置 peer-link 上的三层逃生路径（实际部署通常用 Vlan4094 + iBGP 解决）",
        ],
    },
    "leaf_power": {
        "title": "Leaf1 断电 / 上电（docker kill / start）",
        "kind": "power", "leaf": "Leaf1",
        "expect": [
            "Leaf1 所有进程停止，但网口仍由网络壳容器保持 up：Server1 只能靠 LACP 超时（fast rate 约 3 秒）摘除 eth0；"
            "单归 Leaf1 的 Server2 完全不通",
            "Leaf2 的 ICCP 会话超时断开，回退自身系统 MAC，bond0 改选 eth1 所在的新聚合组，Server1 的流量再整体中断数秒",
            "上电后约 20 秒从 config_db.json 恢复配置，supervisord 自动拉起 mclagsyncd / iccpd，工作台自动补回 FRR 的 BGP 配置；"
            "Leaf1 重新成为 Active，过渡期因 VS 缺少隔离，Server1 可能收到重复报文",
        ],
    },
    "iccpd_restart": {
        "title": "Leaf1 iccpd 容器重启（mclagsyncd + iccpd）",
        "kind": "iccpd", "leaf": "Leaf1",
        "expect": [
            "SONiC 中 iccpd 与 mclagsyncd 同为 iccpd 容器的关键进程，任一退出都会整容器重启；"
            "VS 实测只重启 iccpd 时 mclagsyncd 虽重放配置，会话却不恢复，因此两者一起重启",
            "会话断开后在约 2 秒内重建并重新同步 MAC / ARP；Leaf2 若已回退自身系统 MAC，会再次采用 Leaf1 的 MAC，"
            "Server1 随之经历 LACP 重协商",
        ],
    },
}

# 序号模式的丢包要等后续报文到达才能计入，子流超过该时长没有收包即视为正在断流
PROBE_DEAD_MS = 500

PROBE_FLOWS = [
    {"id": "s1_s2", "title": "Server1 → Server2（L2）", "src": "Server1", "dst": "Server2", "dst_ip": "10.100.0.12", "port": 9101},
    {"id": "s2_s1", "title": "Server2 → Server1（L2）", "src": "Server2", "dst": "Server1", "dst_ip": "10.100.0.11", "port": 9102},
    {"id": "s1_s3", "title": "Server1 → Server3（L2）", "src": "Server1", "dst": "Server3", "dst_ip": "10.100.0.13", "port": 9103},
    {"id": "s3_s1", "title": "Server3 → Server1（L2）", "src": "Server3", "dst": "Server1", "dst_ip": "10.100.0.11", "port": 9104},
    {"id": "s1_spine", "title": "Server1 → Spine（L3 北向）", "src": "Server1", "dst": SPINE, "dst_ip": SPINE_LO, "port": 9105},
    {"id": "spine_s1", "title": "Spine → Server1（L3 南向）", "src": SPINE, "dst": "Server1", "dst_ip": "10.100.0.11", "port": 9106},
]


class LabError(RuntimeError):
    pass


_tls = threading.local()


def _collect_begin():
    _tls.cmds = []


def _collect_end() -> list[str]:
    cmds = getattr(_tls, "cmds", None) or []
    _tls.cmds = None
    return cmds


def _run(cmd: list[str], timeout: float = 30.0, check: bool = True, poll: bool = False) -> subprocess.CompletedProcess:
    if not poll and getattr(_tls, "cmds", None) is not None:
        _tls.cmds.append(cmd_logger.format_cmd_str(cmd))
    try:
        proc = cmd_logger.run_logged(cmd, category="MCLAG", timeout=timeout, is_poll=poll)
    except subprocess.TimeoutExpired:
        raise LabError(f"命令超时 ({timeout}s): {cmd_logger.format_cmd_str(cmd)}")
    if check and proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise LabError(f"{cmd_logger.format_cmd_str(cmd)} -> {err or f'rc={proc.returncode}'}")
    return proc


def _dexec(leaf: str, args: list[str], **kw) -> subprocess.CompletedProcess:
    return _run(["docker", "exec", leaf] + args, **kw)


def _holder_pid(leaf: str) -> int:
    holder = LEAVES[leaf]["holder"]
    p = _run(["docker", "inspect", "-f", "{{.State.Pid}}", holder], poll=True, check=False)
    pid = p.stdout.strip()
    if p.returncode != 0 or not pid.isdigit() or int(pid) <= 0:
        raise LabError(f"网络壳容器 {holder} 未运行")
    return int(pid)


def _hexec(leaf: str, args: list[str], **kw) -> subprocess.CompletedProcess:
    """在 Leaf 的网络命名空间执行宿主机命令（Leaf 容器停止时也可用）"""
    return _run(["nsenter", "-t", str(_holder_pid(leaf)), "-n"] + args, **kw)


def eth_to_port(eth: str) -> str:
    return f"Ethernet{4 * (int(eth[3:]) - 1)}"


def _ensure_state_dir():
    os.makedirs(STATE_DIR, exist_ok=True)


def _log_event(kind: str, msg: str):
    _ensure_state_dir()
    cmd_logger.append_history(os.path.join(STATE_DIR, "events.jsonl"),
                              {"ts": time.time(), "kind": kind, "msg": msg})
    topo.emit_topo_log(f">>> [M-LAG实验] {msg}")


def read_events(limit: int = 40) -> list[dict]:
    path = os.path.join(STATE_DIR, "events.jsonl")
    return cmd_logger.recent_history(path, limit)[::-1]


class Progress:
    """进度同时打印到 stdout 并按 JSON 行追加到文件（供 Web 页签轮询）"""

    def __init__(self, path: str = "", total: int = 0):
        self.path = path
        self.total = total
        self.idx = 0
        if path:
            if os.path.dirname(path):
                os.makedirs(os.path.dirname(path), exist_ok=True)
            open(path, "w", encoding="utf-8").close()

    def _emit(self, level: str, msg: str, **extra):
        rec = {"ts": time.time(), "step": self.idx, "total": self.total, "level": level, "msg": msg, **extra}
        print(f"[{level.upper():5}] ({self.idx}/{self.total}) {msg}", flush=True)
        if self.path:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def step(self, msg: str):
        self.idx += 1
        self._emit("step", msg)

    def info(self, msg: str):
        self._emit("info", msg)

    def warn(self, msg: str):
        self._emit("warn", msg)

    def done(self, ok: bool, msg: str, **extra):
        self._emit("done" if ok else "error", msg, done=True, ok=ok, **extra)


# ==================== 环境检查 ====================

def _module_loaded(name: str) -> bool:
    return os.path.isdir(f"/sys/module/{name}")


def _docker_ok() -> bool:
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "info"], capture_output=True, timeout=15).returncode == 0


def _image_ok() -> bool:
    return subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True, timeout=15).returncode == 0


def _image_has_baked_iccpd(image: str = IMAGE) -> bool:
    p = subprocess.run(
        ["docker", "image", "inspect", "-f", '{{index .Config.Labels "sonic.workbench.apps"}}', image],
        capture_output=True, text=True, timeout=8,
    )
    if p.returncode != 0:
        return False
    apps = {x.strip() for x in (p.stdout or "").split(",") if x.strip()}
    return "iccpd" in apps


def _iccpd_ok() -> tuple[bool, str]:
    if _image_has_baked_iccpd(IMAGE) and not lab_config.get_bool("MCLAG_FORCE_DEV_ICCPD", False):
        return True, f"镜像内置 ({IMAGE})"
    paths = [os.path.join(ICCPD_PREFIX, "bin", b) for b in ("iccpd", "mclagdctl")]
    missing = [p for p in paths if not os.path.isfile(p)]
    if missing:
        return False, f"未找到 {', '.join(missing)}"
    info = subprocess.run(["file", "-b", paths[0]], capture_output=True, text=True).stdout
    if "statically linked" not in info and "static-pie linked" not in info:
        return False, f"{paths[0]} 不是静态链接，容器内可能无法运行"
    return True, paths[0]


def _nft_bridge_ok() -> bool:
    if not shutil.which("nft"):
        return False
    probe = "sonic_lab_probe"
    ok = subprocess.run(["nft", "add", "table", "bridge", probe], capture_output=True).returncode == 0
    if ok:
        subprocess.run(["nft", "delete", "table", "bridge", probe], capture_output=True)
    return ok


def _mem_available_mb() -> int:
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for ln in f:
                if ln.startswith("MemAvailable:"):
                    return int(ln.split()[1]) // 1024
    except OSError:
        pass
    return 0


def preflight(fix: bool = False, progress: Progress | None = None, *, required_only=False) -> dict:
    checks: list[dict] = []

    def add(cid: str, ok: bool, msg: str, fix_hint: str = "", required: bool = True):
        checks.append({"id": cid, "ok": ok, "msg": msg, "fix": fix_hint, "required": required})

    def note(msg: str):
        if progress:
            progress.info(msg)

    add("root", os.geteuid() == 0, "以 root 运行" if os.geteuid() == 0 else "需要 root 权限", "sudo 启动工作台")

    missing = [m for m in REQUIRED_MODULES if not _module_loaded(m)]
    if missing and fix:
        note(f"加载内核模块: {' '.join(missing)}")
        _run(["modprobe", "-a"] + missing, check=False)
        missing = [m for m in REQUIRED_MODULES if not _module_loaded(m)]
    add("modules", not missing, "内核模块齐全 (bridge/8021q/bonding/dummy/tun)" if not missing else f"缺少内核模块: {' '.join(missing)}",
        f"modprobe -a {' '.join(REQUIRED_MODULES)}")

    docker_ok = _docker_ok()
    if not docker_ok and fix and shutil.which("docker"):
        note("docker 未运行，尝试加载 bridge 模块后重启 docker 服务")
        _run(["modprobe", "bridge"], check=False)
        _run(["systemctl", "reset-failed", "docker.service", "docker.socket"], check=False)
        _run(["systemctl", "start", "docker"], check=False, timeout=60)
        docker_ok = _docker_ok()
    add("docker", docker_ok, "docker 运行中" if docker_ok else "docker 未运行",
        "modprobe bridge && systemctl reset-failed docker && systemctl start docker")

    image_ok = docker_ok and _image_ok()
    cache = os.path.join(SONIC_VS_CACHE_DIR, "docker-sonic-vs.gz")
    if docker_ok and not image_ok and fix and os.path.isfile(cache):
        note(f"加载镜像 {cache}（约 1-2 分钟）")
        _run(["docker", "load", "-i", cache], timeout=900)
        image_ok = _image_ok()
    add("image", image_ok, f"镜像 {IMAGE} 已加载" if image_ok else f"镜像 {IMAGE} 未加载",
        f"docker load -i {cache}" if os.path.isfile(cache) else "bash scripts/download-sonic-vs.sh")

    iccpd_ok, iccpd_msg = _iccpd_ok()
    add("iccpd", iccpd_ok, f"静态 iccpd: {iccpd_msg}" if iccpd_ok else iccpd_msg, "sudo bash scripts/build-iccpd.sh")

    frr_dir = lab_config.resolve_frr_bin_dir()
    frr_ok = os.path.isfile(os.path.join(frr_dir, "bgpd")) and bool(shutil.which("vtysh"))
    add("frr", frr_ok, "FRR 可用（Spine 使用）" if frr_ok else "未安装 FRR", "apt install -y frr")

    tools_missing = [t for t in ("ethtool", "nsenter", "ip") if not shutil.which(t)]
    add("tools", not tools_missing, "ethtool / nsenter / iproute2 齐全" if not tools_missing else f"缺少 {' '.join(tools_missing)}",
        "apt install -y ethtool util-linux iproute2")

    # Catalog assessment must never create a temporary nftables table.
    if required_only:
        return {"ok": all(c["ok"] for c in checks if c["required"]), "checks": checks}
    nft_ok = _nft_bridge_ok()
    add("nft_bridge", nft_ok,
        "内核支持 nftables bridge，iccpd 的 ebtables 隔离会在 VS 数据面生效" if nft_ok else
        "内核未开启 CONFIG_NF_TABLES_BRIDGE：iccpd 的 ebtables 隔离加不上，稳态下 Server1 会收到重复广播",
        "按 README.md 实验 C 说明重编 WSL 内核", required=False)

    mem = _mem_available_mb()
    add("memory", mem >= 1500, f"可用内存 {mem} MB" + ("" if mem >= 1500 else "（建议至少 1500 MB）"),
        "关闭占内存的程序或在 .wslconfig 调大 memory", required=False)

    return {"ok": all(c["ok"] for c in checks if c["required"]), "checks": checks}


# ==================== 搭建 ====================

def _create_holders():
    for leaf, cfg in LEAVES.items():
        _run(["docker", "run", "-d", "--name", cfg["holder"], "--hostname", leaf, "--network", "none",
              "--label", f"{LABEL}=holder", "--entrypoint", "/bin/sleep", IMAGE, "infinity"])
        # sonic-vs 的 start.sh 取容器 eth0 的 MAC 作为系统 MAC
        _hexec(leaf, ["ip", "link", "add", "eth0", "address", cfg["sys_mac"], "type", "dummy"])
        _hexec(leaf, ["ip", "link", "set", "eth0", "up"])


def _owned_netns() -> set[str]:
    try:
        with open(os.path.join(STATE_DIR, "netns.json"), "r", encoding="utf-8") as f:
            return set(json.load(f))
    except (OSError, ValueError):
        return set()


def _lab_netns() -> set[str]:
    """本实验创建的命名空间；实验容器还在时，同名命名空间也视为本实验所有"""
    owned = _owned_netns()
    if lab_containers():
        owned |= set(LAB_NETNS)
    return owned


def _create_netns():
    _ensure_state_dir()
    for ns in LAB_NETNS:
        _run(["ip", "netns", "add", ns])
        with open(os.path.join(STATE_DIR, "netns.json"), "w", encoding="utf-8") as f:
            json.dump(sorted(_owned_netns() | {ns}), f)
        _run(["ip", "-n", ns, "link", "set", "lo", "up"])


def _move_to_holder(tmp_if: str, leaf: str, ifname: str):
    pid = _holder_pid(leaf)
    _run(["ip", "link", "set", tmp_if, "netns", str(pid)])
    _hexec(leaf, ["ip", "link", "set", tmp_if, "name", ifname])
    _hexec(leaf, ["ip", "link", "set", ifname, "up"])


def _move_to_netns(tmp_if: str, ns: str, ifname: str):
    _run(["ip", "link", "set", tmp_if, "netns", ns])
    _run(["ip", "-n", ns, "link", "set", tmp_if, "name", ifname])
    # vslib 在 ethX 与 EthernetX tap 之间原样搬运报文，不会补算 veth 卸载掉的 TCP/UDP 校验和
    _run(["ip", "netns", "exec", ns, "ethtool", "-K", ifname, "tx", "off"])
    _run(["ip", "-n", ns, "link", "set", ifname, "up"])


def _wire_links():
    for i, (leaf, lif, kind, peer, pif, _role) in enumerate(LINKS):
        ta, tb = f"mlA{i}", f"mlB{i}"
        _run(["ip", "link", "add", ta, "type", "veth", "peer", "name", tb])
        try:
            _move_to_holder(ta, leaf, lif)
            if kind == "leaf":
                _move_to_holder(tb, peer, pif)
            else:
                _move_to_netns(tb, peer, pif)
        except Exception:
            subprocess.run(["ip", "link", "del", ta], capture_output=True)
            subprocess.run(["ip", "link", "del", tb], capture_output=True)
            raise


def _start_leaf(leaf: str):
    _run(["docker", "run", "-d", "--privileged", "--name", leaf, "--label", f"{LABEL}=leaf",
          # 当前 nightly 镜像的 supervisord.conf 引用了该变量但镜像未定义，缺失时 supervisord 直接退出
          "-e", "BGPD_GRACEFUL_RESTART_ARG=",
          "--network", f"container:{LEAVES[leaf]['holder']}", IMAGE])


def _container_running(name: str) -> bool:
    p = _run(["docker", "inspect", "-f", "{{.State.Running}}", name], poll=True, check=False)
    return p.returncode == 0 and p.stdout.strip() == "true"


def _wait_leaves_ready(leaves: list[str], timeout: float = 180.0, progress: Progress | None = None):
    t0 = time.time()
    pending = list(leaves)
    while pending:
        for leaf in list(pending):
            if not _container_running(leaf):
                logs = _run(["docker", "logs", "--tail", "15", leaf], check=False, poll=True)
                raise LabError(f"{leaf} 容器已退出：\n{(logs.stdout + logs.stderr).strip()}")
            p = _dexec(leaf, ["redis-cli", "-n", "0", "exists", "PORT_TABLE:PortInitDone"], check=False, poll=True)
            if p.stdout.strip() == "1":
                pending.remove(leaf)
                if progress:
                    progress.info(f"{leaf} 端口初始化完成（{int(time.time() - t0)} 秒）")
        if pending:
            if time.time() - t0 > timeout:
                raise LabError(f"等待 {', '.join(pending)} 端口初始化超时（{int(timeout)} 秒）")
            time.sleep(2)


def _ensure_dump_script(leaf: str):
    _run(["docker", "cp", DUMP_SCRIPT, f"{leaf}:{DUMP_IN_CONTAINER}"])


def _inject_mclag(leaf: str):
    _ensure_state_dir()
    conf = os.path.join(STATE_DIR, "mclag-supervisor.conf")
    with open(conf, "w", encoding="utf-8", newline="\n") as f:
        f.write(SUPERVISOR_CONF)

    force_dev = lab_config.get_bool("MCLAG_FORCE_DEV_ICCPD", False)
    baked_chk = _dexec(
        leaf,
        ["sh", "-c", "test -f /etc/sonic/workbench-image.json && grep -q '\"iccpd\"' /etc/sonic/workbench-image.json && test -x /usr/bin/iccpd && test -x /usr/bin/mclagdctl"],
        check=False, poll=True,
    )
    if baked_chk.returncode == 0 and not force_dev:
        # 镜像已内置 iccpd / mclagdctl，直接复用镜像内置版本，不覆盖
        pass
    else:
        for b in ("iccpd", "mclagdctl"):
            _run(["docker", "cp", os.path.join(ICCPD_PREFIX, "bin", b), f"{leaf}:/usr/bin/{b}"])
        _dexec(leaf, ["python3", "-c", (
            "import hashlib, json, os, time; p='/etc/sonic/workbench-injected.json'; "
            "d=json.load(open(p)) if os.path.isfile(p) else {}; "
            "sha=hashlib.sha256(open('/usr/bin/iccpd','rb').read()).hexdigest(); "
            "d['iccpd']={'sha256':sha,'short_sha':sha[:12],'origin':'lab_setup','at':time.strftime('%Y-%m-%d %H:%M:%S')}; "
            "os.makedirs('/etc/sonic',exist_ok=True); json.dump(d,open(p,'w'))"
        )], check=False, poll=True)

    _ensure_dump_script(leaf)
    _run(["docker", "cp", conf, f"{leaf}:/etc/supervisor/conf.d/mclag.conf"])
    _dexec(leaf, ["supervisorctl", "reread"])
    _dexec(leaf, ["supervisorctl", "update"])
    _ensure_mclag_procs(leaf)


def _ensure_mclag_procs(leaf: str, timeout: float = 30.0):
    t0 = time.time()
    while True:
        st = _dexec(leaf, ["supervisorctl", "status", "mclagsyncd", "iccpd"], check=False, poll=True).stdout
        running = {ln.split()[0] for ln in st.splitlines() if "RUNNING" in ln}
        if {"mclagsyncd", "iccpd"} <= running:
            return
        for prog in ("mclagsyncd", "iccpd"):
            if prog not in running:
                _dexec(leaf, ["supervisorctl", "start", prog], check=False)
        if time.time() - t0 > timeout:
            raise LabError(f"{leaf} 上 mclagsyncd / iccpd 未能进入 RUNNING：\n{st.strip()}")
        time.sleep(1)


def base_config(leaf: str) -> dict:
    c = LEAVES[leaf]
    po_attrs = {"admin_status": "up", "mtu": "9100", "min_links": "1", "lacp_key": "auto", "fast_rate": "true"}
    return {
        "DEVICE_METADATA": {"localhost": {"hostname": leaf, "bgp_asn": str(c["asn"])}},
        "PORT": {p: {"admin_status": "up"} for p in ("Ethernet0", "Ethernet4", "Ethernet8", "Ethernet12", "Ethernet16", "Ethernet20")},
        "PORTCHANNEL": {MCLAG_PO: dict(po_attrs), PEER_LINK: dict(po_attrs)},
        "PORTCHANNEL_MEMBER": {f"{MCLAG_PO}|Ethernet0": {}, f"{PEER_LINK}|Ethernet4": {}, f"{PEER_LINK}|Ethernet8": {}},
        "VLAN": {VLAN_IF: {"vlanid": str(VLAN_ID)}},
        "VLAN_MEMBER": {
            f"{VLAN_IF}|{MCLAG_PO}": {"tagging_mode": "untagged"},
            f"{VLAN_IF}|{PEER_LINK}": {"tagging_mode": "tagged"},
            f"{VLAN_IF}|Ethernet12": {"tagging_mode": "untagged"},
        },
        "VLAN_INTERFACE": {VLAN_IF: {}, f"{VLAN_IF}|{GATEWAY_CIDR}": {}},
        "INTERFACE": {"Ethernet16": {}, f"Ethernet16|{c['ka_ip']}/30": {}, "Ethernet20": {}, f"Ethernet20|{c['uplink']}": {}},
        "LOOPBACK_INTERFACE": {"Loopback0": {}, f"Loopback0|{c['router_id']}/32": {}},
    }


def _apply_base_config(leaf: str):
    _ensure_state_dir()
    text = json.dumps(base_config(leaf), indent=1)
    path = os.path.join(STATE_DIR, f"{leaf}-base.json")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    cmd_logger.log_command(f"# {leaf} 写入 CONFIG_DB 的基础配置 (/tmp/mclag-lab-base.json)", stdout=text, category="MCLAG")
    _run(["docker", "cp", path, f"{leaf}:/tmp/mclag-lab-base.json"])
    _dexec(leaf, ["sonic-cfggen", "-j", "/tmp/mclag-lab-base.json", "--write-to-db"])


def _apply_mclag_config(leaf: str):
    c = LEAVES[leaf]
    _dexec(leaf, ["config", "mclag", "add", str(DOMAIN_ID), c["ka_ip"], c["peer_ka_ip"], PEER_LINK])
    _dexec(leaf, ["config", "mclag", "member", "add", str(DOMAIN_ID), MCLAG_PO])


def _wait_bgpd(leaf: str, timeout: float = 90.0):
    t0 = time.time()
    while _dexec(leaf, ["vtysh", "-d", "bgpd", "-c", "show version"], check=False, poll=True).returncode != 0:
        if time.time() - t0 > timeout:
            raise LabError(f"{leaf} 的 bgpd 未就绪（{int(timeout)} 秒）")
        time.sleep(2)


def leaf_bgp_cli(leaf: str) -> list[str]:
    c = LEAVES[leaf]
    return [
        "conf t", f"router bgp {c['asn']}", f"bgp router-id {c['router_id']}", "no bgp ebgp-requires-policy",
        "bgp bestpath as-path multipath-relax", "timers bgp 3 9",
        *(["bgp graceful-restart"] if lab_config.get_bool("MCLAG_ISSU_GR") else []),
        f"neighbor {c['spine_ip']} remote-as {SPINE_ASN}", f"neighbor {c['spine_ip']} description {SPINE}",
        "address-family ipv4 unicast", f"network {VLAN_SUBNET}", f"network {c['router_id']}/32",
        f"neighbor {c['spine_ip']} activate", "maximum-paths 8", "end",
    ]


def _apply_leaf_bgp(leaf: str):
    """VS 不渲染 bgpd 主模板、bgpcfgd 的 BGP_NEIGHBOR 依赖也不满足，因此 Leaf 的 BGP 直接经 vtysh 下发（重启后需重放）"""
    _wait_bgpd(leaf)
    args = []
    for ln in leaf_bgp_cli(leaf):
        args += ["-c", ln]
    _dexec(leaf, ["vtysh"] + args)


def _setup_servers():
    s1 = "Server1"
    _run(["ip", "-n", s1, "link", "add", "bond0", "type", "bond", "mode", "802.3ad", "miimon", "100",
          "lacp_rate", "fast", "xmit_hash_policy", "layer3+4"])
    if lab_config.get_bool("MCLAG_ISSU_INDEPENDENT_MUX"):
        _run(["ip", "netns", "exec", s1, sys.executable,
              os.path.join(_THIS_DIR, "issu_bond.py"), "--independent"])
    for e in ("eth0", "eth1"):
        _run(["ip", "-n", s1, "link", "set", e, "down"])
        _run(["ip", "-n", s1, "link", "set", e, "master", "bond0"])
    _run(["ip", "netns", "exec", s1, "ethtool", "-K", "bond0", "tx", "off"])
    _run(["ip", "-n", s1, "link", "set", "bond0", "up"])
    _run(["ip", "-n", s1, "addr", "add", SERVERS[s1], "dev", "bond0"])
    _run(["ip", "-n", s1, "route", "add", "default", "via", GATEWAY_IP])
    for ns in ("Server2", "Server3"):
        _run(["ip", "-n", ns, "addr", "add", SERVERS[ns], "dev", "eth0"])
        _run(["ip", "-n", ns, "route", "add", "default", "via", GATEWAY_IP])


def _setup_spine():
    for ifname, cidr in SPINE_ADDRS.items():
        _run(["ip", "-n", SPINE, "addr", "add", cidr, "dev", ifname])
    _run(["ip", "-n", SPINE, "addr", "add", f"{SPINE_LO}/32", "dev", "lo"])
    collected = getattr(_tls, "cmds", None)
    topo.ensure_frr_running(f"netns:{SPINE}", collected)
    # FRR 8.4 复用内核 nexthop group 时不会补回恢复的成员，Leaf 断开再恢复后 Spine 内核只剩一条等价路径
    _run(["ip", "netns", "exec", SPINE, "vtysh", "-N", SPINE, "-c", "conf t", "-c", "no zebra nexthop kernel enable"])
    first = True
    for c in LEAVES.values():
        if lab_config.get_bool("MCLAG_ISSU_GR"):
            # Configure helper mode before creating each session; never reset a live peer.
            neighbor = c["uplink"].split("/")[0]
            _run(["ip", "netns", "exec", SPINE, "vtysh", "-N", SPINE, "-c", "conf t",
                  "-c", f"router bgp {SPINE_ASN}", "-c", "no bgp ebgp-requires-policy",
                  "-c", f"neighbor {neighbor} remote-as {c['asn']}",
                  "-c", f"neighbor {neighbor} graceful-restart-helper"])
        r = topo.config_frr_bgp(f"netns:{SPINE}", asn=SPINE_ASN, router_id=SPINE_LO if first else "",
                                neighbor_ip=c["uplink"].split("/")[0], remote_as=c["asn"],
                                network_cidr=f"{SPINE_LO}/32" if first else "")
        if collected is not None:
            collected.extend(r.get("cmds", []))
        first = False


def _mclag_state(leaf: str) -> dict:
    out = _dexec(leaf, ["mclagdctl", "-i", str(DOMAIN_ID), "dump", "state"], check=False, poll=True).stdout
    return {k.strip(): v.strip() for k, v in (ln.split(":", 1) for ln in out.splitlines() if ":" in ln)}


def parse_bonding(text: str) -> dict:
    def aggregator(line):
        # Linux can report N/A while a member is leaving or joining a LAG.
        value = line.partition(":")[2].strip()
        return int(value) if value.isdecimal() and int(value) > 0 else None

    info: dict = {"active_aggregator": None, "partner_mac": "", "slaves": {}}
    cur = None
    section = ""
    for raw in text.splitlines():
        ln = raw.strip()
        if ln.startswith("Slave Interface:"):
            cur = ln.split(":", 1)[1].strip()
            info["slaves"][cur] = {"mii": "", "aggregator": None, "partner_mac": "", "actor_mac": ""}
            section = ""
            continue
        if cur is None:
            if ln.startswith("Aggregator ID:") and info["active_aggregator"] is None:
                info["active_aggregator"] = aggregator(ln)
            elif ln.startswith("Partner Mac Address:"):
                info["partner_mac"] = ln.split(":", 1)[1].strip()
            continue
        sl = info["slaves"][cur]
        if ln.startswith("MII Status:"):
            sl["mii"] = ln.split(":", 1)[1].strip()
        elif ln.startswith("Aggregator ID:"):
            sl["aggregator"] = aggregator(ln)
        elif ln.startswith("details actor lacp pdu"):
            section = "actor"
        elif ln.startswith("details partner lacp pdu"):
            section = "partner"
        elif ln.startswith("system mac address:") and section:
            sl[f"{section}_mac"] = ln.split(":", 1)[1].strip()
    return info


def _server1_bond() -> dict:
    p = _run(["ip", "netns", "exec", "Server1", "cat", "/proc/net/bonding/bond0"], check=False, poll=True)
    return parse_bonding(p.stdout) if p.returncode == 0 else {}


def _spine_bgp() -> dict:
    p = _run(["ip", "netns", "exec", SPINE, "vtysh", "-N", SPINE, "-c", "show ip bgp summary json"], check=False, poll=True)
    try:
        peers = (json.loads(p.stdout).get("ipv4Unicast") or {}).get("peers") or {}
    except ValueError:
        peers = {}
    return {ip: {"state": v.get("state"), "pfx_rcd": v.get("pfxRcd"), "uptime": v.get("peerUptime")} for ip, v in peers.items()}


def _spine_ecmp() -> list[str]:
    p = _run(["ip", "-n", SPINE, "-j", "route", "show", VLAN_SUBNET], check=False, poll=True)
    try:
        routes = json.loads(p.stdout or "[]")
    except ValueError:
        return []
    hops = []
    for r in routes:
        if r.get("gateway"):
            hops.append(r["gateway"])
        for nh in r.get("nexthops") or []:
            if nh.get("gateway"):
                hops.append(nh["gateway"])
    return hops


def _wait_converged(progress: Progress | None = None, timeout: float = 120.0) -> dict:
    t0 = time.time()
    res = {"iccp": False, "bond": False, "bgp": False}
    while time.time() - t0 < timeout:
        if not res["iccp"]:
            states = [_mclag_state(leaf) for leaf in LEAVES]
            if all(s.get("The MCLAG's keepalive is") == "OK" and s.get("MCLAG info sync is") == "completed" for s in states):
                res["iccp"] = True
                if progress:
                    progress.info(f"ICCP 会话建立：Leaf1 {states[0].get('Role')} / Leaf2 {states[1].get('Role')}"
                                  f"（{int(time.time() - t0)} 秒）")
        if not res["bond"]:
            b = _server1_bond()
            slaves = b.get("slaves") or {}
            aggs = {s.get("aggregator") for s in slaves.values()}
            if len(slaves) == 2 and len(aggs) == 1 and b.get("partner_mac") == LEAVES["Leaf1"]["sys_mac"]:
                res["bond"] = True
                if progress:
                    progress.info(f"Server1 bond0 两条成员进入同一聚合组，对端系统 MAC {b['partner_mac']}")
        if not res["bgp"]:
            peers = _spine_bgp()
            if len(peers) == 2 and all(v["state"] == "Established" for v in peers.values()):
                res["bgp"] = True
                if progress:
                    progress.info("Spine 与两台 Leaf 的 eBGP 均已 Established")
        if all(res.values()):
            break
        time.sleep(2)
    res["elapsed_s"] = int(time.time() - t0)
    return res


def smoke_test() -> list[dict]:
    pairs = [("Server1", GATEWAY_IP), ("Server1", "10.100.0.12"), ("Server1", "10.100.0.13"), ("Server2", "10.100.0.13"),
             ("Server1", SPINE_LO), ("Server3", SPINE_LO)]
    out = []
    for ns, ip in pairs:
        p = _run(["ip", "netns", "exec", ns, "ping", "-c", "3", "-i", "0.2", "-W", "1", ip], check=False, timeout=10)
        m = re.search(r"(\d+)% packet loss", p.stdout)
        out.append({"from": ns, "to": ip, "ok": p.returncode == 0, "loss": m.group(1) + "%" if m else "?"})
    return out


def setup(progress: Progress) -> dict:
    progress.total = 12
    guided = bool(os.environ.get("_WB_GUIDED"))
    progress.step("环境检查" if guided else "环境检查与自动修复")
    pf = preflight(fix=not guided, progress=progress, required_only=guided)
    bad = [c for c in pf["checks"] if c["required"] and not c["ok"]]
    if bad:
        raise LabError("环境检查未通过：" + "；".join(f"{c['msg']}（修复：{c['fix']}）" for c in bad))
    for c in pf["checks"]:
        if not c["required"] and not c["ok"]:
            progress.warn(c["msg"])

    progress.step("清理旧实验")
    owned = _lab_netns()
    clash = [ns for ns in LAB_NETNS if os.path.exists(f"/var/run/netns/{ns}") and ns not in owned]
    if clash:
        raise LabError(f"已存在同名命名空间 {', '.join(clash)}，且不是本实验创建的；"
                       "请先在第 1 页签删除它们或全量清空拓扑后再搭建")
    teardown(progress=None)

    progress.step("创建网络壳容器（固定系统 MAC）与 Server / Spine 命名空间")
    _create_holders()
    _create_netns()

    progress.step("按拓扑连线（9 条 veth）")
    _wire_links()

    progress.step("启动 Leaf1 / Leaf2（docker-sonic-vs）")
    for leaf in LEAVES:
        _start_leaf(leaf)

    progress.step("等待 SONiC 端口初始化（PortInitDone）")
    _wait_leaves_ready(list(LEAVES), progress=progress)

    progress.step("注入 iccpd / mclagdctl，并启动 mclagsyncd 与 iccpd")
    for leaf in LEAVES:
        _inject_mclag(leaf)

    progress.step("下发 SONiC 基础配置（端口 / PortChannel / VLAN / 接口 IP）")
    for leaf in LEAVES:
        _apply_base_config(leaf)

    progress.step("下发 MCLAG 配置（config mclag add / member add）")
    for leaf in LEAVES:
        _apply_mclag_config(leaf)

    progress.step("配置服务器（Server1 bond0 双归）与 Spine（FRR eBGP）")
    _setup_servers()
    _setup_spine()

    progress.step("配置 Leaf BGP 并保存配置（config save）")
    for leaf in LEAVES:
        _apply_leaf_bgp(leaf)
        _dexec(leaf, ["config", "save", "-y"], timeout=60)

    progress.step("等待 ICCP / LACP / BGP 收敛并冒烟测试")
    conv = _wait_converged(progress)
    smoke = smoke_test()
    for s in smoke:
        progress.info(f"ping {s['from']} → {s['to']}: {'通' if s['ok'] else '不通'}（丢包 {s['loss']}）")
    ok = all(conv[k] for k in ("iccp", "bond", "bgp")) and all(s["ok"] for s in smoke)
    _log_event("setup", "M-LAG 实验搭建完成" if ok else "M-LAG 实验已搭建，但部分收敛检查未通过")
    return {"converged": conv, "smoke": smoke, "ok": ok}


# ==================== 拆除 ====================

def lab_containers() -> list[dict]:
    fmt = "{{.Names}}\t{{.Label \"" + LABEL + "\"}}\t{{.Status}}"
    p = _run(["docker", "ps", "-a", "--filter", f"label={LABEL}", "--format", fmt], check=False, poll=True)
    out = []
    for ln in p.stdout.splitlines():
        parts = ln.split("\t")
        if len(parts) == 3:
            out.append({"name": parts[0], "role": parts[1], "status": parts[2], "running": parts[2].startswith("Up")})
    return out


def teardown(progress: Progress | None = None) -> dict:
    if progress:
        progress.total = 3
        progress.step("停止打流")
    probe_stop()
    ns_targets = _lab_netns()
    if progress:
        progress.step("删除 Leaf 与网络壳容器")
    names = {c["name"]: c["role"] for c in lab_containers()}
    for n in list(LEAVES) + [c["holder"] for c in LEAVES.values()]:
        if _run(["docker", "inspect", n], check=False, poll=True).returncode == 0:
            names.setdefault(n, "")
    leaves = [n for n, r in names.items() if r != "holder" and not n.endswith("-net")]
    holders = [n for n in names if n not in leaves]
    if leaves:
        _run(["docker", "rm", "-f"] + leaves, timeout=90)
    if holders:
        _run(["docker", "rm", "-f"] + holders, timeout=60)
    if progress:
        progress.step("删除 Server / Spine 命名空间")
    removed_ns = []
    for ns in sorted(ns_targets):
        if os.path.exists(f"/var/run/netns/{ns}"):
            topo.delete_netns(ns, force=True)
            removed_ns.append(ns)
    for fn in ["scenario.json", "netns.json"] + [f"probe-{fl['id']}.json" for fl in PROBE_FLOWS]:
        try:
            os.remove(os.path.join(STATE_DIR, fn))
        except OSError:
            pass
    if names or removed_ns:
        _log_event("teardown", "M-LAG 实验已拆除")
    return {"removed_containers": sorted(names), "removed_netns": removed_ns}


# ==================== 故障场景 ====================

def _find_link(leaf: str, eth: str):
    for lk in LINKS:
        if lk[0] == leaf and lk[1] == eth:
            return lk
    raise LabError(f"未知链路 {leaf}/{eth}")


def set_link(leaf: str, eth: str, up: bool):
    """拔/插网线：只操作 Leaf 侧 ethX，对端随之失去/恢复载波"""
    _find_link(leaf, eth)
    _hexec(leaf, ["ip", "link", "set", eth, "up" if up else "down"])


def toggle_link(leaf: str, eth: str, up: bool) -> dict:
    if leaf not in LEAVES:
        raise LabError(f"未知 Leaf: {leaf}")
    lk = _find_link(leaf, eth)
    _collect_begin()
    try:
        set_link(leaf, eth, up)
    finally:
        cmds = _collect_end()
    _log_event("link", f"{'插回' if up else '拔掉'}网线：{leaf}/{eth_to_port(eth)} ↔ {lk[3]}/{lk[4]}（{lk[5]}）")
    return {"ok": True, "cmds": cmds}


def _active_faults() -> dict:
    try:
        with open(os.path.join(STATE_DIR, "scenario.json"), "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save_faults(faults: dict):
    _ensure_state_dir()
    with open(os.path.join(STATE_DIR, "scenario.json"), "w", encoding="utf-8") as f:
        json.dump(faults, f, ensure_ascii=False)


def _power_on(leaf: str, progress: Progress | None = None):
    if not _container_running(leaf):
        _run(["docker", "start", leaf], timeout=60)
    _wait_leaves_ready([leaf], progress=progress)
    _ensure_mclag_procs(leaf, timeout=60)
    if progress:
        progress.info(f"{leaf} 的 mclagsyncd / iccpd 已运行，补回 BGP 配置")
    _apply_leaf_bgp(leaf)


def run_scenario(sid: str, restore: bool = False, progress: Progress | None = None) -> dict:
    sc = SCENARIOS.get(sid)
    if not sc:
        raise LabError(f"未知场景: {sid}")
    faults = _active_faults()
    _collect_begin()
    try:
        if sc["kind"] == "links":
            for leaf, eth in sc["links"]:
                set_link(leaf, eth, up=restore)
        elif sc["kind"] == "power":
            if restore:
                _power_on(sc["leaf"], progress)
            else:
                _run(["docker", "kill", sc["leaf"]], timeout=60)
        elif sc["kind"] == "iccpd" and not restore:
            _dexec(sc["leaf"], ["supervisorctl", "restart", "mclagsyncd", "iccpd"])
    finally:
        cmds = _collect_end()
    if restore or sc["kind"] == "iccpd":
        faults.pop(sid, None)
    else:
        faults[sid] = time.time()
    _save_faults(faults)
    _log_event("scenario", f"{'恢复' if restore else '触发'}：{sc['title']}")
    return {"ok": True, "scenario": sid, "restore": restore, "cmds": cmds, "active": sorted(faults)}


def restore_all(progress: Progress | None = None) -> dict:
    _collect_begin()
    try:
        for leaf in LEAVES:
            if not _container_running(leaf):
                if progress:
                    progress.info(f"{leaf} 未运行，重新上电")
                _power_on(leaf, progress)
        for leaf, eth, *_ in LINKS:
            set_link(leaf, eth, up=True)
        for leaf in LEAVES:
            _ensure_mclag_procs(leaf)
            peers = _dexec(leaf, ["vtysh", "-c", "show ip bgp summary json"], check=False, poll=True).stdout
            if '"peers"' not in peers:
                _apply_leaf_bgp(leaf)
    finally:
        cmds = _collect_end()
    _save_faults({})
    _log_event("scenario", "一键恢复全部链路与设备")
    return {"ok": True, "cmds": cmds, "active": []}


def scenario_catalog() -> list[dict]:
    faults = _active_faults()
    return [{"id": sid, "title": sc["title"], "kind": sc["kind"], "expect": sc["expect"], "active": sid in faults,
             "long_restore": sc["kind"] == "power"} for sid, sc in SCENARIOS.items()]


# ==================== 打流测收敛 ====================

def _probe_pidfile() -> str:
    return os.path.join(STATE_DIR, "probe.json")


def probe_start(pps: int = 200, subflows: int = 4) -> dict:
    probe_stop()
    _ensure_state_dir()
    procs = {}
    for i, fl in enumerate(PROBE_FLOWS):
        stats = os.path.join(STATE_DIR, f"probe-{fl['id']}.json")
        try:
            os.remove(stats)
        except OSError:
            pass
        cmd = [sys.executable, TRAFFIC_GEN, "--tx-scope", f"netns:{fl['src']}", "--sink-scope", f"netns:{fl['dst']}",
               "--dst-ip", fl["dst_ip"], "--dst-port", str(fl["port"]), "--base-sport", str(21000 + i * 10),
               "--flows", str(subflows), "--pps", str(pps), "--size", "64", "--seq", "--stats-file", stats]
        cmd_logger.log_command(cmd, returncode="BG", category="MCLAG")
        p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        procs[fl["id"]] = p.pid
    with open(_probe_pidfile(), "w", encoding="utf-8") as f:
        json.dump({"started": time.time(), "pps": pps, "subflows": subflows, "pids": procs}, f)
    _log_event("probe", f"开始打流：6 条流 × {subflows} 个子流，每条 {pps} pps")
    return probe_status()


def probe_stop() -> dict:
    path = _probe_pidfile()
    try:
        with open(path, "r", encoding="utf-8") as f:
            meta = json.load(f)
    except (OSError, ValueError):
        return probe_status()
    for pid in (meta.get("pids") or {}).values():
        try:
            os.killpg(int(pid), signal.SIGTERM)
        except (ProcessLookupError, PermissionError, ValueError):
            pass
    try:
        os.remove(path)
    except OSError:
        pass
    _log_event("probe", "停止打流")
    return probe_status()


def probe_status() -> dict:
    meta = {}
    try:
        with open(_probe_pidfile(), "r", encoding="utf-8") as f:
            meta = json.load(f)
    except (OSError, ValueError):
        pass
    running = False
    for pid in (meta.get("pids") or {}).values():
        try:
            os.kill(int(pid), 0)
            running = True
        except (ProcessLookupError, PermissionError, ValueError):
            pass
    flows = []
    for fl in PROBE_FLOWS:
        stats = {}
        try:
            with open(os.path.join(STATE_DIR, f"probe-{fl['id']}.json"), "r", encoding="utf-8") as f:
                stats = json.load(f)
        except (OSError, ValueError):
            pass
        flows.append({"id": fl["id"], "title": fl["title"], "stats": stats})
    return {"running": running, "started": meta.get("started"), "pps": meta.get("pps"), "subflows": meta.get("subflows"),
            "flows": flows}


# ==================== 状态汇总 ====================

def _dump_leaf(leaf: str, with_logs: bool) -> dict:
    args = ["python3", DUMP_IN_CONTAINER, "--domain", str(DOMAIN_ID), "--vlan", str(VLAN_ID)]
    if not with_logs:
        args.append("--no-logs")
    p = _dexec(leaf, args, check=False, poll=True, timeout=20)
    if p.returncode != 0 and "No such file" in (p.stderr or ""):
        _ensure_dump_script(leaf)
        p = _dexec(leaf, args, check=False, poll=True, timeout=20)
    if p.returncode != 0:
        return {"error": (p.stderr or p.stdout or "dump 失败").strip()[-400:]}
    try:
        return json.loads(p.stdout)
    except ValueError:
        return {"error": "dump 输出无法解析"}


def _iface_states_holder(leaf: str) -> dict:
    try:
        p = _hexec(leaf, ["ip", "-j", "link", "show"], check=False, poll=True)
        return {it["ifname"]: it for it in json.loads(p.stdout or "[]")}
    except (LabError, ValueError):
        return {}


def _iface_states_netns(ns: str) -> dict:
    p = _run(["ip", "-n", ns, "-j", "link", "show"], check=False, poll=True)
    try:
        return {it["ifname"]: it for it in json.loads(p.stdout or "[]")}
    except ValueError:
        return {}


def _if_up(info: dict | None) -> bool:
    if not info:
        return False
    flags = info.get("flags") or []
    return "UP" in flags and "LOWER_UP" in flags


def links_state() -> list[dict]:
    holders = {leaf: _iface_states_holder(leaf) for leaf in LEAVES}
    nets = {ns: _iface_states_netns(ns) for ns in LAB_NETNS if os.path.exists(f"/var/run/netns/{ns}")}
    out = []
    for leaf, lif, kind, peer, pif, role in LINKS:
        a = holders.get(leaf, {}).get(lif)
        b = holders.get(peer, {}).get(pif) if kind == "leaf" else nets.get(peer, {}).get(pif)
        out.append({"leaf": leaf, "leaf_if": lif, "port": eth_to_port(lif), "peer": peer, "peer_if": pif,
                    "peer_port": eth_to_port(pif) if kind == "leaf" else pif, "role": role,
                    "leaf_admin_up": bool(a) and "UP" in (a.get("flags") or []), "up": _if_up(a) and _if_up(b)})
    return out


def topology_info() -> dict:
    return {
        "leaves": LEAVES, "servers": SERVERS,
        "spine": {"name": SPINE, "asn": SPINE_ASN, "lo": SPINE_LO, "addrs": SPINE_ADDRS},
        "domain_id": DOMAIN_ID, "vlan": VLAN_ID, "gateway": GATEWAY_CIDR, "mclag_po": MCLAG_PO, "peer_link": PEER_LINK,
        "links": [{"leaf": l, "leaf_if": a, "port": eth_to_port(a), "peer": p, "peer_if": b,
                   "peer_port": eth_to_port(b) if k == "leaf" else b, "role": r}
                  for l, a, k, p, b, r in LINKS],
    }


def status(with_logs: bool = True) -> dict:
    containers = {c["name"]: c for c in lab_containers()}
    present = bool(containers)
    leaves: dict = {}
    servers: dict = {}
    spine: dict = {}
    links: list = []
    if present:
        running = [leaf for leaf in LEAVES if containers.get(leaf, {}).get("running")]
        with ThreadPoolExecutor(max_workers=2) as ex:
            futs = {leaf: ex.submit(_dump_leaf, leaf, with_logs) for leaf in running}
            for leaf, fut in futs.items():
                leaves[leaf] = fut.result()
        servers = {"Server1": {"bond": _server1_bond()}}
        spine = {"bgp": _spine_bgp(), "ecmp": _spine_ecmp()}
        links = links_state()
    return {"ok": True, "present": present, "containers": containers, "leaves": leaves, "servers": servers,
            "spine": spine, "links": links, "probe": probe_status(), "events": read_events(),
            "scenarios": scenario_catalog(), "topology": topology_info(), "ts": time.time()}


def brief(st: dict) -> list[str]:
    if not st.get("present"):
        return ["M-LAG 实验未搭建"]
    out = []
    for leaf in LEAVES:
        d = st["leaves"].get(leaf)
        if not d or d.get("error"):
            out.append(f"{leaf}: {d.get('error') if d else '容器未运行'}")
            continue
        ms = d["mclag"]["state"]
        appl, state = d["db"]["APPL_DB"], d["db"]["STATE_DB"]
        ka = ms.get("The MCLAG's keepalive is", "-")
        sess = state.get(f"MCLAG_TABLE|{DOMAIN_ID}", {}).get("oper_status", "-")
        pc_mac = next((ln["mac"] for ln in d["links"] if ln["ifname"] == MCLAG_PO), "-")
        gw_mac = appl.get(f"INTF_TABLE:{VLAN_IF}", {}).get("mac_addr", "")
        if gw_mac in ("", "00:00:00:00:00:00"):
            gw_mac = "系统 MAC"
        lag = appl.get(f"LAG_TABLE:{MCLAG_PO}", {})
        # VS 平台走 mclagsyncd 的 ACL 隔离分支：解除隔离时只删 ACL 表，规则键残留
        iso = "开启" if "ACL_TABLE_TABLE:mclag" in appl else "解除"
        out_ports = appl.get("ACL_RULE_TABLE:mclag:mclag", {}).get("OUT_PORTS", "-")
        acl_st = state.get("ACL_RULE_TABLE|mclag|mclag", {}).get("status", "-")
        bgp = "，".join(f"{p} {v.get('state')}" for p, v in (d.get("bgp") or {}).items()) or "无"
        out.append(f"{leaf}: 角色 {ms.get('Role', '-')} | keepalive {ka} | 会话 {sess} | "
                   f"{MCLAG_PO} MAC {pc_mac} | {VLAN_IF} MAC {gw_mac}")
        out.append(f"    {MCLAG_PO} {lag.get('oper_status', '-')} traffic_disable={lag.get('traffic_disable', '-')} | "
                   f"peer-link 隔离{iso}（OUT_PORTS {out_ports}，STATE {acl_st}）| "
                   f"同步 MAC {len(d['mclag']['mac'])} 条 ARP {len(d['mclag']['arp'])} 条 | BGP {bgp}")
    bond = (st.get("servers") or {}).get("Server1", {}).get("bond") or {}
    parts = [f"{n} {s.get('mii')} 聚合组 {s.get('aggregator')} 对端 {s.get('partner_mac')}"
             for n, s in (bond.get("slaves") or {}).items()]
    out.append(f"Server1 bond0（在用聚合组 {bond.get('active_aggregator')}）: " + "；".join(parts))
    sp = st.get("spine") or {}
    out.append("Spine: " + "，".join(f"{p} {v.get('state')}" for p, v in (sp.get("bgp") or {}).items())
               + f" | {VLAN_SUBNET} 下一跳 {sp.get('ecmp')}")
    down = [f"{lk['leaf']}/{lk['port']}↔{lk['peer']}/{lk['peer_port']}({lk['role']})" for lk in st.get("links", []) if not lk["up"]]
    out.append("断开的链路: " + ("，".join(down) if down else "无"))
    pr = st.get("probe") or {}
    if pr.get("running") or any(f["stats"] for f in pr.get("flows", [])):
        fl = []
        for f in pr.get("flows", []):
            s = f["stats"]
            subs = s.get("flows") or []
            dead = sum(1 for x in subs if (x.get("last_rx_age_ms") or 0) > PROBE_DEAD_MS) if pr.get("running") else 0
            fl.append(f"{f['id']} rx={s.get('rx', 0)} lost={s.get('lost', 0)} gap={s.get('max_gap_ms', 0)}ms"
                      + (f" dup={s['dup']}" if s.get("dup") else "") + (f" 断流 {dead}/{len(subs)}" if dead else ""))
        out.append(("打流中: " if pr.get("running") else "上次打流: ") + "；".join(fl))
    return out


# ==================== 命令行 ====================

def _run_with_progress(fn, progress: Progress) -> int:
    try:
        res = fn(progress=progress)
        ok = res.get("ok", True) if isinstance(res, dict) else True
        progress.done(ok, "完成" if ok else "已完成，但有检查未通过", result=res)
        return 0 if ok else 3
    except Exception as e:
        progress.done(False, str(e))
        return 2


def main():
    ap = argparse.ArgumentParser(description="双 docker-sonic-vs M-LAG 实验编排")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("setup", "teardown", "restore"):
        sp = sub.add_parser(name)
        sp.add_argument("--progress", default="")
    sub.add_parser("preflight")
    sp = sub.add_parser("status")
    sp.add_argument("--no-logs", action="store_true")
    sp.add_argument("--brief", action="store_true", help="输出中文摘要而非 JSON")
    sp = sub.add_parser("scenario")
    sp.add_argument("id", choices=sorted(SCENARIOS))
    sp.add_argument("--restore", action="store_true")
    sp.add_argument("--progress", default="")
    sp = sub.add_parser("probe")
    sp.add_argument("action", choices=["start", "stop", "status"])
    sp.add_argument("--pps", type=int, default=200)
    args = ap.parse_args()

    if args.cmd == "preflight":
        print(json.dumps(preflight(), ensure_ascii=False, indent=1))
        return 0
    if args.cmd == "status":
        if args.brief:
            print("\n".join(brief(status(with_logs=False))))
        else:
            print(json.dumps(status(with_logs=not args.no_logs), ensure_ascii=False))
        return 0
    if args.cmd == "probe":
        res = {"start": lambda: probe_start(args.pps), "stop": probe_stop, "status": probe_status}[args.action]()
        print(json.dumps(res, ensure_ascii=False, indent=1))
        return 0
    progress = Progress(args.progress)
    if args.cmd == "setup":
        return _run_with_progress(setup, progress)
    if args.cmd == "teardown":
        return _run_with_progress(teardown, progress)
    if args.cmd == "restore":
        return _run_with_progress(restore_all, progress)
    if args.cmd == "scenario":
        progress.total = 1
        progress.step(("恢复：" if args.restore else "触发：") + SCENARIOS[args.id]["title"])
        return _run_with_progress(lambda progress: run_scenario(args.id, args.restore, progress), progress)
    return 1


if __name__ == "__main__":
    sys.exit(main())
