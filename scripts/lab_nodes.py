#!/usr/bin/env python3
"""
工作台容器节点（第 1 页签新建）：sonic-vs 交换机与 Linux 主机
  sonic 节点：网络壳 <name>-net（--network none + sleep，持有网口与 dummy eth0 上的系统 MAC）
              + SONiC 容器 <name>（--network container:<name>-net，SONiC 重启时网口不丢）
  linux 节点：单个容器 <name>（--network none + sleep）
两类节点都在 /var/run/netns/<name> 挂命名空间句柄，内核侧操作统一走 ip netns exec <name> 与 WSL 自带工具；
ip netns exec 会重新挂载 /sys，监控计数读到的是容器自己的网口（nsenter -n 读到的是 WSL 的）。
"""

import json
import os
import re
import shlex
import subprocess
import sys
import threading
import time
import zlib

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)
import cmd_logger
import lab_config

LABEL = "sonic-lab.node"
OWNER_LABEL = "sonic-lab.owner"
SYSMAC_LABEL = "sonic-lab.sysmac"
MCLAG_LABEL = "sonic-lab.mclag"
SONIC_IMAGE = lab_config.get_str("MCLAG_VS_IMAGE", "docker-sonic-vs:latest")
# 句柄登记和命名空间句柄同生命周期，WSL 重启随 /run 一起清空；节点状态（FRR 快照、内核侧配置）要跨重启保留
STATE_DIR = "/run/sonic-lab-nodes"
NODE_STATE_DIR = "/var/lib/sonic-lab-nodes"
NETNS_DIR = "/var/run/netns"
NODE_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,19}$")
IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./:@-]{0,199}$")
SONIC_ETH_RE = re.compile(r"^eth([1-9]|[12][0-9]|3[0-2])$")
SONIC_PORT_COUNT = 32
# vslib 给每个前面板口建 hostif 都要一个转发口：lanemap.ini 里有的用 ethN，没有的找 v<端口名>，再没有就建失败。
# 冷启动时失败不致命，但 swss 热重启时 orchagent 会补建这些 hostif，syncd APPLY_VIEW 失败后 orchagent 直接退出
PORT_STUB_RE = re.compile(r"^vEthernet\d+$")
# 容器里加载不了内核模块（vrfmgrd 建 VRF 会报 Unknown device type），在 WSL 侧先加载；内建的 modprobe 直接成功
SONIC_KMODS = ("bridge", "8021q", "dummy", "tun", "vrf", "vxlan", "team")
RESERVED_NAMES = {"host", "default", "all"}
SLEEP_FOREVER = ["--entrypoint", "/bin/sleep"]
SLEEP_ARGS = ["2147483647"]
SONIC_MIN_MEM_MB = 700
READY_TIMEOUT = 180.0
# 连线 veth 的 MTU；vslib 会把 SONiC 侧 ethN 调成端口 MTU + 22，不能拿它当链路 MTU
LINK_MTU = 1500
_INV_TTL = 1.5


class NodeError(RuntimeError):
    pass


def eth_to_port(eth: str) -> str:
    return f"Ethernet{4 * (int(eth[3:]) - 1)}"


def port_stub(port: str) -> str:
    return "v" + port


def _run(cmd: list[str], cmds: list[str] | None = None, timeout: float = 30.0, check: bool = True,
         poll: bool = False) -> subprocess.CompletedProcess:
    if cmds is not None and not poll:
        cmds.append(cmd_logger.format_cmd_str(cmd))
    try:
        proc = cmd_logger.run_logged(cmd, category="LAB_NODE", timeout=timeout, is_poll=poll)
    except subprocess.TimeoutExpired:
        raise NodeError(f"命令超时 ({timeout}s): {cmd_logger.format_cmd_str(cmd)}")
    if check and proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise NodeError(f"{cmd_logger.format_cmd_str(cmd)} -> {err or f'rc={proc.returncode}'}")
    return proc


# ==================== 容器清单与节点类型 ====================
_inv_lock = threading.Lock()
_inv: dict = {"ts": 0.0, "data": None}


def inventory(force: bool = False) -> dict[str, dict] | None:
    """docker ps -a 的容器清单（名称 -> 镜像 / 运行态 / 标签）；docker 不可用时返回 None"""
    with _inv_lock:
        if not force and _inv["data"] is not None and time.time() - _inv["ts"] < _INV_TTL:
            return _inv["data"]
    fields = ["{{.Names}}", "{{.Image}}", "{{.State}}"] + [
        '{{.Label "%s"}}' % k for k in (LABEL, OWNER_LABEL, SYSMAC_LABEL, MCLAG_LABEL)
    ] + ["{{.Command}}"]
    try:
        p = subprocess.run(["docker", "ps", "-a", "--no-trunc", "--format", "\t".join(fields)],
                           capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if p.returncode != 0:
        return None
    data: dict[str, dict] = {}
    for ln in p.stdout.splitlines():
        parts = [x.strip().replace("<no value>", "") for x in (ln.split("\t") + [""] * 8)[:8]]
        if not parts[0]:
            continue
        data[parts[0]] = {
            "name": parts[0], "image": parts[1], "running": parts[2] == "running", "state": parts[2],
            "role": parts[3], "owner": parts[4], "sysmac": parts[5], "mclag": parts[6], "command": parts[7],
        }
    with _inv_lock:
        _inv.update(ts=time.time(), data=data)
    return data


def invalidate():
    with _inv_lock:
        _inv["data"] = None


def managed_nodes(inv: dict | None = None) -> dict[str, dict]:
    """工作台创建的容器节点：名称 -> {kind, image, net_owner, holder, sysmac}"""
    inv = inventory() if inv is None else inv
    out: dict[str, dict] = {}
    for c in (inv or {}).values():
        if c["role"] == "linux":
            out[c["name"]] = {"name": c["name"], "kind": "linux", "image": c["image"],
                              "net_owner": c["name"], "holder": "", "sysmac": ""}
        elif c["role"] == "holder" and c["owner"]:
            out[c["owner"]] = {"name": c["owner"], "kind": "sonic", "image": c["image"],
                               "net_owner": c["name"], "holder": c["name"], "sysmac": c["sysmac"]}
    return out


def stopped_nodes(inv: dict | None = None) -> list[str]:
    """网络容器没在运行的节点（WSL 重启后的样子：网口和句柄都没了，拓扑里不再显示）"""
    inv = (inventory(force=True) if inv is None else inv) or {}
    return sorted(nm for nm, mn in managed_nodes(inv).items() if not (inv.get(mn["net_owner"]) or {}).get("running"))


def _is_sonic_image(image: str) -> bool:
    return image.split("/")[-1].split(":")[0].split("@")[0] == "docker-sonic-vs"


def container_kind(name: str, inv: dict | None = None) -> str:
    """docker:<name> 的节点类型：sonic / linux / holder（网络壳）/ docker（其它外部容器）"""
    inv = (inventory() if inv is None else inv) or {}
    managed = managed_nodes(inv)
    if name in managed:
        return managed[name]["kind"]
    c = inv.get(name)
    if not c:
        return "docker"
    if c["role"] == "holder" or c["mclag"] == "holder":
        return "holder"
    # 改了入口的 sonic 镜像（如实验 B 没有 debian 时拿它跑 bash 当网络壳）里没有 SONiC，只算普通容器
    if c["mclag"] == "leaf" or (_is_sonic_image(c["image"]) and "supervisord" in c["command"]):
        return "sonic"
    return "docker"


def node_kind(scope: str) -> str:
    """host / netns / linux / sonic / docker"""
    if scope == "host":
        return "host"
    kind, _, name = scope.partition(":")
    if kind == "netns":
        return "netns"
    if kind == "docker" and name:
        return container_kind(name)
    return "unknown"


def is_managed(name: str, inv: dict | None = None) -> bool:
    return name in managed_nodes(inv)


def sonic_target(scope: str) -> str:
    """sonic 节点上执行 SONiC 命令的容器名；SONiC 未启动时报错"""
    name = scope.partition(":")[2]
    c = (inventory() or {}).get(name)
    if not c or not c["running"]:
        raise NodeError(f"{name} 的 SONiC 尚未启动：请先在第 1 页签点「启动 SONiC」")
    return name


# ==================== 命名空间句柄 ====================
_handles_lock = threading.Lock()
_handle_seen: dict[str, tuple[int, float]] = {}


def _handles_path() -> str:
    return os.path.join(STATE_DIR, "handles.json")


def registered_handles() -> set[str]:
    try:
        with open(_handles_path(), "r", encoding="utf-8") as f:
            return set(json.load(f))
    except (OSError, ValueError):
        return set()


def _save_handles(names: set[str]):
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = _handles_path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(sorted(names), f)
    os.replace(tmp, _handles_path())


def _ino(path: str) -> int | None:
    try:
        return os.stat(path).st_ino
    except OSError:
        return None


def _container_pid(cname: str) -> int:
    p = subprocess.run(["docker", "inspect", "-f", "{{.State.Pid}}", cname], capture_output=True, text=True, timeout=5)
    pid = p.stdout.strip()
    if p.returncode != 0 or not pid.isdigit() or int(pid) <= 0:
        raise NodeError(f"容器 {cname} 未运行")
    return int(pid)


def ensure_handle(name: str, cmds: list[str] | None = None) -> str:
    """保证 /var/run/netns/<name> 指向节点网络容器当前的命名空间（容器重建后自动重挂）"""
    path = os.path.join(NETNS_DIR, name)
    seen = _handle_seen.get(name)
    if seen and time.time() - seen[1] < 3.0 and _ino(path) == seen[0]:
        return path
    node = managed_nodes().get(name)
    if not node:
        raise NodeError(f"{name} 不是工作台创建的容器节点")
    with _handles_lock:
        pid = _container_pid(node["net_owner"])
        want = _ino(f"/proc/{pid}/ns/net")
        have = _ino(path)
        registered = registered_handles()
        if have != want:
            if have is not None:
                if name not in registered:
                    raise NodeError(f"{path} 已被同名命名空间占用，无法挂接容器节点 {name}")
                subprocess.run(["ip", "netns", "delete", name], capture_output=True, timeout=3)
            _run(["ip", "netns", "attach", name, str(pid)], cmds)
            have = _ino(path)
        if name not in registered:
            _save_handles(registered | {name})
    _handle_seen[name] = (have, time.time())
    return path


def release_handle(name: str, cmds: list[str] | None = None):
    if os.path.exists(os.path.join(NETNS_DIR, name)):
        _run(["ip", "netns", "delete", name], cmds, check=False)
    _handle_seen.pop(name, None)
    with _handles_lock:
        hs = registered_handles()
        if name in hs:
            hs.discard(name)
            _save_handles(hs)


def gc_handles(inv: dict | None = None) -> list[str]:
    """网络容器已删除 / 已停止的句柄会让旧命名空间连同网口一直留着，发现拓扑时顺手释放"""
    hs = registered_handles()
    if not hs:
        return []
    inv = inventory() if inv is None else inv
    if inv is None:
        return []
    managed = managed_nodes(inv)
    freed = []
    for name in sorted(hs):
        node = managed.get(name)
        owner = inv.get(node["net_owner"]) if node else None
        if not owner or not owner["running"]:
            release_handle(name)
            freed.append(name)
    return freed


def exec_prefix(scope: str) -> list[str]:
    """节点内核侧命令的执行前缀：工作台容器节点走句柄，外部容器沿用 docker exec"""
    if scope == "host":
        return []
    kind, _, name = scope.partition(":")
    if kind == "netns":
        return ["ip", "netns", "exec", name]
    if kind == "docker":
        if is_managed(name):
            ensure_handle(name)
            return ["ip", "netns", "exec", name]
        return ["docker", "exec", name]
    raise ValueError(f"不支持的空间类型: {kind}")


def present_eths(name: str) -> dict[str, int]:
    """sonic 节点网络壳里的 ethN 及其 ifindex"""
    p = subprocess.run(["ip", "-n", name, "-j", "link", "show"], capture_output=True, text=True, timeout=4)
    out: dict[str, int] = {}
    if p.returncode == 0 and p.stdout.strip():
        try:
            for item in json.loads(p.stdout):
                ifn = item.get("ifname", "")
                if SONIC_ETH_RE.match(ifn):
                    out[ifn] = int(item.get("ifindex") or 0)
        except ValueError:
            pass
    return out


def load_kmods():
    subprocess.run(["modprobe", "-a", *SONIC_KMODS], capture_output=True, timeout=20)


def sync_port_stubs(name: str, cmds: list[str] | None) -> int:
    """启动 SONiC 前对齐占位口：未连线的端口放一个没进程打开的 tap（无载波，端口保持 oper down），
    已连线的收回；返回新增个数"""
    p = subprocess.run(["ip", "-n", name, "-o", "link", "show"], capture_output=True, text=True, timeout=4)
    devs = set(re.findall(r"^\d+:\s+([^:@\s]+)", p.stdout or "", re.M))
    add, drop = [], []
    for n in range(1, SONIC_PORT_COUNT + 1):
        stub = port_stub(eth_to_port(f"eth{n}"))
        if f"eth{n}" in devs:
            if stub in devs:
                drop.append(stub)
        elif stub not in devs:
            add.append(stub)
    if add or drop:
        if cmds is not None:
            cmds.append(f"# {name}：未连线端口放 tap 占位口 vEthernetX（新增 {len(add)}、收回 {len(drop)}），32 个口才都能建成 hostif")
        batch = [f"tuntap add dev {s} mode tap" for s in add] + [f"link del {s}" for s in drop]
        subprocess.run(["ip", "-n", name, "-force", "-batch", "-"], input="\n".join(batch) + "\n",
                       capture_output=True, text=True, timeout=15)
    return len(add)


def port_stub_script(name: str) -> str:
    """模板脚本里 docker run 之前的一行，作用同 sync_port_stubs（新建的网络壳里只需要补）"""
    nm = shlex.quote(name)
    return (f"for _n in $(seq 1 {SONIC_PORT_COUNT}); do ip -n {nm} link show eth$_n >/dev/null 2>&1 || "
            f"ip -n {nm} tuntap add dev vEthernet$((4*(_n-1))) mode tap 2>/dev/null; done")


# ==================== 节点状态 ====================
def _state_path(name: str) -> str:
    return os.path.join(NODE_STATE_DIR, f"{name}.json")


def load_state(name: str) -> dict:
    for path in (_state_path(name), os.path.join(STATE_DIR, f"{name}.json")):
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            continue
    return {}


def save_state(name: str, st: dict):
    os.makedirs(NODE_STATE_DIR, exist_ok=True)
    tmp = _state_path(name) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, ensure_ascii=False)
    os.replace(tmp, _state_path(name))


_ready_cache: dict[str, float] = {}


def sonic_ready(name: str) -> bool:
    ts = _ready_cache.get(name)
    if ts and time.time() - ts < 15.0:
        return True
    p = subprocess.run(["docker", "exec", name, "redis-cli", "-n", "0", "exists", "PORT_TABLE:PortInitDone"],
                       capture_output=True, text=True, timeout=5)
    ok = p.returncode == 0 and p.stdout.strip() == "1"
    if ok:
        _ready_cache[name] = time.time()
    else:
        _ready_cache.pop(name, None)
    return ok


def describe(name: str, inv: dict | None = None) -> dict:
    """容器节点的类型 / 状态：sonic 为 created（只有网络壳）/ starting / ready，linux 为 running"""
    inv = inventory() if inv is None else inv
    node = managed_nodes(inv).get(name)
    if not node:
        return {}
    info = {"kind": node["kind"], "managed": True, "image": node["image"], "sysmac": node["sysmac"]}
    if node["kind"] == "sonic":
        c = (inv or {}).get(name)
        if not c or not c["running"]:
            info["state"] = "created"
        else:
            try:
                info["state"] = "ready" if sonic_ready(name) else "starting"
            except subprocess.TimeoutExpired:
                info["state"] = "starting"
    else:
        info["state"] = "running"
    return info


def mem_available_mb() -> int:
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for ln in f:
                if ln.startswith("MemAvailable:"):
                    return int(ln.split()[1]) // 1024
    except OSError:
        pass
    return 0


def list_images() -> list[dict]:
    p = subprocess.run(["docker", "images", "--format", "{{.Repository}}:{{.Tag}}\t{{.Size}}"],
                       capture_output=True, text=True, timeout=6)
    items = []
    seen = set()
    for ln in p.stdout.splitlines() if p.returncode == 0 else []:
        ref, _, size = ln.partition("\t")
        ref = ref.strip()
        if not ref or "<none>" in ref or ref in seen:
            continue
        seen.add(ref)
        items.append({"ref": ref, "size": size.strip(), "sonic": _is_sonic_image(ref)})
    items.sort(key=lambda x: (not x["sonic"], x["ref"]))
    return items


# ==================== 创建 / 启动 / 删除 ====================
def check_new_name(name: str) -> str:
    name = (name or "").strip()
    if not NODE_NAME_RE.match(name) or name.lower() in RESERVED_NAMES or name.endswith("-net"):
        raise NodeError("节点名需以字母开头，只含字母、数字、_ 和 -，最长 20 个字符，且不能以 -net 结尾")
    if os.path.exists(os.path.join(NETNS_DIR, name)):
        raise NodeError(f"已存在同名命名空间 netns:{name}：节点名在命名空间和容器之间必须唯一")
    inv = inventory(force=True)
    if inv is None:
        raise NodeError("docker 未运行，无法创建容器节点")
    for n in (name, f"{name}-net"):
        if n in inv and inv[n]["running"]:
            raise NodeError(f"已存在同名容器 {n}")
        if n in inv:
            # WSL 重启后网络壳停止、veth 全部消失，节点不再显示在拓扑里
            raise NodeError(f"已存在停止状态的同名容器 {n}（多半是 WSL 重启前建的节点）：点「一键清空拓扑」"
                            f"或在 WSL 里 docker rm -f {name} {name}-net 后再建")
    return name


def _pick_sysmac(name: str, inv: dict) -> str:
    used = {c["sysmac"].lower() for c in inv.values() if c["sysmac"]} | {"52:54:00:01:00:00", "52:54:00:02:00:00"}
    seed = zlib.crc32(name.encode("utf-8"))
    for i in range(512):
        v = (seed + i * 7919) & 0xFFFF
        mac = f"52:54:00:{(v >> 8) | 0x10:02x}:{v & 0xFF:02x}:00"
        if mac not in used:
            return mac
    raise NodeError("无法为节点分配唯一的系统 MAC")


def _remove_quiet(names: list[str]):
    if names:
        subprocess.run(["docker", "rm", "-f"] + names, capture_output=True, timeout=60)


def create_node(name: str, kind: str, image: str = "", sysmac: str = "") -> list[str]:
    name = check_new_name(name)
    if kind not in ("sonic", "linux"):
        raise NodeError(f"未知的容器节点类型: {kind}")
    image = (image or "").strip() or SONIC_IMAGE
    if not IMAGE_RE.match(image):
        raise NodeError(f"非法的镜像名: {image!r}")
    if kind == "sonic" and not _is_sonic_image(image):
        raise NodeError("sonic 节点必须用 docker-sonic-vs 镜像")
    if subprocess.run(["docker", "image", "inspect", image], capture_output=True, timeout=10).returncode != 0:
        raise NodeError(f"本机没有镜像 {image}：请先 docker pull 或 docker load")
    cmds: list[str] = []
    os.makedirs(STATE_DIR, exist_ok=True)
    try:
        if kind == "sonic":
            sysmac = (sysmac or "").strip().lower() or _pick_sysmac(name, inventory(force=True) or {})
            if not re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", sysmac):
                raise NodeError(f"非法的系统 MAC: {sysmac}")
            _run(["docker", "run", "-d", "--name", f"{name}-net", "--hostname", name, "--network", "none",
                  "--label", f"{LABEL}=holder", "--label", f"{OWNER_LABEL}={name}", "--label", f"{SYSMAC_LABEL}={sysmac}"]
                 + SLEEP_FOREVER + [image] + SLEEP_ARGS, cmds, timeout=60)
            invalidate()
            ensure_handle(name, cmds)
            # sonic-vs 的 start.sh 取 eth0 的 MAC 作为系统 MAC
            _run(["ip", "-n", name, "link", "add", "eth0", "address", sysmac, "type", "dummy"], cmds)
            _run(["ip", "-n", name, "link", "set", "eth0", "up"], cmds)
        else:
            _run(["docker", "run", "-d", "--name", name, "--hostname", name, "--network", "none",
                  "--label", f"{LABEL}=linux"] + SLEEP_FOREVER + [image] + SLEEP_ARGS, cmds, timeout=60)
            invalidate()
            ensure_handle(name, cmds)
        _run(["ip", "-n", name, "link", "set", "lo", "up"], cmds)
    except Exception:
        release_handle(name)
        _remove_quiet([name, f"{name}-net"])
        invalidate()
        raise
    save_state(name, {"bound": {}})
    return cmds


def require_managed(name: str, kind: str = "") -> dict:
    node = managed_nodes(inventory(force=True)).get(name)
    if not node:
        raise NodeError(f"{name} 不是工作台创建的容器节点")
    if kind and node["kind"] != kind:
        raise NodeError(f"{name} 不是 {kind} 节点")
    return node


def wait_ready(name: str, timeout: float = READY_TIMEOUT) -> int:
    t0 = time.time()
    _ready_cache.pop(name, None)
    while True:
        c = (inventory(force=True) or {}).get(name)
        if not c or not c["running"]:
            logs = subprocess.run(["docker", "logs", "--tail", "15", name], capture_output=True, text=True, timeout=10)
            raise NodeError(f"{name} 容器已退出：\n{(logs.stdout + logs.stderr).strip()}")
        if sonic_ready(name):
            return int(time.time() - t0)
        if time.time() - t0 > timeout:
            raise NodeError(f"等待 {name} 端口初始化（PortInitDone）超时（{int(timeout)} 秒）")
        time.sleep(2)


def record_bound(name: str) -> dict[str, int]:
    """记下 SONiC 启动时已在的 ethN：vslib 只在启动时把 EthernetX 绑到 ethN，之后新接或重建的线要重启才生效"""
    eths = present_eths(name)
    st = load_state(name)
    st["bound"] = eths
    save_state(name, st)
    return eths


def pending_eths(name: str, current: dict[str, int] | None = None) -> list[str]:
    bound = load_state(name).get("bound") or {}
    cur = present_eths(name) if current is None else current
    return sorted((e for e, idx in cur.items() if bound.get(e) != idx), key=lambda e: int(e[3:]))


def _after_start(name: str, cmds: list[str]):
    st = load_state(name)
    prev = st.get("bound") or {}
    eths = present_eths(name)
    # SONiC 端口默认 MTU 9100，而连线 veth 只有 1500：不对齐的话 OSPF 会因 MTU mismatch 卡在 ExStart
    new_ports = {eth_to_port(e): {"admin_status": "up", "mtu": str(LINK_MTU)} for e in eths if prev.get(e) is None}
    patch = {"DEVICE_METADATA": {"localhost": {"hostname": name}}}
    if new_ports:
        patch["PORT"] = new_ports
    _run(["docker", "exec", name, "sonic-cfggen", "-a", json.dumps(patch), "--write-to-db"], cmds)
    st["bound"] = eths
    save_state(name, st)


def start_sonic(name: str, cmds: list[str]) -> int:
    node = require_managed(name, "sonic")
    inv = inventory(force=True) or {}
    holder = inv.get(node["holder"])
    if not holder or not holder["running"]:
        raise NodeError(f"{name} 的网络壳 {node['holder']} 未运行，请删除该节点后重建")
    c = inv.get(name)
    if c and c["running"]:
        return 0
    mem = mem_available_mb()
    if mem and mem < SONIC_MIN_MEM_MB:
        raise NodeError(f"可用内存只有 {mem} MB，启动一台 sonic-vs 约需 600 MB：请先停掉其它 sonic 节点")
    load_kmods()
    sync_port_stubs(name, cmds)
    if c is None:
        _run(["docker", "run", "-d", "--privileged", "--name", name, "--label", f"{LABEL}=sonic",
              # 当前 nightly 镜像的 supervisord.conf 引用了该变量但镜像未定义，缺失时 supervisord 直接退出
              "-e", "BGPD_GRACEFUL_RESTART_ARG=",
              "--network", f"container:{node['holder']}", node["image"]], cmds, timeout=90)
    else:
        _run(["docker", "start", name], cmds, timeout=90)
    invalidate()
    secs = wait_ready(name)
    _after_start(name, cmds)
    return secs


def restart_sonic(name: str, cmds: list[str]) -> int:
    require_managed(name, "sonic")
    c = (inventory(force=True) or {}).get(name)
    if not c or not c["running"]:
        return start_sonic(name, cmds)
    _run(["docker", "exec", name, "config", "save", "-y"], cmds, timeout=90, check=False)
    load_kmods()
    sync_port_stubs(name, cmds)
    _run(["docker", "restart", "-t", "5", name], cmds, timeout=150)
    invalidate()
    secs = wait_ready(name)
    _after_start(name, cmds)
    return secs


def delete_node(name: str, cmds: list[str]):
    inv = inventory(force=True) or {}
    node = managed_nodes(inv).get(name)
    if not node:
        raise NodeError(f"{name} 不是工作台创建的容器节点")
    victims = [n for n in (name, node["holder"]) if n and n in inv]
    if victims:
        _run(["docker", "rm", "-f"] + victims, cmds, timeout=120)
    if os.path.exists(os.path.join(NETNS_DIR, name)):
        p = subprocess.run(["ip", "netns", "pids", name], capture_output=True, text=True, timeout=3)
        pids = [x.strip() for x in p.stdout.split() if x.strip().isdigit()]
        if pids:
            _run(["kill"] + pids, cmds, check=False)
    release_handle(name, cmds)
    subprocess.run(["rm", "-rf", f"/var/run/frr/{name}", f"/etc/frr/{name}", _state_path(name),
                    os.path.join(STATE_DIR, f"{name}.json")], capture_output=True)
    _ready_cache.pop(name, None)
    invalidate()
