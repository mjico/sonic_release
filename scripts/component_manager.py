"""Read-only local inventory and single-flight, explicitly approved preparation jobs."""
import copy
from contextlib import nullcontext
import gzip
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import tempfile
import threading
import time

import cmd_logger
import component_image
import component_sources
import lab_config
import mclag_vs_lab
import op_logger


SCENES = {
    "all": "全部组件（含可选开发工具）", "base": "基础环境", "lab_a": "实验 A · LACP",
    "lab_b_vs": "实验 B · SONiC", "lab_c": "实验 C · M-LAG", "lldp_vs": "LLDP 双 VS",
    "vxlan_dc": "数据中心 VXLAN", "l2_dc_vlan": "二层 VLAN", "sonic": "SONiC 节点",
    "custom": "自定义模板 / 容器", "host": "宿主机 teamd 开发", "iccpd": "iccpd 编译",
    "sdk": "SONiC SDK", "swss": "SWSS 编译", "teamd": "容器版 teamd 编译",
    "endpoints": "模拟端点", "tests": "自动化测试工具", "issu": "ISSU 基础环境",
    "physical": "物理设备只读客户端", "routing": "动态路由 · FRR",
}
VS = ("lab_b_vs", "lab_c", "lldp_vs", "sonic")
SDK = ("sdk", "teamd", "swss")
ROOT = Path(lab_config.REPO_ROOT)
DOCKER_HINT = ("# Ubuntu / Debian：先确认未使用 Docker Desktop 或其他发行版\n"
               "sudo apt update && sudo apt install docker.io\n"
               "sudo systemctl start docker\ndocker info")
BUILD_PACKAGES = ("build-essential autoconf automake libtool pkg-config file patch "
                  "libnl-3-dev libnl-genl-3-dev libnl-route-3-dev")


def _probe(*argv):
    try:
        return subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=4).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _installed(image):
    return _probe("docker", "image", "inspect", "--", image)


def _iccpd():
    try:
        return mclag_vs_lab._iccpd_ok()[0]
    except (OSError, subprocess.SubprocessError):
        return False


def _ready(rows):
    return all(row["state"] == "ready" for row in rows)


def _team_supported():
    if Path("/sys/module/team").is_dir():
        return True
    for path, reader in (("/proc/config.gz", gzip.open), ("/boot/config-" + os.uname().release, open)):
        try:
            with reader(path, "rt") as config:
                for line in config:
                    if line.strip() == "# CONFIG_NET_TEAM is not set":
                        return False
                    if line.startswith("CONFIG_NET_TEAM="):
                        return True
        except OSError:
            continue
    return None


def catalog(scene, images=()):
    if scene not in SCENES or len(images) > 32 or any(
            not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._/:@-]{0,254}", img) for img in images):
        raise ValueError("未知场景、镜像格式不正确或单次超过 32 个镜像")
    rows = []
    all_items = scene == "all"

    def add(key, label, ready, detail, hint="", **extra):
        rows.append(dict(id=key, label=label, state="ready" if ready else "missing",
                         detail="本机已就绪" if ready else detail, hint=hint, **extra))

    def tools(key, label, names, packages):
        missing = [t for t in names.split() if not shutil.which(t)]
        add(key, label, not missing, "缺少 " + "、".join(missing),
            "sudo apt update && sudo apt install " + packages)
        return not missing

    if scene not in (*SDK, "iccpd", "host"):
        add("root", "工作台权限", os.geteuid() == 0, "网络实验需要 root",
            "sudo python3 -B scripts/wsl-syslog-web.py --host 127.0.0.1")
        tools("ip", "网络命名空间", "ip", "iproute2")
    if all_items or scene in ("base", "tests"):
        tools("diagnostics", "连通性与抓包", "ping tcpdump", "iputils-ping tcpdump")
        add("syslog", "系统日志（独立于工作台操作日志）",
            lab_config.resolve_syslog_paths()[0] or shutil.which("journalctl"),
            "没有找到系统日志文件或 journalctl", "sudo apt install rsyslog\nsudo systemctl start rsyslog")
    if all_items or scene == "endpoints":
        tools("sandbox", "隔离模拟工具", "bridge unshare", "iproute2 util-linux")
        add("setns", "Python 网络命名空间", hasattr(os, "setns") and hasattr(os, "CLONE_NEWNET"),
            "端点模拟需要 Linux Python 3.12+", "sudo python3.12 -B scripts/wsl-syslog-web.py --host 127.0.0.1")
    if all_items or scene == "physical":
        tools("ssh", "OpenSSH 客户端（不连接设备）", "ssh", "openssh-client")
    if all_items or scene in ("lab_a", "l2_dc_vlan", "lab_b_vs"):
        tools("lacp", "宿主机 LACP", "teamd teamdctl", "libteam-utils")
        support = _team_supported()
        if support is not None or all_items:
            add("team_kernel", "内核 CONFIG_NET_TEAM", support, "未启用或无法确认 team 驱动",
                "# Linux：sudo modprobe team；若内核缺少驱动，需更换支持 NET_TEAM 的内核。\n"
                "# WSL：sudo bash scripts/build-wsl-kernel.sh，按提示设置 .wslconfig；\n"
                "# 保存所有 WSL 会话后在 PowerShell 运行 wsl --shutdown，再启动工作台。")
            if support is None:
                rows[-1]["state"] = "unknown"
    if all_items or scene in VS or images or scene == "issu":
        tools("links", "端口与网络空间工具", "ethtool nsenter", "ethtool util-linux")
    if all_items or scene in ("lab_c", "routing"):
        frr = Path(lab_config.resolve_frr_bin_dir()) / "bgpd"
        daemons = ["bgpd"] if scene == "lab_c" else ["bgpd", "ospfd", "zebra"]
        add("frr", "FRR", all((frr.parent / d).is_file() for d in daemons) and shutil.which("vtysh"),
            "请检查 " + " / ".join([*daemons, "vtysh"]), "sudo apt update && sudo apt install frr")
    if all_items or scene == "lab_c":
        required = mclag_vs_lab.REQUIRED_MODULES
        missing = [m for m in required if not mclag_vs_lab._module_loaded(m)]
        add("modules", "实验 C 内核模块", not missing, "未加载：" + " ".join(missing),
            "sudo modprobe -a " + " ".join(missing) +
            "\n# WSL 缺模块时：手动执行 sudo bash scripts/build-wsl-kernel.sh，按提示设置 .wslconfig；"
            "保存其他会话后在 PowerShell 运行 wsl --shutdown，再重启工作台。")

    vs = lab_config.get_str("MCLAG_VS_IMAGE", component_image.TARGET)
    sdk = lab_config.get_str("SONIC_VS_SDK_IMAGE", "sonic-vs-sdk:bookworm")
    docker = sdk_ok = False
    if all_items or images or scene in (*VS, *SDK, "issu"):
        docker = _probe("docker", "info")
        add("docker", "Docker 引擎", docker, "请检查安装、权限与服务状态", DOCKER_HINT)
        if all_items or scene in SDK:
            sdk_ok = docker and _installed(sdk)
        if all_items or scene == "lab_c" or (scene in VS and not images) or vs in images or (scene in SDK and not sdk_ok):
            info = component_image.inspect_image()
            cache = Path(lab_config.get_str("SONIC_VS_CACHE_DIR", "/var/tmp/sonic"))
            try:
                free = shutil.disk_usage(cache if cache.exists() else cache.parent).free / 2**30
                info["detail"] += f" · 缓存盘可用 {free:.1f} GiB"
            except OSError:
                pass
            rows.append(dict(id="vs_" + (info["action"] or "image"), label="SONiC VS 镜像",
                             scenes=list(VS), license="见镜像内各软件包许可", path=str(cache), **info))
            if info["action"] == "download":
                tools("curl", "HTTPS 下载", "curl", "curl ca-certificates")
        for i, name in enumerate(dict.fromkeys(images)):
            if name != vs:
                add(f"local_{i}", "本地镜像 " + name, docker and _installed(name),
                    "自定义镜像不从网络自动获取", "# 管理员核对来源、标签与校验值后手工导入\n"
                    "docker load -i /path/to/verified-image.tar\ndocker image ls")

    runtime = all_items or scene == "lab_c"
    built = runtime and _iccpd()
    if built:
        add("static_iccpd", "iccpd + mclagdctl", True, "")
    build = all_items or scene == "iccpd" or (runtime and not built)
    if build or all_items or scene in (*SDK, "host"):
        sources = {row["id"]: row for row in component_sources.catalog()}
        wanted = set()
        if build:
            wanted.add("src_buildimage")
        if all_items or scene == "host":
            wanted.add("src_libteam")
        if all_items or scene in SDK:
            if not sdk_ok:
                wanted.update(("src_sairedis", "src_sai", "src_swss_common"))
            if all_items or scene in ("swss", "sdk"):
                wanted.add("src_swss")
            team = sources["src_sonic_libteam"]
            if team["state"] != "ready":
                wanted.add("src_buildimage")
            wanted.add("src_sonic_libteam")
            if team["state"] == "missing":
                team["hint"] = "由下方 SDK 步骤从 Debian 源包和 SONiC 补丁生成，或离线复制完整仓库。"
        selected = [row for key, row in sources.items() if key in wanted]
        if any(row["action"] == "fetch" for row in selected):
            tools("git", "源码获取工具", "git", "git ca-certificates")
        rows.extend(selected)
        if all_items or scene == "host":
            prefix = Path(lab_config.get_str("LIBTEAM_PREFIX", "/opt/libteam-dev"))
            add("host_build", "私有 teamd（可选）", os.access(prefix / "bin/teamd", os.X_OK),
                "会停止现有 teamd，仅限维护窗口手动执行",
                "sudo bash scripts/build-teamd.sh")
        if build:
            available = tools("compile", "静态编译工具", "gcc make autoconf automake libtoolize pkg-config file patch",
                              BUILD_PACKAGES)
            libs = _probe("pkg-config", "--exists", "libnl-3.0", "libnl-genl-3.0", "libnl-route-3.0")
            add("libnl", "libnl 开发包", libs, "缺少 libnl 开发依赖", "sudo apt install " + BUILD_PACKAGES)
        if runtime and not built:
            can_build = available and libs and sources["src_buildimage"]["state"] == "ready"
            add("static_iccpd", "iccpd + mclagdctl", False, "缺少镜像内置或本机静态产物",
                "先准备上方编译依赖，再复检。编译会更新构建缓存和安装目录，不部署到节点。",
                path=lab_config.get_str("ICCPD_PREFIX", "/opt/iccpd-dev"), action="build" if can_build else "")
        if all_items or scene in SDK:
            need_team = team["state"] == "missing"
            tools_ok = not need_team or tools("sdk_tools", "容器版 libteam 生成工具",
                                              "git curl tar xz patch", "git curl tar xz-utils patch")
            inputs = {"src_sai", "src_swss_common", "src_sairedis"} if not sdk_ok else set()
            inputs.add("src_buildimage" if need_team else "src_sonic_libteam")
            can_prepare = (docker and tools_ok and (not sdk_ok or need_team)
                           and (sdk_ok or any(r["id"].startswith("vs_") and r["state"] == "ready" for r in rows))
                           and _ready(sources[k] for k in inputs))
            add("sdk_build", "SDK 与容器版 libteam", sdk_ok and team["state"] == "ready",
                "使用本机 VS、Debian 软件源和固定源码构建；仅在临时容器安装 SDK 包",
                "先准备 VS 及所需源码，复检后确认构建；已有 SDK 只补缺失的容器版 libteam。",
                action="sdk" if can_prepare else "", version=sdk,
                source="Debian Bookworm / SONiC + libteam 1.31-1")
    return rows


class Manager:
    def __init__(self, build_lock=nullcontext):
        self.build_lock = build_lock
        self.lock = threading.Lock()
        self.job = {}
        self.stop = threading.Event()

    def status(self):
        with self.lock:
            return copy.deepcopy(self.job)

    def inspect(self, params):
        if params.get("job_only") == ["1"]:
            return dict(ok=True, job=self.status())
        rows = catalog(params.get("scene", ["all"])[0], params.get("image", []))
        return dict(ok=True, scenes=SCENES, items=rows, job=self.status(), ready=_ready(rows))

    def cancel(self, body):
        with self.lock:
            if (set(body) != {"id"} or self.job.get("id") != body["id"]
                    or not self.job.get("cancellable")):
                raise ValueError("任务已变更或当前步骤不可取消")
            self.stop.set()
            self.job.update(cancellable=False, stage="等待撤销当前准备步骤")
            return copy.deepcopy(self.job)

    def start(self, body):
        ids = body.get("ids")
        digest = body.get("approved_digest", "")
        allowed = component_sources.fetchable_ids() | {"vs_download", "vs_verify", "vs_import", "static_iccpd", "sdk_build"}
        if (set(body) - {"confirmed", "ids", "approved_digest"} or body.get("confirmed") is not True
                or not isinstance(ids, list) or not 1 <= len(ids) <= 12
                or not all(isinstance(key, str) and key in allowed for key in ids) or len(set(ids)) != len(ids)
                or not isinstance(digest, str) or (digest and ("vs_import" not in ids
                                                             or not re.fullmatch("[a-fA-F0-9]{64}", digest)))):
            raise ValueError("请确认有效的组件准备计划")
        with self.lock:
            if self.job.get("running"):
                raise ValueError("组件任务执行中")
            self.stop.clear()
            job = self.job = dict(id=secrets.token_hex(8), running=True, stage="复核准备计划",
                                  steps=[], cancellable=False, ok=False)
            thread = threading.Thread(target=op_logger.worker(self._execute, job),
                                      args=(job, ids, digest), daemon=True)
            try:
                thread.start()
            except RuntimeError:
                job.update(running=False, error="无法启动任务")
                raise
            return copy.deepcopy(job)

    def _progress(self, message):
        with self.lock:
            job = self.job
            job["stage"] = message
            job["steps"].append(message)
            op_logger.event("progress", job_id=job["id"], code=job.get("code"), step=len(job["steps"]))

    def _run(self, argv, *, cwd=None):
        if self.stop.is_set():
            raise RuntimeError("任务取消")
        started = time.monotonic()
        # Commands are fixed by the backend. Never stream stderr, environment or URLs to the UI/logs.
        with tempfile.TemporaryFile() as out, subprocess.Popen(
                argv, cwd=cwd or ROOT, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.DEVNULL,
                env=dict(os.environ, _WB_GUIDED="prepare", _WB_CMD_LOGGED="1"), start_new_session=True) as proc:
            while proc.poll() is None:
                if self.stop.wait(.25) or time.monotonic() - started > 3600:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait()
                    raise RuntimeError("准备已取消或超时，请检查本机状态后复检")
            cmd_logger.log_command("组件准备：" + self.job["code"], proc.returncode,
                                   duration_ms=(time.monotonic() - started) * 1000, category="COMPONENT")
            if proc.returncode:
                raise RuntimeError(f"准备命令返回 {proc.returncode}，请检查依赖、网络和磁盘空间后复检")
            out.seek(0)
            return out.read(65536).decode(errors="replace")

    def _execute(self, job, ids, digest):
        result = {}
        try:
            rows = component_sources.catalog() if set(ids) <= component_sources.fetchable_ids() else catalog("all")
            allowed = {row["id"]: row for row in rows if row.get("action")}
            if not all(key in allowed for key in ids):
                raise ValueError("组件状态已变化或操作不允许，请复检后重新确认")
            for key in ids:
                row = allowed[key]
                action = row["action"]
                with self.lock:
                    if self.stop.is_set():
                        raise RuntimeError("任务取消")
                    job.update(code=action.upper(), cancellable=action in ("download", "fetch"))
                self._progress("准备 " + row["label"])
                if action == "fetch":
                    component_sources.fetch(key, self._run)
                elif action in ("download", "verify", "import"):
                    component_image.prepare(action, self._run, self._progress, digest if action == "import" else "")
                elif action == "build":
                    with self.build_lock():
                        self._run(["bash", "scripts/build-iccpd.sh", "--full"])
                        if not _iccpd():
                            raise RuntimeError("静态产物检查未通过，请检查编译配置")
                elif action == "sdk":
                    with self.build_lock():
                        self._run(["bash", "scripts/setup-sonic-vs-sdk.sh"])
                        if not _installed(row["version"]):
                            raise RuntimeError("未检测到 SDK 镜像，请检查 Docker 与软件源")
                self._progress(row["label"] + " · 步骤完成")
            result.update(ok=True, stage="准备结束，请复检")
        except (RuntimeError, ValueError) as exc:
            result.update(error=str(exc), stage="准备失败")
        except Exception:
            result.update(error="请检查权限、工具与磁盘空间后复检", stage="准备失败", code="INTERNAL")
        finally:
            with self.lock:
                if self.stop.is_set():
                    result = dict(ok=False, cancelled=True, code="CANCELLED", stage="已停止，请复检已完成步骤")
                job.update(running=False, cancellable=False, **result)
