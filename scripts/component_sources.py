"""固定源码清单。只读检查不启动 Git；只有显式 fetch 才能访问上游。"""

from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat
import tempfile


_ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class _Source:
    id: str
    label: str
    source: str
    version: str
    path: str
    markers: tuple[str, ...]
    scenes: tuple[str, ...] = ("sdk",)
    license: str = "待核实"
    sparse: tuple[str, ...] = ()


_SOURCES = (
    _Source("src_libteam", "宿主机 libteam", "https://github.com/jpirko/libteam.git",
            "36282dd3d685402fa179e2da4bef7d0c46ee3f9f", "src/libteam",
            ("configure.ac", "teamd/teamd_runner_lacp.c"), ("host",), "LGPL-2.1（详见文件头）"),
    _Source("src_buildimage", "SONiC Buildimage（iccpd 与 libteam 补丁）",
            "https://github.com/sonic-net/sonic-buildimage.git",
            "58b893e941f0dd37f7f1a232b26f9f3d35aead1d", "ref-src/sonic-buildimage",
            ("src/iccpd/configure.ac", "src/libteam/patch/series"), ("iccpd", "sdk"),
            sparse=("src/iccpd", "src/libteam")),
    _Source("src_swss", "SONiC SWSS", "https://github.com/sonic-net/sonic-swss.git",
            "b2dbefc33fb6d53cf7fab3b6aa7a483446f1c4bd", "src/sonic-swss",
            ("configure.ac", "mclagsyncd/mclaglink.cpp", "orchagent/portsorch.cpp"),
            license="Apache-2.0"),
    _Source("src_sairedis", "SONiC SAI Redis", "https://github.com/sonic-net/sonic-sairedis.git",
            "3e6c8a1620abd76a32f475da50761ceca02719d1", "src/sonic-sairedis",
            ("lib/sairedis.h", "meta/Meta.h"), license="Apache-2.0"),
    _Source("src_swss_common", "SONiC SWSS Common（VS）",
            "https://github.com/sonic-net/sonic-swss-common.git",
            "88889bcb051e1e03567b46d09bdaadefb72d11d1", "ref-src/sonic-swss-common-vs",
            ("gen_cfg_schema.py", "common/table.h")),
    _Source("src_sai", "SAI 头文件", "https://github.com/opencomputeproject/SAI.git",
            "5664fda1e55bc7d3ce95505c04b59e32f6d8c3a1", "ref-src/SAI",
            ("inc/sai.h", "meta/Makefile")),
    # setup-sonic-vs-sdk.sh 在本地生成提交；不能拿宿主机的 Git SHA 代替它。
    _Source("src_sonic_libteam", "容器版 libteam",
            "https://deb.debian.org/debian/pool/main/libt/libteam/",
            "Debian 1.31-1 + SONiC 补丁", "ref-src/sonic-libteam",
            ("configure.ac", "teamd/teamd_runner_lacp.c", "debian/changelog")),
)


def _regular(root, name):
    """关键文件及中间目录不能是链接，也不读 FIFO 等特殊文件。"""
    path = root
    for part in Path(name).parts[:-1]:
        path /= part
        if not stat.S_ISDIR(path.lstat().st_mode):
            return False
    info = (root / name).lstat()
    return stat.S_ISREG(info.st_mode) and info.st_size > 0


def _line(root, name):
    if not _regular(root, name):
        return b""
    with (root / name).open("rb") as stream:
        data = stream.read(4097)
        return data.strip() if len(data) <= 4096 else b""


def _head(spec, path):
    # 只解析标准 Git 元数据，不在用户仓库执行命令、解析配置或补取部分克隆对象。
    git = path / ".git"
    mode = git.lstat().st_mode
    if stat.S_ISREG(mode):
        # 仅接受研发仓对应的 gitlink，不能借 .git 文件指向任意外部目录。
        link = _line(path, ".git")
        if path != _ROOT / spec.path or not link.startswith(b"gitdir: "):
            return b""
        target = os.path.normpath(path / os.fsdecode(link[8:]))
        git = _ROOT / ".git/modules" / spec.path
        if str(git) != target or not _regular(_ROOT, git.relative_to(_ROOT) / "HEAD"):
            return b""
    elif not stat.S_ISDIR(mode):
        return b""
    if not all(stat.S_ISDIR((git / name).lstat().st_mode) for name in ("objects", "refs")):
        return b""
    head = _line(git, "HEAD")
    if head.startswith(b"ref: "):
        ref = head[5:]
        if b"\\" in ref or not ref.startswith(b"refs/heads/") or any(
                part in (b"", b".", b"..") for part in ref.split(b"/")):
            return b""
        try:
            head = _line(git, os.fsdecode(ref))
        except FileNotFoundError:
            head = b""
            if _regular(git, "packed-refs"):
                with (git / "packed-refs").open("rb") as stream:
                    for line in stream:
                        if line[40:].rstrip() == b" " + ref:
                            head = line[:40]
                            break
    return head if re.fullmatch(rb"[0-9a-f]{40}", head) else b""


def _check(spec, path):
    try:
        for directory in (path.parent, path):
            try:
                if not stat.S_ISDIR(directory.lstat().st_mode):
                    return "blocked", "路径为链接或非目录，已保留原文件"
            except FileNotFoundError:
                return "missing", "未准备源码"
        if not any(path.iterdir()):
            return "missing", "源码目录为空"
        head = _head(spec, path)
        if not head or not all(_regular(path, name) for name in spec.markers):
            return "blocked", "仓库或关键文件不完整，已保留原目录"
        if spec.id == "src_sonic_libteam":
            with (path / "debian/changelog").open("rb") as changelog:
                if changelog.readline(256).startswith(b"libteam (1.31-1) "):
                    return "ready", "本地基线为 Debian 1.31-1，请人工核对 SONiC 补丁"
            return "unknown", "本地生成的基线，请人工核实 Debian 版本与补丁"
        if head != spec.version.encode():
            return "blocked", "提交与指定版本不符，已保留原目录"
        return "ready", "HEAD 与指定版本一致，关键文件存在"
    except (FileNotFoundError, NotADirectoryError, ValueError):
        return "blocked", "仓库或关键文件不完整，已保留原目录"
    except OSError:
        return "unknown", "无法读取源码目录，请检查权限"


def fetchable_ids():
    return {spec.id for spec in _SOURCES if spec.id != "src_sonic_libteam"}


def catalog() -> list[dict]:
    """每次调用重新检查，包括离线复制到目标位置的仓库。"""
    rows = []
    for spec in _SOURCES:
        state, detail = _check(spec, _ROOT / spec.path)
        manual = spec.id == "src_sonic_libteam"
        hint = "从可信机器复制指定提交的完整工作树和独立 .git 目录到空目标，再复检。"
        if spec.sparse:
            hint += "须包含 src/iccpd 和 src/libteam/patch。"
        if manual:
            hint = "从可信机器复制已应用 Debian 和 SONiC 补丁的 1.31-1 基线仓库（含 .git），人工核对补丁。"
        rows.append(dict(id=spec.id, label=spec.label, source=spec.source,
                         version=spec.version, license=spec.license, path=spec.path,
                         scenes=list(spec.scenes), state=state, detail=detail, hint=hint,
                         action="fetch" if state == "missing" and not manual else ""))
    return rows


def _checkout(spec, run, stage):
    def git(*args):
        # 清空继承的 Git 配置、代理、凭据助手及模板；不向上发现父仓库。
        return run(["/usr/bin/env", "-i", "PATH=/usr/bin:/bin", "HOME=/dev/null",
                    "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
                    "GIT_DIR=.git", "GIT_WORK_TREE=.", "GIT_TERMINAL_PROMPT=0",
                    "GIT_ALLOW_PROTOCOL=https", "/usr/bin/git",
                    "-c", "core.hooksPath=/dev/null", "-c", "http.followRedirects=false",
                    "-c", "fetch.fsckObjects=true", *args], cwd=str(stage))

    git("init", "-q", "--template=")
    git("remote", "add", "origin", spec.source)
    if spec.sparse:
        git("sparse-checkout", "set", "--cone", *spec.sparse)
    git("fetch", "--depth=1", "--no-tags", "--no-recurse-submodules",
        "--no-auto-maintenance", "origin", spec.version)
    if git("rev-parse", "--verify", "FETCH_HEAD^{commit}").strip() != spec.version:
        raise RuntimeError("上游提交校验失败，未安装源码")
    git("checkout", "-q", "--detach", "--no-recurse-submodules", spec.version)
    if _check(spec, stage)[0] != "ready":
        raise RuntimeError("临时仓库版本或关键文件校验失败，未安装源码")


def fetch(key, run):
    """仅在目标不存在或为空时发布，run 的取消或失败直接向上传递。"""
    spec = next((item for item in _SOURCES if item.id == key), None)
    if spec is None or spec.id == "src_sonic_libteam":
        raise RuntimeError("该源码不支持自动准备")
    dst = _ROOT / spec.path
    state, detail = _check(spec, dst)
    if state == "ready":
        return
    if state != "missing":
        raise RuntimeError(detail)
    try:
        dst.parent.mkdir(exist_ok=True)
        # 在 Linux/WSL 上固定父目录，避免下载期间目录被替换导致写入或清理到别处。
        fd = os.open(dst.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            with tempfile.TemporaryDirectory(prefix=".source-", dir=f"/proc/self/fd/{fd}") as tmp:
                stage = Path(tmp) / "checkout"
                stage.mkdir()
                _checkout(spec, run, stage)
                if not os.path.samestat(os.fstat(fd), dst.parent.lstat()) or _check(spec, dst)[0] != "missing":
                    raise RuntimeError("准备期间目标已变化，已保留原目录")
                # 同一文件系统原子改名。即使最后一刻写入，内核也拒绝替换非空目录或文件。
                os.rename(stage, dst.name, dst_dir_fd=fd)
        finally:
            os.close(fd)
    except OSError:
        raise RuntimeError("无法准备源码，请检查目录、权限和剩余空间") from None
