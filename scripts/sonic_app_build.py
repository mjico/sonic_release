#!/usr/bin/env python3
"""SONiC 协议组件与 VS 镜像编译、补丁差异、命令回显、在线热更与回退管理。"""

import argparse
from contextlib import contextmanager
import copy
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time

import cmd_logger
import op_logger
import lab_config
import lab_nodes
import mclag_vs_lab as ml
import sonic_node_cfg as scfg

HERE = Path(__file__).resolve().parent
REPO_ROOT = Path(lab_config.REPO_ROOT)
PATCHES_DIR = REPO_ROOT / "patches"
DEFAULT_STATE_ROOT = Path("/var/lib/sonic-lab-builds")
IMAGE_BUILD_SCRIPT = HERE / "build-sonic-image.sh"
SDK_SETUP_SCRIPT = HERE / "setup-sonic-vs-sdk.sh"

SOURCE_EXTS = {".c", ".cc", ".cpp", ".h", ".hpp", ".am", ".ac", ".in", ".sh", ".lua"}

APPS = {
    "iccpd": {
        "id": "iccpd",
        "title": "iccpd / M-LAG（iccpd + mclagdctl）",
        "protocol": "M-LAG",
        "supported": True,
        "priority": "P0",
        "stage": "已启用（静态编译）",
        "src_env": "ICCPD_SRC_SUBDIR",
        "src_default": "ref-src/sonic-buildimage/src/iccpd",
        "src_subpath": "",
        "build_dir_env": "ICCPD_BUILD_DIR",
        "build_dir_default": "/root/src/iccpd",
        "build_subdir": "",
        "prefix_env": "ICCPD_PREFIX",
        "prefix_default": "/opt/iccpd-dev",
        "patch_prefix": "iccpd-",
        "binaries": ("iccpd", "mclagdctl"),
        "primary_bin": "iccpd",
        "static_required": True,
        "requires_mclag": True,
        "container_dir": "/usr/bin",
        "build_script": "build-iccpd.sh",
        "build_script_args": (),
        "daemons": ("mclagsyncd", "iccpd"),
        "description": "静态编译 iccpd 与 mclagdctl，支持在线备份、逐台替换、协调重启 mclagsyncd + iccpd、M-LAG 收敛校验与失败自动回退。",
    },
    "mclagsyncd": {
        "id": "mclagsyncd",
        "title": "mclagsyncd / M-LAG 状态同步（sonic-swss）",
        "protocol": "M-LAG",
        "supported": True,
        "priority": "P1",
        "stage": "已启用（SDK 同源编译）",
        "src_env": "SONIC_SWSS_SRC_DIR",
        "src_default": "src/sonic-swss",
        "src_subpath": "mclagsyncd",
        "build_dir_env": "SONIC_SWSS_BUILD_DIR",
        "build_dir_default": "/root/src/sonic-swss",
        "build_subdir": "mclagsyncd",
        "prefix_env": "MCLAGSYNCD_PREFIX",
        "prefix_default": "/opt/sonic-dev/mclagsyncd/usr",
        "patch_prefix": "mclagsyncd-",
        "binaries": ("mclagsyncd",),
        "primary_bin": "mclagsyncd",
        "static_required": False,
        "requires_mclag": True,
        "container_dir": "/usr/bin",
        "build_script": "build-swss-app.sh",
        "build_script_args": ("mclagsyncd",),
        "daemons": ("mclagsyncd", "iccpd"),
        "description": "在 sonic-vs-sdk:bookworm 同源环境增量编译 mclagsyncd，支持在线替换、协调重启 mclagsyncd + iccpd 与自动回退。",
    },
    "teamd": {
        "id": "teamd",
        "title": "teamd / LACP（SONiC 容器版 libteam 1.31 + 17 补丁）",
        "protocol": "LACP",
        "supported": True,
        "priority": "P1",
        "stage": "已启用（SDK 同源编译；宿主机实验 A 仍用 build-teamd.sh）",
        "src_env": "SONIC_TEAMD_SRC_DIR",
        "src_default": "ref-src/sonic-libteam",
        "src_subpath": "",
        "build_dir_env": "SONIC_TEAMD_BUILD_DIR",
        "build_dir_default": "/root/src/sonic-libteam",
        "build_subdir": "",
        "prefix_env": "SONIC_TEAMD_PREFIX",
        "prefix_default": "/opt/sonic-dev/teamd/usr",
        "extra_lib_dir": "/opt/sonic-dev/teamd/lib/x86_64-linux-gnu",
        "container_lib_dir": "/lib/x86_64-linux-gnu",
        "patch_prefix": "teamd-",
        "binaries": ("teamd", "teamdctl"),
        "primary_bin": "teamd",
        "static_required": False,
        "requires_mclag": False,
        "container_dir": "/usr/bin",
        "build_script": "build-sonic-teamd.sh",
        "build_script_args": (),
        "daemons": ("teammgrd", "teamsyncd"),
        "description": "基于 Debian libteam 1.31-1 与 17 个 SONiC 官方补丁（含 -r/-w 热启动参数）编译 teamd/teamdctl/libteam.so.5，支持在线更新容器 LACP 守护进程。",
    },
    "orchagent": {
        "id": "orchagent",
        "title": "orchagent / SONiC 核心编排（sonic-swss）",
        "protocol": "SWSS",
        "supported": True,
        "priority": "P2",
        "stage": "已启用（SDK 同源编译 + SWSS 热重启升级）",
        "src_env": "SONIC_SWSS_SRC_DIR",
        "src_default": "src/sonic-swss",
        "src_subpath": "orchagent",
        "build_dir_env": "SONIC_SWSS_BUILD_DIR",
        "build_dir_default": "/root/src/sonic-swss",
        "build_subdir": "orchagent",
        "prefix_env": "ORCHAGENT_PREFIX",
        "prefix_default": "/opt/sonic-dev/orchagent/usr",
        "patch_prefix": "orchagent-",
        "binaries": ("orchagent", "routeresync", "orchagent_restart_check"),
        "primary_bin": "orchagent",
        "static_required": False,
        "requires_mclag": False,
        "container_dir": "/usr/bin",
        "build_script": "build-swss-app.sh",
        "build_script_args": ("orchagent",),
        "daemons": ("orchagent", "syncd"),
        "description": "在 sonic-vs-sdk:bookworm 编译 orchagent，部署时自动通过 SWSS Warm-Restart 无损替换并校验 ASIC_DB 与 PortInitDone。",
    },
}


def _now_str() -> str:
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _fmt_mtime(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _atomic_json(path: Path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)


def _read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return copy.deepcopy(default)


def require_supported_app(app_id: str) -> dict:
    spec = APPS.get(app_id)
    if not spec:
        raise ValueError(f"未知编译组件: {app_id}")
    if not spec.get("supported"):
        raise ValueError(f"组件 {app_id} 当前未启用（{spec.get('stage', '待扩展')}）")
    return spec


def app_catalog() -> list[dict]:
    return [
        {k: spec[k] for k in ("id", "title", "protocol", "supported", "priority", "stage", "description") if k in spec}
        for spec in APPS.values()
    ]


def resolve_app_paths(app_id: str = "iccpd") -> dict[str, Path]:
    spec = require_supported_app(app_id)
    src_sub = lab_config.get_str(spec["src_env"], spec["src_default"]).strip()
    src_candidate = Path(src_sub) if os.path.isabs(src_sub) else (REPO_ROOT / src_sub)
    build_dir = Path(lab_config.get_str(spec["build_dir_env"], spec["build_dir_default"]).strip())
    upstream_fallback = Path(str(build_dir) + "-upstream") / "src" / app_id
    src_dir = src_candidate if (src_candidate / "configure.ac").is_file() else (
        upstream_fallback if (upstream_fallback / "configure.ac").is_file() else src_candidate
    )
    prefix_dir = Path(lab_config.get_str(spec["prefix_env"], spec["prefix_default"]).strip())
    return {
        "src_dir": src_dir,
        "build_dir": build_dir,
        "prefix_dir": prefix_dir,
        "patches_dir": PATCHES_DIR,
        "script_path": HERE / spec["build_script"],
    }


def build_commands_guide(app_id: str = "iccpd") -> dict:
    """生成可直接复制到 Windows PowerShell 或 WSL 终端复现编译与单步排错的完整命令集。"""
    spec = require_supported_app(app_id)
    paths = resolve_app_paths(app_id)
    wsl_repo = str(REPO_ROOT)
    build_dir = paths["build_dir"]
    sub = spec.get("build_subdir", "")
    work_dir = f"{build_dir}/{sub}" if sub else str(build_dir)
    sdk_img = lab_config.get_str("SONIC_VS_SDK_IMAGE", "sonic-vs-sdk:bookworm")

    if app_id == "iccpd":
        inner_make = f"cd {work_dir} && make -j$(nproc) LDFLAGS=-all-static LIBS=-lm V=1"
    elif app_id == "orchagent":
        inner_make = (
            f"docker run --rm -it --network host -v /root/src:/root/src -v /opt:/opt -v {wsl_repo}:{wsl_repo} "
            f"-w {work_dir} {sdk_img} -c 'make -j$(nproc) SUBDIRS=\"\" V=1'"
        )
    else:
        inner_make = (
            f"docker run --rm -it --network host -v /root/src:/root/src -v /opt:/opt -v {wsl_repo}:{wsl_repo} "
            f"-w {work_dir} {sdk_img} -c 'make -j$(nproc) V=1'"
        )

    return {
        "app": app_id,
        "ps_fast": f"wsl.exe -u root bash {wsl_repo}/scripts/build-app.sh {app_id} --fast",
        "ps_verbose": f"wsl.exe -u root bash {wsl_repo}/scripts/build-app.sh {app_id} --fast --verbose",
        "ps_full": f"wsl.exe -u root bash {wsl_repo}/scripts/build-app.sh {app_id}",
        "ps_shell": f"wsl.exe -u root bash {wsl_repo}/scripts/build-app.sh {app_id} --shell",
        "ps_print": f"wsl.exe -u root bash {wsl_repo}/scripts/build-app.sh {app_id} --print-cmd",
        "ps_deploy": f"wsl.exe -u root bash {wsl_repo}/scripts/deploy-app.sh {app_id} <节点名>",
        "ps_rollback": f"wsl.exe -u root bash {wsl_repo}/scripts/deploy-app.sh {app_id} <节点名> --rollback",
        "wsl_fast": f"sudo bash {wsl_repo}/scripts/build-app.sh {app_id} --fast",
        "wsl_verbose": f"sudo bash {wsl_repo}/scripts/build-app.sh {app_id} --fast --verbose",
        "wsl_shell": f"sudo bash {wsl_repo}/scripts/build-app.sh {app_id} --shell",
        "inner_make_v1": inner_make,
    }


COMPILER_ERR_RE = re.compile(
    r"(:(\d+):(\d+):\s*(fatal error|error):|undefined reference to\b|collect2:\s*error:|"
    r"\bPATCH_FAIL:|\bBUILD_FAIL:|^FAIL:|make\[\d+\]:\s*\*\*\*)",
    re.I,
)


def extract_compiler_errors(log_text: str, limit: int = 25) -> list[str]:
    """从编译输出中提取关键 gcc/g++/ld/patch 报错行，方便用户快速定位源码行号。"""
    hits: list[str] = []
    lines = (log_text or "").splitlines()
    for i, ln in enumerate(lines):
        if COMPILER_ERR_RE.search(ln):
            hits.append(ln.strip())
            # 附带紧随其后的源码指示行（例如 gcc 的源码片段与 ^~~~ 光标）
            for nxt in lines[i + 1: i + 3]:
                s = nxt.rstrip()
                if s and (s.startswith(" ") or "|" in s) and not COMPILER_ERR_RE.search(s):
                    hits.append(s)
            if len(hits) >= limit:
                break
    return hits[:limit]


def _git_out(cwd: Path, *args: str, timeout: float = 10.0) -> tuple[int, str]:
    try:
        p = subprocess.run(
            ["git", "-C", str(cwd), "-c", "safe.directory=*", "-c", "core.filemode=false", *args],
            # 部分克隆的 log/diff 也可能触发按需取回对象，状态和差异仅查看本地数据。
            env=dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL=""),
            capture_output=True, text=True, timeout=timeout, errors="replace",
        )
        return p.returncode, (p.stdout if p.returncode == 0 else (p.stderr or p.stdout))
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, str(exc)


def _diff_pathspecs(spec: dict) -> list[str]:
    sub = spec.get("src_subpath", "")
    if not sub:
        return ["."]
    return [sub, "lib"]


def _untracked_source_files(src_dir: Path, pathspecs: list[str]) -> list[str]:
    rc, out = _git_out(src_dir, "ls-files", "--others", "--exclude-standard", "--", *pathspecs)
    if rc != 0:
        return []
    files = []
    for rel in out.splitlines():
        rel = rel.strip()
        if not rel:
            continue
        p = src_dir / rel
        if p.is_file() and p.suffix in SOURCE_EXTS:
            files.append(rel)
    return sorted(files)


def _parse_changed_files_from_diff(diff_text: str) -> list[dict]:
    items: list[dict] = []
    cur_path = ""
    cur_status = "M"
    for ln in diff_text.splitlines():
        if ln.startswith("diff --git "):
            if cur_path:
                items.append({"status": cur_status, "path": cur_path})
            m = re.match(r"^diff --git a/(.+?) b/(.+)$", ln)
            cur_path = m.group(2) if m else ln[11:].strip()
            cur_status = "M"
        elif ln.startswith("new file mode"):
            cur_status = "A"
        elif ln.startswith("deleted file mode"):
            cur_status = "D"
    if cur_path:
        items.append({"status": cur_status, "path": cur_path})
    return items


def inspect_source(app_id: str = "iccpd") -> dict:
    spec = require_supported_app(app_id)
    paths = resolve_app_paths(app_id)
    src_dir = paths["src_dir"]
    build_dir = paths["build_dir"]
    sub = spec.get("src_subpath", "")
    build_sub = spec.get("build_subdir", "")
    eff_src = (src_dir / sub) if sub else src_dir
    eff_makefile = (build_dir / build_sub / "Makefile") if build_sub else (build_dir / "Makefile")

    try:
        display_path = eff_src.resolve().relative_to(REPO_ROOT.resolve()).as_posix()
    except ValueError:
        display_path = str(eff_src)

    info = {
        "exists": (src_dir / "configure.ac").is_file() and eff_src.is_dir(),
        "path": str(src_dir),
        "subpath": sub,
        "display_path": display_path,
        "commit": "",
        "commit_full": "",
        "commit_date": "",
        "commit_subject": "",
        "dirty_files": [],
        "dirty_count": 0,
        "diff_sha256": "",
        "build_dir": str((build_dir / build_sub) if build_sub else build_dir),
        "cache_ready": eff_makefile.is_file(),
    }
    if not info["exists"]:
        return info

    rc, meta = _git_out(src_dir, "log", "-1", "--format=%h%n%H%n%cs%n%s", "HEAD")
    if rc == 0:
        lines = (meta.splitlines() + ["", "", "", ""])[:4]
        info.update(commit=lines[0].strip(), commit_full=lines[1].strip(),
                    commit_date=lines[2].strip(), commit_subject=lines[3].strip())

    pathspecs = _diff_pathspecs(spec)
    diff_flags = ["diff", "--ignore-cr-at-eol", "-U0", "HEAD"]
    if not sub:
        diff_flags.insert(1, "--relative")

    dirty = []
    diff_parts = []
    rc, tracked_diff = _git_out(src_dir, *diff_flags, "--", *pathspecs, timeout=15.0)
    if rc == 0 and tracked_diff.strip():
        clean_diff = tracked_diff.replace("\r\n", "\n")
        dirty.extend(_parse_changed_files_from_diff(clean_diff))
        diff_parts.append(clean_diff)

    for rel in _untracked_source_files(src_dir, pathspecs):
        dirty.append({"status": "A?", "path": rel})
        diff_parts.append(f"UNTRACKED:{rel}:{(src_dir / rel).read_bytes().replace(b'\\r\\n', b'\\n').decode('utf-8', errors='replace')}")

    info["dirty_files"] = dirty
    info["dirty_count"] = len(dirty)
    if diff_parts:
        info["diff_sha256"] = _sha256_bytes("\n".join(diff_parts).encode("utf-8"))
    return info


def get_source_diff(app_id: str = "iccpd", context: int = 3) -> dict:
    spec = require_supported_app(app_id)
    src = inspect_source(app_id)
    if not src["exists"]:
        return {"ok": True, "empty": True, "diff": "", "dirty_files": [], "note": "源码基线尚未准备，请先到顶部组件管理检查并准备源码"}
    src_dir = Path(src["path"])
    sub = spec.get("src_subpath", "")
    pathspecs = _diff_pathspecs(spec)
    ctx = max(0, min(20, int(context)))
    diff_flags = ["diff", "--ignore-cr-at-eol", f"-U{ctx}", "HEAD"]
    if not sub:
        diff_flags.insert(1, "--relative")
    rc, tracked = _git_out(src_dir, *diff_flags, "--", *pathspecs, timeout=15.0)
    if rc != 0:
        raise RuntimeError(f"读取 Git 代码差异失败: {tracked.strip()}")
    chunks = []
    clean_tracked = tracked.replace("\r\n", "\n").strip("\n")
    if clean_tracked:
        chunks.append(clean_tracked + "\n")

    for rel in _untracked_source_files(src_dir, pathspecs):
        raw = (src_dir / rel).read_bytes().replace(b"\r\n", b"\n")
        text = raw.decode("utf-8", errors="replace")
        lines = text.splitlines()
        header = (
            f"diff --git a/{rel} b/{rel}\n"
            f"new file mode 100644\n"
            f"--- /dev/null\n"
            f"+++ b/{rel}\n"
            f"@@ -0,0 +1,{len(lines)} @@\n"
        )
        body = "".join(f"+{ln}\n" for ln in lines)
        chunks.append(header + body)

    full_diff = "".join(chunks)
    return {
        "ok": True,
        "empty": not bool(full_diff.strip()),
        "diff": full_diff,
        "dirty_files": src["dirty_files"],
        "commit": src["commit"],
    }


def _detect_patch_strip(patch_text: str, app_id: str) -> int:
    prefix = f"src/{app_id}/"
    for ln in patch_text.splitlines():
        if ln.startswith(("--- a/", "+++ b/")) and ln[6:].startswith(prefix):
            return 3
    return 1


def _extract_patch_paths(patch_text: str, strip: int) -> list[str]:
    rels: set[str] = set()
    for ln in patch_text.splitlines():
        if not ln.startswith(("--- ", "+++ ")):
            continue
        raw = ln[4:].split("\t", 1)[0].strip()
        if raw == "/dev/null":
            continue
        parts = [p for p in raw.split("/") if p]
        if len(parts) <= strip:
            continue
        rel = "/".join(parts[strip:])
        if ".." in parts or rel.startswith("/"):
            raise ValueError(f"补丁包含非法路径: {raw}")
        rels.add(rel)
    return sorted(rels)


def _validate_patch_filename(app_id: str, patch_name: str) -> Path:
    spec = require_supported_app(app_id)
    name = (patch_name or "").strip()
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}\.patch", name) or not name.startswith(spec["patch_prefix"]):
        raise ValueError(f"补丁文件名必须以 {spec['patch_prefix']} 开头并以 .patch 结尾")
    target = (PATCHES_DIR / name).resolve()
    if target.parent != PATCHES_DIR.resolve():
        raise ValueError("补丁路径越界")
    return target


def list_patches(app_id: str = "iccpd") -> list[dict]:
    spec = require_supported_app(app_id)
    paths = resolve_app_paths(app_id)
    src_dir = paths["src_dir"]
    if not PATCHES_DIR.is_dir():
        return []
    files = sorted(p for p in PATCHES_DIR.glob(f"{spec['patch_prefix']}*.patch") if p.is_file())
    if not files:
        return []

    has_src = (src_dir / "configure.ac").is_file() and bool(shutil.which("patch"))
    prepared: list[tuple[Path, bytes, str, int, list[str]]] = []
    all_rels: set[str] = set()
    for p in files:
        raw = p.read_bytes().replace(b"\r\n", b"\n")
        text = raw.decode("utf-8", errors="replace")
        strip = _detect_patch_strip(text, app_id)
        try:
            rels = _extract_patch_paths(text, strip)
        except ValueError:
            rels = []
        all_rels.update(rels)
        prepared.append((p, raw, text, strip, rels))

    results = []
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        if has_src:
            for rel in all_rels:
                orig = src_dir / rel
                if orig.is_file():
                    dst = stage / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes(orig.read_bytes().replace(b"\r\n", b"\n"))

        for p, raw, text, strip, rels in prepared:
            stat = p.stat()
            state, detail = "unchecked", "源码未检出或缺少 patch 工具"
            if not rels:
                state, detail = "conflict", "补丁内容为空或路径非法"
            elif has_src:
                rev = subprocess.run(
                    ["patch", "-d", str(stage), f"-p{strip}", "-R", "--dry-run", "-s"],
                    input=raw, capture_output=True, timeout=8,
                )
                if rev.returncode == 0:
                    state, detail = "applied", "已包含在当前源码中"
                else:
                    fwd = subprocess.run(
                        ["patch", "-d", str(stage), f"-p{strip}", "--forward", "--dry-run", "-s"],
                        input=raw, capture_output=True, timeout=8,
                    )
                    if fwd.returncode == 0:
                        subprocess.run(
                            ["patch", "-d", str(stage), f"-p{strip}", "--forward", "-s"],
                            input=raw, capture_output=True, timeout=8,
                        )
                        state, detail = "applicable", "可干净套用"
                    else:
                        state, detail = "conflict", "补丁与当前源码存在冲突"

            results.append({
                "name": p.name,
                "size": stat.st_size,
                "mtime": _fmt_mtime(stat.st_mtime),
                "sha256": _sha256_bytes(raw)[:12],
                "full_sha256": _sha256_bytes(raw),
                "lines": len(text.splitlines()),
                "files": rels,
                "state": state,
                "detail": detail,
            })
    return results


def read_patch(app_id: str, patch_name: str) -> dict:
    target = _validate_patch_filename(app_id, patch_name)
    if not target.is_file():
        raise ValueError(f"补丁不存在: {target.name}")
    content = target.read_bytes().replace(b"\r\n", b"\n").decode("utf-8", errors="replace")
    return {"ok": True, "name": target.name, "diff": content}


def save_patch(app_id: str, name_input: str) -> dict:
    spec = require_supported_app(app_id)
    slug = (name_input or "").strip()
    if slug.endswith(".patch"):
        slug = slug[:-6]
    if slug.startswith(spec["patch_prefix"]):
        slug = slug[len(spec["patch_prefix"]):]
    slug = slug.strip("_- ")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}", slug):
        raise ValueError("请输入合法的补丁名称（仅限字母、数字、点、下划线、短横线）")

    diff_res = get_source_diff(app_id)
    if diff_res["empty"]:
        raise ValueError("当前工作区没有有效代码改动（已自动忽略 CRLF 换行符差异），无需保存补丁")

    PATCHES_DIR.mkdir(parents=True, exist_ok=True)
    target = _validate_patch_filename(app_id, f"{spec['patch_prefix']}{slug}.patch")
    tmp = target.with_suffix(".patch.tmp")
    tmp.write_bytes(diff_res["diff"].replace("\r\n", "\n").encode("utf-8"))
    tmp.replace(target)
    cmd_logger.log_command(f"# 保存 {app_id} 源码修改为补丁 patches/{target.name}", stdout=f"写入 {target} ({target.stat().st_size} bytes)", category="APP_BUILD")
    return {"ok": True, "name": target.name, "patches": list_patches(app_id)}


def delete_patch(app_id: str, patch_name: str) -> dict:
    target = _validate_patch_filename(app_id, patch_name)
    if not target.is_file():
        raise ValueError(f"补丁不存在: {target.name}")
    target.unlink()
    cmd_logger.log_command(f"# 删除补丁 patches/{target.name}", stdout="deleted", category="APP_BUILD")
    return {"ok": True, "deleted": target.name, "patches": list_patches(app_id)}


def _inspect_binary_file(path: Path) -> dict:
    if not path.is_file():
        return {
            "name": path.name, "path": str(path), "exists": False,
            "size": 0, "mtime": "", "sha256": "", "short_sha": "", "build_id": "", "static": False,
        }
    stat = path.stat()
    sha = _sha256_file(path)
    file_out = ""
    if shutil.which("file"):
        p = subprocess.run(["file", "-b", str(path)], capture_output=True, text=True, timeout=5)
        file_out = p.stdout.strip()
    m = re.search(r"BuildID\[[^\]]+\]=([0-9a-fA-F]+)", file_out)
    static = ("statically linked" in file_out) or ("static-pie linked" in file_out)
    return {
        "name": path.name,
        "path": str(path),
        "exists": True,
        "size": stat.st_size,
        "mtime": _fmt_mtime(stat.st_mtime),
        "sha256": sha,
        "short_sha": sha[:12],
        "build_id": m.group(1)[:12] if m else "",
        "static": static,
        "file_info": file_out,
    }


def _compute_source_fingerprint(src: dict, patches: list[dict], app_id: str) -> str:
    diff_sha = src.get("diff_sha256", "")
    payload = json.dumps({
        "commit": src.get("commit_full", ""),
        "diff": diff_sha,
        "patches": [(p["name"], p["full_sha256"]) for p in patches],
    }, sort_keys=True).encode("utf-8")
    return _sha256_bytes(payload)[:16]


def inspect_artifacts(app_id: str = "iccpd", state_root: Path = DEFAULT_STATE_ROOT,
                      src: dict | None = None, patches: list[dict] | None = None) -> dict:
    spec = require_supported_app(app_id)
    paths = resolve_app_paths(app_id)
    prefix = paths["prefix_dir"]
    bins = [_inspect_binary_file(prefix / "bin" / b) for b in spec["binaries"]]
    static_req = bool(spec.get("static_required", False))
    ready = all(b["exists"] and b["size"] > 0 and (b["static"] if static_req else True) for b in bins)
    if ready and spec.get("extra_lib_dir"):
        lib_dir = Path(spec["extra_lib_dir"])
        ready = any(lib_dir.glob("libteam.so.5*"))

    last_build = _read_json(state_root / app_id / "last-build.json", {})
    if src is None:
        src = inspect_source(app_id)
    if patches is None:
        patches = list_patches(app_id)
    fp = _compute_source_fingerprint(src, patches, app_id)

    recorded_shas = (last_build.get("binary_shas") or {})
    cur_shas = {b["name"]: b["sha256"] for b in bins if b["exists"]}
    recorded_matches_disk = bool(recorded_shas) and recorded_shas == cur_shas
    needs_rebuild = (not ready) or (recorded_matches_disk and last_build.get("source_fingerprint") not in ("", fp))
    has_conflict = any(p["state"] == "conflict" for p in patches)

    return {
        "prefix": str(prefix),
        "static_required": static_req,
        "ready": ready,
        "binaries": bins,
        "primary_bin": spec["primary_bin"],
        "last_build": last_build,
        "source_fingerprint": fp,
        "needs_rebuild": needs_rebuild,
        "has_patch_conflict": has_conflict,
    }


# SONiC VS 镜像构建与状态检测

def inspect_images() -> dict:
    """列出本地 docker-sonic-vs 系列镜像（区分原生镜像与自研标签镜像）、SDK 镜像就绪状态与上游构建环境预检。"""
    sdk_image = lab_config.get_str("SONIC_VS_SDK_IMAGE", "sonic-vs-sdk:bookworm")
    sdk_ready = subprocess.run(["docker", "image", "inspect", sdk_image], capture_output=True, timeout=6).returncode == 0

    inv = lab_nodes.inventory(force=False) or {}
    in_use_by: dict[str, list[str]] = {}
    for cname, cinfo in inv.items():
        if cname.endswith("-net"):
            continue
        img = cinfo.get("image") or ""
        if img:
            in_use_by.setdefault(img, []).append(cname)

    p = subprocess.run(
        ["docker", "images", "docker-sonic-vs", "--format", "{{.Repository}}:{{.Tag}}\t{{.ID}}\t{{.Size}}\t{{.CreatedSince}}"],
        capture_output=True, text=True, timeout=8,
    )
    images = []
    for ln in (p.stdout or "").splitlines() if p.returncode == 0 else []:
        parts = (ln.split("\t") + ["", "", "", ""])[:4]
        ref, img_id, size, created = [x.strip() for x in parts]
        if not ref or "<none>" in ref:
            continue
        insp = subprocess.run(
            ["docker", "image", "inspect", "-f", "{{json .Config.Labels}}", ref],
            capture_output=True, text=True, timeout=6,
        )
        labels = {}
        if insp.returncode == 0 and insp.stdout.strip():
            try:
                labels = json.loads(insp.stdout.strip()) or {}
            except ValueError:
                labels = {}
        wb_built = labels.get("sonic.workbench.built") == "true"
        apps = [x.strip() for x in (labels.get("sonic.workbench.apps") or "").split(",") if x.strip()]
        images.append({
            "ref": ref,
            "tag": ref.split(":", 1)[1] if ":" in ref else "latest",
            "id": img_id[:12],
            "size": size,
            "created": created,
            "workbench_built": wb_built,
            "base_image": labels.get("sonic.workbench.base", ""),
            "baked_apps": apps,
            "built_at": labels.get("sonic.workbench.built_at", ""),
            "containers": sorted(in_use_by.get(ref, [])),
        })
    images.sort(key=lambda x: (not x["workbench_built"], x["ref"]))

    # 检查原生 Linux 分区可用空间（供完整 sonic-buildimage 参考）
    upstream_dir = lab_config.get_str("SONIC_BUILDIMAGE_DIR", "/home/sonicbuilder/sonic-buildimage")
    avail_gb = 0
    try:
        st = os.statvfs("/")
        avail_gb = int((st.f_bavail * st.f_frsize) // (1024 ** 3))
    except OSError:
        pass

    ready_apps = [aid for aid in APPS if inspect_artifacts(aid)["ready"]]
    wsl_repo = str(REPO_ROOT)
    return {
        "sdk_image": sdk_image,
        "sdk_ready": sdk_ready,
        "active_lab_c_image": ml.IMAGE,
        "ready_apps": ready_apps,
        "images": images,
        "upstream": {
            "dir": upstream_dir,
            "initialized": os.path.isdir(os.path.join(upstream_dir, ".git")),
            "root_avail_gb": avail_gb,
            "ready_for_full_build": avail_gb >= 60,
        },
        "commands": {
            "ps_derive": f"wsl.exe -u root bash {wsl_repo}/scripts/build-sonic-image.sh derive --tag wb-{dt.date.today().strftime('%Y%m%d')} --apps auto",
            "ps_preflight": f"wsl.exe -u root bash {wsl_repo}/scripts/build-sonic-image.sh upstream --preflight",
            "ps_sdk": f"wsl.exe -u root bash {wsl_repo}/scripts/setup-sonic-vs-sdk.sh",
            "wsl_derive": f"sudo bash {wsl_repo}/scripts/build-sonic-image.sh derive --tag wb-{dt.date.today().strftime('%Y%m%d')} --apps auto",
            "wsl_preflight": f"sudo bash {wsl_repo}/scripts/build-sonic-image.sh upstream --preflight",
        },
    }


def delete_custom_image(image_ref: str) -> dict:
    ref = (image_ref or "").strip()
    if not ref.startswith("docker-sonic-vs:") or ref == "docker-sonic-vs:latest":
        raise ValueError("仅允许删除自定义标签的 docker-sonic-vs:<tag> 镜像，禁止删除 latest 基底镜像")
    insp = subprocess.run(
        ["docker", "image", "inspect", "-f", '{{index .Config.Labels "sonic.workbench.built"}}', ref],
        capture_output=True, text=True, timeout=6,
    )
    if insp.returncode != 0:
        raise ValueError(f"镜像不存在: {ref}")
    if insp.stdout.strip() != "true":
        raise ValueError(f"镜像 {ref} 不是通过工作台构建的派生镜像，拒绝自动删除")
    rm = subprocess.run(["docker", "rmi", ref], capture_output=True, text=True, timeout=30)
    if rm.returncode != 0:
        raise RuntimeError(f"删除镜像失败（可能有容器正在使用该镜像）: {(rm.stderr or rm.stdout).strip()}")
    cmd_logger.log_command(f"docker rmi {shlex.quote(ref)}", stdout=rm.stdout, returncode=0, category="IMAGE_BUILD")
    return {"ok": True, "deleted": ref, "images": inspect_images()}


# ==================== 容器探测与「开发注入 vs 镜像内置」来源识别 ====================

def _parse_supervisor_lines(text: str) -> dict[str, dict]:
    res: dict[str, dict] = {}
    for ln in (text or "").splitlines():
        parts = ln.split()
        if len(parts) < 2:
            continue
        name, state = parts[0].rstrip(":"), parts[1]
        m = re.search(r"\bpid\s+(\d+)", ln)
        res[name] = {
            "state": state,
            "pid": int(m.group(1)) if m else None,
            "raw": ln.strip(),
        }
    return res


def _probe_container_mclag(name: str) -> dict:
    """单次 docker exec 获取 M-LAG 相关二进制哈希、supervisor 状态、M-LAG 配置与来源清单。"""
    script = (
        "sha256sum /usr/bin/iccpd /usr/bin/mclagdctl /usr/bin/mclagsyncd 2>/dev/null || true; "
        "echo __SEP__; "
        "supervisorctl status mclagsyncd iccpd 2>/dev/null || true; "
        "echo __SEP__; "
        "test -f /etc/supervisor/conf.d/mclag.conf && echo CONF_YES || echo CONF_NO; "
        "echo __SEP__; "
        "redis-cli -n 4 --scan --pattern 'MCLAG_DOMAIN|*' 2>/dev/null || true; "
        "echo __SEP__; "
        "cat /etc/sonic/workbench-image.json 2>/dev/null || echo '{}'; "
        "echo __SEP__; "
        "cat /etc/sonic/workbench-injected.json 2>/dev/null || echo '{}'"
    )
    p = subprocess.run(["docker", "exec", name, "sh", "-c", script], capture_output=True, text=True, timeout=8)
    if p.returncode != 0:
        raise RuntimeError((p.stderr or p.stdout or f"{name} docker exec 失败").strip())
    sections = (p.stdout.split("__SEP__") + ["", "", "", "", "{}", "{}"])[:6]
    shas: dict[str, str] = {}
    for ln in sections[0].splitlines():
        parts = ln.strip().split()
        if len(parts) >= 2 and re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
            shas[os.path.basename(parts[1])] = parts[0].lower()
    daemons = _parse_supervisor_lines(sections[1])
    has_conf = "CONF_YES" in sections[2]
    domains = []
    for ln in sections[3].splitlines():
        if "|" in ln:
            did = ln.split("|", 1)[1].strip()
            if did.isdigit():
                domains.append(int(did))
    try:
        img_meta = json.loads(sections[4].strip() or "{}")
    except ValueError:
        img_meta = {}
    try:
        inj_meta = json.loads(sections[5].strip() or "{}")
    except ValueError:
        inj_meta = {}
    return {
        "shas": shas,
        "daemons": daemons,
        "has_conf": has_conf,
        "domains": sorted(set(domains)),
        "image_meta": img_meta if isinstance(img_meta, dict) else {},
        "injected_meta": inj_meta if isinstance(inj_meta, dict) else {},
    }


def _probe_container_generic(name: str, app_id: str) -> dict:
    """探测非 M-LAG 组件（teamd / orchagent）在容器内的哈希、进程状态与来源清单。"""
    spec = APPS[app_id]
    bin_paths = " ".join(f"{spec['container_dir']}/{b}" for b in spec["binaries"])
    daemon_names = " ".join(spec["daemons"])
    extra_cmd = (
        "redis-cli -n 4 --scan --pattern 'PORTCHANNEL|*' 2>/dev/null || true"
        if app_id == "teamd"
        else "redis-cli -n 0 exists PORT_TABLE:PortInitDone 2>/dev/null || echo 0"
    )
    script = (
        f"sha256sum {bin_paths} 2>/dev/null || true; "
        f"echo __SEP__; "
        f"supervisorctl status {daemon_names} 2>/dev/null || true; "
        f"echo __SEP__; "
        f"{extra_cmd}; "
        f"echo __SEP__; "
        f"cat /etc/sonic/workbench-image.json 2>/dev/null || echo '{{}}'; "
        f"echo __SEP__; "
        f"cat /etc/sonic/workbench-injected.json 2>/dev/null || echo '{{}}'"
    )
    p = subprocess.run(["docker", "exec", name, "sh", "-c", script], capture_output=True, text=True, timeout=8)
    if p.returncode != 0:
        raise RuntimeError((p.stderr or p.stdout or f"{name} docker exec 失败").strip())
    sections = (p.stdout.split("__SEP__") + ["", "", "", "{}", "{}"])[:5]
    shas: dict[str, str] = {}
    for ln in sections[0].splitlines():
        parts = ln.strip().split()
        if len(parts) >= 2 and re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
            shas[os.path.basename(parts[1])] = parts[0].lower()
    daemons = _parse_supervisor_lines(sections[1])
    extra_lines = [x.strip() for x in sections[2].splitlines() if x.strip()]
    try:
        img_meta = json.loads(sections[3].strip() or "{}")
    except ValueError:
        img_meta = {}
    try:
        inj_meta = json.loads(sections[4].strip() or "{}")
    except ValueError:
        inj_meta = {}
    return {
        "shas": shas,
        "daemons": daemons,
        "extra": extra_lines,
        "image_meta": img_meta if isinstance(img_meta, dict) else {},
        "injected_meta": inj_meta if isinstance(inj_meta, dict) else {},
    }


def _classify_binary_origin(app_id: str, primary_sha: str, image_meta: dict, injected_meta: dict) -> tuple[str, str]:
    """区分容器内组件来源：未安装 | 开发热更注入 | 实验启动注入 | 自研镜像内置 | 原生镜像内置。"""
    if not primary_sha:
        return "missing", "未安装"
    short = primary_sha[:12]
    inj = (injected_meta or {}).get(app_id) or {}
    if inj.get("short_sha") == short or inj.get("sha256") == primary_sha:
        if inj.get("origin") == "lab_setup":
            return "lab_injected", "🔧 实验启动注入"
        return "dev_injected", "🔧 开发热更注入"
    baked = ((image_meta or {}).get("components") or {}).get(app_id) or {}
    if baked.get("short_sha") == short:
        img_name = (image_meta or {}).get("image", "")
        tag = img_name.split(":", 1)[1] if ":" in img_name else img_name
        return "image_baked", f"🏷️ 自研镜像内置 ({tag})" if tag else "🏷️ 自研镜像内置"
    if app_id == "iccpd":
        # 原生 docker-sonic-vs:latest 不含 iccpd；若存在但无清单，说明由早期脚本注入
        return "lab_injected", "🔧 开发注入"
    return "image_builtin", "📦 原生镜像内置"


def _record_container_injection(node: str, app_id: str, primary_sha: str, origin: str = "hot_deploy"):
    """在容器内 /etc/sonic/workbench-injected.json 记录或清除热更标记，确保来源展示准确。"""
    py = "\n".join([
        "import json, os, sys, time",
        "p = '/etc/sonic/workbench-injected.json'",
        "im_p = '/etc/sonic/workbench-image.json'",
        "app, sha, orig = sys.argv[1:4]",
        "d = json.load(open(p)) if os.path.isfile(p) else {}",
        "im = json.load(open(im_p)) if os.path.isfile(im_p) else {}",
        "baked_sha = ((im.get('components') or {}).get(app) or {}).get('short_sha', '')",
        "if orig == 'clear_if_builtin' or (orig != 'hot_deploy' and baked_sha and sha[:12] == baked_sha):",
        "    d.pop(app, None)",
        "else:",
        "    d[app] = {'sha256': sha, 'short_sha': sha[:12], 'origin': orig, 'at': time.strftime('%Y-%m-%d %H:%M:%S')}",
        "os.makedirs('/etc/sonic', exist_ok=True)",
        "with open(p, 'w') as f:",
        "    json.dump(d, f)",
    ])
    subprocess.run(["docker", "exec", node, "python3", "-c", py, app_id, primary_sha, origin], capture_output=True, timeout=8)


def _query_domain_session(name: str, domain: int = 1) -> dict:
    p = subprocess.run(
        ["docker", "exec", name, "mclagdctl", "-i", str(int(domain)), "dump", "state"],
        capture_output=True, text=True, timeout=6,
    )
    if p.returncode != 0:
        return {"ok": False, "keepalive": "", "role": "", "sync": "", "raw": (p.stderr or p.stdout).strip()[:200]}
    kv = {}
    for ln in p.stdout.splitlines():
        if ":" in ln:
            k, v = ln.split(":", 1)
            kv[k.strip()] = v.strip()
    return {
        "ok": True,
        "keepalive": kv.get("The MCLAG's keepalive is", ""),
        "role": kv.get("Role", ""),
        "sync": kv.get("MCLAG info sync is", ""),
    }


def _backup_index_path(state_root: Path, app_id: str, node: str) -> Path:
    return state_root / app_id / "backups" / node / "index.json"


def _select_rollback_snapshot(snapshots: list[dict], cur_shas: dict[str, str]) -> dict | None:
    if not snapshots:
        return None
    for snap in snapshots:
        b = snap.get("binaries") or {}
        snap_shas = {k: v.get("sha256", "") for k, v in b.items()}
        if not cur_shas or any(snap_shas.get(k) and snap_shas.get(k) != cur_shas.get(k) for k in snap_shas):
            return snap
    return snapshots[0]


def _backup_summary(state_root: Path, app_id: str, node: str, cur_shas: dict[str, str]) -> dict:
    spec = APPS[app_id]
    primary = spec["primary_bin"]
    idx = _read_json(_backup_index_path(state_root, app_id, node), {"snapshots": []})
    snaps = idx.get("snapshots") or []
    pick = _select_rollback_snapshot(snaps, cur_shas)
    if not pick:
        return {"available": False, "count": 0, "rollback_sha": "", "saved_at": "", "snapshot_id": ""}
    p_info = (pick.get("binaries") or {}).get(primary) or {}
    return {
        "available": True,
        "count": len(snaps),
        "rollback_sha": p_info.get("short_sha", ""),
        "saved_at": pick.get("saved_at", ""),
        "snapshot_id": pick.get("id", ""),
    }


def list_targets(app_id: str = "iccpd", state_root: Path = DEFAULT_STATE_ROOT,
                 artifacts: dict | None = None) -> list[dict]:
    spec = require_supported_app(app_id)
    primary = spec["primary_bin"]
    if artifacts is None:
        artifacts = inspect_artifacts(app_id, state_root=state_root)
    artifact_shas = {b["name"]: b["sha256"] for b in artifacts["binaries"] if b["exists"]}

    inv = lab_nodes.inventory(force=True)
    if inv is None:
        return []
    managed = lab_nodes.managed_nodes(inv)

    candidate_names: list[str] = []
    for leaf in ml.LEAVES:
        if leaf in inv and inv[leaf].get("mclag") == "leaf":
            candidate_names.append(leaf)
    for name in sorted(managed):
        if managed[name]["kind"] == "sonic" and name not in candidate_names:
            candidate_names.append(name)

    targets = []
    for name in candidate_names:
        c = inv.get(name) or {}
        running = bool(c.get("running"))
        is_lab_c = c.get("mclag") == "leaf" and name in ml.LEAVES
        row = {
            "name": name,
            "image": c.get("image") or (managed.get(name) or {}).get("image", ""),
            "running": running,
            "is_lab_c": is_lab_c,
            "mclag_enabled": False,
            "eligible": False,
            "reason": "",
            "current_sha": "",
            "origin": "missing",
            "origin_label": "—",
            "sync_state": "na",
            "daemons": {},
            "session": {},
            "backup": _backup_summary(state_root, app_id, name, {}),
        }
        if not running:
            row["reason"] = "SONiC 容器未运行"
            targets.append(row)
            continue

        try:
            probe = _probe_container_mclag(name) if spec["requires_mclag"] else _probe_container_generic(name, app_id)
        except Exception as exc:
            row["reason"] = f"状态探测失败: {exc}"
            targets.append(row)
            continue

        shas = probe["shas"]
        p_sha = shas.get(primary, "")
        orig_code, orig_lbl = _classify_binary_origin(
            app_id, p_sha, probe.get("image_meta") or {}, probe.get("injected_meta") or {},
        )
        row["current_sha"] = p_sha[:12]
        row["origin"] = orig_code
        row["origin_label"] = orig_lbl
        row["daemons"] = {
            k: f"{v['state']}" + (f" (pid {v['pid']})" if v.get("pid") else "")
            for k, v in probe["daemons"].items()
        }
        row["backup"] = _backup_summary(state_root, app_id, name, shas)

        if spec["requires_mclag"]:
            mclag_enabled = is_lab_c or probe.get("has_conf", False) or bool(probe.get("domains"))
            row["mclag_enabled"] = mclag_enabled
            if not mclag_enabled:
                row["reason"] = "未启用 M-LAG（避免向非 M-LAG 实验节点注入守护进程）"
                targets.append(row)
                continue
            dom = (probe.get("domains") or [1])[0]
            if (probe["daemons"].get("iccpd") or {}).get("state") == "RUNNING":
                row["session"] = _query_domain_session(name, dom)
        else:
            extra = probe.get("extra") or []
            if app_id == "teamd":
                pcs = sorted(ln.split("|", 1)[1] for ln in extra if "|" in ln)
                row["session"] = {"ok": True, "summary": f"LAG 组: {', '.join(pcs)}" if pcs else "无 PortChannel（守护进程就绪）"}
            elif app_id == "orchagent":
                init_ok = "1" in extra
                row["session"] = {"ok": init_ok, "summary": "PortInitDone ✓" if init_ok else "端口初始化中"}

        row["eligible"] = True
        if not p_sha:
            row["sync_state"] = "missing"
        elif artifact_shas and all(shas.get(b) == sha for b, sha in artifact_shas.items() if b in shas or b == primary):
            row["sync_state"] = "up_to_date"
        else:
            row["sync_state"] = "outdated"

        targets.append(row)

    return targets


class AppBuildManager:
    def __init__(self, web=None, state_root: Path | str = DEFAULT_STATE_ROOT):
        self.web = web
        self.tests = None
        self.state_root = Path(state_root)
        self.lock = threading.RLock()
        self.job: dict = {}

    def running(self) -> bool:
        with self.lock:
            return bool(self.job.get("running"))

    @contextmanager
    def _file_lock(self, blocking: bool = False):
        self.state_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        lock_path = self.state_root / "build.lock"
        fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            flags = fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB)
            try:
                fcntl.flock(fd, flags)
            except BlockingIOError as exc:
                raise RuntimeError("已有编译或部署任务正在执行，请等待当前任务结束") from exc
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _check_workbench_idle(self, needs_deploy: bool):
        if not needs_deploy:
            return
        if self.web is not None and self.web.MCLAG_JOBS.running():
            raise RuntimeError(f"M-LAG 后台任务「{self.web.MCLAG_JOBS.kind}」正在执行，请稍后再部署")
        tests = self.tests or getattr(getattr(self.web, "server", None), "tests", None)
        if tests is not None and tests.job.get("running"):
            raise RuntimeError("自动化测试正在运行，请等待测试结束后再更新容器")

    def _record_history(self, app_id: str, entry: dict):
        hist_path = self.state_root / app_id / "history.jsonl"
        hist_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        cmd_logger.append_history(hist_path, entry)

    def read_history(self, app_id: str = "iccpd", limit: int = 15) -> list[dict]:
        hist_path = self.state_root / app_id / "history.jsonl"
        return cmd_logger.recent_history(hist_path, limit)

    def status(self, app_id: str = "iccpd", include_targets: bool = True, include_images: bool = True) -> dict:
        spec = APPS.get(app_id) or APPS["iccpd"]
        active_id = spec["id"] if spec.get("supported") else "iccpd"
        src = inspect_source(active_id)
        patches = list_patches(active_id)
        artifacts = inspect_artifacts(active_id, state_root=self.state_root, src=src, patches=patches)
        targets = list_targets(active_id, state_root=self.state_root, artifacts=artifacts) if include_targets else []
        images_info = inspect_images() if include_images else None
        with self.lock:
            job = copy.deepcopy(self.job)
            if job.get("started_mono") and job.get("running"):
                job["elapsed_s"] = round(time.monotonic() - job["started_mono"], 1)
            job.pop("started_mono", None)
        return {
            "ok": True,
            "catalog": app_catalog(),
            "selected_app": spec,
            "app": APPS[active_id],
            "commands_guide": build_commands_guide(active_id),
            "source": src,
            "patches": patches,
            "artifacts": artifacts,
            "targets": targets,
            "images": images_info,
            "job": job,
            "history": self.read_history(active_id),
        }

    def _append_log(self, line: str):
        with self.lock:
            if not self.job:
                return
            if line.startswith("[CMD]"):
                cmds = self.job.setdefault("executed_cmds", [])
                cmd_txt = line[5:].strip()
                if cmd_txt and cmd_txt not in cmds:
                    cmds.append(cmd_txt)
            buf = self.job.get("log_lines")
            if buf is not None:
                buf.append(line.rstrip("\r\n"))
                if len(buf) > 800:
                    del buf[: len(buf) - 800]
                self.job["log"] = "\n".join(buf)

    def _set_phase(self, phase: str):
        with self.lock:
            if self.job:
                self.job["phase"] = phase
                op_logger.event("progress", job_id=self.job.get("id"), code="BUILD")

    def start_async(self, kind: str, body: dict) -> dict:
        app_id = str(body.get("app") or "iccpd")
        if kind != "image":
            require_supported_app(app_id)
        if kind not in ("build", "deploy", "rollback", "image"):
            raise ValueError(f"未知操作类型: {kind}")

        with self.lock:
            if self.job.get("running"):
                raise RuntimeError("已有编译或部署任务正在运行，请等待完成")
            self._check_workbench_idle(needs_deploy=(kind in ("deploy", "rollback")))

            if kind == "build":
                mode = str(body.get("mode") or "fast").strip()
                verbose = bool(body.get("verbose", False))
                if mode not in ("full", "fast", "clean"):
                    raise ValueError(f"未知编译模式: {mode}")
                title = f"{app_id} " + {"full": "全量编译", "fast": "增量编译", "clean": "清理缓存"}[mode] + (" (V=1)" if verbose else "")
                worker_fn = lambda log: self.build_sync(app_id, mode=mode, verbose=verbose, log_cb=log)
            elif kind == "deploy":
                targets = body.get("targets") or []
                if not isinstance(targets, list) or not targets:
                    raise ValueError("请至少选择一个部署目标节点")
                backup = bool(body.get("backup", True))
                verify = bool(body.get("verify", True))
                auto_rb = bool(body.get("auto_rollback", True))
                title = f"在线部署 {app_id} ({', '.join(str(t) for t in targets)})"
                worker_fn = lambda log: self.deploy_sync(
                    app_id, [str(t) for t in targets],
                    backup=backup, verify=verify, auto_rollback=auto_rb, log_cb=log,
                )
            elif kind == "rollback":
                targets = body.get("targets") or []
                if not isinstance(targets, list) or not targets:
                    raise ValueError("请至少选择一个回退目标节点")
                verify = bool(body.get("verify", True))
                title = f"版本回退 {app_id} ({', '.join(str(t) for t in targets)})"
                worker_fn = lambda log: self.rollback_sync(
                    app_id, [str(t) for t in targets], verify=verify, log_cb=log,
                )
            else:
                img_mode = str(body.get("mode") or "derive").strip()
                tag = str(body.get("tag") or f"wb-{dt.date.today().strftime('%Y%m%d')}").strip()
                base = str(body.get("base") or ml.IMAGE).strip()
                apps_arg = body.get("apps") or "auto"
                if isinstance(apps_arg, list):
                    apps_arg = ",".join(str(x) for x in apps_arg if x)
                title = f"构建自研镜像 docker-sonic-vs:{tag}" if img_mode == "derive" else f"sonic-buildimage 环境预检 ({img_mode})"
                worker_fn = lambda log: self.build_image_sync(
                    mode=img_mode, tag=tag, base_image=base, apps_spec=str(apps_arg), log_cb=log,
                )

            job_id = f"{int(time.time())}-{os.getpid()}"
            self.job = {
                "id": job_id,
                "kind": kind,
                "title": title,
                "app": app_id,
                "running": True,
                "ok": None,
                "phase": f"准备执行：{title}",
                "started_at": _now_str(),
                "started_mono": time.monotonic(),
                "elapsed_s": 0.0,
                "error": "",
                "summary": "",
                "executed_cmds": [],
                "compiler_errors": [],
                "replay_hint": build_commands_guide(app_id if kind != "image" else "iccpd")["ps_verbose"],
                "log": "",
                "log_lines": [],
            }

        def _runner():
            t0 = time.monotonic()
            try:
                res = worker_fn(self._append_log)
                with self.lock:
                    self.job.update(
                        running=False, ok=True, phase="已完成",
                        elapsed_s=round(time.monotonic() - t0, 1),
                        summary=res.get("summary", "执行成功"),
                        compiler_errors=[],
                        log_lines=None,
                    )
            except Exception as exc:
                self._append_log(f"[ERROR] {exc}")
                with self.lock:
                    errs = extract_compiler_errors(self.job.get("log", ""))
                    self.job.update(
                        running=False, ok=False, phase="执行失败",
                        elapsed_s=round(time.monotonic() - t0, 1),
                        error=str(exc),
                        compiler_errors=errs,
                        log_lines=None,
                    )

        threading.Thread(target=op_logger.worker(_runner, self.job), name=f"app-{kind}", daemon=True).start()
        return self.status(app_id, include_targets=False, include_images=False)

    # ==================== 编译组件与构建镜像 ====================

    def build_sync(self, app_id: str = "iccpd", mode: str = "fast", verbose: bool = False,
                   log_cb=None, blocking_lock: bool = False) -> dict:
        spec = require_supported_app(app_id)
        if mode not in ("full", "fast", "clean"):
            raise ValueError(f"不支持的编译模式: {mode}")
        paths = resolve_app_paths(app_id)
        script = paths["script_path"]
        if not script.is_file():
            raise RuntimeError(f"缺少编译脚本: {script}")

        def emit(msg: str):
            if log_cb:
                log_cb(msg)

        with self._file_lock(blocking=blocking_lock):
            patches = list_patches(app_id)
            conflicts = [p["name"] for p in patches if p["state"] == "conflict"]
            if mode != "clean" and conflicts:
                raise RuntimeError(f"补丁与当前源码冲突，已拒绝编译: {', '.join(conflicts)}")

            args = ["bash", str(script), *spec.get("build_script_args", ())]
            if mode == "fast":
                args.append("--fast")
            elif mode == "clean":
                args.append("--clean")
            if verbose and mode != "clean":
                args.append("--verbose")

            guide = build_commands_guide(app_id)
            self._set_phase(f"正在执行 {script.name} ({app_id} {mode})")
            emit(f"[INFO] {_now_str()} 启动 {app_id} 编译任务 (mode={mode}, verbose={verbose})")
            emit(f"[CMD]  {' '.join(args)}")
            emit(f"[REPLAY] 如需在本地终端复现或带 V=1 查错，可执行：{guide['ps_verbose']}")

            t0 = time.monotonic()
            env = self._build_env()
            proc = subprocess.Popen(
                args, cwd=str(REPO_ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1, errors="replace", env=env,
            )
            collected = []
            assert proc.stdout is not None
            for line in proc.stdout:
                collected.append(line)
                if len(collected) > 3000:
                    del collected[500:1500]
                emit(line.rstrip("\r\n"))
            rc = proc.wait(timeout=1800)
            duration = round(time.monotonic() - t0, 2)
            full_out = "".join(collected)
            cmd_logger.log_command(
                " ".join(args), stdout=full_out[-6000:], returncode=rc,
                duration_ms=duration * 1000, category="APP_BUILD",
            )
            if rc != 0:
                errs = extract_compiler_errors(full_out)
                emit("==== [编译错误摘录与单步复现排错命令] ====")
                for eln in errs[:12]:
                    emit(f"  ! {eln}")
                emit(f"  -> 终端输出完整编译器参数重跑: {guide['ps_verbose']}")
                emit(f"  -> 进入交互式编译容器单步排错: {guide['ps_shell']}")
                self._record_history(app_id, {
                    "ts": _now_str(), "action": f"build:{mode}", "ok": False,
                    "duration_s": duration, "detail": f"退出码 {rc}" + (f" · {errs[0][:80]}" if errs else ""),
                })
                if self.web is not None and any("顶部组件管理" in err for err in errs):
                    raise RuntimeError(f"{app_id} 编译条件未就绪，请先到顶部组件管理检查依赖")
                raise RuntimeError(f"{app_id} 编译失败（退出码 {rc}），可复制上方复现命令或进入 --shell 检查错误")

            if mode == "clean":
                summary = f"已清理 {app_id} 编译缓存（{duration}s）"
                emit(f"[INFO] {summary}")
                self._record_history(app_id, {
                    "ts": _now_str(), "action": "build:clean", "ok": True,
                    "duration_s": duration, "detail": summary,
                })
                return {"ok": True, "mode": mode, "duration_s": duration, "summary": summary}

            src = inspect_source(app_id)
            patches = list_patches(app_id)
            fp = _compute_source_fingerprint(src, patches, app_id)
            bins = [_inspect_binary_file(paths["prefix_dir"] / "bin" / b) for b in spec["binaries"]]
            primary_bin = next((b for b in bins if b["name"] == spec["primary_bin"]), bins[0])
            if not primary_bin["exists"]:
                raise RuntimeError(f"编译命令退出码为 0，但未生成产物 {primary_bin['path']}")

            record = {
                "app": app_id,
                "built_at": _now_str(),
                "mode": mode,
                "duration_s": duration,
                "executed_cmd": " ".join(args),
                "commit": src.get("commit", ""),
                "commit_full": src.get("commit_full", ""),
                "dirty_count": src.get("dirty_count", 0),
                "dirty_files": src.get("dirty_files", []),
                "patches": [p["name"] for p in patches],
                "source_fingerprint": fp,
                "binary_shas": {b["name"]: b["sha256"] for b in bins if b["exists"]},
                "binaries": {b["name"]: {"short_sha": b["short_sha"], "build_id": b["build_id"], "size": b["size"]} for b in bins if b["exists"]},
            }
            _atomic_json(self.state_root / app_id / "last-build.json", record)
            summary = f"{app_id} {mode} 编译成功（{duration}s）· {primary_bin['name']} sha256={primary_bin['short_sha']}"
            emit(f"[INFO] {summary}")
            self._record_history(app_id, {
                "ts": _now_str(), "action": f"build:{mode}", "ok": True,
                "duration_s": duration, "sha": primary_bin["short_sha"], "detail": summary,
            })
            return {"ok": True, "mode": mode, "duration_s": duration, "record": record, "summary": summary}

    def _build_env(self):
        env = dict(os.environ, _WB_CMD_LOGGED="1")
        if self.web is not None:
            env["_WB_GUIDED"] = "1"
        return env

    def build_image_sync(self, mode: str = "derive", tag: str = "", base_image: str = "",
                         apps_spec: str = "auto", log_cb=None, blocking_lock: bool = False) -> dict:
        if self.web is not None and mode in ("sdk", "init-env"):
            raise RuntimeError("请到顶部组件管理确认 SDK 准备操作；上游构建环境须由管理员手动配置")

        def emit(msg: str):
            if log_cb:
                log_cb(msg)

        with self._file_lock(blocking=blocking_lock):
            if mode == "derive":
                tag = tag or f"wb-{dt.date.today().strftime('%Y%m%d')}"
                base_image = base_image or ml.IMAGE
                args = ["bash", str(IMAGE_BUILD_SCRIPT), "derive", "--tag", tag, "--base", base_image, "--apps", apps_spec or "auto"]
            elif mode == "preflight":
                args = ["bash", str(IMAGE_BUILD_SCRIPT), "upstream", "--preflight"]
            elif mode == "init-env":
                args = ["bash", str(IMAGE_BUILD_SCRIPT), "upstream", "--init-env"]
            elif mode == "sdk":
                args = ["bash", str(SDK_SETUP_SCRIPT)]
            else:
                raise ValueError(f"未知镜像操作模式: {mode}")

            self._set_phase(f"执行镜像任务 ({mode})")
            emit(f"[INFO] {_now_str()} 启动镜像管理任务 (mode={mode})")
            emit(f"[CMD]  {' '.join(args)}")

            t0 = time.monotonic()
            proc = subprocess.Popen(
                args, cwd=str(REPO_ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1, errors="replace", env=self._build_env(),
            )
            collected = []
            assert proc.stdout is not None
            for line in proc.stdout:
                collected.append(line)
                if len(collected) > 3000:
                    del collected[500:1500]
                emit(line.rstrip("\r\n"))
            rc = proc.wait(timeout=1800)
            duration = round(time.monotonic() - t0, 2)
            full_out = "".join(collected)
            cmd_logger.log_command(" ".join(args), stdout=full_out[-6000:], returncode=rc, duration_ms=duration * 1000, category="IMAGE_BUILD")
            if rc != 0:
                raise RuntimeError(f"镜像任务失败（退出码 {rc}），请查看日志定位原因")

            summary = f"已生成自研镜像 docker-sonic-vs:{tag}（{duration}s）" if mode == "derive" else f"镜像环境任务 {mode} 完成（{duration}s）"
            self._record_history("iccpd", {"ts": _now_str(), "action": f"image:{mode}", "ok": True, "sha": tag[:12], "detail": summary})
            return {"ok": True, "duration_s": duration, "summary": summary, "images": inspect_images()}

    # ==================== 备份 / 部署 / 验证 / 回退 ====================

    def _container_id(self, node: str) -> str:
        p = subprocess.run(["docker", "inspect", "-f", "{{.Id}}", node], capture_output=True, text=True, timeout=5)
        if p.returncode != 0 or not p.stdout.strip():
            raise RuntimeError(f"无法读取容器 {node} ID")
        return p.stdout.strip()

    def _save_node_backup(self, app_id: str, node: str, pre_probe: dict, log) -> dict | None:
        spec = APPS[app_id]
        primary = spec["primary_bin"]
        cur_shas = pre_probe["shas"]
        if not cur_shas.get(primary):
            log(f"[INFO] {node} 容器内尚无 {primary} 二进制，跳过备份")
            return None

        cid = self._container_id(node)
        node_dir = self.state_root / app_id / "backups" / node
        node_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        idx_path = _backup_index_path(self.state_root, app_id, node)
        idx = _read_json(idx_path, {"node": node, "snapshots": []})
        snaps: list[dict] = idx.get("snapshots") or []

        present_bins = [b for b in spec["binaries"] if cur_shas.get(b)]
        for i, existing in enumerate(snaps):
            eb = existing.get("binaries") or {}
            if present_bins and all((eb.get(b) or {}).get("sha256") == cur_shas.get(b) for b in present_bins):
                existing["saved_at"] = _now_str()
                existing["container_id"] = cid
                snaps.insert(0, snaps.pop(i))
                idx["snapshots"] = snaps
                _atomic_json(idx_path, idx)
                short = cur_shas[primary][:12]
                log(f"[BACKUP] {node} 当前版本 {short} 已在备份库中（复用快照 {existing['id']}）")
                return existing

        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        snap_id = f"{stamp}-{cur_shas[primary][:12]}"
        tmp_dir = node_dir / (snap_id + ".tmp")
        snap_dir = node_dir / snap_id
        shutil.rmtree(tmp_dir, ignore_errors=True)
        tmp_dir.mkdir(mode=0o700, parents=True)
        try:
            bin_meta = {}
            for b in present_bins:
                dst = tmp_dir / b
                p = subprocess.run(
                    ["docker", "cp", f"{node}:{spec['container_dir']}/{b}", str(dst)],
                    capture_output=True, text=True, timeout=20,
                )
                if p.returncode != 0 or not dst.is_file() or dst.stat().st_size == 0:
                    raise RuntimeError(f"备份 {node}:{spec['container_dir']}/{b} 失败: {p.stderr.strip()}")
                os.chmod(dst, 0o755)
                info = _inspect_binary_file(dst)
                bin_meta[b] = {
                    "sha256": info["sha256"], "short_sha": info["short_sha"],
                    "build_id": info["build_id"], "size": info["size"],
                }

            if app_id == "teamd":
                subprocess.run(
                    ["docker", "exec", node, "sh", "-c", "cd /usr/lib/x86_64-linux-gnu && tar -cf - libteam*.so* 2>/dev/null"],
                    stdout=open(tmp_dir / "libs.tar", "wb"), stderr=subprocess.DEVNULL, timeout=15,
                )

            has_conf = False
            if pre_probe.get("has_conf"):
                conf_dst = tmp_dir / "mclag.conf"
                cp_conf = subprocess.run(
                    ["docker", "cp", f"{node}:/etc/supervisor/conf.d/mclag.conf", str(conf_dst)],
                    capture_output=True, text=True, timeout=10,
                )
                has_conf = cp_conf.returncode == 0 and conf_dst.is_file()

            shutil.rmtree(snap_dir, ignore_errors=True)
            tmp_dir.rename(snap_dir)
        except Exception:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            raise

        entry = {
            "id": snap_id,
            "saved_at": _now_str(),
            "container_id": cid,
            "binaries": bin_meta,
            "has_supervisor_conf": has_conf,
        }
        snaps.insert(0, entry)
        while len(snaps) > 5:
            old = snaps.pop()
            shutil.rmtree(node_dir / old["id"], ignore_errors=True)
        idx["snapshots"] = snaps
        _atomic_json(idx_path, idx)
        log(f"[BACKUP] 已备份 {node} 原 {app_id} ({primary}={bin_meta[primary]['short_sha']}) -> {snap_id}")
        return entry

    def _ensure_daemons_running(self, node: str, daemons_list: tuple[str, ...] = ("mclagsyncd", "iccpd"),
                                timeout: float = 35.0) -> dict[str, dict]:
        t0 = time.monotonic()
        last_raw = ""
        while True:
            p = subprocess.run(
                ["docker", "exec", node, "supervisorctl", "status", *daemons_list],
                capture_output=True, text=True, timeout=10,
            )
            last_raw = (p.stdout or p.stderr).strip()
            daemons = _parse_supervisor_lines(last_raw)
            if all((daemons.get(d) or {}).get("state") == "RUNNING" for d in daemons_list):
                return daemons
            for prog in daemons_list:
                if (daemons.get(prog) or {}).get("state") != "RUNNING":
                    subprocess.run(
                        ["docker", "exec", node, "supervisorctl", "start", prog],
                        capture_output=True, text=True, timeout=15,
                    )
            if time.monotonic() - t0 > timeout:
                raise RuntimeError(f"{node} 上 {' / '.join(daemons_list)} 未能进入 RUNNING:\n{last_raw}")
            time.sleep(1.0)

    def _install_binaries_and_restart(self, app_id: str, node: str, src_bin_dir: Path,
                                      expected_shas: dict[str, str], log) -> dict[str, dict]:
        spec = APPS[app_id]

        def copy_bins():
            copied = []
            for b, want_sha in expected_shas.items():
                src_file = src_bin_dir / b
                if not src_file.is_file():
                    continue
                dst_spec = f"{node}:{spec['container_dir']}/{b}"
                log(f"[CMD]  docker cp {src_file} {dst_spec}")
                cp = subprocess.run(["docker", "cp", str(src_file), dst_spec], capture_output=True, text=True, timeout=25)
                if cp.returncode != 0:
                    raise RuntimeError(f"复制 {b} 到 {node} 失败: {cp.stderr.strip()}")
                copied.append(f"{spec['container_dir']}/{b}")
            if copied:
                subprocess.run(["docker", "exec", node, "chmod", "0755", *copied], check=True, capture_output=True, timeout=10)

        if app_id in ("iccpd", "mclagsyncd"):
            log(f"[CMD]  docker exec {node} supervisorctl stop iccpd mclagsyncd")
            subprocess.run(["docker", "exec", node, "supervisorctl", "stop", "iccpd", "mclagsyncd"], capture_output=True, text=True, timeout=25)
            copy_bins()
            chk_conf = subprocess.run(["docker", "exec", node, "test", "-f", "/etc/supervisor/conf.d/mclag.conf"], capture_output=True, timeout=5)
            if chk_conf.returncode != 0:
                with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="\n", delete=False) as tf:
                    tf.write(ml.SUPERVISOR_CONF)
                    conf_tmp = tf.name
                try:
                    subprocess.run(["docker", "cp", conf_tmp, f"{node}:/etc/supervisor/conf.d/mclag.conf"], check=True, timeout=10)
                finally:
                    os.unlink(conf_tmp)
                subprocess.run(["docker", "exec", node, "supervisorctl", "reread"], capture_output=True, timeout=15)
                subprocess.run(["docker", "exec", node, "supervisorctl", "update"], capture_output=True, timeout=15)
            log(f"[CMD]  docker exec {node} supervisorctl start mclagsyncd iccpd")
            daemons = self._ensure_daemons_running(node, ("mclagsyncd", "iccpd"), timeout=35.0)
            post_shas = _probe_container_mclag(node)["shas"]

        elif app_id == "teamd":
            log(f"[CMD]  docker exec {node} supervisorctl stop teammgrd teamsyncd tlm_teamd")
            subprocess.run(["docker", "exec", node, "supervisorctl", "stop", "teammgrd", "teamsyncd", "tlm_teamd"], capture_output=True, timeout=25)
            subprocess.run(["docker", "exec", node, "sh", "-c", "pkill -TERM -x teamd 2>/dev/null || true"], capture_output=True, timeout=8)
            copy_bins()
            # 同步 libteam 动态库（部署时来自 /opt/sonic-dev/teamd/lib/...；回退时来自快照 libs.tar）
            libs_tar = src_bin_dir / "libs.tar"
            extra_lib = Path(spec.get("extra_lib_dir", ""))
            if libs_tar.is_file() and libs_tar.stat().st_size > 0:
                subprocess.run(
                    ["docker", "exec", "-i", node, "tar", "--unlink-first", "--keep-directory-symlink", "-C", "/usr/lib/x86_64-linux-gnu", "-xf", "-"],
                    input=libs_tar.read_bytes(), check=True, timeout=15,
                )
            elif extra_lib.is_dir():
                tar_p = subprocess.run(
                    ["sh", "-c", "tar -cf - libteam*.so*"],
                    cwd=str(extra_lib), capture_output=True, check=True, timeout=10,
                )
                subprocess.run(
                    ["docker", "exec", "-i", node, "tar", "--unlink-first", "--keep-directory-symlink", "-C", "/usr/lib/x86_64-linux-gnu", "-xf", "-"],
                    input=tar_p.stdout, check=True, timeout=15,
                )
            subprocess.run(["docker", "exec", node, "ldconfig"], check=True, capture_output=True, timeout=10)
            log(f"[CMD]  docker exec {node} supervisorctl start teammgrd teamsyncd tlm_teamd")
            daemons = self._ensure_daemons_running(node, ("teammgrd", "teamsyncd"), timeout=30.0)
            subprocess.run(["docker", "exec", node, "supervisorctl", "start", "tlm_teamd"], capture_output=True, timeout=10)
            post_shas = _probe_container_generic(node, "teamd")["shas"]

        elif app_id == "orchagent":
            st_chk = subprocess.run(["docker", "exec", node, "supervisorctl", "status", "orchagent", "syncd"], capture_output=True, text=True, timeout=10)
            warm_capable = all(re.search(rf"^{d}\s+RUNNING", st_chk.stdout or "", re.M) for d in ("orchagent", "syncd"))
            if warm_capable:
                log(f"[STEP] {node}: 启用 SWSS Warm-Restart 无损替换 orchagent（syncd 与数据面保持不断流）...")
                scfg._fill_port_stubs(node, [])
                log(f"[CMD]  docker exec {node} config warm_restart enable swss")
                subprocess.run(["docker", "exec", node, "config", "warm_restart", "enable", "swss"], check=True, capture_output=True, timeout=15)
                try:
                    for d in scfg.SWSS_WARM_DAEMONS:
                        subprocess.run(["docker", "exec", node, "supervisorctl", "stop", d], capture_output=True, timeout=20)
                    copy_bins()
                    for d in scfg.SWSS_WARM_DAEMONS:
                        subprocess.run(["docker", "exec", node, "supervisorctl", "start", d], capture_output=True, timeout=20)
                    for _ in range(55):
                        ws = scfg._warm_states(node)
                        if ws.get("orchagent", {}).get("state") in ("restored", "reconciled"):
                            break
                        time.sleep(1.0)
                finally:
                    subprocess.run(["docker", "exec", node, "config", "warm_restart", "disable", "swss"], capture_output=True, timeout=15)
            else:
                log(f"[CMD]  docker exec {node} supervisorctl stop orchagent")
                subprocess.run(["docker", "exec", node, "supervisorctl", "stop", "orchagent"], capture_output=True, timeout=20)
                copy_bins()
                log(f"[CMD]  docker exec {node} supervisorctl start orchagent")
            daemons = self._ensure_daemons_running(node, ("orchagent", "syncd"), timeout=35.0)
            post_shas = _probe_container_generic(node, "orchagent")["shas"]
        else:
            raise ValueError(f"未实现的组件安装逻辑: {app_id}")

        for b, want_sha in expected_shas.items():
            if not (src_bin_dir / b).is_file():
                continue
            got_sha = post_shas.get(b, "")
            if got_sha != want_sha:
                raise RuntimeError(f"{node} 内 {b} 校验不匹配: 实际 {got_sha[:12]} != 期望 {want_sha[:12]}")
        return daemons

    def _verify_mclag_health(self, node: str, pre_info: dict, log, timeout: float = 45.0) -> str:
        t0 = time.monotonic()
        domains = pre_info.get("domains") or [1]
        dom = domains[0]

        log(f"[VERIFY] {node}: 检查 mclagdctl IPC 套接字与会话收敛 (domain={dom})...")
        sock_deadline = t0 + min(25.0, timeout)
        sess = {"ok": False}
        while time.monotonic() < sock_deadline:
            sess = _query_domain_session(node, dom)
            if sess["ok"]:
                break
            time.sleep(1.0)
        if not sess["ok"]:
            raise RuntimeError(f"{node} 的 mclagdctl 在超时内未就绪: {sess.get('raw', '')}")

        inv = lab_nodes.inventory(force=True) or {}
        full_lab_c = (
            node in ml.LEAVES
            and all((inv.get(lf) or {}).get("running") and (inv.get(lf) or {}).get("mclag") == "leaf" for lf in ml.LEAVES)
            and not ml._active_faults()
        )
        deadline = t0 + timeout
        if full_lab_c:
            last_diag = ""
            while time.monotonic() < deadline:
                s1 = ml._mclag_state("Leaf1")
                s2 = ml._mclag_state("Leaf2")
                iccp_ok = all(
                    s.get("The MCLAG's keepalive is") == "OK" and s.get("MCLAG info sync is") == "completed"
                    for s in (s1, s2)
                )
                roles = {s1.get("Role", ""), s2.get("Role", "")}
                roles_ok = roles == {"Active", "Standby"}
                bond_ok = True
                if os.path.exists("/var/run/netns/Server1"):
                    b = ml._server1_bond()
                    slaves = b.get("slaves") or {}
                    bond_ok = (
                        len(slaves) == 2
                        and len({s.get("aggregator") for s in slaves.values()}) == 1
                        and b.get("partner_mac") == ml.LEAVES["Leaf1"]["sys_mac"]
                    )
                last_diag = f"Leaf1={s1.get('The MCLAG\'s keepalive is')}/{s1.get('Role')}, Leaf2={s2.get('The MCLAG\'s keepalive is')}/{s2.get('Role')}, bond_ok={bond_ok}"
                if iccp_ok and roles_ok and bond_ok:
                    daemons = _probe_container_mclag(node)["daemons"]
                    if not all((daemons.get(d) or {}).get("state") == "RUNNING" for d in ("mclagsyncd", "iccpd")):
                        raise RuntimeError(f"{node} 守护进程收敛后异常退出: {daemons}")
                    elapsed = round(time.monotonic() - t0, 2)
                    msg = f"{node} 验证通过（{elapsed}s）：双 Leaf ICCP OK、同步完成（Leaf1 {s1.get('Role')} / Leaf2 {s2.get('Role')}），Server1 bond0 双归正常"
                    log(f"[VERIFY_OK] {msg}")
                    return msg
                time.sleep(1.5)
            raise RuntimeError(f"{node} 部署后实验 C 未在 {int(timeout)}s 内收敛 ({last_diag})")

        if pre_info.get("keepalive_ok"):
            while time.monotonic() < deadline:
                sess = _query_domain_session(node, dom)
                if sess["ok"] and sess["keepalive"] == "OK" and sess["sync"] == "completed":
                    elapsed = round(time.monotonic() - t0, 2)
                    msg = f"{node} 验证通过（{elapsed}s）：ICCP keepalive=OK, role={sess['role']}, sync=completed"
                    log(f"[VERIFY_OK] {msg}")
                    return msg
                time.sleep(1.5)
            raise RuntimeError(f"{node} 部署后 ICCP 会话未恢复为 OK (当前: {sess})")

        time.sleep(2.0)
        daemons = _probe_container_mclag(node)["daemons"]
        if not all((daemons.get(d) or {}).get("state") == "RUNNING" for d in ("mclagsyncd", "iccpd")):
            raise RuntimeError(f"{node} 守护进程未能稳定运行: {daemons}")
        msg = f"{node} 验证通过：mclagsyncd + iccpd 稳定运行，mclagdctl 响应正常"
        log(f"[VERIFY_OK] {msg}")
        return msg

    def _verify_app_health(self, app_id: str, node: str, pre_info: dict, log, timeout: float = 45.0) -> str:
        if app_id in ("iccpd", "mclagsyncd"):
            return self._verify_mclag_health(node, pre_info, log, timeout=timeout)

        t0 = time.monotonic()
        if app_id == "teamd":
            ver = subprocess.run(["docker", "exec", node, "/usr/bin/teamd", "--version"], capture_output=True, text=True, timeout=8)
            if ver.returncode != 0:
                raise RuntimeError(f"{node} 内 /usr/bin/teamd 无法运行: {(ver.stderr or ver.stdout).strip()}")
            # 检查支持 SONiC -r 热启动标志
            hlp = subprocess.run(["docker", "exec", node, "/usr/bin/teamd", "-h"], capture_output=True, text=True, timeout=8)
            if "-w" not in (hlp.stdout + hlp.stderr):
                raise RuntimeError(f"{node} 内 teamd 缺少 SONiC warm-reboot (-w/-r) 补丁支持，teammgrd 将无法拉起 LAG")

            pcs_raw = subprocess.run(["docker", "exec", node, "redis-cli", "-n", "4", "--scan", "--pattern", "PORTCHANNEL|*"], capture_output=True, text=True, timeout=8)
            pcs = sorted(ln.split("|", 1)[1].strip() for ln in (pcs_raw.stdout or "").splitlines() if "|" in ln)
            deadline = t0 + min(30.0, timeout)
            while pcs and time.monotonic() < deadline:
                all_ready = True
                for pc in pcs:
                    chk = subprocess.run(["docker", "exec", node, "teamdctl", pc, "state"], capture_output=True, timeout=6)
                    if chk.returncode != 0:
                        all_ready = False
                        break
                if all_ready:
                    break
                time.sleep(1.0)
            if pcs:
                for pc in pcs:
                    chk = subprocess.run(["docker", "exec", node, "teamdctl", pc, "state"], capture_output=True, text=True, timeout=6)
                    if chk.returncode != 0:
                        raise RuntimeError(f"{node} 的 {pc} 在更新 teamd 后未恢复: {(chk.stderr or chk.stdout).strip()}")
            elapsed = round(time.monotonic() - t0, 2)
            msg = f"{node} teamd 验证通过（{elapsed}s）：{ver.stdout.strip()}" + (f"，已恢复 {', '.join(pcs)}" if pcs else "")
            log(f"[VERIFY_OK] {msg}")
            return msg

        if app_id == "orchagent":
            deadline = t0 + timeout
            while time.monotonic() < deadline:
                probe = _probe_container_generic(node, "orchagent")
                running = all((probe["daemons"].get(d) or {}).get("state") == "RUNNING" for d in ("orchagent", "syncd"))
                port_init = "1" in (probe.get("extra") or [])
                if running and port_init:
                    elapsed = round(time.monotonic() - t0, 2)
                    msg = f"{node} orchagent 验证通过（{elapsed}s）：orchagent + syncd RUNNING，PortInitDone 就绪"
                    log(f"[VERIFY_OK] {msg}")
                    return msg
                time.sleep(1.5)
            raise RuntimeError(f"{node} 更新 orchagent 后未在 {int(timeout)}s 内完成 PortInitDone")

        return f"{node} 验证通过"

    def _restore_snapshot_to_node(self, app_id: str, node: str, snap: dict, pre_info: dict, verify: bool, log) -> str:
        snap_dir = self.state_root / app_id / "backups" / node / snap["id"]
        if not snap_dir.is_dir():
            raise RuntimeError(f"{node} 备份目录缺失: {snap_dir}")
        expected_shas = {b: info["sha256"] for b, info in snap["binaries"].items()}
        self._install_binaries_and_restart(app_id, node, snap_dir, expected_shas, log)
        primary = APPS[app_id]["primary_bin"]
        # 若回退到的快照本身是原生镜像或自研镜像内置版本，清除热更覆盖记录
        _record_container_injection(node, app_id, expected_shas.get(primary, ""), origin="clear_if_builtin")
        if verify:
            return self._verify_app_health(app_id, node, pre_info, log)
        return f"{node} 已恢复到快照 {snap['id']}"

    def _validate_target_nodes(self, app_id: str, requested: list[str], artifacts: dict) -> list[dict]:
        discovered = {t["name"]: t for t in list_targets(app_id, state_root=self.state_root, artifacts=artifacts)}
        resolved = []
        seen = set()
        for raw in requested:
            name = raw.strip()
            if not name or name in seen:
                continue
            seen.add(name)
            if name not in discovered:
                raise ValueError(f"目标容器 {name} 不存在或不属于工作台 SONiC 节点")
            t = discovered[name]
            if not t["eligible"]:
                raise ValueError(f"目标节点 {name} 不可部署：{t['reason']}")
            resolved.append(t)
        if not resolved:
            raise ValueError("未指定有效的目标节点")
        return resolved

    def deploy_sync(self, app_id: str = "iccpd", targets: list[str] | None = None, *,
                    backup: bool = True, verify: bool = True, auto_rollback: bool = True,
                    log_cb=None, blocking_lock: bool = False) -> dict:
        spec = require_supported_app(app_id)
        primary = spec["primary_bin"]
        paths = resolve_app_paths(app_id)

        def emit(msg: str):
            if log_cb:
                log_cb(msg)

        with self._file_lock(blocking=blocking_lock):
            self._check_workbench_idle(needs_deploy=True)
            artifacts = inspect_artifacts(app_id, state_root=self.state_root)
            if not artifacts["ready"]:
                raise RuntimeError(f"{app_id} 尚未编译就绪（请先执行全量或增量编译）")

            if targets == ["all"]:
                eligible = [t["name"] for t in list_targets(app_id, state_root=self.state_root, artifacts=artifacts) if t["eligible"]]
                if not eligible:
                    raise ValueError("当前没有符合条件的运行中 SONiC 节点可供部署")
                targets = eligible

            target_rows = self._validate_target_nodes(app_id, targets or [], artifacts)
            expected_shas = {b["name"]: b["sha256"] for b in artifacts["binaries"] if b["exists"]}
            bin_dir = paths["prefix_dir"] / "bin"
            short_new = expected_shas[primary][:12]

            emit(f"[INFO] {_now_str()} 开始按序部署 {app_id} ({primary}={short_new}) -> {[t['name'] for t in target_rows]}")
            per_node_results = []
            for idx, trow in enumerate(target_rows, 1):
                node = trow["name"]
                self._set_phase(f"部署节点 {node} ({idx}/{len(target_rows)})")
                emit(f"==== [{idx}/{len(target_rows)}] 升级节点 {node} ({app_id}) ====")

                pre_probe = _probe_container_mclag(node) if spec["requires_mclag"] else _probe_container_generic(node, app_id)
                pre_info = {"shas": pre_probe["shas"]}
                if spec["requires_mclag"]:
                    dom = (pre_probe.get("domains") or [1])[0]
                    pre_sess = _query_domain_session(node, dom) if (pre_probe["daemons"].get("iccpd") or {}).get("state") == "RUNNING" else {"ok": False}
                    pre_info.update(
                        domains=pre_probe.get("domains") or [1],
                        keepalive_ok=bool(pre_sess.get("ok") and pre_sess.get("keepalive") == "OK"),
                    )

                saved_snap = None
                if backup:
                    saved_snap = self._save_node_backup(app_id, node, pre_probe, emit)

                try:
                    self._install_binaries_and_restart(app_id, node, bin_dir, expected_shas, emit)
                    _record_container_injection(node, app_id, expected_shas[primary], origin="hot_deploy")
                    v_msg = self._verify_app_health(app_id, node, pre_info, emit) if verify else f"{node} 已替换并重启（跳过收敛验证）"
                    per_node_results.append({"node": node, "ok": True, "sha": short_new, "detail": v_msg})
                    cmd_logger.log_command(
                        f"# 在线更新 {node} 的 {app_id} -> {short_new}",
                        stdout=v_msg, returncode=0, category="APP_DEPLOY",
                    )
                except Exception as deploy_err:
                    emit(f"[ERROR] {node} 部署或验证失败: {deploy_err}")
                    rb_note = "未开启自动回退"
                    if auto_rollback:
                        idx_data = _read_json(_backup_index_path(self.state_root, app_id, node), {"snapshots": []})
                        rb_snap = _select_rollback_snapshot(idx_data.get("snapshots") or [], expected_shas) or saved_snap
                        if rb_snap:
                            try:
                                self._set_phase(f"自动回退节点 {node}")
                                emit(f"[ROLLBACK] 正在将 {node} 自动回退至备份 {rb_snap['id']}...")
                                rb_res = self._restore_snapshot_to_node(app_id, node, rb_snap, pre_info, verify, emit)
                                rb_sha = (rb_snap["binaries"].get(primary) or {}).get("short_sha", "")
                                rb_note = f"已自动回退至 {rb_sha}（{rb_res}）"
                                emit(f"[ROLLBACK_OK] {rb_note}")
                            except Exception as rb_err:
                                rb_note = f"自动回退失败: {rb_err}"
                                emit(f"[ROLLBACK_FAIL] {rb_note}")
                        else:
                            rb_note = "无可用历史备份可回退"
                    self._record_history(app_id, {
                        "ts": _now_str(), "action": f"deploy:{node}", "ok": False,
                        "sha": short_new, "detail": f"{deploy_err}（{rb_note}）",
                    })
                    raise RuntimeError(f"{node} 升级失败：{deploy_err}（{rb_note}）") from deploy_err

            summary = f"已完成 {len(per_node_results)} 台节点 {app_id} 在线升级（{primary}={short_new}）"
            emit(f"[DEPLOY_OK] {summary}")
            self._record_history(app_id, {
                "ts": _now_str(), "action": f"deploy:{','.join(r['node'] for r in per_node_results)}",
                "ok": True, "sha": short_new, "detail": summary,
            })
            return {"ok": True, "results": per_node_results, "summary": summary}

    def rollback_sync(self, app_id: str = "iccpd", targets: list[str] | None = None, *,
                      verify: bool = True, log_cb=None, blocking_lock: bool = False) -> dict:
        spec = require_supported_app(app_id)
        primary = spec["primary_bin"]

        def emit(msg: str):
            if log_cb:
                log_cb(msg)

        with self._file_lock(blocking=blocking_lock):
            self._check_workbench_idle(needs_deploy=True)
            artifacts = inspect_artifacts(app_id, state_root=self.state_root)
            if targets == ["all"]:
                targets = [t["name"] for t in list_targets(app_id, state_root=self.state_root, artifacts=artifacts)
                           if t["eligible"] and t["backup"]["available"]]
                if not targets:
                    raise ValueError("当前没有存在可回退备份的目标节点")

            target_rows = self._validate_target_nodes(app_id, targets or [], artifacts)
            restored = []
            for idx, trow in enumerate(target_rows, 1):
                node = trow["name"]
                self._set_phase(f"回退节点 {node} ({idx}/{len(target_rows)})")
                emit(f"==== [{idx}/{len(target_rows)}] 回退节点 {node} ({app_id}) ====")

                pre_probe = _probe_container_mclag(node) if spec["requires_mclag"] else _probe_container_generic(node, app_id)
                pre_info = {}
                if spec["requires_mclag"]:
                    dom = (pre_probe.get("domains") or [1])[0]
                    pre_sess = _query_domain_session(node, dom) if (pre_probe["daemons"].get("iccpd") or {}).get("state") == "RUNNING" else {"ok": False}
                    pre_info = {
                        "domains": pre_probe.get("domains") or [1],
                        "keepalive_ok": bool(pre_sess.get("ok") and pre_sess.get("keepalive") == "OK"),
                    }

                idx_data = _read_json(_backup_index_path(self.state_root, app_id, node), {"snapshots": []})
                snap = _select_rollback_snapshot(idx_data.get("snapshots") or [], pre_probe["shas"])
                if not snap:
                    raise ValueError(f"节点 {node} 没有可用的 {app_id} 备份快照，无法回退")

                target_sha = (snap["binaries"].get(primary) or {}).get("short_sha", "")
                emit(f"[ROLLBACK] 恢复 {node} 到快照 {snap['id']} ({primary}={target_sha})...")
                msg = self._restore_snapshot_to_node(app_id, node, snap, pre_info, verify, emit)
                restored.append({"node": node, "ok": True, "sha": target_sha, "detail": msg})
                cmd_logger.log_command(
                    f"# 回退 {node} 的 {app_id} -> {target_sha}",
                    stdout=msg, returncode=0, category="APP_DEPLOY",
                )

            summary = "；".join(f"{r['node']} -> {r['sha']}" for r in restored)
            emit(f"[ROLLBACK_OK] 已完成 {app_id} 版本回退：{summary}")
            self._record_history(app_id, {
                "ts": _now_str(), "action": f"rollback:{','.join(r['node'] for r in restored)}",
                "ok": True, "detail": summary,
            })
            return {"ok": True, "results": restored, "summary": f"已回退：{summary}"}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="SONiC APP 与镜像编译、补丁、命令复现及容器热更管理")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_st = sub.add_parser("status", help="查看源码、补丁、产物、镜像与部署目标状态")
    p_st.add_argument("app", nargs="?", default="iccpd")

    p_diff = sub.add_parser("diff", help="查看工作区有效代码差异（自动忽略 CRLF）")
    p_diff.add_argument("app", nargs="?", default="iccpd")
    p_diff.add_argument("--patch", default="", help="查看指定补丁文件内容")

    p_sp = sub.add_parser("save-patch", help="将当前工作区修改导出为 patches/<app>-<name>.patch")
    p_sp.add_argument("app")
    p_sp.add_argument("name")

    p_b = sub.add_parser("build", help="编译指定组件")
    p_b.add_argument("app")
    g_b = p_b.add_mutually_exclusive_group()
    g_b.add_argument("--fast", action="store_true", help="秒级增量编译")
    g_b.add_argument("--clean", action="store_true", help="清理编译缓存")
    p_b.add_argument("--verbose", "-v", action="store_true", help="开启 V=1 输出完整 gcc/g++ 编译与链接命令行")

    p_img = sub.add_parser("image", help="管理或构建带版本标签的 docker-sonic-vs 镜像")
    p_img.add_argument("mode", nargs="?", default="derive", choices=["derive", "preflight", "init-env", "sdk", "list"])
    p_img.add_argument("--tag", default="", help="自定义镜像标签（如 wb-20261219）")
    p_img.add_argument("--base", default="", help="基底镜像（默认 docker-sonic-vs:latest）")
    p_img.add_argument("--apps", default="auto", help="打包进镜像的已编译组件列表（逗号分隔或 auto）")

    p_d = sub.add_parser("deploy", help="在线部署或回退容器内的组件")
    p_d.add_argument("app")
    p_d.add_argument("targets", nargs="+", help="目标容器名（如 Leaf1 Leaf2 或 all）")
    p_d.add_argument("--rollback", action="store_true", help="回退到上一备份版本")
    p_d.add_argument("--no-backup", action="store_true", help="部署前不备份")
    p_d.add_argument("--no-verify", action="store_true", help="部署后不等待协议收敛校验")
    p_d.add_argument("--no-auto-rollback", action="store_true", help="验证失败时不自动回退")

    args = parser.parse_args(argv)
    mgr = AppBuildManager()
    try:
        if args.cmd == "status":
            print(json.dumps(mgr.status(args.app), ensure_ascii=False, indent=2))
        elif args.cmd == "diff":
            res = read_patch(args.app, args.patch) if args.patch else get_source_diff(args.app)
            sys.stdout.write(res["diff"] or "(无有效代码差异)\n")
        elif args.cmd == "save-patch":
            res = save_patch(args.app, args.name)
            print(f"[OK] 已保存补丁 patches/{res['name']}")
        elif args.cmd == "build":
            mode = "clean" if args.clean else ("fast" if args.fast else "full")
            mgr.build_sync(args.app, mode=mode, verbose=args.verbose, log_cb=lambda s: print(s, flush=True), blocking_lock=True)
        elif args.cmd == "image":
            if args.mode == "list":
                print(json.dumps(inspect_images(), ensure_ascii=False, indent=2))
            else:
                mgr.build_image_sync(
                    mode=args.mode, tag=args.tag, base_image=args.base, apps_spec=args.apps,
                    log_cb=lambda s: print(s, flush=True), blocking_lock=True,
                )
        elif args.cmd == "deploy":
            if args.rollback:
                mgr.rollback_sync(
                    args.app, args.targets, verify=not args.no_verify,
                    log_cb=lambda s: print(s, flush=True), blocking_lock=True,
                )
            else:
                mgr.deploy_sync(
                    args.app, args.targets,
                    backup=not args.no_backup, verify=not args.no_verify,
                    auto_rollback=not args.no_auto_rollback,
                    log_cb=lambda s: print(s, flush=True), blocking_lock=True,
                )
        return 0
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
