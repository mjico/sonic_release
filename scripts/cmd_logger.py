#!/usr/bin/env python3
"""
控制台命令及输出统一持久化日志模块（零第三方依赖，线程安全）
默认将所有执行的控制台命令、退出码、耗时及标准输出/错误输出完整追加记录到：
  <REPO_ROOT>/logs/console-commands.log
"""

from datetime import datetime
import os
import re
import shlex
import subprocess
import sys
import threading
import time

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)
import lab_config

_LOCK = threading.Lock()
ENTRY_SEP = "=" * 80
HEADER_RE = re.compile(
    r"^\[(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3})\] "
    r"\[(?P<cat>[^\]]+)\] rc=(?P<rc>-?\d+|BG) \((?P<ms>[0-9.]+)ms\)$"
)

_LOG_POLLING: bool = lab_config.get_bool("CMD_LOG_POLLING", False)


def resolve_cmd_log_path() -> str:
    cfg_val = lab_config.get_str("CMD_LOG_PATH", "auto").strip()
    if cfg_val and cfg_val.lower() != "auto":
        if os.path.isabs(cfg_val):
            return cfg_val
        return os.path.abspath(os.path.join(lab_config.REPO_ROOT, cfg_val))
    return os.path.join(lab_config.REPO_ROOT, "logs", "console-commands.log")


def get_log_polling() -> bool:
    return _LOG_POLLING


def set_log_polling(enabled: bool) -> dict:
    global _LOG_POLLING
    _LOG_POLLING = bool(enabled)
    return {"ok": True, "log_polling": _LOG_POLLING, "path": resolve_cmd_log_path()}


def format_cmd_str(cmd: list[str] | tuple[str, ...] | str) -> str:
    if isinstance(cmd, str):
        return cmd.strip()
    return " ".join(shlex.quote(str(c)) for c in cmd)


def _rotate_if_needed(log_path: str):
    max_mb = max(1, lab_config.get_int("CMD_LOG_MAX_MB", 20))
    max_bytes = max_mb * 1024 * 1024
    try:
        if os.path.isfile(log_path) and os.path.getsize(log_path) >= max_bytes:
            rot_path = f"{log_path}.1"
            if os.path.exists(rot_path):
                os.remove(rot_path)
            os.replace(log_path, rot_path)
    except OSError:
        pass


def log_command(
    cmd: list[str] | tuple[str, ...] | str,
    returncode: int | str = 0,
    stdout: str = "",
    stderr: str = "",
    duration_ms: float = 0.0,
    category: str = "CMD",
    is_poll: bool = False,
):
    """将单条执行命令及其 stdout / stderr 输出追加写入日志文件"""
    if is_poll and not _LOG_POLLING:
        return

    cmd_str = format_cmd_str(cmd)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    out_clean = (stdout or "").rstrip("\r\n")
    err_clean = (stderr or "").rstrip("\r\n")

    lines = [
        ENTRY_SEP,
        f"[{now_str}] [{category}] rc={returncode} ({duration_ms:.1f}ms)",
        f"$ {cmd_str}",
    ]
    if out_clean or err_clean:
        lines.append("--- OUTPUT ---")
        if out_clean:
            lines.append(out_clean)
        if err_clean:
            lines.append(f"[STDERR]\n{err_clean}" if out_clean else f"[STDERR] {err_clean}")
    else:
        lines.append("(无输出)")

    payload = "\n".join(lines) + "\n"
    log_path = resolve_cmd_log_path()

    with _LOCK:
        try:
            os.makedirs(os.path.dirname(log_path), exist_ok=True)
            _rotate_if_needed(log_path)
            with open(log_path, "a", encoding="utf-8", newline="\n") as f:
                f.write(payload)
                f.flush()
        except OSError:
            pass


def run_logged(
    cmd: list[str],
    category: str = "TOPO",
    timeout: float | None = 5.0,
    is_poll: bool = False,
    **kwargs,
) -> subprocess.CompletedProcess:
    """执行命令并自动将其命令行、返回码、耗时与输出记录到 console-commands.log"""
    kwargs.setdefault("capture_output", True)
    kwargs.setdefault("text", True)
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(cmd, timeout=timeout, **kwargs)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        out_txt = proc.stdout if isinstance(proc.stdout, str) else ""
        err_txt = proc.stderr if isinstance(proc.stderr, str) else ""
        log_command(
            cmd=cmd,
            returncode=proc.returncode,
            stdout=out_txt,
            stderr=err_txt,
            duration_ms=elapsed_ms,
            category=category,
            is_poll=is_poll,
        )
        return proc
    except subprocess.TimeoutExpired as te:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        out_txt = te.stdout.decode("utf-8", "replace") if isinstance(te.stdout, bytes) else (te.stdout or "")
        err_txt = te.stderr.decode("utf-8", "replace") if isinstance(te.stderr, bytes) else (te.stderr or "")
        log_command(
            cmd=cmd,
            returncode=-1,
            stdout=out_txt,
            stderr=f"TimeoutExpired ({timeout}s)\n{err_txt}".strip(),
            duration_ms=elapsed_ms,
            category=category,
            is_poll=is_poll,
        )
        raise
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        log_command(
            cmd=cmd,
            returncode=-1,
            stdout="",
            stderr=str(exc),
            duration_ms=elapsed_ms,
            category=category,
            is_poll=is_poll,
        )
        raise


def _parse_entries_from_text(raw_text: str) -> list[dict]:
    blocks = raw_text.split(ENTRY_SEP)
    items: list[dict] = []
    seq = 0
    for blk in blocks:
        blk = blk.strip("\r\n")
        if not blk:
            continue
        b_lines = blk.splitlines()
        if len(b_lines) < 2:
            continue
        m = HEADER_RE.match(b_lines[0].strip())
        if not m:
            continue
        seq += 1
        ts = m.group("ts")
        cat = m.group("cat")
        rc_raw = m.group("rc")
        rc: int | str = rc_raw if rc_raw == "BG" else int(rc_raw)
        ms = float(m.group("ms"))

        cmd_lines: list[str] = []
        out_lines: list[str] = []
        in_output = False
        for ln in b_lines[1:]:
            if not in_output:
                if ln == "--- OUTPUT ---":
                    in_output = True
                elif ln == "(无输出)":
                    in_output = True
                else:
                    cmd_lines.append(ln[2:] if ln.startswith("$ ") and not cmd_lines else ln)
            else:
                out_lines.append(ln)

        items.append({
            "id": seq,
            "ts": ts,
            "category": cat,
            "rc": rc,
            "duration_ms": ms,
            "cmd": "\n".join(cmd_lines).strip(),
            "output": "\n".join(out_lines).strip(),
        })
    return items


def query_entries(limit: int = 200, keyword: str = "", only_err: bool = False) -> dict:
    log_path = resolve_cmd_log_path()
    size_bytes = 0
    raw_text = ""
    if os.path.isfile(log_path):
        try:
            size_bytes = os.path.getsize(log_path)
            with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                if size_bytes > 2 * 1024 * 1024:
                    f.seek(size_bytes - 2 * 1024 * 1024)
                    f.readline()
                raw_text = f.read()
        except OSError:
            pass

    all_items = _parse_entries_from_text(raw_text)
    kw = (keyword or "").strip().lower()
    filtered: list[dict] = []
    for it in all_items:
        if only_err and (it["rc"] == 0 or it["rc"] == "BG"):
            continue
        if kw:
            hay = f"{it['ts']} {it['category']} {it['cmd']} {it['output']}".lower()
            if kw not in hay:
                continue
        filtered.append(it)

    lim = max(10, min(int(limit or 200), 1000))
    sliced = list(reversed(filtered[-lim:]))  # 最新执行的排在最上面，方便实时查看
    return {
        "ok": True,
        "path": log_path,
        "size_bytes": size_bytes,
        "log_polling": _LOG_POLLING,
        "total_matched": len(filtered),
        "returned": len(sliced),
        "items": sliced,
    }


def clear_log() -> dict:
    log_path = resolve_cmd_log_path()
    with _LOCK:
        try:
            os.makedirs(os.path.dirname(log_path), exist_ok=True)
            with open(log_path, "w", encoding="utf-8", newline="\n") as f:
                f.write("")
        except OSError as e:
            raise RuntimeError(f"清空日志文件失败: {e}")
    return {"ok": True, "path": log_path}


def read_raw_log() -> tuple[str, bytes]:
    log_path = resolve_cmd_log_path()
    fname = os.path.basename(log_path) or "console-commands.log"
    if not os.path.isfile(log_path):
        return fname, b"# console-commands.log is currently empty\n"
    with open(log_path, "rb") as f:
        return fname, f.read()
