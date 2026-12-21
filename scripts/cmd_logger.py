#!/usr/bin/env python3
"""
控制台命令及输出统一持久化日志模块（零第三方依赖，线程安全）
按容量轮转，超长命令和输出保留首尾：
  <REPO_ROOT>/logs/console-commands.log
"""

from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime
import json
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
try:
    import fcntl
except ImportError:  # Windows 离线工具
    fcntl = None

_LOCK = threading.Lock()
operation_id = ContextVar("operation_id", default="")
QUERY_BYTES = 2 * 1024 * 1024
HISTORY_BYTES = 2 * 1024 * 1024
ENTRY_SEP = "=" * 80
HEADER_RE = re.compile(
    r"^\[(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3})\] "
    r"\[(?P<cat>[^\]]+)\] rc=(?P<rc>-?\d+|BG) \((?P<ms>[0-9.]+)ms\)(?: op=(?P<op>[0-9a-f]{16}))?$"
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


def max_log_bytes():
    return max(1, lab_config.get_int("CMD_LOG_MAX_MB", 20)) * 1024 * 1024


def entry_budget_bytes():
    return min(max_log_bytes(), max(4, lab_config.get_int("CMD_LOG_ENTRY_KB", 256)) * 1024)


@contextmanager
def _locked(path):
    # Web 和独立实验子进程会写同一文件。轮转时数据文件 inode 会变化。
    with _LOCK:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(f"{path}.lock", "ab") as lock:
            if fcntl:
                fcntl.flock(lock, fcntl.LOCK_EX)
            yield


def _append(path, data: bytes, capacity: int):
    if len(data) > capacity:
        data = _clip(data.decode("utf-8", errors="replace"), max(256, capacity - 64)).encode("utf-8") + b"\n"
        if len(data) > capacity:
            data = data[: max(1, capacity - 1)] + b"\n"
    with _locked(path):
        if os.path.isfile(path) and os.path.getsize(path) + len(data) > capacity:
            os.replace(path, f"{path}.1")
        with open(path, "ab", opener=lambda p, flags: os.open(p, flags, 0o600)) as f:
            f.write(data)


def _clip(text, budget):
    data = text.encode("utf-8", errors="replace")
    if len(data) <= budget:
        return data.decode()
    marker = f"\n…[日志已截断，原长 {len(data)} 字节]…\n"
    marker_b = marker.encode("utf-8")
    if budget <= len(marker_b) + 2:
        return data[: max(0, budget)].decode(errors="ignore")
    n = max(1, (budget - len(marker_b)) // 2)
    return data[:n].decode(errors="ignore") + marker + data[-n:].decode(errors="ignore")


def tail_lines(path, limit, byte_limit=QUERY_BYTES):
    """仅读取末尾窗口，跳过起点被截断的行。"""
    with open(path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        start = max(0, size - byte_limit)
        if start:
            f.seek(start - 1)
            if f.read(1) != b"\n":
                f.readline(byte_limit)
        data = f.read(max(0, size - f.tell()))
    return data.decode("utf-8", errors="replace").splitlines(keepends=True)[-limit:]


def append_history(path, record):
    data = json.dumps(record, ensure_ascii=False).encode() + b"\n"
    if len(data) > HISTORY_BYTES:
        # 不能截断序列化的 JSON，否则整条记录将不可读。
        record = {k: record[k] for k in ("ts", "ok", "action", "kind") if k in record}
        record["msg"] = record["detail"] = "记录过长，已省略内容"
        data = json.dumps(record, ensure_ascii=False).encode() + b"\n"
    _append(path, data, HISTORY_BYTES)


def recent_history(path, limit):
    entries = []
    for source in (path, f"{path}.1"):
        try:
            lines = tail_lines(source, limit, HISTORY_BYTES)
        except FileNotFoundError:
            continue
        for line in reversed(lines):
            try:
                entries.append(json.loads(line))
            except ValueError:
                continue
            if len(entries) >= limit:
                return entries
    return entries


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

    capacity = max_log_bytes()
    budget = entry_budget_bytes()
    cmd_str = _clip(format_cmd_str(cmd), max(256, budget // 4))
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    out_clean = (stdout or "").rstrip("\r\n")
    err_clean = (stderr or "").rstrip("\r\n")
    available = max(512, budget - len(cmd_str.encode()) - 512)
    if out_clean and err_clean:
        available = max(256, available // 2)

    lines = [
        ENTRY_SEP,
        f"[{now_str}] [{category}] rc={returncode} ({duration_ms:.1f}ms)"
        + (f" op={operation_id.get()}" if operation_id.get() else ""),
        f"$ {cmd_str}",
    ]
    if out_clean or err_clean:
        lines.append("--- OUTPUT ---")
        if out_clean:
            lines.append(_clip(out_clean, available))
        if err_clean:
            err_clean = _clip(err_clean, available)
            lines.append(f"[STDERR]\n{err_clean}" if out_clean else f"[STDERR] {err_clean}")
    else:
        lines.append("(无输出)")

    payload = "\n".join(lines) + "\n"
    log_path = resolve_cmd_log_path()

    try:
        _append(log_path, payload.encode(), capacity)
    except OSError as exc:
        print(f"命令日志写入失败: {exc}", file=sys.stderr)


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
    blocks = re.split(rf"(?m)^{ENTRY_SEP}\n(?=\[\d{{4}}-)", raw_text)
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
            "op_id": m.group("op") or "",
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
            with open(log_path, "rb") as f:
                size_bytes = os.fstat(f.fileno()).st_size
                f.seek(max(0, size_bytes - QUERY_BYTES))
                raw_text = f.read(QUERY_BYTES).decode("utf-8", errors="replace")
        except OSError:
            pass

    all_items = _parse_entries_from_text(raw_text)
    kw = (keyword or "").strip().lower()
    filtered: list[dict] = []
    for it in all_items:
        if only_err and (it["rc"] == 0 or it["rc"] == "BG"):
            continue
        if kw:
            hay = f"{it['ts']} {it['category']} {it['cmd']} {it['output']} {it['op_id']}".lower()
            if kw not in hay:
                continue
        filtered.append(it)

    rot_path = f"{log_path}.1"
    rotated_bytes = os.path.getsize(rot_path) if os.path.isfile(rot_path) else 0
    lim = max(10, min(int(limit or 200), 1000))
    sliced = list(reversed(filtered[-lim:]))  # 最新执行的排在最上面，方便实时查看
    return {
        "ok": True,
        "path": log_path,
        "size_bytes": size_bytes,
        "rotated_bytes": rotated_bytes,
        "max_bytes": max_log_bytes(),
        "entry_budget_bytes": entry_budget_bytes(),
        "partial": size_bytes > QUERY_BYTES,
        "log_polling": _LOG_POLLING,
        "total_matched": len(filtered),
        "returned": len(sliced),
        "items": sliced,
    }


def clear_log() -> dict:
    log_path = resolve_cmd_log_path()
    with _locked(log_path):
        try:
            with open(log_path, "w", encoding="utf-8", newline="\n") as f:
                f.write("")
        except OSError as e:
            raise RuntimeError(f"清空日志文件失败: {e}")
    return {"ok": True, "path": log_path}


def read_raw_log() -> tuple[str, bytes]:
    log_path = resolve_cmd_log_path()
    fname = os.path.basename(log_path) or "console-commands.log"
    with _locked(log_path):
        if not os.path.isfile(log_path):
            return fname, b"# console-commands.log is currently empty\n"
        with open(log_path, "rb") as f:
            return fname, f.read()
