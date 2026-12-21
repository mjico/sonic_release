"""Bounded, structured workbench events. Never copy request bodies or process output."""
from contextlib import contextmanager
from contextvars import ContextVar, copy_context
from datetime import datetime, timezone
import json
import os
import re
import secrets
import sys
import time

import cmd_logger
import lab_config

_active = ContextVar("workbench_log", default=None)
ROUTES = set("""
devices devices/verify devices/query devices/bind devices/detach devices/wire
tests/start tests/retry tests/stop tests/endpoints/simulate tests/endpoints/inspect
issu/preflight issu/start issu/stop issu/resume app-build/build app-build/deploy
app-build/rollback app-build/image app-build/patch traffic/start traffic/stop capture/start
capture/stop capture/clear link template/init topo/lldp topo/netns topo/container
topo/sonic/mclag topo/veth topo/iface/update topo/iface/del topo/ip topo/route
topo/lag topo/bridge topo/agg/update topo/vlan/port topo/vlan/subif topo/ping
topo/sysctl topo/neigh topo/adv-link topo/rule topo/frr/ctrl topo/frr/ospf
topo/frr/bgp topo/frr/vtysh topo/teamd-mode cmdlog/exec cmdlog/clear cmdlog/config
topo/templates/save topo/templates/load topo/templates/delete topo/recovery topo/clear
mclag/lab mclag/scenario mclag/link mclag/probe components/start components/cancel
oplog/export unknown service
""".split())
RESULTS = {"start", "stop", "interrupted", "accepted", "running", "progress", "success",
           "failed", "cancelled", "rejected", "skipped"}
CODES = set("INVALID NOT_FOUND CONFLICT TIMEOUT HOST_KEY AUTH PARSE_ERROR UNSUPPORTED "
            "OUTPUT_LIMIT INTERNAL NO_RESPONSE FAILED BUSY DEPENDENCY MISSING_IMAGE "
            "DOWNLOAD VERIFY IMPORT FETCH BUILD SDK CHECK CANCELLED INCOMPLETE".split())


def route(path):
    key = re.sub(r"^/api/devices/[^/]+/", "/api/devices/", path).removeprefix("/api/")
    return key if key in ROUTES else "unknown"


def _public(row):
    """Revalidate on read too: old/corrupt JSONL must not leak arbitrary values."""
    if not isinstance(row, dict) or not isinstance(row.get("action"), str) or row["action"] not in ROUTES:
        return None
    if not isinstance(row.get("result"), str) or row["result"] not in RESULTS:
        return None
    if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}\+00:00", str(row.get("ts"))):
        return None
    clean = {k: row[k] for k in ("ts", "result", "action")}
    clean["module"] = row["action"].split("/")[0]
    for k in ("op_id", "job_id"):
        if re.fullmatch(r"[a-f0-9]{16}|\d{10}-\d{1,10}", str(row.get(k))):
            clean[k] = row[k]
    if isinstance(row.get("code"), str) and row["code"] in CODES:
        clean["code"] = row["code"]
    for k in ("status", "ms", "step", "rc"):
        if type(row.get(k)) is int:
            clean[k] = row[k]
    return clean


class Journal:
    def __init__(self, path=None, capacity=None):
        value = lab_config.get_str("OP_LOG_PATH", "auto")
        self.path = str(path or (os.path.join(lab_config.REPO_ROOT, "logs", "workbench-ops.jsonl")
                                 if value in ("auto", "") else value))
        self.capacity = capacity or max(1, lab_config.get_int("OP_LOG_MAX_MB", 20)) * 1048576
        self.warning = ""

    def write(self, action, result, **fields):
        row = _public(dict(ts=datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                           action=action, result=result, **fields))
        if row is None:
            return
        try:
            cmd_logger._append(self.path, (json.dumps(row) + "\n").encode(), self.capacity)
        except OSError:
            if not self.warning:
                self.warning = "工作台日志写入失败，请检查路径、权限与可用空间"
                print(self.warning, file=sys.stderr)

    def rows(self):
        for path in (self.path, self.path + ".1"):
            try:
                for line in reversed(cmd_logger.tail_lines(path, 10000, 4 * 1024 * 1024)):
                    try:
                        row = _public(json.loads(line))
                    except (ValueError, RecursionError):
                        continue
                    if row:
                        yield row
            except FileNotFoundError:
                continue
            except OSError:
                self.warning = "工作台日志读取失败，请检查路径和权限"

    def startup(self):
        # Within the bounded history distinguish an interrupted worker from a clean stop.
        seen = set()
        stopped = False
        for row in self.rows():
            if row["action"] == "service":
                if row["result"] == "stop":
                    stopped = True
                elif row["result"] == "start":
                    if not stopped:
                        self.write("service", "interrupted")
                    break
                continue
            key = row.get("op_id")
            if not key or key in seen:
                continue
            if row["result"] in ("running", "progress"):
                self.write(row["action"], "interrupted", op_id=key, job_id=row.get("job_id"))
                seen.add(key)
            elif row["result"] in ("success", "failed", "cancelled", "skipped", "interrupted"):
                seen.add(key)
        self.write("service", "start")

    def query(self, params):
        def param(k):
            return params.get(k, [""])[0][:128]
        q, module, result = param("q").lower(), param("module"), param("result")
        start, end = param("from"), param("to")
        items = []
        for row in self.rows():
            if (module and module != row["module"]) or (result and result != row["result"]):
                continue
            if (start and row["ts"] < start) or (end and row["ts"] > end):
                continue
            if q and not any(q in str(v).lower() for v in row.values()):
                continue
            items.append(row)
            if len(items) >= 500:
                break
        return dict(ok=True, items=items, warning=self.warning, path=self.path,
                    modules=sorted({r.split("/")[0] for r in ROUTES}))


@contextmanager
def operation(journal, action):
    op_id = secrets.token_hex(8)
    current = _active.set((journal, action, op_id))
    token = cmd_logger.operation_id.set(op_id)
    try:
        yield op_id
    finally:
        cmd_logger.operation_id.reset(token)
        _active.reset(current)


def event(result, **fields):
    ctx = _active.get()
    if ctx:
        journal, action, op_id = ctx
        journal.write(action, result, op_id=op_id, **fields)


def worker(fn, job):
    """Capture request ID before the thread starts. Read the original job, not the next job."""
    if not _active.get():
        return fn
    context = copy_context()
    job["op_id"] = cmd_logger.operation_id.get()

    def execute(*args):
        start = time.monotonic()
        job_id = job.get("id")
        event("running", job_id=job_id)
        result = "failed"
        try:
            value = fn(*args)
            statuses = {row["status"] for row in job.get("results") or []
                        if isinstance(row, dict) and isinstance(row.get("status"), str)}
            if job.get("cancelled") or "cancelled" in statuses:
                result = "cancelled"
            elif (not job.get("running") and job.get("ok", True) and not job.get("error")
                  and not job.get("recovery", "").startswith("失败") and "fail" not in statuses):
                result = "skipped" if "skipped" in statuses else "success"
            return value
        finally:
            event(result, job_id=job_id, ms=int((time.monotonic() - start) * 1000),
                  code=job.get("code") or ("FAILED" if result == "failed" else ""))
    return lambda *args: context.run(execute, *args)
