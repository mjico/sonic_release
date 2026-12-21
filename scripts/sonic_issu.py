#!/usr/bin/env python3
"""ISSU coordinator for the standard VS labs. CLI delegates to the same web lock."""
import argparse
from contextlib import nullcontext
from copy import deepcopy
import json
import re
from pathlib import Path
import secrets
import subprocess
import threading
import time
from urllib.request import Request, urlopen
from urllib.error import HTTPError

import cmd_logger
import op_logger
import issu_cold
import issu_node
import issu_rolling
import issu_validation as validation
from issu_probe import Probe
import lab_config
import lab_nodes
import sonic_app_build as build


def _nodes():
    inv = lab_nodes.inventory(force=True) or {}
    nodes = []
    if lab_nodes.managed_nodes(inv).get("vs", {}).get("kind") == "sonic" and inv.get("vs", {}).get("running"):
        nodes.append("vs")
    nodes.extend(c["name"] for c in issu_rolling.lab.lab_containers()
                 if c["role"] == "leaf" and c["running"] and c["name"] in ("Leaf1", "Leaf2"))
    return sorted(nodes)


def _options(body):
    p = {k: body.get(k, "") for k in ("mode", "node", "app", "action", "tag")}
    if (not all(isinstance(v, str) for v in p.values()) or p["mode"] not in ("single", "rolling")
            or p["node"] not in ("vs", "Leaf1", "Leaf2")
            or p["app"] not in (*issu_node.APPS, "image")
            or p["action"] not in ("upgrade", "cold", "rehearsal", "cycle", *validation.TRIALS)):
        raise ValueError("无效的 ISSU 请求")
    if not isinstance(body.get("pause", True), bool):
        raise ValueError("暂停选项必须为布尔值")
    p["pause"] = p["mode"] == "rolling" and body.get("pause", True)
    route_a = p["mode"] == "rolling" and p["app"] == "orchagent" and p["action"] in ("cycle", "upgrade")
    p["strategy"] = body.get("strategy", "")
    p["functional_p3"] = body.get("functional_p3", "")
    functional_drain = p["action"] == "drain" and p["functional_p3"] == "collect"
    if not isinstance(p["functional_p3"], str) or (p["functional_p3"] and not functional_drain and
            (not route_a or not re.fullmatch("[0-9a-f]{16}", p["functional_p3"]))):
        raise ValueError("功能豁免仅限路线 A 和明确的 P3 任务号")
    if p["strategy"] != (issu_cold.STRATEGY if route_a else ""):
        raise ValueError("实验 C P4/P5 必须明确选择 --strategy cold-roll（原容器冷重启）")
    if p["action"] in (*validation.TRIALS, "cycle"):
        if p["mode"] != "rolling" or p["app"] != "orchagent":
            raise ValueError("请选择实验 C 双机范围和 orchagent")
        p["pause"] = False
    return p


def preflight(options):
    p = _options(options)
    app, action, node = p["app"], p["action"], p["node"]
    rolling = p["mode"] == "rolling"
    route_a = p["strategy"] == issu_cold.STRATEGY
    checks, versions, plan = [], [], []
    order = [node]
    available = _nodes()
    instance = None
    if rolling or node != "vs":
        pair = issu_rolling.preflight()
        checks.extend(pair["checks"])
        if pair["ok"]:
            instance = validation.identity()
            mux = instance[-1]
            checks.append(dict(name="Server1 LACP MUX（观测）", ok=True,
                               detail=f"{mux} · " + {"coupled_control=1": "收发联动，回切存在提前分流风险",
                                                    "coupled_control=0": "收发解耦，仍须实测"}.get(mux, "未确认")))
            gate = validation.prerequisite(action, instance)
            if p["functional_p3"] and action == "cycle":
                gate = validation.functional_gate(p["functional_p3"], instance)
            # P4 reboots the standby. Only its new, post-reboot receipt
            # can authorize P5; never reissue P3 for an untested instance.
            if gate and not (route_a and action == "upgrade"):
                checks.append(gate)
            if route_a:
                checks.append(dict(name="Server1 收发解耦", ok=mux == "coupled_control=0", detail=mux))
        if rolling:
            order = pair["order"]
            if node not in order:
                checks.append(dict(name="滚动范围", ok=False, detail="请选择实验 C 的 Leaf 节点"))
    elif app in ("iccpd", "mclagsyncd", "bgpd"):
        checks.append(dict(name="实验拓扑", ok=False, detail="请使用实验 C 的 Leaf 节点"))
    if rolling and app in ("teamd", "bgpd"):
        checks.append(dict(name="排空冲突", ok=False, detail="摘口或撤路由会改变该组件的恢复基线，请使用单机模式"))
    if rolling and action == "upgrade" and app in ("iccpd", "mclagsyncd"):
        checks.append(dict(name="ICCP 兼容性", ok=False, detail="尚无已验证的跨版本互通清单"))
    for target in order:
        if target not in available:
            checks.append(dict(name=target, ok=False, detail="未发现运行中的标准实验节点"))
            continue
        if action in validation.TRIALS:
            versions.append(dict(node=target, current="不变", target="不变", instance=instance))
            continue
        info = (issu_rolling.image_inspect(target, p["tag"]) if app == "image"
                else issu_node.inspect_node(target, app, "upgrade" if action == "cycle" else action,
                                            cold_roll=route_a))
        checks.extend(dict(c, name=f"{target} · {c['name']}") for c in info["checks"])
        versions.append(dict(node=target, current=info["current"], target=info["target"], instance=instance))
        if route_a:
            versions[-1].update(strategy=p["strategy"], config=info.get("config"))
            if p["functional_p3"]:
                versions[-1]["functional_p3"] = p["functional_p3"]
        if app == "image":
            plan.append(f"{target} · 仅核对镜像 ID，不替换容器")
            continue
        if action == "cycle":
            continue
        plan.append(f"{target} · 启动双向 UDP 基线探测")
        if rolling:
            plan.append("排空双归成员与 Spine 路由 → 核对对端接管计数")
        plan.append(f"{app} · " + {"upgrade": "更换 APP，冷重启原容器并回放 FRR" if route_a else "备份并替换守护进程，热恢复", "cold": "冷重启对照",
                                  "rehearsal": "原版本热重启"}[action])
        plan.append("状态对账 → " + ("恢复成员与 BGP → " if rolling else "") + "核对流量")
        if p["pause"] and target == order[0]:
            plan.append("暂停，等待确认")
    if action == "baseline":
        plan = ["仅 Server1 ↔ Spine 双向各 16 流，连续三轮，每轮 60 秒", "核对 LACP、ECMP 双路径计数；不修改链路或进程"]
    elif action == "drain":
        plan = ["每轮按备、主顺序各排空并恢复一次，共三轮", "真实撤路由、摘口，可能断流；验证接管和回切，不重启 APP"]
    elif action == "cycle" and order:
        plan = [f"排空备机 {order[0]}，替换 orchagent 并冷重启原容器", "核对目标版本、ICCP 和接管流量，回退原版并再次冷重启，恢复双活"]
    if route_a:
        if p["functional_p3"]:
            plan.append("仅功能验证，P3 无损未通过：" + p["functional_p3"])
        plan.append("路线 A：单归业务会中断，Server1 也有丢包风险；不执行 SWSS 热恢复")
        if len(versions) == 2:
            versions[0]["peer_config"] = versions[1]["config"]
    if rolling and action in ("upgrade", "cycle") and len(versions) == 2:
        checks.append(dict(name="目标版本一致", ok=versions[0]["target"] == versions[1]["target"],
                           detail="双机需使用同一目标 SHA"))
        if app == "orchagent":
            checks.append(dict(name="源版本一致", ok=versions[0]["current"] == versions[1]["current"],
                               detail="备机单 APP 验证仅覆盖同一源版本"))
            if action == "upgrade":
                checks.append(dict(name="P4 备机升级回退", ok=validation.qualified(app, versions[0]),
                                   detail="本实例、相同源和目标 SHA 需先通过一小时内的 cycle 验证"))
    ready = (app != "image" and (node == "vs" and not rolling or instance is not None)
             and (not rolling or sorted(order) == ["Leaf1", "Leaf2"])
             and len(versions) == (2 if rolling else 1)
             and bool(checks) and all(c["ok"] for c in checks))
    return dict(ok=True, ready=ready, order=order, versions=versions, checks=checks, plan=plan)


def _require_ready(report):
    if not report["ready"]:
        raise RuntimeError("预检未通过：" + "; ".join(
            c["name"] + ": " + str(c["detail"]) for c in report["checks"] if not c["ok"])[:1500])


def _trials(report, action, log, cancelled, publish, monitor, functional=False):
    instance = report["versions"][0]["instance"]
    validation.record(action, instance, False)
    rows = []
    for number in range(1, validation.ROUNDS + 1):
        for node in report["order"][:1 if action == "baseline" else 2]:
            if cancelled():
                raise InterruptedError("验证已停止")
            pair = issu_rolling.preflight()
            if not pair["ok"] or pair["order"] != report["order"] or validation.identity() != instance:
                raise RuntimeError("实验实例、双机健康或角色发生变化，停止验证")
            label = f"第 {number} 轮 · " + ("双向基线" if action == "baseline" else node)
            log(label)
            row = dict(node=label, ok=False, paths={})
            rows.append(row)
            probe = Probe(node, log)
            probe.withdrawal_only = functional
            try:
                probe.start()
                try:
                    monitor(probe)
                    probe.stage("基线")
                    duration = validation.BASELINE_SECONDS if action == "baseline" else 3
                    row["paths"]["基线"] = validation.observe(probe, duration, cancelled)
                    if action == "drain":
                        with issu_rolling.maintenance(node, log, stage=probe.stage):
                            row["paths"]["接管"] = validation.observe(probe, 3, cancelled, node)
                        probe.stage("双活恢复")
                        row["paths"]["恢复"] = validation.observe(probe, 3, cancelled)
                finally:
                    monitor(None)
                    row["traffic"] = probe.stop()
                if functional:
                    row["lossless"] = row["traffic"]["ok"]
                if len(row["traffic"].get("streams", ())) != 32 or not (
                        row["traffic"]["ok"] or functional and validation.withdrawal_only(row["traffic"])):
                    raise RuntimeError(f"{label} 采样存在丢包、重复或无效间隔")
                row["protocol_ok"] = row["ok"] = True
            except Exception as exc:
                row["error"] = str(exc)
                raise
            finally:
                if publish:
                    publish(rows)
            log(label + " · 通过")
    pair = issu_rolling.preflight()
    if cancelled() or validation.identity() != instance or not pair["ok"] or pair["order"] != report["order"]:
        raise RuntimeError("终态核对未通过或已停止")
    validation.record(action, instance, all(row["traffic"]["ok"] for row in rows))
    return dict(ok=True, results=rows)


def run_sync(options, log, cancelled, *, approved=None, pause=None, publish=None, monitor=lambda p: None):
    p = _options(options)
    report = preflight(p)
    _require_ready(report)
    if approved is not None and report["versions"] != approved:
        raise RuntimeError("版本或顺序已变化，请重新预检")
    rolling = p["mode"] == "rolling"
    app, action = p["app"], p["action"]
    if action in validation.TRIALS:
        return _trials(report, action, log, cancelled, publish, monitor, bool(p["functional_p3"]))
    rows = []
    cycle = action == "cycle"
    route_a = p["strategy"] == issu_cold.STRATEGY
    instance = list(report["versions"][0]["instance"]) if route_a else None
    restart_args = {"cold_instance": instance} if route_a else {}
    if p["functional_p3"]:
        log("仅功能验证，P3 无损未通过：" + p["functional_p3"])
    if cycle:
        validation.cycle_result(app, report["versions"][0], False)
    for i, version in enumerate(report["versions"][:1] if cycle else report["versions"]):
        node = version["node"]
        if i and p["pause"]:
            if not pause:
                raise RuntimeError("请确认后再升级下一台")
            pause()
        if cancelled():
            raise InterruptedError("已在节点间停止")
        if i:
            pair = issu_rolling.preflight()
            if (not pair["ok"] or pair["order"] != report["order"]
                    or validation.identity() != (instance if route_a else version["instance"])):
                raise RuntimeError("双机状态或角色变化，禁止继续")
            first = rows[0]
            if issu_node.snapshot(first["node"], app)["sha"] != first["after"]["sha"]:
                raise RuntimeError("首台版本变化，禁止继续")
        log(f"{node} · {app} · 建立流量基线")
        probe = Probe(node, log)
        probe.withdrawal_only = bool(p["functional_p3"])
        row = dict(node=node, ok=False, version_ok=False, protocol_ok=False)
        rows.append(row)
        restored = False
        try:
            probe.start()
            try:
                monitor(probe)
                probe.stage("升级前")
                if node != "vs":
                    row["baseline_paths"] = validation.observe(probe, 3, cancelled)
                with issu_rolling.maintenance(node, log, stage=probe.stage, cold_roll=route_a) if rolling else nullcontext():
                    if rolling:
                        row["takeover_paths"] = validation.observe(probe, 3, cancelled, node)
                    if cancelled():
                        raise InterruptedError("已停止，恢复维护状态")
                    probe.guard()
                    probe.stage("APP " + action)
                    log(f"{node} · 执行 {action}")
                    try:
                        result = issu_node.perform(node, app, "upgrade" if cycle else action, log,
                                                   expected=version, **restart_args)
                    except Exception as exc:
                        row["execution_error"] = str(exc.__cause__ or exc)
                        if isinstance(exc, issu_node.RestorationFailed):
                            row["rollback_error"] = str(exc)
                        raise
                    row.update(result, ok=False, version_ok=result["after"]["sha"] == version["target"])
                    if cycle:
                        try:
                            issu_rolling._wait(node, node)
                            row["upgraded_paths"] = validation.observe(probe, 3, cancelled, node)
                        except Exception as exc:
                            row["execution_error"] = str(exc)
                            raise
                        finally:
                            probe.stage("备机回退")
                            try:
                                row["rollback"] = issu_node.rollback(node, app, log, **restart_args)
                                if row["rollback"]["after"]["sha"] != version["current"]:
                                    raise RuntimeError("备机回退 SHA 不一致")
                            except Exception as exc:
                                row["rollback_error"] = str(exc)
                                first = row.get("execution_error", "")
                                raise issu_node.RestorationFailed(f"{first} 备机回退失败: {exc}") from exc
                    if not row["version_ok"] or not result["ok"]:
                        raise RuntimeError(f"{node} 版本或协议对账失败")
                    if route_a:
                        try:
                            issu_rolling._wait(node, node)
                        except Exception as exc:
                            raise issu_node.RestorationFailed(f"冷重启后接管状态异常: {exc}") from exc
                restored = True
                row["protocol_ok"] = True
                log(f"{node} · 恢复后观察")
                probe.stage("恢复后")
                if node != "vs":
                    row["restored_paths"] = validation.observe(probe, 3, lambda: False)
                else:
                    time.sleep(3)
            finally:
                monitor(None)
                row["traffic"] = probe.stop()
            if p["functional_p3"]:
                row["lossless"] = False
                row["functional_p3"] = p["functional_p3"]
            if not row["traffic"]["ok"] and not (p["functional_p3"] and validation.withdrawal_only(row["traffic"])):
                raise RuntimeError(f"{node} 业务连续性未通过或采样无效")
            row["ok"] = True
        except Exception as exc:
            row["error"] = str(exc)
            if action == "upgrade" and row.get("backup") and (not rolling or restored):
                log(f"{node} · 核对回退条件")
                recovery = Probe(node, log)
                recovery.start()
                try:
                    with issu_rolling.maintenance(node, log, stage=recovery.stage, cold_roll=route_a) if rolling else nullcontext():
                        if route_a:
                            row["rollback_takeover_paths"] = validation.observe(recovery, 3, lambda: False, node)
                        recovery.stage("回退")
                        try:
                            row["rollback"] = issu_node.rollback(node, app, log, **restart_args)
                            if route_a:
                                issu_rolling._wait(node, node)
                        except Exception as rollback_error:
                            row["rollback_error"] = str(rollback_error)
                            raise issu_node.RestorationFailed(f"{exc}; 回退失败: {rollback_error}") from rollback_error
                    time.sleep(3)
                finally:
                    row["rollback_traffic"] = recovery.stop()
                if not row["rollback_traffic"]["ok"]:
                    raise RuntimeError(f"{exc}；回退业务验证未通过") from exc
            raise
        finally:
            if publish:
                publish(rows)
        log(f"{node} · 状态和采样检查通过")
    if rolling:
        pair = issu_rolling.preflight()
        final_instance = instance if route_a else report["versions"][0]["instance"]
        if not pair["ok"] or validation.identity() != final_instance or any(
                                 issu_node.snapshot(v["node"], app)["sha"] != v["current" if cycle else "target"]
                                 for v in report["versions"]):
            raise RuntimeError("滚动终态核对未通过")
        if cycle and not cancelled():
            validation.cycle_result(app, dict(report["versions"][0], instance=final_instance), True)
    return dict(ok=True, results=rows)


class Manager:
    def __init__(self, root=Path("/var/lib/sonic-lab-issu")):
        self.state = root / "job.json"
        self.history = root / "history.jsonl"
        self.lock = threading.RLock()
        self.cancel = threading.Event()
        self.resume = threading.Event()
        self.preview = None
        self.probe = None
        self.job = json.loads(self.state.read_bytes()) if self.state.exists() else {}
        if self.running():
            self.job.update(running=False, paused=False, ok=False, phase="任务中断",
                            error="请人工核对版本、成员口、Spine 邻居和流量，重新预检；不会自动续跑")

    def running(self):
        with self.lock:
            return bool(self.job.get("running"))

    def status(self):
        with self.lock:
            job = deepcopy(self.job) or None
            probe = self.probe
        if probe is not None and job:
            job["live"] = probe.live()
            if job["options"]["node"] != "vs":
                try:
                    job["health"] = validation.health()
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                    job["health_error"] = str(exc)
        try:
            nodes = _nodes()
            images = subprocess.run(["docker", "image", "ls", "docker-sonic-vs", "--format",
                                     "{{.Repository}}:{{.Tag}}"], capture_output=True,
                                    text=True, timeout=5).stdout.splitlines()
        except (OSError, subprocess.SubprocessError, RuntimeError):
            nodes, images = [], []
        return dict(ok=True, job=job, nodes=nodes, images=images,
                    history=cmd_logger.recent_history(self.history, 10))

    def request(self, action, body):
        if action == "preflight":
            p = _options(body)
            report = preflight(p)
            with self.lock:
                if report["ready"]:
                    token = secrets.token_urlsafe(24)
                    self.preview = (token, p, time.monotonic() + 300, report["versions"])
                    report["token"] = token
            return report
        with self.lock:
            if action in ("stop", "resume"):
                if not self.running() or self.job["id"] != body.get("id"):
                    raise ValueError("任务已变化")
                if action == "stop":
                    self.cancel.set()
                elif not self.job["paused"]:
                    raise ValueError("尚未到暂停点")
                self.resume.set()
            elif action == "start":
                p = _options(body)
                if self.running() or body.get("confirmed") is not True or not self.preview:
                    raise ValueError("任务冲突或尚未确认预检")
                token, old, expiry, versions = self.preview
                if body.get("token") != token or old != p or time.monotonic() > expiry:
                    raise ValueError("预检已过期或参数变化")
                self.preview = None
                self.cancel.clear()
                self.resume.clear()
                if self.job.get("id"):
                    reports = self.state.parent / "reports"
                    build._atomic_json(reports / f"{self.job['id']}.json", self.job)
                    for old in sorted(reports.glob("[0-9a-f]" * 16 + ".json"),
                                      key=lambda path: path.stat().st_mtime)[:-10]:
                        old.unlink()
                self.job = dict(id=secrets.token_hex(8), started_at=time.time(), running=True, paused=False, ok=False,
                                options=p, versions=versions, phase="复核预检", logs=[], results=[])
                try:
                    build._atomic_json(self.state, self.job)
                    threading.Thread(target=op_logger.worker(self._work, self.job), args=(p, versions), daemon=True).start()
                except Exception:
                    self.job.update(running=False, phase="启动失败")
                    raise
            else:
                raise ValueError("未知 ISSU 操作")
            return dict(ok=True, job=deepcopy(self.job))

    def _update(self, **changes):
        with self.lock:
            self.job.update(changes)
            if "logs" in changes:
                op_logger.event("progress", job_id=self.job.get("id"), step=len(changes["logs"]))
            try:
                build._atomic_json(self.state, self.job)
            except OSError as exc:
                self.cancel.set()
                self.job["warning"] = str(exc)

    def _log(self, message):
        line = str(message)[:1500]
        cmd_logger.log_command("ISSU " + self.job["id"], stdout=line)
        self._update(phase=line, logs=self.job["logs"][-199:] + [time.strftime("%H:%M:%S") + " " + line])

    def _pause(self):
        self._update(paused=True, phase="首台已恢复，等待继续")
        if not self.resume.wait(1800):
            self.cancel.set()
        self._update(paused=False)

    def _work(self, p, versions):
        error = ""
        try:
            run_sync(p, self._log, self.cancel.is_set, approved=versions, pause=self._pause,
                     monitor=lambda probe: setattr(self, "probe", probe),
                     publish=lambda rows: self._update(results=deepcopy(rows)))
        except Exception as exc:
            error = str(exc) or type(exc).__name__
            self._log(error)
        finally:
            with self.lock:
                if self.cancel.is_set() and not error:
                    error = "已请求停止，请核对已完成步骤"
                self._update(ok=not error, running=False, paused=False, error=error, ended_at=time.time(),
                             phase="停止或失败" if error else "功能完成，不计无损验收" if p["functional_p3"] else "完成")
                cmd_logger.append_history(self.history, dict(ts=time.time(), id=self.job["id"],
                                          action=p["action"], app=p["app"], ok=not error, error=error))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["status", "preflight", "start", "stop", "resume"])
    parser.add_argument("--mode", default="single")
    parser.add_argument("--node")
    parser.add_argument("--action", default="rehearsal")
    parser.add_argument("--strategy", default="", choices=["", issu_cold.STRATEGY])
    parser.add_argument("--functional-p3", default="", help="本次功能验证引用的 P3 任务号，不计为无损通过")
    parser.add_argument("--app", default="orchagent")
    parser.add_argument("--tag", default="")
    parser.add_argument("--id")
    parser.add_argument("--confirm", action="store_true")
    parser.add_argument("--wait", action="store_true", help="等待任务结束或暂停，失败时返回非零")
    args = parser.parse_args()
    base = f"http://127.0.0.1:{lab_config.get_int('LAB_WEB_PORT', 8765)}/api/issu/"

    def call(action, body):
        req = Request(base + action, None if body is None else json.dumps(body).encode(),
                      {"Content-Type": "application/json"})
        try:
            with urlopen(req, timeout=180) as response:
                return json.load(response)
        except HTTPError as exc:
            parser.error(exc.read().decode())

    body = vars(args).copy()
    body["node"] = args.node or ("Leaf1" if args.mode == "rolling" else "vs")
    if args.command == "start":
        if not args.confirm:
            parser.error("启动会影响实验，需 --confirm")
        preview = call("preflight", body)
        if not preview.get("ready"):
            parser.error(json.dumps(preview, ensure_ascii=False))
        body.update(confirmed=True, token=preview["token"])
    result = call(args.command, None if args.command == "status" else body)
    if args.wait and result.get("job"):
        job = result["job"]
        job_id = job["id"]
        last = None
        while job.get("running") and not job.get("paused"):
            if job["phase"] != last:
                last = job["phase"]
                print(job_id, last, flush=True)
            time.sleep(3)
            job = call("status", None).get("job")
            if not job or job["id"] != job_id:
                parser.error("任务已变化，无法确认结果")
        for row in job["results"]:
            t = row.get("traffic", {})
            print(row["node"], row.get("paths", {}), {k: v for k, v in t.items() if k != "streams"})
        print(job_id, job["phase"], job.get("error", ""))
        return 0 if job.get("ok") else 2 if job.get("paused") else 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") and result.get("ready", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
