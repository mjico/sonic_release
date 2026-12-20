"""ISSU 测试白名单。只读预检与原位演练；不接受调用方指定目标或操作。"""
import json
import os
import shutil


def _case(number, title, expected):
    mode = "read" if number <= 5 else "active" if number <= 9 or number in (17, 18) else "full"
    risk = {"read": "只读，不执行升级", "active": "在当前实验打流并重启进程，可能中断业务",
            "full": "未开放：需要独立隔离环境"}[mode]
    if number in (17, 18):
        risk = "仅打流，不改配置" if number == 17 else "真实摘口和撤路由，可能断流，不升级 APP"
    return dict(id=f"issu_{number:02}", protocol="ISSU", mode=mode, risk=risk,
                title=f"ISSU-{number:02} · {title}", expected=expected)


CHECKS = [
    _case(1, "Warm Restart 状态", "B · vs 的 orchagent 已恢复，管理进程完成对账"),
    _case(2, "LACP 超时与热启动能力", "B · vs 的 teamd 热启动预检通过"),
    _case(3, "BGP GR 能力协商", "C · 两台 Leaf 的 bgpd GR 预检通过"),
    _case(4, "M-LAG 双机升级就绪", "C · 链路、ICCP、角色、双归与 BGP 正常，不发探测包"),
    _case(5, "APP 版本兼容与回退条件", "B · vs 的 orchagent 本地产物预检与备份空间检查（不验证 ABI 或实际回退）"),
    _case(6, "SWSS 热重启与表项对账", "B · vs 原位演练，状态恢复且业务检测通过"),
    _case(7, "teamd 热重启与 LACP 保活", "B · vs 原位演练，LACP 恢复且业务检测通过"),
    _case(8, "iccpd Warmboot 通知", "C · Leaf1 原位演练，协议恢复且业务检测通过"),
    _case(9, "BGP GR 路由保持", "C · Leaf1 原位演练，路由恢复且业务检测通过"),
    _case(10, "冷、热重启丢包对比", "同基线下测量两种重启的丢包及断流时间"),
    _case(11, "Standby 节点升级", "对端接管，Standby 恢复并完成对账"),
    _case(12, "Active 节点升级", "对端接管，Active 恢复并完成对账"),
    _case(13, "双机连续滚动升级", "首台恢复验证通过后再升级第二台"),
    _case(14, "升级失败自动回退", "注入升级失败后恢复原版本与业务"),
    _case(15, "升级期间 Peer-Link 故障保护", "注入故障后停止推进并恢复"),
    _case(16, "新旧版本混跑与最终一致性", "混跑期协议互通，最终版本与状态一致"),
    _case(17, "P2 双活流量基线", "Server1 ↔ Spine 32 流，60 秒 × 3 轮，双路径有效且无丢包"),
    _case(18, "P3 双向排空回切", "先通过 P2；真实摘口、撤路由，各 Leaf 三次，无丢包且恢复双活"),
]
BY_ID = {c["id"]: c for c in CHECKS}
ACTIVE = {k for k, c in BY_ID.items() if c["mode"] == "active"}
UNSUPPORTED = {k for k, c in BY_ID.items() if c["mode"] == "full"}
LEAVES = ("Leaf1", "Leaf2")
REHEARSALS = {
    "issu_06": ("orchagent", "vs"), "issu_07": ("teamd", "vs"),
    "issu_08": ("iccpd", "Leaf1"), "issu_09": ("bgpd", "Leaf1"),
}


def reason(key, nodes):
    if key in UNSUPPORTED:
        return "暂不支持：尚无隔离升级与恢复夹具，禁止在当前环境替换版本、冷重启或注入故障"
    if key not in BY_ID:
        return "未知 ISSU 检查"
    if key in ("issu_01", "issu_02", "issu_05", "issu_06", "issu_07"):
        vs = nodes.get("docker:vs", {})
        if not vs.get("managed") or vs.get("kind") != "sonic":
            return "需要实验 B 的受管 SONiC vs"
        if key in ACTIVE and not {"netns:sw-srv2", "netns:sw-srv3"} <= nodes.keys():
            return "需要实验 B 的 sw-srv2 和 sw-srv3"
    elif not {"docker:Leaf1", "docker:Leaf2", "netns:Server1", "netns:Spine"} <= nodes.keys():
        return "需要实验 C 的两台 Leaf、双归 Server1 与 Spine"
    return ""


def _validate(report, flag):
    checks = report.get("checks")
    if not isinstance(checks, list) or not checks:
        raise ValueError("ISSU 预检未返回检查项")
    failed = [c for c in checks if c.get("ok") is not True]
    detail = "；".join(f"{c['name']}：{c['detail']}" for c in failed or checks)
    if failed or report.get(flag) is not True:
        raise ValueError(f"预检失败：{detail}")


def _pair():
    import issu_rolling

    report = issu_rolling.preflight()
    _validate(report, "ok")
    return "双机预检通过；维护顺序：" + " → ".join(report["order"])


def _node_check(key):
    import issu_node

    if key == "issu_03":
        peers = {n: issu_node.snapshot(n, "bgpd")["peers"] for n in LEAVES}
        for node, entries in peers.items():
            if not entries or any(p["local"] != "Restart" or p["remote"] not in ("Restart", "Helper")
                                  for p in entries.values()):
                raise ValueError(f"{node} 未协商 GR：{entries}")
        return json.dumps(peers, ensure_ascii=False)
    if key == "issu_02":
        report = issu_node.inspect_node("vs", "teamd", "rehearsal")
        _validate(report, "ok")
        timers = {f"{lag}/{port}": ["短" if p["state"] & 2 else "长" for p in pair]
                  for lag, ports in report["before"]["lacp"].items() for port, pair in ports.items()}
        if not timers or any(len(pair) != 2 for pair in timers.values()):
            raise ValueError("缺少 LACP 双端超时信息")
        return f"热启动能力预检通过，超时（本端/对端）：{timers}"
    if key != "issu_05":
        raise ValueError("未知 ISSU 检查")
    import sonic_app_build as build

    report = issu_node.inspect_node("vs", "orchagent", "upgrade")
    _validate(report, "ok")
    if not report.get("current") or not report.get("target") or report["current"] == report["target"]:
        raise ValueError("未确认当前与目标版本差异")
    root = build.DEFAULT_STATE_ROOT / "issu" / "orchagent" / "backups" / "vs"
    while not root.exists():
        root = root.parent
    size = int(issu_node._run("vs", "stat", "-Lc", "%s", "/usr/bin/orchagent"))
    if size <= 0 or not root.is_dir() or not os.access(root, os.W_OK | os.X_OK) or shutil.disk_usage(root).free < size:
        raise ValueError("备份目录不可写或空间不足")
    return f"{report['current']} → {report['target']}，可备份 {size} 字节；未执行替换或回退"


def run(key, nodes, *, confirmed=False, log=print, cancelled=lambda: False):
    error = reason(key, nodes)
    if error:
        raise ValueError(error)
    if key in ACTIVE and confirmed is not True:
        raise ValueError("必须单独确认 ISSU 原位演练")
    if cancelled():
        raise InterruptedError("用户停止")
    if key == "issu_01":
        from sonic_node_cfg import _warm_states

        states = _warm_states("vs")
        if (states.get("orchagent", {}).get("state") not in ("restored", "reconciled")
                or any(states.get(d, {}).get("state") != "reconciled"
                       for d in ("vlanmgrd", "intfmgrd", "vrfmgrd"))):
            raise ValueError(f"未发现完整的 SWSS 热恢复记录：{states}")
        return json.dumps(states, ensure_ascii=False)

    if key not in ACTIVE:
        return _pair() if key == "issu_04" else _node_check(key)

    import sonic_issu

    if key in ("issu_17", "issu_18"):
        options = dict(mode="rolling", node="Leaf1", app="orchagent", pause=False,
                       action="baseline" if key == "issu_17" else "drain")
        result = sonic_issu.run_sync(options, log, cancelled)
        if not result.get("ok"):
            raise ValueError("双归业务验证失败")
        return json.dumps([dict(node=r["node"], paths=r["paths"], lost=r["traffic"]["lost"],
                                valid=r["traffic"]["valid"]) for r in result["results"]], ensure_ascii=False)

    app, node = REHEARSALS[key]
    if node in LEAVES:
        log(_pair())
    options = dict(mode="single", node=node, app=app, action="rehearsal", pause=False)
    _validate(sonic_issu.preflight(options.copy()), "ready")
    if cancelled():
        raise InterruptedError("用户停止")
    result = sonic_issu.run_sync(options, log, cancelled)
    if not result or result.get("ok", True) is not True:
        raise ValueError(f"演练未通过：{result}")
    return json.dumps(result, ensure_ascii=False)
