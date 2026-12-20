"""Separate local kernel, container and read-only device operations."""
from dataclasses import dataclass
import json
import re
import subprocess
from typing import Protocol


class DeviceAdapter(Protocol):
    @property
    def scope(self) -> str: ...

    def capabilities(self) -> set[str]: ...

    def query(self, operation: str, params: dict) -> dict: ...


def container_prefix(name, interactive=False):
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", name):
        raise ValueError("非法容器名")
    return ["docker", "exec", *(["-i"] if interactive else []), name]


@dataclass(frozen=True)
class LocalAdapter:
    scope: str
    name: str

    def capabilities(self):
        return {"network", "capture", "traffic", "console", "get_ports", "get_counters",
                "get_lacp_state", "get_capabilities"}

    def query(self, operation, params):
        if operation == "get_capabilities":
            return {k: "supported" for k in self.capabilities()}
        if operation == "get_lacp_state":
            group = params.get("group", "")
            if not re.fullmatch(r"[\w][\w.-]*", group):
                raise ValueError("请指定有效聚合组")
            cmd = self.prefix("console") + ["teamdctl", group, "state", "dump"]
            raw = json.loads(subprocess.check_output(cmd, timeout=8, stderr=subprocess.PIPE))
            members = [{"port": name, "selected": p["runner"]["selected"]} for name, p in raw["ports"].items()]
            return {"groups": [{"name": group, "members": members}]}
        if operation not in ("get_ports", "get_counters"):
            raise ValueError("不支持的本地查询")
        cmd = self.prefix() + ["ip", "-j", "-s", "link", "show"]
        items = json.loads(subprocess.check_output(cmd, timeout=8, stderr=subprocess.PIPE))
        ports = []
        for i in items:
            if params.get("ports") and i["ifname"] not in params["ports"]:
                continue
            entry = {"name": i["ifname"], "admin_up": "UP" in i["flags"],
                     "oper_up": "LOWER_UP" in i["flags"], "mtu": i["mtu"]}
            if operation == "get_counters":
                stats = i.get("stats64") or i["stats"]
                entry.update({f"{d}_{k}": str(stats[d][k]) for d in ("tx", "rx")
                              for k in ("packets", "bytes", "errors", "dropped")})
            ports.append(entry)
        return {"ports": ports}

    def prefix(self, purpose="network"):
        if purpose not in self.capabilities() or purpose.startswith("get_"):
            raise ValueError(f"{self.scope} 不支持 {purpose}")
        return []


class NamespaceAdapter(LocalAdapter):
    def prefix(self, purpose="network"):
        super().prefix(purpose)
        return ["ip", "netns", "exec", self.name]


class LinuxDockerAdapter(LocalAdapter):
    def capabilities(self):
        return super().capabilities() | {"container"}

    def prefix(self, purpose="network"):
        import lab_nodes
        super().prefix(purpose)
        if purpose == "container":
            return container_prefix(self.name)
        if lab_nodes.is_managed(self.name):
            lab_nodes.ensure_handle(self.name)
            return ["ip", "netns", "exec", self.name]
        if purpose == "capture":
            # External containers need host tcpdump and the host output directory.
            proc = subprocess.run(["docker", "inspect", "-f", "{{.State.Pid}}", self.name],
                                  capture_output=True, text=True, timeout=3)
            pid = proc.stdout.strip()
            if proc.returncode or not pid.isdigit() or int(pid) <= 0:
                raise ValueError(f"无法获取容器 {self.name} 的运行 PID")
            return ["nsenter", "-t", pid, "-n"]
        return container_prefix(self.name, purpose == "traffic")


class SonicVsAdapter(LinuxDockerAdapter):
    def prefix(self, purpose="network"):
        if purpose in ("console", "container"):
            import lab_nodes
            return container_prefix(lab_nodes.sonic_target(self.scope))
        return super().prefix(purpose)


def local(scope: str) -> LocalAdapter:
    if scope == "host":
        return LocalAdapter(scope, "host")
    if not isinstance(scope, str) or not re.fullmatch(r"(netns|docker):[A-Za-z0-9_][A-Za-z0-9_.-]*", scope):
        raise ValueError(f"不是本地设备：{scope!r}")
    kind, name = scope.split(":")
    if kind == "netns":
        return NamespaceAdapter(scope, name)
    import lab_nodes
    cls = SonicVsAdapter if lab_nodes.node_kind(scope) == "sonic" else LinuxDockerAdapter
    return cls(scope, name)
