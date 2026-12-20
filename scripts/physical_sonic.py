"""Read-only SONiC CLI. The SSH command is selected here, never supplied by a client."""
import os
import re
import selectors
import subprocess
import time


COMMANDS = {
    "get_version": "show version",
    "get_ports": "show interfaces status",
    "get_counters": "show interfaces counters",
    "get_lacp_state": "show interfaces portchannel",
    "get_lldp": "show lldp table",
    "get_bgp_state": "show ip bgp summary",
    "get_vlans": "show vlan brief",
}


class QueryError(ValueError):
    def __init__(self, code, message):
        self.code = code
        super().__init__(message)


def read_cli(profile, command, timeout=15, limit=1024 * 1024):
    if command not in COMMANDS.values():
        raise QueryError("UNSUPPORTED", "未授权的设备查询")
    args = ["ssh", "-F", "/dev/null", "-T", "-n", "-x", "-a", "-oBatchMode=yes",
            "-oIdentitiesOnly=yes", "-oIdentityAgent=none", "-oStrictHostKeyChecking=yes",
            "-oGlobalKnownHostsFile=/dev/null", "-oUpdateHostKeys=no", "-oClearAllForwardings=yes",
            "-oPreferredAuthentications=publickey", "-oConnectTimeout=5", "-oConnectionAttempts=1",
            "-oUserKnownHostsFile=" + profile["known_hosts"], "-i", profile["identity_file"],
            "-p", str(profile["port"]), "-l", profile["user"], "--", profile["host"], command]
    deadline = time.monotonic() + timeout
    out, err = bytearray(), bytearray()
    with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}) as proc, selectors.DefaultSelector() as sel:
        try:
            sel.register(proc.stdout, selectors.EVENT_READ, out)
            sel.register(proc.stderr, selectors.EVENT_READ, err)
            while sel.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise QueryError("TIMEOUT", "SSH 查询超时")
                for key, _ in sel.select(remaining):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        sel.unregister(key.fd)
                    key.data.extend(chunk)
                    if len(out) + len(err) > limit:
                        raise QueryError("OUTPUT_LIMIT", "设备输出超出限制")
            proc.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            raise QueryError("TIMEOUT", "SSH 查询超时") from None
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    if proc.returncode:
        detail = err.decode(errors="replace").lower()
        if "host key" in detail or "identification has changed" in detail:
            raise QueryError("HOST_KEY", "SSH 主机密钥未核验或已变化，请管理员核对")
        if "timed out" in detail:
            raise QueryError("TIMEOUT", "SSH 连接超时")
        if "permission denied" in detail or proc.returncode == 126:
            raise QueryError("DENIED", "SSH 认证或设备查询权限不足")
        if proc.returncode == 255:
            raise QueryError("OFFLINE", "管理连接失败")
        raise QueryError("CLI_ERROR", "设备不支持此命令或执行失败")
    return out.decode(errors="replace")


def table(lines, required):
    for i, line in enumerate(lines):
        headers = line.replace("|", " ").lower().split()
        if set(required) <= set(headers):
            return headers, lines[i+1:]
    raise ValueError("unknown table")


def parse(operation, text):
    lines = [s.strip() for s in text.splitlines() if s.strip() and re.search(r"\w", s)]
    if operation == "get_version":
        fields = {k.strip().lower(): v.strip() for k, _, v in (s.partition(":") for s in lines if ":" in s)}
        version = fields.get("sonic software version") or fields.get("sonic version")
        if not version:
            raise ValueError("version")
        return dict(version=version, platform=fields.get("platform"), asic=fields.get("asic"),
                    hwsku=fields.get("hwsku"))
    if operation in ("get_ports", "get_counters"):
        counters = operation == "get_counters"
        headers, rows = table(lines, ["rx_ok", "tx_ok"] if counters else ["interface", "oper", "admin"])
        ports = []
        for line in rows:
            values = line.split()
            if len(values) < len(headers):
                raise ValueError("incomplete row")
            row = dict(zip(headers, values))
            entry = {"name": values[0]}
            if counters:
                for d in ("tx", "rx"):
                    for field, label in [("ok", "packets"), ("err", "errors"), ("drp", "dropped")]:
                        raw = row.get(f"{d}_{field}", "").replace(",", "")
                        entry[f"{d}_{label}"] = raw if raw.isdigit() else None
            else:
                for field in ("admin", "oper"):
                    state = row[field].lower()
                    entry[field + "_up"] = state == "up" if state in ("up", "down") else None
                speed = re.fullmatch(r"([\d.]+)([GMT]?)", row.get("speed", "").upper())
                entry.update(alias=row.get("alias"), mtu=int(row["mtu"]) if row.get("mtu", "").isdigit() else None,
                             speed_mbps=int(float(speed[1]) * {"G": 1000, "T": 1000000}.get(speed[2], 1)) if speed else None)
            ports.append(entry)
        return {"ports": ports}
    if operation == "get_lacp_state":
        _, rows = table(lines, ["team", "dev"])
        groups = []
        for line in rows:
            group = re.search(r"\bPortChannel\d+", line)
            if group:
                groups.append(dict(name=group[0], members=[]))
            # Protocol column contains LACP(A)(Up); A is not a member flag.
            members = re.findall(r"\b((?:Ethernet|Eth|etp)[\w./-]+)\(([A-Z])\)", line)
            if not groups or (not group and not members):
                raise ValueError("group")
            for port, state in members:
                groups[-1]["members"].append(dict(port=port, selected={"S": True, "D": False}.get(state)))
        return {"groups": groups}
    if operation == "get_lldp":
        headers, rows = table(lines, ["localport", "remotedevice", "remoteportid"])
        neighbors = []
        for line in rows:
            line = line.strip("| ")
            if re.match(r"^total\b", line, re.I):
                continue
            cells = [c.strip() for c in line.split("|")] if "|" in line else line.split()
            local, peer, port = (cells[headers.index(k)] for k in ("localport", "remotedevice", "remoteportid"))
            if not all((local, peer, port)):
                raise ValueError("incomplete LLDP row")
            neighbors.append(dict(local=local, system=peer, port=port))
        return {"neighbors": neighbors}
    if operation == "get_bgp_state":
        headers, rows = table(lines, ["neighbor", "state/pfxrcd"])
        peers = []
        for line in rows:
            if line.lower().startswith(("total", "displayed")):
                break
            values = line.split()
            state = values[headers.index("state/pfxrcd")]
            peers.append(dict(peer=values[0], state="Established" if state.isdigit() else state,
                              prefixes=int(state) if state.isdigit() else None))
        return {"peers": peers}
    if operation == "get_vlans":
        _, rows = table(lines, ["vlan", "ports", "port"])
        vlans = []
        for line in rows:
            cells = [s.strip() for s in line.strip("|").split("|")]
            if cells[0].isdigit():
                vlans.append(dict(id=int(cells[0]), members=[]))
            if not vlans or len(cells) < 4:
                raise ValueError("vlan")
            if cells[2]:
                vlans[-1]["members"].append(dict(port=cells[2], mode=cells[3] or None))
        return {"vlans": vlans}
    raise ValueError("unsupported")


class PhysicalSonicAdapter:
    def __init__(self, profile):
        self.profile = profile
        self.scope = profile["id"]

    def capabilities(self):
        return set(COMMANDS) | {"get_capabilities"}

    def query(self, operation, params=None):
        params = params or {}
        if operation not in self.capabilities() or set(params) - ({"ports"} if operation == "get_counters" else set()):
            raise QueryError("UNSUPPORTED", "不支持此操作或参数")
        if operation == "get_capabilities":
            return {name: "supported" for name in self.capabilities()}
        ports = params.get("ports", [])
        if not isinstance(ports, list) or not all(isinstance(p, str) for p in ports):
            raise QueryError("INVALID", "端口必须为列表")
        text = read_cli(self.profile, COMMANDS[operation])
        try:
            data = parse(operation, text)
        except (ValueError, KeyError, IndexError, OverflowError):
            raise QueryError("PARSE_ERROR", "无法识别设备输出，需核对平台与 CLI 版本") from None
        if ports:
            data["ports"] = [p for p in data["ports"] if p["name"] in ports]
            if set(ports) != {p["name"] for p in data["ports"]}:
                raise QueryError("INVALID", "设备上未找到指定端口")
        return data
