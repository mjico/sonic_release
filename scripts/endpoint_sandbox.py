"""Linux-only synthetic Ethernet path. Executed as PID 1 by endpoint_lab."""
from contextlib import contextmanager, ExitStack
import json
import os
import socket
import subprocess
import sys
import time

from endpoint_lab import groups, parse, require, topology_errors


def command(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=5).stdout


def ip(*args):
    return command("ip", *args)


@contextmanager
def inside(pid):
    with open("/proc/self/ns/net", "rb") as origin, open(f"/proc/{pid}/ns/net", "rb") as target:
        os.setns(target.fileno(), os.CLONE_NEWNET)
        try:
            yield
        finally:
            os.setns(origin.fileno(), os.CLONE_NEWNET)


@contextmanager
def namespace():
    # Anonymous namespaces: no /run/netns mounts and no host cleanup commands.
    with subprocess.Popen(["unshare", "--net", "sh", "-c", "echo ready; exec cat"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        require(child.stdout.readline() == b"ready\n", "无法创建隔离端点")
        try:
            yield child.pid
        finally:
            child.stdin.close()
            child.wait(timeout=3)


def counters(name):
    stats = json.loads(ip("-j", "-s", "link", "show", "dev", name))[0]["stats64"]
    return {k: stats[k]["packets"] for k in ("rx", "tx")}


def receive(sock, marker):
    packets = []
    limit = time.monotonic() + 0.35
    while len(packets) < 16:
        sock.settimeout(max(0.001, limit - time.monotonic()))
        try:
            data = sock.recv(2048)
        except socket.timeout:
            break
        if data[-len(marker)-1:-1] == marker:
            packets.append(data[-1])
        if time.monotonic() >= limit:
            break
    return packets


def transfer(src, dst):
    marker = b"workbench-synthetic-udp:"
    with ExitStack() as stack:
        with inside(dst["pid"]):
            sink = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sink.bind((dst["ip"], 34000))
            capture = stack.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800)))
            capture.bind((dst["dev"], 0x0800))
        with inside(src["pid"]):
            # Force the same unicast stimulus even when a VLAN blocks ARP.
            ip("neigh", "replace", dst["ip"], "lladdr", dst["mac"], "nud", "permanent", "dev", src["dev"])
            for flow in range(4):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tx:
                    # Vary bit 1 of the low byte. Equal changes in both bytes
                    # can cancel out in the Linux layer3+4 bond hash.
                    tx.bind((src["ip"], 35000 + flow * 2))
                    for seq in range(4):
                        tx.sendto(marker + bytes([4*flow+seq]), sink.getsockname())
        rx, frames = receive(sink, marker), receive(capture, marker)
    expected = list(range(16))
    isolated = src["vlan"] != dst["vlan"]
    return dict(source=src["name"], destination=dst["name"], sent=16, received=len(rx),
                captured=len(frames), sequences=frames, expected="隔离" if isolated else "互通",
                lost=0 if isolated else len(set(expected)-set(rx)),
                passed=(not rx and not frames) if isolated else sorted(rx) == expected and sorted(frames) == expected)


def bond(name, ports):
    ip("link", "add", name, "type", "bond", "mode", "802.3ad", "miimon", "100",
       "lacp_rate", "fast", "xmit_hash_policy", "layer3+4")
    for port in ports:
        ip("link", "set", port, "master", name)
    ip("link", "set", name, "up")


def selected(name):
    data = json.loads(ip("-j", "-d", "link", "show", "dev", name))[0]
    aggregate = data["linkinfo"]["info_data"].get("ad_info", {})
    # num_ports includes members before the LACP mux can forward traffic.
    forwarding = 0x08 | 0x10 | 0x20  # synchronized, collecting, distributing
    ready = 0
    for row in json.loads(ip("-j", "-d", "link", "show", "master", name)):
        member = row["linkinfo"]["info_slave_data"]
        if (member.get("ad_aggregator_id") == aggregate.get("aggregator") and
                all(member.get(f"ad_{side}_oper_port_state", 0) & forwarding == forwarding
                    for side in ("actor", "partner"))):
            ready += 1
    return min(ready, aggregate.get("num_ports", 0))


def build(stack, mappings):
    ip("link", "add", "sw", "type", "bridge", "vlan_filtering", "1", "vlan_default_pvid", "0")
    ip("link", "set", "sw", "up")
    endpoints = []
    for i, (name, members) in enumerate(groups(mappings).items(), 1):
        m = members[0]
        pid = stack.enter_context(namespace())
        ports, local = [], []
        for j in range(len(members)):
            ports.append(f"p{i}_{j}")
            local.append(f"lan{j}")
            ip("link", "add", ports[-1], "type", "veth", "peer", "name", local[-1])
            ip("link", "set", local[-1], "netns", str(pid))
        edge = ports[0]
        if m.bond:
            edge = f"lag{i}"
            bond(edge, ports)
        ip("link", "set", edge, "master", "sw")
        ip("link", "set", edge, "up")
        command("bridge", "vlan", "add", "dev", edge, "vid", str(m.vlan),
                *([] if m.tagged else ["pvid", "untagged"]))
        address = f"198.18.0.{i}"
        with inside(pid):
            dev = "lan0"
            if m.bond:
                dev = "bond0"
                bond(dev, local)
            ip("link", "set", dev, "up")
            if m.tagged:
                ip("link", "add", "link", dev, "name", "tag", "type", "vlan", "id", str(m.vlan))
                dev = "tag"
                ip("link", "set", dev, "up")
            ip("addr", "add", address + "/24", "dev", dev)
            mac = json.loads(ip("-j", "link", "show", "dev", dev))[0]["address"]
        endpoints.append(dict(pid=pid, dev=dev, ip=address, name="/".join(name), ports=ports,
                              edge=edge, mac=mac, vlan=m.vlan))
    deadline = time.monotonic() + 10
    for ep in endpoints:
        count = len(ep["ports"])
        if count > 1:
            while True:
                with inside(ep["pid"]):
                    host_ready = selected("bond0") == count
                if host_ready and selected(ep["edge"]) == count:
                    break
                require(time.monotonic() < deadline, f"{ep['name']} 双端聚合未全部选中")
                time.sleep(0.2)
    return endpoints


def run(plan, parent_ns):
    require(os.getpid() == 1 and os.readlink("/proc/self/ns/net") != parent_ns and
            socket.if_nameindex() == [(1, "lo")], "未进入全新隔离环境，拒绝运行")
    mappings = parse(plan)
    require(not topology_errors(mappings), "端点组合无效")
    with ExitStack() as stack:
        endpoints = build(stack, mappings)
        ports = [p for ep in endpoints for p in ep["ports"]]
        before = {p: counters(p) for p in ports}
        flows = []
        domains = {}
        for dst in endpoints:
            src = domains.setdefault(dst["vlan"], dst)
            if src is not dst:
                flows.extend([transfer(src, dst), transfer(dst, src)])
        for dst in list(domains.values())[1:]:
            flows.extend([transfer(endpoints[0], dst), transfer(dst, endpoints[0])])
        changes = {p: {k: v-before[p][k] for k,v in counters(p).items()} for p in ports}
        entries = json.loads(command("bridge", "-j", "fdb", "show", "br", "sw"))
        learned = [ep["name"] for ep in endpoints if any(
            row.get("mac") == ep["mac"] and row.get("ifname", row.get("dev")) == ep["edge"]
            and row.get("vlan") == ep["vlan"] and row.get("state") != "permanent" for row in entries)]
        selected_groups = {}
        for ep in endpoints:
            if len(ep["ports"]) > 1:
                with inside(ep["pid"]):
                    host_count = selected("bond0")
                selected_groups[ep["name"]] = min(host_count, selected(ep["edge"]))
        links_ok = all(selected_groups.get(e["name"], 1) == len(e["ports"]) for e in endpoints)
        inventory = [m for members in groups(mappings).values() for m in members]
        return dict(simulated=True, flows=flows, counters=changes, learned=learned, selected=selected_groups,
                    port_map={p: f"{m.host}/{m.nic}" for p,m in zip(ports, inventory)},
                    passed=links_ok and all(f["passed"] for f in flows) and len(learned) == len(endpoints))


if __name__ == "__main__":
    try:
        print(json.dumps(run(json.load(sys.stdin), sys.argv[1])))
    except subprocess.CalledProcessError as exc:
        sys.exit(f"{' '.join(exc.cmd)}: {exc.stderr.strip()}")
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        sys.exit(str(exc))
