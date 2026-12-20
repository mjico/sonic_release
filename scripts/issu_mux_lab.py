"""Isolated Linux bond -> teamd rejoin experiment, not an ISSU qualification.

Run as root: python3 scripts/issu_mux_lab.py
All links and addresses live inside two fresh, anonymous network namespaces.
"""
import json
import os
import select
import socket
import subprocess as sp
import sys
import time

import issu_bond


def ip(*args):
    sp.run(["ip", *args], check=True, timeout=5)


def receiver(name):
    print("ready", flush=True)
    if input() != "start":
        return
    cfg = dict(device=name, runner=dict(name="lacp", active=True, fast_rate=True, min_ports=1),
               ports={"p0": {}, "p1": {}})
    team = sp.Popen(["teamd", "-u", "-t", name, "-c", json.dumps(cfg)], stdout=sp.DEVNULL)
    try:
        time.sleep(1)
        if team.poll() is not None:
            raise RuntimeError("isolated teamd failed")
        ip("addr", "add", "192.0.2.2/24", "dev", name)
        ip("link", "set", name, "up")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink:
            sink.bind(("192.0.2.2", 42424))
            print("up", flush=True)
            received = set()
            while True:
                for fd in select.select([sink, sys.stdin], [], [])[0]:
                    if fd is sink:
                        received.add(int.from_bytes(sink.recv(64), "big"))
                    else:
                        line = sys.stdin.readline()
                        if not line:
                            return
                        missing = sorted(set(range(int(line))) - received)
                        print(json.dumps(dict(lost=len(missing), ticks=sorted({x // 16 for x in missing}))),
                              flush=True)
                        received.clear()
    finally:
        team.terminate()
        team.wait(timeout=5)


def exchange(peer, message=None):
    if message is not None:
        print(message, file=peer.stdin, flush=True)
    if not select.select([peer.stdout], [], [], 8)[0]:
        raise TimeoutError("isolated peer timed out")
    line = peer.stdout.readline()
    if not line:
        raise RuntimeError("isolated peer stopped")
    return line.strip()


def run(independent):
    ip("link", "add", "bond0", "type", "bond", "mode", "802.3ad", "miimon", "100",
       "lacp_rate", "fast", "xmit_hash_policy", "layer3+4")
    mode = issu_bond.configure(independent)
    if mode != int(not independent):
        raise RuntimeError("unexpected starting MUX mode")
    peer = sp.Popen(["unshare", "-n", sys.executable, __file__, "sink", f"it{os.getpid()}"],
                    text=True, stdin=sp.PIPE, stdout=sp.PIPE)
    sockets = []
    try:
        if exchange(peer) != "ready":
            raise RuntimeError("missing peer")
        for i in ("0", "1"):
            ip("link", "add", "e"+i, "type", "veth", "peer", "name", "p"+i, "netns", str(peer.pid))
            ip("link", "set", "e"+i, "master", "bond0")
        ip("link", "set", "bond0", "up")
        ip("addr", "add", "192.0.2.1/24", "dev", "bond0")
        if exchange(peer, "start") != "up":
            raise RuntimeError("missing team")
        sockets = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(16)]
        for i, sock in enumerate(sockets):
            sock.bind(("192.0.2.1", 42000+i))

        def counters():
            return {r["ifname"]: r["stats64"]["tx"]["packets"] for r in
                    json.loads(sp.check_output(["ip", "-j", "-s", "link", "show"]))
                    if r["ifname"] in ("e0", "e1")}

        def sample(ticks, members):
            before = counters()
            t = time.monotonic()
            for k in range(ticks):
                for i, sock in enumerate(sockets):
                    sock.sendto((k*16+i).to_bytes(4, "big"), ("192.0.2.2", 42424))
                time.sleep(max(0, t + (k+1)*.02 - time.monotonic()))
            time.sleep(.25)
            report = json.loads(exchange(peer, ticks*16))
            bond = json.loads(sp.check_output(["ip", "-j", "-d", "link", "show", "bond0"]))[0]
            if bond["linkinfo"]["info_data"]["ad_info"]["num_ports"] != members:
                raise RuntimeError("invalid number of aggregate members")
            after = counters()
            report["tx"] = {k: after[k]-before[k] for k in ("e0", "e1")}
            if members == 2 and ticks >= 50 and min(report["tx"].values()) < ticks:
                raise RuntimeError(f"insufficient path coverage: {report}")
            return report

        time.sleep(5)
        sample(10, 2)
        baseline = sample(50, 2)
        if baseline["lost"]:
            raise RuntimeError(f"unclean baseline: {baseline}")
        for n in range(3):
            cmd = ["nsenter", "-t", str(peer.pid), "-n", "ip", "link", "set", "p1"]
            sp.run(cmd + ["down"], check=True)
            time.sleep(3.5)
            if sample(20, 1)["lost"]:
                raise RuntimeError("single member not stable")
            sp.run(cmd + ["up"], check=True)
            print("coupled_control", mode, "round", n+1, "rejoin", sample(260, 2), flush=True)
    finally:
        for sock in sockets:
            sock.close()
        peer.stdin.close()
        peer.wait(timeout=10)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        for mode in ("1", "0"):
            sp.run(["unshare", "-n", sys.executable, __file__, "source", mode], check=True)
    elif os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        raise RuntimeError("refusing to run inside the host network namespace")
    elif sys.argv[1] == "sink":
        receiver(sys.argv[2])
    elif sys.argv[1] == "source":
        run(sys.argv[2] == "0")
