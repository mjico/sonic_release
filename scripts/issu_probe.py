"""ISSU UDP sampling for the stock B/C labs. Requires Linux netns privileges.

Only the worker thread enters namespaces. Sockets retain their creation netns;
no shared generator, process, port, file or topology configuration is changed.
"""
import ctypes
import errno
import os
import secrets
import select
import socket
import threading
import time
from contextlib import ExitStack


_IP = {"sw-srv3": "10.20.0.3", "sw-srv2": "10.20.0.2",
       "Server1": "10.100.0.11", "Spine": "172.16.0.1"}
_INTERVAL = 0.02
_MIN = 10
_DRAIN = 0.25


def _paths(node):
    if node == "vs":
        # Link aggregation on one side does not protect against losing vs.
        pairs = [("sw-srv3", "sw-srv2", False, True)]
    elif node in ("Leaf1", "Leaf2"):
        pairs = [("Server1", "Spine", True, True)] * 16
    else:
        raise ValueError(f"Unsupported ISSU node: {node}")
    for a, b, protected, required in pairs:
        for src, dst in ((a, b), (b, a)):
            yield src, dst, protected, required


def _endpoint(stack, name):
    with open("/var/run/netns/" + name, "rb") as ns:
        if ctypes.CDLL(None, use_errno=True).setns(ns.fileno(), 0x40000000):  # CLONE_NEWNET
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), name)
    sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    sock.bind((_IP[name], 0))
    sock.setblocking(False)
    return sock


class _Stream:
    def __init__(self, src, dst, protected, required):
        self.src, self.dst = src, dst
        self.protected, self.required = protected, required
        self.token = secrets.token_bytes(16)
        self.sent = self.duplicates = self.send_errors = 0
        self.seen = set()
        self.repeats = []

    def send(self, sockets):
        packet = self.token + self.sent.to_bytes(8, "big")
        self.sent += 1
        try:
            sockets[self.src].sendto(packet, sockets[self.dst].getsockname())
        except OSError as exc:
            if exc.errno not in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN):
                raise
            self.send_errors += 1

    def receive(self, packet):
        if len(packet) != 24 or packet[:16] != self.token:
            return
        seq = int.from_bytes(packet[16:], "big")
        if seq >= self.sent:
            return
        if seq in self.seen:
            self.duplicates += 1
            self.repeats.append(seq)
        self.seen.add(seq)

    def report(self):
        # Missing sequence runs include leading, trailing and complete outages.
        longest = run = 0
        for seq in range(self.sent):
            run = 0 if seq in self.seen else run + 1
            longest = max(longest, run)
        lost = self.sent - len(self.seen)
        return dict(src=self.src, dst=self.dst, protected=self.protected,
                    required=self.required, sent=self.sent, received=len(self.seen),
                    lost=lost, duplicates=self.duplicates, send_errors=self.send_errors,
                    max_gap_ms=round(longest * _INTERVAL * 1000),
                    ok=self.sent >= _MIN and not lost and not self.duplicates)


def _summary(streams, max_interval):
    rows = [s.report() for s in streams]
    required = [r for r in rows if r["required"]]
    valid = bool(required) and all(r["sent"] >= _MIN for r in rows) and max_interval <= 2 * _INTERVAL
    return dict(ok=valid and all(r["ok"] for r in required),
                sent=sum(r["sent"] for r in rows), received=sum(r["received"] for r in rows),
                valid=valid, lost=sum(r["lost"] for r in required),
                duplicates=sum(r["duplicates"] for r in required),
                max_gap_ms=max((r["max_gap_ms"] for r in required), default=0),
                resolution_ms=round(_INTERVAL * 1000),
                max_interval_ms=round(max_interval * 1000, 2), streams=rows)


class Probe:
    """One-shot UDP probe with one port pair per bidirectional flow."""
    def __init__(self, node, log):
        self.paths = list(_paths(node))
        self.log = log
        self.ready = threading.Event()
        self.done = threading.Event()
        self.worker = threading.Thread(target=self._run, daemon=True)
        self.error = self.result = None
        self.phase = "基线"
        self.snapshot = {}
        self.withdrawal_only = False

    def stage(self, name):
        self.phase = name

    def live(self):
        return dict(self.snapshot)

    def guard(self):
        state = self.snapshot
        if self.error or not self.worker.is_alive():
            raise RuntimeError(f"采样线程异常: {self.error}")
        allowed = state.get("withdrawal_loss", 0) if self.withdrawal_only else 0
        if not state.get("valid") or state["lost"] != allowed or state["duplicates"]:
            raise RuntimeError(f"采样未通过: {state}")

    def start(self):
        self.worker.start()
        try:
            if not self.ready.wait(6):
                raise TimeoutError("ISSU probe baseline timed out")
            if self.error:
                raise RuntimeError(f"ISSU probe baseline failed: {self.error}") from self.error
            self.log(f"ISSU UDP baseline passed: {len(self.paths)} streams, 20 ms sampling")
        except BaseException:
            self.done.set()
            self.worker.join(2)
            raise

    def stop(self):
        self.done.set()
        self.worker.join(2)
        if self.error:
            raise RuntimeError(f"ISSU probe failed: {self.error}") from self.error
        if self.worker.is_alive() or self.result is None:
            raise RuntimeError("ISSU probe did not finish")
        return self.result

    def _run(self):
        try:
            with ExitStack() as stack:
                sockets = [{name: _endpoint(stack, name) for name in path[:2]}
                           for path in self.paths[::2]]
                deadline = time.monotonic() + 4
                while not self.done.is_set():
                    baseline = self._sample(sockets, baseline=True)
                    if baseline["valid"] and all(r["ok"] for r in baseline["streams"]):
                        self.result = self._sample(sockets, baseline=False)
                        return
                    if time.monotonic() >= deadline:
                        raise RuntimeError(f"no clean baseline: lost={baseline['lost']}, valid={baseline['valid']}")
        except Exception as exc:
            self.error = exc
        finally:
            self.ready.set()

    def _sample(self, sockets, baseline):
        streams = [_Stream(*path) for path in self.paths]
        channels = [sockets[i // 2] for i in range(len(streams))]
        lookup = {(c[s.dst], c[s.src].getsockname()): s for s, c in zip(streams, channels)}
        readers = [key[0] for key in lookup]
        phases = []
        times = []
        settled = lost = withdrawal_loss = 0
        withdrawal_ticks = set()
        previous = finish = None
        max_interval = 0
        due = time.monotonic()
        while True:
            now = time.monotonic()
            if finish is None:
                if self.done.is_set() or (baseline and streams[0].sent >= _MIN):
                    if previous is not None:
                        max_interval = max(max_interval, now - previous)
                    finish = now + _DRAIN
                elif now >= due:
                    if previous is not None:
                        max_interval = max(max_interval, now - previous)
                    phase = self.phase
                    if not phases or phases[-1][0] != phase:
                        phases.append((phase, len(times)))
                    times.append(now)
                    if phase == "LACP 摘口":
                        withdrawal_ticks.add(len(times) - 1)
                    for stream, channel in zip(streams, channels):
                        stream.send(channel)
                    previous, due = now, max(due + _INTERVAL, now + _INTERVAL / 2)
                    if not baseline:
                        while settled < len(times) and times[settled] <= now - _DRAIN:
                            missing = sum(settled not in s.seen for s in streams)
                            lost += missing
                            if settled in withdrawal_ticks:
                                withdrawal_loss += missing
                            settled += 1
                        self.snapshot = dict(phase=phase, valid=max_interval <= 2 * _INTERVAL,
                                             sent=len(times)*len(streams), received=sum(len(s.seen) for s in streams),
                                             lost=lost, withdrawal_loss=withdrawal_loss,
                                             duplicates=sum(s.duplicates for s in streams))
                        self.ready.set()
            if finish is not None and now >= finish:
                summary = _summary(streams, max_interval)
                for row, s, c in zip(summary["streams"], streams, channels):
                    row.update(sport=c[s.src].getsockname()[1], dport=c[s.dst].getsockname()[1])
                summary["phases"] = []
                for (name, first), (_, last) in zip(phases, phases[1:] + [("", len(times))]):
                    sent = (last-first)*len(streams)
                    received = sum(seq in s.seen for s in streams for seq in range(first, last))
                    summary["phases"].append(dict(phase=name, sent=sent, received=received,
                                                  lost=sent-received, duplicates=sum(
                                                      first <= seq < last for s in streams for seq in s.repeats)))
                return summary
            for sock in select.select(readers, [], [], max(0, (finish or due) - time.monotonic()))[0]:
                packet, addr = sock.recvfrom(256)
                stream = lookup.get((sock, addr))
                if stream:
                    stream.receive(packet)
