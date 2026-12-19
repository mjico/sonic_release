#!/usr/bin/env python3
"""
通用多流 UDP 发流与静默吸收工具（支持 host / netns:<name> / docker:<name>）

命令行示例（WSL Ubuntu root）：
  # 在 netns:sw 向 10.0.0.2:10000 发送 32 条 UDP 流，总速率 200 pps，同时在 netns:peer 启动接收吸收器
  python3 /mnt/d/sonic_relese/scripts/traffic-gen.py \
      --tx-scope netns:sw --sink-scope netns:peer \
      --src-ip 10.0.0.1 --dst-ip 10.0.0.2 --dst-port 10000 \
      --flows 32 --pps 200 --size 128

  # 本机直接向某 IP 发单流 500 pps（不启动本地吸收器）
  python3 /mnt/d/sonic_relese/scripts/traffic-gen.py \
      --tx-scope host --dst-ip 192.168.1.10 --dst-port 9999 --flows 1 --pps 500

  # 序号模式：每个源端口一条独立序号流，接收端统计丢包 / 重复乱序 / 最长中断，并每 0.5 秒写入 JSON
  python3 /mnt/d/sonic_relese/scripts/traffic-gen.py \
      --tx-scope netns:Server1 --sink-scope netns:Server2 --dst-ip 10.100.0.12 --dst-port 9101 \
      --flows 4 --pps 200 --seq --stats-file /tmp/probe.json
"""

import argparse
import os
import re
import signal
import socket
import subprocess
import sys
import time

SAFE_NAME_RE = re.compile(r"^[a-zA-Z0-9_.:-]+$")


def wrap_scope_cmd(scope: str, py_args: list[str]) -> list[str]:
    if not scope or scope == "host":
        return [sys.executable] + py_args
    if ":" not in scope:
        raise ValueError(f"非法 scope 格式: {scope}")
    kind, name = scope.split(":", 1)
    if not SAFE_NAME_RE.match(name):
        raise ValueError(f"非法命名空间或容器名: {name}")
    if kind == "netns":
        return ["ip", "netns", "exec", name, "python3"] + py_args
    if kind == "docker":
        # 工作台容器节点经句柄用 WSL 的 python3（节点镜像里不一定有 python3）
        here = os.path.dirname(os.path.abspath(__file__))
        if here not in sys.path:
            sys.path.insert(0, here)
        import lab_nodes
        if lab_nodes.is_managed(name):
            lab_nodes.ensure_handle(name)
            return ["ip", "netns", "exec", name, "python3"] + py_args
        return ["docker", "exec", "-i", name, "python3"] + py_args
    raise ValueError(f"不支持的 scope 类型: {kind}")


def run_sink_worker(port: int):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    while True:
        sock.recvfrom(65535)


def run_tx_worker(src_ip: str, dst_ip: str, dst_port: int, base_sport: int, flows: int, pps: int, size: int):
    flows = max(1, min(flows, 1024))
    pps = max(1, min(pps, 100000))
    size = max(16, min(size, 9000))

    socks: list[socket.socket] = []
    bind_ip = src_ip.strip() if src_ip else "0.0.0.0"
    for i in range(flows):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind((bind_ip, base_sport + i))
        except OSError:
            # 端口占用时回退让内核分配临时源端口
            s.bind((bind_ip, 0))
        s.setblocking(False)
        socks.append(s)

    header = b"TRAFFIC-GEN|"
    payload = (header + b"X" * size)[:size]
    dst = (dst_ip, dst_port)

    # 按 50ms 一个时间片平滑发包（20 ticks/s）
    ticks_per_sec = 20
    tick_interval = 1.0 / ticks_per_sec
    seq = 0
    acc = 0.0

    while True:
        t0 = time.monotonic()
        acc += pps / ticks_per_sec
        batch = int(acc)
        acc -= batch
        for _ in range(batch):
            s = socks[seq % flows]
            seq += 1
            try:
                s.sendto(payload, dst)
            except OSError:
                pass
        elapsed = time.monotonic() - t0
        if elapsed < tick_interval:
            time.sleep(tick_interval - elapsed)


def build_seq_tx_code(args) -> str:
    """每个源端口维护独立序号，载荷前 10 字节为 b'SQ01' + 流号(2B) + 序号(4B)；发送失败（如无路由）也递增序号，计入丢包"""
    return f"""
import socket, struct, time
flows, pps, size = {int(args.flows)}, {int(args.pps)}, {int(args.size)}
bind_ip = {repr(args.src_ip.strip() or '0.0.0.0')}
dst = ({repr(args.dst_ip.strip())}, {int(args.dst_port)})
base_sport = {int(args.base_sport)}
socks = []
for i in range(max(1, flows)):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try: s.bind((bind_ip, base_sport + i))
    except OSError: s.bind((bind_ip, 0))
    s.setblocking(False)
    socks.append(s)
seqs = [0] * len(socks)
pad = b'X' * max(0, size - 10)
acc, n = 0.0, 0
while True:
    t0 = time.monotonic()
    acc += pps / 20.0
    batch = int(acc)
    acc -= batch
    for _ in range(batch):
        k = n % len(socks)
        n += 1
        try: socks[k].sendto(b'SQ01' + struct.pack('!HI', k, seqs[k]) + pad, dst)
        except OSError: pass
        seqs[k] += 1
    dt = 0.05 - (time.monotonic() - t0)
    if dt > 0: time.sleep(dt)
"""


def build_seq_sink_code(port: int, interval_ms: float, stats_file: str) -> str:
    """按流号跟踪序号：跳号计为丢包与一次中断（跳号数 x 单流发包间隔），回退序号计为重复/乱序"""
    return f"""
import json, os, socket, struct, time
port, interval_ms, path = {int(port)}, {float(interval_ms)!r}, {stats_file!r}
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('0.0.0.0', port))
s.settimeout(0.25)
st, events, t_start, last_write = {{}}, [], time.time(), 0.0
def write(now):
    flows = []
    for k in sorted(st):
        f = st[k]
        flows.append({{"idx": k, "rx": f["rx"], "lost": f["lost"], "dup": f["dup"],
                       "max_gap_ms": round(f["max_gap"] * interval_ms, 1),
                       "last_rx_age_ms": int((now - f["last_t"]) * 1000)}})
    data = {{"ts": now, "started": t_start, "interval_ms": interval_ms, "flows": flows,
             "rx": sum(f["rx"] for f in flows), "lost": sum(f["lost"] for f in flows),
             "dup": sum(f["dup"] for f in flows),
             "max_gap_ms": max([f["max_gap_ms"] for f in flows] or [0]), "events": events[-30:]}}
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(data, fh)
    os.replace(tmp, path)
while True:
    try:
        buf, _ = s.recvfrom(65535)
    except socket.timeout:
        buf = None
    now = time.time()
    if buf and len(buf) >= 10 and buf[:4] == b'SQ01':
        k, seq = struct.unpack('!HI', buf[4:10])
        f = st.get(k)
        if f is None:
            f = st[k] = {{"rx": 0, "lost": 0, "dup": 0, "max_gap": 0, "next": seq, "last_t": now}}
        if seq >= f["next"]:
            gap = seq - f["next"]
            if gap:
                f["lost"] += gap
                f["max_gap"] = max(f["max_gap"], gap)
                events.append({{"ts": round(now, 3), "flow": k, "lost": gap, "gap_ms": round(gap * interval_ms, 1)}})
                del events[:-50]
            f["next"] = seq + 1
        else:
            f["dup"] += 1
        f["rx"] += 1
        f["last_t"] = now
    if now - last_write >= 0.5:
        last_write = now
        write(now)
"""


def main():
    parser = argparse.ArgumentParser(description="通用多流 UDP 发流工具")
    parser.add_argument("--worker", choices=["sink", "tx"], help=argparse.SUPPRESS)
    parser.add_argument("--tx-scope", default="host", help="发送端空间: host | netns:<name> | docker:<name>")
    parser.add_argument("--sink-scope", default="", help="可选接收吸收端空间: 空 | host | netns:<name> | docker:<name>")
    parser.add_argument("--src-ip", default="", help="可选绑定源 IPv4 地址")
    parser.add_argument("--dst-ip", default="10.0.0.2", help="目的 IPv4 地址")
    parser.add_argument("--dst-port", type=int, default=10000, help="UDP 目的端口 (默认 10000)")
    parser.add_argument("--base-sport", type=int, default=20000, help="起始 UDP 源端口 (默认 20000)")
    parser.add_argument("--flows", type=int, default=32, help="并发流数量，即不同源端口个数 (默认 32)")
    parser.add_argument("--pps", type=int, default=200, help="总发送速率 pkt/s (默认 200)")
    parser.add_argument("--size", type=int, default=128, help="UDP 载荷字节数 (默认 128)")
    parser.add_argument("--seq", action="store_true", help="序号模式：接收端按流统计丢包与最长中断（需配合 --sink-scope 与 --stats-file）")
    parser.add_argument("--stats-file", default="", help="序号模式下接收端统计 JSON 的输出路径")
    args = parser.parse_args()
    if args.seq and (not args.sink_scope or args.sink_scope == "none" or not args.stats_file):
        parser.error("--seq 需要同时指定 --sink-scope 与 --stats-file")

    if args.worker == "sink":
        run_sink_worker(args.dst_port)
        return
    if args.worker == "tx":
        run_tx_worker(args.src_ip, args.dst_ip, args.dst_port, args.base_sport, args.flows, args.pps, args.size)
        return

    # 主控进程：按需拉起 sink 和 tx 子进程（若跨容器无同路径脚本则用 -c 内联代码执行，连挂载都不挑！）
    procs: list[subprocess.Popen] = []

    def cleanup(*_):
        for p in procs:
            try:
                p.terminate()
            except Exception:
                pass
        sys.exit(0)

    signal.signal(signal.SIGINT, cleanup)
    signal.signal(signal.SIGTERM, cleanup)

    if args.sink_scope and args.sink_scope != "none":
        if args.seq:
            sink_code = build_seq_sink_code(args.dst_port, 1000.0 * max(1, args.flows) / max(1, args.pps), args.stats_file)
        else:
            sink_code = (
                "import socket\n"
                "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
                "s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
                f"s.bind(('0.0.0.0',{int(args.dst_port)}))\n"
                "while True: s.recvfrom(65535)\n"
            )
        sink_cmd = wrap_scope_cmd(args.sink_scope, ["-c", sink_code])
        procs.append(subprocess.Popen(sink_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))

    if args.seq:
        tx_code = build_seq_tx_code(args)
    else:
        tx_code = f"""
import socket, time
flows, pps, size = {int(args.flows)}, {int(args.pps)}, {int(args.size)}
bind_ip = {repr(args.src_ip.strip() or '0.0.0.0')}
dst = ({repr(args.dst_ip.strip())}, {int(args.dst_port)})
base_sport = {int(args.base_sport)}
socks = []
for i in range(max(1, flows)):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try: s.bind((bind_ip, base_sport + i))
    except OSError: s.bind((bind_ip, 0))
    s.setblocking(False)
    socks.append(s)
payload = (b'TRAFFIC-GEN|' + b'X' * size)[:max(16, size)]
seq, acc = 0, 0.0
while True:
    t0 = time.monotonic()
    acc += pps / 20.0
    batch = int(acc)
    acc -= batch
    for _ in range(batch):
        try: socks[seq % len(socks)].sendto(payload, dst)
        except OSError: pass
        seq += 1
    dt = 0.05 - (time.monotonic() - t0)
    if dt > 0: time.sleep(dt)
"""
    tx_cmd = wrap_scope_cmd(args.tx_scope, ["-c", tx_code])
    tx_proc = subprocess.Popen(tx_cmd)
    procs.append(tx_proc)

    print(
        f"[TRAFFIC RUNNING] {args.tx_scope} ({args.src_ip or 'auto'}) -> "
        f"{args.dst_ip}:{args.dst_port} | flows={args.flows} | pps={args.pps} | size={args.size}B"
        + (f" | sink={args.sink_scope}" if args.sink_scope else "")
        + (f" | seq stats={args.stats_file}" if args.seq else ""),
        flush=True,
    )
    tx_proc.wait()
    cleanup()


if __name__ == "__main__":
    main()
