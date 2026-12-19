#!/usr/bin/env python3
"""
实时抓包与多协议报文深度解析模块 (零外部依赖：基于 tcpdump -U -w + 纯 Python PCAP 增量解析器)
支持协议拆解：
  - Layer 2 : Ethernet II / Linux Cooked SLL & SLL2 (-i any 含网卡名与收发方向识别)
  - Layer 2.5: IEEE 802.1Q / 802.1ad QinQ 双层 VLAN Tag
  - Slow Proto: LACP (IEEE 802.3ad 0x8809 完整 Actor/Partner/Key/State 标志位逐位解析)
  - Discovery : LLDP (0x88cc Chassis/Port/TTL/SysName TLV) / STP BPDU
  - ARP       : Request / Reply / Gratuitous ARP 免费 ARP 识别
  - Layer 3   : IPv4 (DF/MF/TTL/DSCP) / IPv6
  - Control   : ICMP / ICMPv6 (Echo/Unreachable/TTL Exceeded/ND)
  - Routing   : OSPFv2 (Hello/DBD/LSR/LSU/LSAck, Router-ID/Area/DR/BDR/Neighbors)
                BGP-4 (TCP 179: OPEN/UPDATE/NOTIFICATION/KEEPALIVE/ASN/HoldTime)
  - M-LAG     : ICCP (TCP 8888: SONiC iccpd 的 RFC 7275 消息 + mLACP TLV，含心跳/系统配置/MAC/ARP/ND 同步)
  - Transport : TCP (SYN/ACK/FIN/RST/PSH/Window/Seq/Ack) / UDP
  - Overlay   : VXLAN (UDP 4789: VNI + 递归解析内层二层/VLAN/三层/四层报文)
"""

import json
import os
import re
import shlex
import signal
import socket
import struct
import subprocess
import sys
import syslog
import threading
import time

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)
import cmd_logger
import lab_nodes

SAFE_TOKEN_RE = re.compile(r"^[a-zA-Z0-9_.:@-]+$")
CAPTURE_DIR = "/tmp/sonic_workbench_pcap"

# PCAP 链路层封装常量
DLT_EN10MB = 1
DLT_RAW = 101
DLT_LINUX_SLL = 113
DLT_LINUX_SLL2 = 276

WELL_KNOWN_MACS = {
    "ff:ff:ff:ff:ff:ff": "Broadcast",
    "01:80:c2:00:00:02": "Slow-Protocols(LACP)",
    "01:80:c2:00:00:0e": "LLDP-Multicast",
    "01:80:c2:00:00:00": "STP-Bridge",
    "01:00:5e:00:00:05": "AllSPFRouters(OSPF)",
    "01:00:5e:00:00:06": "AllDRouters(OSPF)",
    "01:00:5e:00:00:12": "VRRP",
}

ETHERTYPE_NAMES = {
    0x0800: "IPv4",
    0x0806: "ARP",
    0x8100: "802.1Q VLAN",
    0x88A8: "802.1ad QinQ",
    0x86DD: "IPv6",
    0x8809: "LACP/SlowProto",
    0x88CC: "LLDP",
    0x8847: "MPLS Unicast",
}

SLL_PKTTYPE = {
    0: "RX (发往本机)",
    1: "RX-Bcast (广播)",
    2: "RX-Mcast (组播)",
    3: "RX-Promisc (混杂旁路)",
    4: "TX (本机发出)",
}


def _emit_cap_log(msg: str):
    try:
        syslog.openlog(ident="PCAP_CTRL", facility=syslog.LOG_USER)
        syslog.syslog(syslog.LOG_NOTICE, msg)
        syslog.closelog()
    except Exception:
        pass


def _fmt_mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b[:6])


def _fmt_mac_annotated(b: bytes) -> str:
    m = _fmt_mac(b)
    tag = WELL_KNOWN_MACS.get(m)
    return f"{m} ({tag})" if tag else m


def _fmt_ipv4(b: bytes) -> str:
    return socket.inet_ntoa(b[:4])


def _fmt_ipv6(b: bytes) -> str:
    try:
        return socket.inet_ntop(socket.AF_INET6, b[:16])
    except Exception:
        return ":".join(f"{b[i]:02x}{b[i+1]:02x}" for i in range(0, 16, 2))


def format_hex_dump(raw: bytes, max_bytes: int = 512) -> str:
    """生成 Wireshark 风格的 Offset + Hex + ASCII 对照视图"""
    sliced = raw[:max_bytes]
    lines = []
    for off in range(0, len(sliced), 16):
        chunk = sliced[off:off + 16]
        left = " ".join(f"{b:02x}" for b in chunk[:8])
        right = " ".join(f"{b:02x}" for b in chunk[8:])
        hex_part = f"{left:<23}  {right:<23}"
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{off:04x}   {hex_part}   |{ascii_part}|")
    if len(raw) > max_bytes:
        lines.append(f"... (已截断显示前 {max_bytes} B，完整总长 {len(raw)} B，可下载 .pcap 查看全包)")
    return "\n".join(lines)


# ==================== 协议各层深度解析器 ====================

def _decode_lacp_state(st: int) -> str:
    flags = []
    flags.append("Active(主动)" if (st & 0x01) else "Passive(被动)")
    flags.append("Fast-1s(快超时)" if (st & 0x02) else "Slow-30s(慢超时)")
    if st & 0x04:
        flags.append("Aggregatable(可聚合)")
    if st & 0x08:
        flags.append("InSync(已同步)")
    if st & 0x10:
        flags.append("Collecting(收帧开启)")
    if st & 0x20:
        flags.append("Distributing(发帧开启)")
    if st & 0x40:
        flags.append("Defaulted(对端缺省)")
    if st & 0x80:
        flags.append("Expired(已超时!)")
    return f"0x{st:02x} [" + ", ".join(flags) + "]"


def _dissect_lacp(payload: bytes, layers: list[dict]) -> dict:
    if len(payload) < 2:
        return {"proto": "SlowProto", "info": "Truncated Slow Protocol Frame", "color": "lacp"}
    subtype = payload[0]
    version = payload[1]
    if subtype == 0x02:
        # LACP Marker Protocol
        layers.append({
            "title": "IEEE 802.3ad Marker Protocol (0x8809, Subtype=0x02)",
            "fields": [f"Subtype: Marker (0x02), Version: {version}"],
        })
        return {"proto": "LACP-Marker", "info": "802.3ad Marker PDU", "color": "lacp"}

    if subtype != 0x01 or len(payload) < 42:
        layers.append({
            "title": f"Ethernet Slow Protocol (Subtype=0x{subtype:02x})",
            "fields": [f"Subtype: 0x{subtype:02x}, Version: {version}, Length: {len(payload)}B"],
        })
        return {"proto": "SlowProto", "info": f"Slow Protocol Subtype 0x{subtype:02x}", "color": "lacp"}

    fields = [f"Subtype: LACP (0x01), Version: {version}"]
    actor_summary = ""
    partner_summary = ""
    pos = 2
    while pos + 2 <= len(payload):
        tlv_type = payload[pos]
        tlv_len = payload[pos + 1]
        if tlv_type == 0x00 or tlv_len < 2 or pos + tlv_len > len(payload):
            break
        body = payload[pos + 2:pos + tlv_len]
        if tlv_type == 0x01 and len(body) >= 15:
            sys_prio, sys_mac, key, port_prio, port_num, state = struct.unpack("!H6sHHHB", body[:15])
            mac_s = _fmt_mac(sys_mac)
            st_s = _decode_lacp_state(state)
            fields.append(f"[Actor 本端] System: {mac_s} (Prio {sys_prio}) | Key: {key} | Port: {port_num} (Prio {port_prio})")
            fields.append(f"[Actor 状态] {st_s}")
            sync_tag = "Sync+Coll+Dist" if (state & 0x38) == 0x38 else ("EXPIRED" if (state & 0x80) else f"State=0x{state:02x}")
            actor_summary = f"Actor({mac_s} Key={key} P={port_num} {sync_tag})"
        elif tlv_type == 0x02 and len(body) >= 15:
            sys_prio, sys_mac, key, port_prio, port_num, state = struct.unpack("!H6sHHHB", body[:15])
            mac_s = _fmt_mac(sys_mac)
            st_s = _decode_lacp_state(state)
            fields.append(f"[Partner 对端] System: {mac_s} (Prio {sys_prio}) | Key: {key} | Port: {port_num} (Prio {port_prio})")
            fields.append(f"[Partner 状态] {st_s}")
            partner_summary = f"Partner({mac_s} Key={key} P={port_num})"
        elif tlv_type == 0x03 and len(body) >= 2:
            max_delay = struct.unpack("!H", body[:2])[0]
            fields.append(f"[Collector] Max Delay: {max_delay} (10us units)")
        pos += tlv_len

    layers.append({
        "title": "Link Aggregation Control Protocol (LACPDU - IEEE 802.3ad)",
        "fields": fields,
    })
    info = f"LACPDU: {actor_summary} <-> {partner_summary}".strip()
    return {"proto": "LACP", "info": info, "color": "lacp"}


def _lldp_value(kind, v):
    if kind == 0 and not v:
        return "End"
    if kind in (1, 2) and len(v) >= 2:
        if v[0] == (4 if kind == 1 else 3):
            if len(v) != 7:
                return "Invalid MAC: " + v.hex()
            return _fmt_mac(v[1:])
        return v[1:].decode("utf-8", "replace")
    if kind == 3 and len(v) == 2:
        return str(int.from_bytes(v, "big"))
    if kind in (4, 5, 6):
        return v.decode("utf-8", "replace")
    if kind == 7 and len(v) == 4:
        return f"supported=0x{v[:2].hex()} enabled=0x{v[2:].hex()}"
    if kind == 8 and len(v) >= 9 and 2 <= v[0] <= len(v)-7:
        import ipaddress
        addr = v[2:v[0]+1]
        if (v[1], len(addr)) in ((1, 4), (2, 16)):
            return str(ipaddress.ip_address(addr))
        return f"AF={v[1]} {addr.hex()}"
    if kind == 127 and len(v) >= 4:
        oui, sub, data = v[:3].hex(), v[3], v[4:]
        prefix = f"OUI={oui} subtype={sub} "
        if (oui, sub) == ("0080c2", 1) and len(data) == 2:
            return prefix + f"PVID={int.from_bytes(data, 'big')}"
        if (oui, sub) in (("00120f", 3), ("0080c2", 7)) and len(data) == 5:
            return prefix + f"LAG flags={data[0]:02x} id={int.from_bytes(data[1:], 'big')}"
        return prefix + data.hex()
    return ("Invalid: " if kind <= 8 or kind == 127 else "") + v.hex()


def _dissect_lldp(payload: bytes, layers: list[dict]) -> dict:
    labels = ["End", "Chassis ID", "Port ID", "TTL (s)", "Port Description", "System Name",
              "System Description", "System Capabilities", "Management Address"]
    fields, tlvs = [], []
    values = {}
    pos = 0
    while pos + 2 <= len(payload):
        hdr = struct.unpack("!H", payload[pos:pos + 2])[0]
        tlv_type = (hdr >> 9) & 0x7F
        tlv_len = hdr & 0x1FF
        pos += 2
        if pos + tlv_len > len(payload):
            fields.append(f"Truncated TLV {tlv_type} (length={tlv_len})")
            break
        val = payload[pos:pos + tlv_len]
        pos += tlv_len
        label = labels[tlv_type] if tlv_type < len(labels) else ("Organization" if tlv_type == 127 else "Unknown")
        if tlv_type in (1, 2) and val:
            label += f" (Subtype {val[0]})"
        value = _lldp_value(tlv_type, val)
        fields.append(f"[{tlv_type}/{tlv_len}] {label}: {value}")
        tlvs.append({"type": tlv_type, "length": tlv_len, "label": label, "value": value})
        values.setdefault(tlv_type, value)
        if not tlv_type:
            break
    if [v["type"] for v in tlvs[:3]] != [1, 2, 3]:
        fields.append("Missing or misordered mandatory TLVs")
    if 0 not in values:
        fields.append("Missing End TLV")
    layers.append({"title": "Link Layer Discovery Protocol (LLDP - 0x88cc)", "fields": fields, "tlvs": tlvs})
    info = f"LLDP Sys={values.get(5, '?')} Port={values.get(2, '?')} TTL={values.get(3, '?')}s"
    return {"proto": "LLDP", "info": info, "color": "l2"}


def _dissect_arp(payload: bytes, layers: list[dict]) -> dict:
    if len(payload) < 28:
        return {"proto": "ARP", "info": "Truncated ARP packet", "color": "arp"}
    htype, ptype, hlen, plen, oper = struct.unpack("!HHBBH", payload[:8])
    sha = _fmt_mac(payload[8:14])
    spa = _fmt_ipv4(payload[14:18])
    tha = _fmt_mac(payload[18:24])
    tpa = _fmt_ipv4(payload[24:28])
    op_str = "Request (请求)" if oper == 1 else ("Reply (应答)" if oper == 2 else f"Opcode {oper}")
    is_garp = (spa == tpa)
    fields = [
        f"Opcode: {oper} — {op_str}" + (" [Gratuitous ARP 免费ARP通告]" if is_garp else ""),
        f"Sender MAC: {sha}  |  Sender IP: {spa}",
        f"Target MAC: {tha}  |  Target IP: {tpa}",
        f"Hardware Type: {htype} (Ethernet), Proto Type: 0x{ptype:04x}, HLen={hlen}, PLen={plen}",
    ]
    layers.append({"title": "Address Resolution Protocol (ARP)", "fields": fields})
    if oper == 1:
        info = f"Gratuitous ARP for {spa} ({sha})" if is_garp else f"Who has {tpa}? Tell {spa} ({sha})"
    elif oper == 2:
        info = f"{spa} is at {sha} (to {tpa})"
    else:
        info = f"ARP Opcode={oper} {spa} -> {tpa}"
    return {"proto": "ARP", "src": spa, "dst": tpa, "info": info, "color": "arp"}


def _dissect_ospf(payload: bytes, layers: list[dict]) -> dict:
    if len(payload) < 24:
        return {"proto": "OSPF", "info": "Truncated OSPF packet", "color": "routing"}
    ver, msg_type, pkt_len = struct.unpack("!BBH", payload[:4])
    router_id = _fmt_ipv4(payload[4:8])
    area_id = _fmt_ipv4(payload[8:12])
    cksum, auth_type = struct.unpack("!HH", payload[12:16])
    type_map = {
        1: "Hello (邻居发现/保活)",
        2: "DB Description (DBD 数据库摘要)",
        3: "LS Request (LSR 链路状态请求)",
        4: "LS Update (LSU 链路状态更新)",
        5: "LS Acknowledge (LSAck 确认)",
    }
    tname = type_map.get(msg_type, f"Type-{msg_type}")
    fields = [
        f"OSPF Version: {ver}  |  Message Type: {msg_type} — {tname}",
        f"Router ID: {router_id}  |  Area ID: {area_id}",
        f"Packet Length: {pkt_len}B  |  Checksum: 0x{cksum:04x}  |  Auth Type: {auth_type}",
    ]
    extra_info = f"RID={router_id} Area={area_id}"
    if msg_type == 1 and len(payload) >= 44:
        mask = _fmt_ipv4(payload[24:28])
        hello_int, opts, prio, dead_int = struct.unpack("!HBBI", payload[28:36])
        dr = _fmt_ipv4(payload[36:40])
        bdr = _fmt_ipv4(payload[40:44])
        nbrs = [_fmt_ipv4(payload[i:i + 4]) for i in range(44, min(len(payload), pkt_len), 4) if i + 4 <= len(payload)]
        fields.append(f"[Hello] Netmask: {mask} | HelloInt: {hello_int}s | DeadInt: {dead_int}s | Priority: {prio} | Options: 0x{opts:02x}")
        fields.append(f"[Hello] DR: {dr} | BDR: {bdr} | Active Neighbors: {', '.join(nbrs) if nbrs else 'None'}")
        extra_info += f" Mask={mask} Hello={hello_int}s DR={dr}" + (f" Nbrs=[{','.join(nbrs)}]" if nbrs else "")
    elif msg_type == 2 and len(payload) >= 32:
        mtu, opts, db_flags, dd_seq = struct.unpack("!HBBI", payload[24:32])
        fl_list = [n for bit, n in ((4, "Init"), (2, "More"), (1, "Master")) if db_flags & bit]
        fields.append(f"[DBD] Interface MTU: {mtu} | Flags: 0x{db_flags:02x} ({'|'.join(fl_list) or 'Slave'}) | DD Seq: 0x{dd_seq:08x}")
        extra_info += f" MTU={mtu} Flags={'|'.join(fl_list) or '0'} Seq=0x{dd_seq:x}"
    elif msg_type == 4 and len(payload) >= 28:
        num_lsa = struct.unpack("!I", payload[24:28])[0]
        fields.append(f"[LSU] Number of LSAs carried: {num_lsa}")
        extra_info += f" LSAs={num_lsa}"

    layers.append({"title": f"Open Shortest Path First (OSPFv{ver} - {tname})", "fields": fields})
    short_t = {1: "Hello", 2: "DBD", 3: "LS-Req", 4: "LS-Upd", 5: "LS-Ack"}.get(msg_type, f"Type{msg_type}")
    return {"proto": "OSPF", "info": f"OSPF {short_t}: {extra_info}", "color": "routing"}


def _dissect_bgp(payload: bytes, layers: list[dict]) -> dict | None:
    # 扫描 TCP 载荷中的 BGP 16 字节全 FF Marker
    marker = b"\xff" * 16
    idx = payload.find(marker)
    if idx < 0 or idx + 19 > len(payload):
        return None
    msg_map = {
        1: "OPEN (建立对等体)",
        2: "UPDATE (路由更新/撤销)",
        3: "NOTIFICATION (差错中断)",
        4: "KEEPALIVE (保活心跳)",
        5: "ROUTE-REFRESH (路由刷新)",
    }
    msgs_summary = []
    fields = []
    pos = idx
    while pos + 19 <= len(payload) and payload[pos:pos + 16] == marker:
        length, mtype = struct.unpack("!HB", payload[pos + 16:pos + 19])
        if length < 19 or length > 4096:
            break
        mname = msg_map.get(mtype, f"Type-{mtype}")
        short_m = {1: "OPEN", 2: "UPDATE", 3: "NOTIFICATION", 4: "KEEPALIVE", 5: "ROUTE-REFRESH"}.get(mtype, f"Type{mtype}")
        body = payload[pos + 19:pos + length]
        detail = ""
        if mtype == 1 and len(body) >= 10:
            ver, my_as, hold_time = struct.unpack("!BHH", body[:5])
            bgp_id = _fmt_ipv4(body[5:9])
            detail = f"AS={my_as} HoldTime={hold_time}s BGP-ID={bgp_id}"
            fields.append(f"[BGP OPEN] Version: {ver} | My AS: {my_as} | Hold Time: {hold_time}s | BGP Identifier: {bgp_id}")
        elif mtype == 2 and len(body) >= 4:
            wd_len = struct.unpack("!H", body[:2])[0]
            pa_off = 2 + wd_len
            pa_len = struct.unpack("!H", body[pa_off:pa_off + 2])[0] if pa_off + 2 <= len(body) else 0
            nlri_len = max(0, len(body) - (pa_off + 2 + pa_len))
            detail = f"Withdrawn={wd_len}B PathAttrs={pa_len}B NLRI={nlri_len}B"
            fields.append(f"[BGP UPDATE] Length: {length}B | Withdrawn Len: {wd_len}B | Path Attributes Len: {pa_len}B | NLRI Len: {nlri_len}B")
        else:
            fields.append(f"[BGP {mname}] Message Length: {length}B")
        msgs_summary.append(f"{short_m}({detail})" if detail else short_m)
        pos += length

    if not msgs_summary:
        return None
    layers.append({"title": "Border Gateway Protocol (BGP-4, TCP Port 179)", "fields": fields})
    return {"proto": "BGP", "info": "BGP " + ", ".join(msgs_summary), "color": "routing"}


# SONiC iccpd 的 ICCP：RFC 7275 LDP 消息头 + mLACP TLV（0x10xx 为 SONiC 自定义），TCP 流中无 LDP PDU 头
ICCP_TCP_PORT = 8888
ICCP_MSG_NAMES = {
    0x0202: "Capability",
    0x0700: "RG Connect",
    0x0701: "RG Disconnect",
    0x0702: "Notification",
    0x0703: "RG App Data",
}
ICCP_TLV_NAMES = {
    0x0001: "Sender Name",
    0x0002: "NAK",
    0x0003: "Requested Protocol Version",
    0x0004: "Disconnect Code",
    0x0005: "ICC RG ID",
    0x0030: "mLACP Connect",
    0x0031: "mLACP Disconnect",
    0x0032: "System Config",
    0x0033: "Port Config",
    0x0034: "Port Priority",
    0x0035: "Port State",
    0x0036: "Aggregator Config",
    0x0037: "Aggregator State",
    0x0038: "Sync Request",
    0x0039: "Sync Data",
    0x003A: "Heartbeat",
    0x003B: "Disconnect Cause",
    0x0700: "ICCP Capability",
    0x1033: "Orphan Port",
    0x1034: "PortChannel Info",
    0x1035: "Peer-link Info",
    0x1036: "ARP Info",
    0x1037: "STP Info",
    0x1038: "MAC Info",
    0x1039: "Warmboot Flag",
    0x103A: "ND Info",
    0x103B: "If Up Ack",
    0x104A: "List End",
}
ICCP_STATUS_CODES = {
    0x00010001: "Unknown ICCP RG",
    0x00010002: "ICCP Connection Count Exceeded",
    0x00010003: "ICCP Application Connection Count Exceeded",
    0x00010004: "ICCP Application not in RG",
    0x00010005: "Incompatible ICCP Protocol Version",
    0x00010006: "ICCP Rejected Message",
    0x00010007: "ICCP Administratively Disabled",
    0x00010010: "ICCP RG Removed",
    0x00010011: "ICCP Application Removed from RG",
}
ICCP_IF_TYPES = {0: "Port", 1: "PortChannel", 2: "Vlan", 3: "Vxlan", 4: "Bridge"}
ICCP_PORT_STATES = {0: "up", 1: "down", 2: "admin-down", 3: "test"}
ICCP_MAC_TYPES = {1: "static", 2: "dynamic", 3: "dynamic-local"}
ICCP_NEIGH_OPS = {0: "LIF", 1: "ADD", 2: "DEL"}


def _iccp_str(b: bytes) -> str:
    return b.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


def _iccp_bits(val: int, names: tuple) -> str:
    return "|".join(n for bit, n in names if val & bit) or f"0x{val:02x}"


def _iccp_entries(v: bytes, tlen: int, std_size: int) -> tuple[int, int, list[bytes]]:
    # 2 字节条目数 + 定长条目；ARP / ND 条目结构体未 packed，条目长度按 TLV 长度反推以兼容不同的对齐方式
    if len(v) < 2:
        return 0, std_size, []
    n = struct.unpack("!H", v[:2])[0]
    size = (tlen - 2) // n if n else std_size
    if size <= 0:
        return n, size, []
    return n, size, [v[2 + i * size:2 + (i + 1) * size] for i in range(n) if 2 + (i + 1) * size <= len(v)]


def _iccp_tlv(ttype: int, v: bytes, tlen: int) -> tuple[str, list[str]]:
    name = ICCP_TLV_NAMES.get(ttype, f"TLV-0x{ttype:04x}")
    cut = f"（声明 {tlen}B，本报文只含 {len(v)}B，其余在后续 TCP 分段）" if len(v) < tlen else ""
    if ttype == 0x003A and v:
        return "Heartbeat", [f"[Heartbeat] 0x{v[0]:02x}"]
    if ttype == 0x0001:
        s = _iccp_str(v)
        return f"Sender={s}", [f"[ICC Sender Name] {s}"]
    if ttype == 0x0700 and len(v) >= 4:
        flags, major, minor = struct.unpack("!HBB", v[:4])
        return f"ICCP v{major}.{minor}", [f"[ICCP Capability] S-bit: {flags >> 15} | Version: {major}.{minor}"]
    if ttype in (0x0002, 0x0004) and len(v) >= 4:
        code = struct.unpack("!I", v[:4])[0]
        cs = ICCP_STATUS_CODES.get(code, f"0x{code:08x}")
        if ttype == 0x0002 and len(v) >= 8:
            rej = struct.unpack("!I", v[4:8])[0]
            return f"NAK {cs}", [f"[NAK] Status: {cs} (0x{code:08x}) | Rejected Msg ID: {rej}"]
        return f"Disconnect {cs}", [f"[Disconnect Code] {cs} (0x{code:08x})"]
    if ttype == 0x0032 and len(v) >= 9:
        sys_id = _fmt_mac(v[:6])
        prio, node = struct.unpack("!HB", v[6:9])
        return f"SysID={sys_id}", [f"[mLACP System Config] System ID: {sys_id} | System Priority: {prio} | Node ID: {node}"]
    if ttype == 0x0036 and len(v) >= 22:
        agg_id = struct.unpack("!H", v[8:10])[0]
        key, mprio, flags, nlen = struct.unpack("!HHBB", v[16:22])
        aname = _iccp_str(v[22:22 + min(nlen, 20)]) or str(agg_id)
        fl = _iccp_bits(flags, ((1, "Synchronized"), (2, "Purge")))
        return f"{aname} {fl}", [f"[mLACP Aggregator Config] {aname} | Agg ID: {agg_id} | MAC: {_fmt_mac(v[10:16])} | Flags: {fl}"]
    if ttype == 0x0037 and len(v) >= 15:
        pprio, pkey, agg_id, akey, st = struct.unpack("!HHHHB", v[6:15])
        sts = ICCP_PORT_STATES.get(st, str(st))
        return f"Agg{agg_id} {sts}", [f"[mLACP Aggregator State] Agg ID: {agg_id} | State: {sts} | Partner: {_fmt_mac(v[:6])} prio {pprio} key {pkey} | Actor Key: {akey}"]
    if ttype == 0x0038 and len(v) >= 8:
        req, w, pid, key = struct.unpack("!HHHH", v[:8])
        rt = w & 0x3FFF
        what = "ALL" if rt == 0x3FFF else f"0x{rt:04x}"
        return f"SyncReq {what}", [f"[mLACP Sync Request] Req#: {req} | C={w >> 15} S={(w >> 14) & 1} | Request Type: {what} | Port/Agg ID: {pid} | Actor Key: {key}"]
    if ttype == 0x0039 and len(v) >= 4:
        req, flags = struct.unpack("!HH", v[:4])
        stage = "End" if flags & 1 else "Start"
        return f"SyncData {stage}", [f"[mLACP Sync Data] Req#: {req} | Flags: 0x{flags:04x} ({'批量同步结束' if flags & 1 else '应答同步请求，开始批量同步'})"]
    if ttype == 0x1034 and len(v) >= 32:
        agg_id = struct.unpack("!H", v[:2])[0]
        ifname = _iccp_str(v[2:22])
        po_id, nv = struct.unpack("!HH", v[28:32])
        vlans = [struct.unpack("!H", v[32 + 2 * i:34 + 2 * i])[0] for i in range(nv) if 34 + 2 * i <= len(v)]
        vs = ",".join(map(str, vlans)) or "-"
        return f"{ifname} vlan {vs}", [f"[PortChannel Info] {ifname} | Agg ID: {agg_id} | PO ID: {po_id} | L3 Mode: {v[23]} | IPv4: {_fmt_ipv4(v[24:28])} | VLAN: {vs}{cut}"]
    if ttype == 0x1035 and len(v) >= 21:
        ifname = _iccp_str(v[:20])
        return f"Peer-link {ifname}", [f"[Peer-link Info] {ifname} | Type: {ICCP_IF_TYPES.get(v[20], v[20])}"]
    if ttype == 0x1038:
        n, size, ents = _iccp_entries(v, tlen, 30)
        lines, short = [], []
        for e in ents:
            if len(e) < 10:
                continue
            vid = struct.unpack("!H", e[8:10])[0]
            item = f"{_iccp_bits(e[0], ((1, 'ADD'), (2, 'DEL'), (4, 'ACK')))} {_fmt_mac(e[2:8])} vlan{vid} {_iccp_str(e[10:30])}"
            short.append(item)
            lines.append(f"[MAC] {item} ({ICCP_MAC_TYPES.get(e[1], e[1])})")
        more = f" +{n - 2}" if n > 2 else ""
        return f"MAC×{n} [{'; '.join(short[:2])}{more}]", [f"[MAC Info] Entries: {n} | Entry Size: {size}B{cut}"] + lines
    if ttype in (0x1036, 0x103A):
        is_arp = ttype == 0x1036
        n, size, ents = _iccp_entries(v, tlen, 36 if is_arp else 48)
        ip_off = 24 if size >= (36 if is_arp else 48) else 23
        ip_len = 4 if is_arp else 16
        lines, short = [], []
        for e in ents:
            if len(e) < ip_off + ip_len + 6:
                continue
            raw_ip = e[ip_off:ip_off + ip_len]
            ip = _fmt_ipv4(raw_ip) if is_arp else _fmt_ipv6(raw_ip)
            item = f"{ICCP_NEIGH_OPS.get(e[0], e[0])} {ip} {_fmt_mac(e[ip_off + ip_len:ip_off + ip_len + 6])} {_iccp_str(e[3:23])}"
            short.append(item)
            flag = _iccp_bits(e[1], ((1, "ACK"), (2, "SELF_LL"), (4, "SELF_IP"))) if e[1] else "0"
            lines.append(f"[{'ARP' if is_arp else 'ND'}] {item} | Flag: {flag}")
        tag = "ARP" if is_arp else "ND"
        more = f" +{n - 2}" if n > 2 else ""
        return f"{tag}×{n} [{'; '.join(short[:2])}{more}]", [f"[{name}] Entries: {n} | Entry Size: {size}B{cut}"] + lines
    if ttype == 0x103B and len(v) >= 4:
        it, iso, if_id = struct.unpack("!BBH", v[:4])
        itn = ICCP_IF_TYPES.get(it, str(it))
        return f"IfUpAck {itn}{if_id}", [f"[If Up Ack] {itn} ID {if_id} | Port Isolation: {'enable' if iso else 'disable'}"]
    if ttype == 0x1039 and v:
        return f"Warmboot={v[0]}", [f"[Warmboot Flag] {v[0]}"]
    if ttype == 0x0003 and len(v) >= 4:
        ref, ver = struct.unpack("!HH", v[:4])
        return f"ReqVer {ver}", [f"[Requested Protocol Version] Connection Ref: {ref} | Version: {ver}"]
    return name, [f"[{name}] Type: 0x{ttype:04x} | Length: {tlen}B{cut}"]


def _dissect_iccp(payload: bytes, layers: list[dict]) -> dict | None:
    pos = 0
    summaries = []
    while pos + 8 <= len(payload):
        word, mlen = struct.unpack("!HH", payload[pos:pos + 4])
        mtype = word & 0x7FFF
        if mtype not in ICCP_MSG_NAMES or mlen < 4:
            break
        body = payload[pos + 4:pos + 4 + mlen]
        mname = ICCP_MSG_NAMES[mtype]
        fields = [f"Message Type: 0x{mtype:04x} ({mname}) | Length: {mlen}B | Message ID: {struct.unpack('!I', body[:4])[0]}"]
        off = 4
        if mtype != 0x0202 and len(body) >= 12 and struct.unpack("!H", body[4:6])[0] == 0x0005:
            fields.append(f"ICC RG ID: {struct.unpack('!I', body[8:12])[0]}")
            off = 12
        tlv_short = []
        while off + 4 <= len(body):
            tword, tlen = struct.unpack("!HH", body[off:off + 4])
            short, lines = _iccp_tlv(tword & 0x3FFF, body[off + 4:off + 4 + tlen], tlen)
            tlv_short.append(short)
            fields.extend(lines)
            off += 4 + tlen
        layers.append({"title": f"Inter-Chassis Communication Protocol (ICCP {mname}, TCP Port {ICCP_TCP_PORT})", "fields": fields})
        if summaries and summaries[-1][0] == mname:
            summaries[-1][1].extend(tlv_short)
        else:
            summaries.append((mname, list(tlv_short)))
        pos += 4 + mlen
    if not summaries:
        return None
    info = " | ".join(f"{m}: {', '.join(t)}" if t else m for m, t in summaries)
    return {"proto": "ICCP", "info": "ICCP " + info, "color": "lacp"}


def _dissect_icmpv4(payload: bytes, layers: list[dict]) -> dict:
    if len(payload) < 4:
        return {"proto": "ICMP", "info": "Truncated ICMP", "color": "icmp"}
    itype, icode, cksum = struct.unpack("!BBH", payload[:4])
    tmap = {
        (8, 0): "Echo (ping) Request",
        (0, 0): "Echo (ping) Reply",
        (3, 0): "Destination Network Unreachable",
        (3, 1): "Destination Host Unreachable",
        (3, 3): "Destination Port Unreachable",
        (3, 4): "Fragmentation Needed and DF Set",
        (11, 0): "Time to Live (TTL) Exceeded in Transit",
    }
    desc = tmap.get((itype, icode)) or {3: "Dest Unreachable", 5: "Redirect", 11: "Time Exceeded"}.get(itype, f"Type={itype} Code={icode}")
    fields = [f"Type: {itype}, Code: {icode} — {desc}  |  Checksum: 0x{cksum:04x}"]
    extra = ""
    if itype in (0, 8) and len(payload) >= 8:
        ident, seq = struct.unpack("!HH", payload[4:8])
        fields.append(f"Identifier: 0x{ident:04x} ({ident})  |  Sequence Number: {seq}  |  Data: {len(payload) - 8}B")
        extra = f" id=0x{ident:04x}, seq={seq}, ttl-payload={len(payload) - 8}B"
    layers.append({"title": "Internet Control Message Protocol (ICMPv4)", "fields": fields})
    return {"proto": "ICMP", "info": f"{desc}{extra}", "color": "icmp"}


def _dissect_icmpv6(payload: bytes, layers: list[dict]) -> dict:
    if len(payload) < 4:
        return {"proto": "ICMPv6", "info": "Truncated ICMPv6", "color": "icmp"}
    itype, icode, cksum = struct.unpack("!BBH", payload[:4])
    tmap = {
        128: "Echo (ping6) Request",
        129: "Echo (ping6) Reply",
        133: "Router Solicitation (RS)",
        134: "Router Advertisement (RA)",
        135: "Neighbor Solicitation (NS)",
        136: "Neighbor Advertisement (NA)",
    }
    desc = tmap.get(itype, f"ICMPv6 Type={itype} Code={icode}")
    layers.append({
        "title": "ICMPv6",
        "fields": [f"Type: {itype}, Code: {icode} — {desc} | Checksum: 0x{cksum:04x}"],
    })
    return {"proto": "ICMPv6", "info": desc, "color": "icmp"}


def _dissect_l4(proto_num: int, src_ip: str, dst_ip: str, payload: bytes, layers: list[dict], depth: int = 0) -> dict:
    if proto_num == 1:
        return _dissect_icmpv4(payload, layers)
    if proto_num == 58:
        return _dissect_icmpv6(payload, layers)
    if proto_num == 89:
        return _dissect_ospf(payload, layers)

    if proto_num == 6:  # TCP
        if len(payload) < 20:
            return {"proto": "TCP", "info": "Truncated TCP", "color": "tcp"}
        sport, dport, seq, ack, off_flags, win, cksum, urg = struct.unpack("!HHIIHHHH", payload[:20])
        hdr_len = ((off_flags >> 12) & 0xF) * 4
        fl_bits = off_flags & 0x01FF
        fl_names = [n for bit, n in ((0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"), (0x04, "RST"), (0x08, "PSH"), (0x20, "URG")) if fl_bits & bit]
        fl_str = ",".join(fl_names) or "NONE"
        app_data = payload[hdr_len:] if hdr_len <= len(payload) else b""
        layers.append({
            "title": f"Transmission Control Protocol (TCP): {sport} -> {dport} [{fl_str}]",
            "fields": [
                f"Source Port: {sport}  |  Destination Port: {dport}  |  Header Length: {hdr_len}B",
                f"Flags: 0x{fl_bits:03x} [{fl_str}]  |  Window: {win}  |  Payload: {len(app_data)}B",
                f"Seq: {seq}  |  Ack: {ack}  |  Checksum: 0x{cksum:04x}",
            ],
        })
        is_bgp = sport == 179 or dport == 179
        is_iccp = ICCP_TCP_PORT in (sport, dport)
        if (is_bgp or is_iccp) and app_data:
            app_res = _dissect_bgp(app_data, layers) if is_bgp else _dissect_iccp(app_data, layers)
            if app_res:
                app_res["info"] = f"[{sport}->{dport}] {app_res['info']}"
                return app_res
        return {
            "proto": "BGP-TCP" if is_bgp else ("ICCP-TCP" if is_iccp else "TCP"),
            "info": f"{sport} → {dport} [{fl_str}] Seq={seq} Ack={ack} Win={win} Len={len(app_data)}",
            "color": "routing" if is_bgp else ("lacp" if is_iccp else "tcp"),
        }

    if proto_num == 17:  # UDP
        if len(payload) < 8:
            return {"proto": "UDP", "info": "Truncated UDP", "color": "udp"}
        sport, dport, ulen, cksum = struct.unpack("!HHHH", payload[:8])
        app_data = payload[8:]
        layers.append({
            "title": f"User Datagram Protocol (UDP): {sport} -> {dport}",
            "fields": [
                f"Source Port: {sport}  |  Destination Port: {dport}",
                f"UDP Length: {ulen}B  |  Payload: {len(app_data)}B  |  Checksum: 0x{cksum:04x}",
            ],
        })
        # VXLAN (UDP 4789) 递归解析内层 Overlay 帧
        if dport == 4789 and len(app_data) >= 8 and depth < 2:
            vx_flags = app_data[0]
            vni = struct.unpack("!I", b"\x00" + app_data[4:7])[0]
            layers.append({
                "title": f"Virtual eXtensible LAN (VXLAN - VNI {vni})",
                "fields": [f"Flags: 0x{vx_flags:02x} ({'Valid VNI' if vx_flags & 0x08 else 'Raw'})  |  VNI: {vni}"],
            })
            inner = _dissect_ethernet(app_data[8:], layers, depth=depth + 1, prefix_label="[Overlay 内层] ")
            return {
                "proto": f"VXLAN/{inner.get('proto', 'L2')}",
                "vlan": f"VNI:{vni}" + (f"/{inner['vlan']}" if inner.get("vlan") else ""),
                "info": f"VNI={vni} ({src_ip}:{sport}->{dst_ip}:4789) 封装 ➔ [{inner.get('src', '?')} → {inner.get('dst', '?')} {inner.get('info', '')}]",
                "color": "vxlan",
            }
        return {
            "proto": "UDP",
            "info": f"{sport} → {dport} Len={len(app_data)}B (5-tuple hash sport={sport})",
            "color": "udp",
        }

    layers.append({
        "title": f"IP Payload (Protocol {proto_num})",
        "fields": [f"IP Protocol Number: {proto_num}, Length: {len(payload)}B"],
    })
    return {"proto": f"IP-Proto-{proto_num}", "info": f"IP Protocol {proto_num}, {len(payload)}B", "color": "other"}


def _dissect_ethertype_payload(ethertype: int, payload: bytes, layers: list[dict], depth: int = 0) -> dict:
    if ethertype == 0x8809:
        return _dissect_lacp(payload, layers)
    if ethertype == 0x88CC:
        return _dissect_lldp(payload, layers)
    if ethertype == 0x0806:
        return _dissect_arp(payload, layers)

    if ethertype == 0x0800:  # IPv4
        if len(payload) < 20:
            return {"proto": "IPv4", "info": "Truncated IPv4", "color": "other"}
        ver_ihl = payload[0]
        ihl = (ver_ihl & 0x0F) * 4
        tos = payload[1]
        tot_len, ident, frag_off, ttl, proto, cksum = struct.unpack("!HHHBBH", payload[2:12])
        src_ip = _fmt_ipv4(payload[12:16])
        dst_ip = _fmt_ipv4(payload[16:20])
        df = bool(frag_off & 0x4000)
        mf = bool(frag_off & 0x2000)
        fl_txt = ",".join([x for ok, x in ((df, "DF"), (mf, "MF")) if ok]) or "0"
        layers.append({
            "title": f"Internet Protocol Version 4 (IPv4): {src_ip} -> {dst_ip} (TTL={ttl})",
            "fields": [
                f"Source IP: {src_ip}  |  Destination IP: {dst_ip}",
                f"Header Len: {ihl}B  |  Total Len: {tot_len}B  |  TTL: {ttl}  |  Protocol: {proto}",
                f"Identification: 0x{ident:04x}  |  Flags: [{fl_txt}]  |  DSCP/TOS: 0x{tos:02x}  |  Checksum: 0x{cksum:04x}",
            ],
        })
        l4_payload = payload[ihl:tot_len] if tot_len >= ihl else payload[ihl:]
        res = _dissect_l4(proto, src_ip, dst_ip, l4_payload, layers, depth=depth)
        res.setdefault("src", src_ip)
        res.setdefault("dst", dst_ip)
        return res

    if ethertype == 0x86DD:  # IPv6
        if len(payload) < 40:
            return {"proto": "IPv6", "info": "Truncated IPv6", "color": "other"}
        plen, nxt, hlim = struct.unpack("!HBB", payload[4:8])
        src_ip = _fmt_ipv6(payload[8:24])
        dst_ip = _fmt_ipv6(payload[24:40])
        layers.append({
            "title": f"Internet Protocol Version 6 (IPv6): {src_ip} -> {dst_ip}",
            "fields": [
                f"Source IPv6: {src_ip}",
                f"Destination IPv6: {dst_ip}",
                f"Payload Length: {plen}B  |  Next Header: {nxt}  |  Hop Limit: {hlim}",
            ],
        })
        res = _dissect_l4(nxt, src_ip, dst_ip, payload[40:40 + plen], layers, depth=depth)
        res.setdefault("src", src_ip)
        res.setdefault("dst", dst_ip)
        return res

    ename = ETHERTYPE_NAMES.get(ethertype, f"0x{ethertype:04x}")
    layers.append({
        "title": f"EtherType {ename} (0x{ethertype:04x})",
        "fields": [f"Payload Length: {len(payload)}B"],
    })
    return {"proto": ename, "info": f"EtherType 0x{ethertype:04x} ({len(payload)}B)", "color": "l2"}


def _peel_vlan_tags(ethertype: int, payload: bytes, layers: list[dict], prefix_label: str = "") -> tuple[int, bytes, list[int]]:
    vlans: list[int] = []
    pos = 0
    while ethertype in (0x8100, 0x88A8) and pos + 4 <= len(payload):
        tci, inner_eth = struct.unpack("!HH", payload[pos:pos + 4])
        pcp = (tci >> 13) & 0x7
        dei = (tci >> 12) & 0x1
        vid = tci & 0x0FFF
        vlans.append(vid)
        tag_kind = "802.1ad S-VLAN (QinQ)" if ethertype == 0x88A8 else "802.1Q VLAN"
        layers.append({
            "title": f"{prefix_label}IEEE {tag_kind} — VLAN ID: {vid}",
            "fields": [
                f"TPID: 0x{ethertype:04x}  |  VLAN ID (VID): {vid}  |  Priority (PCP): {pcp}  |  DEI: {dei}",
                f"Encapsulated EtherType: 0x{inner_eth:04x} ({ETHERTYPE_NAMES.get(inner_eth, 'Unknown')})",
            ],
        })
        ethertype = inner_eth
        pos += 4
    return ethertype, payload[pos:], vlans


def _dissect_ethernet(raw: bytes, layers: list[dict], depth: int = 0, prefix_label: str = "") -> dict:
    if len(raw) < 14:
        return {"proto": "ShortFrame", "src": "?", "dst": "?", "info": f"Short frame ({len(raw)}B)", "color": "other"}
    dst_b = raw[0:6]
    src_b = raw[6:12]
    ethertype = struct.unpack("!H", raw[12:14])[0]
    dst_mac = _fmt_mac(dst_b)
    src_mac = _fmt_mac(src_b)

    # IEEE 802.3 Length Encapsulation (如 STP BPDU, ethertype <= 1500)
    if ethertype <= 1500:
        llc = raw[14:]
        is_stp = (dst_mac == "01:80:c2:00:00:00") or (len(llc) >= 3 and llc[0] == 0x42 and llc[1] == 0x42)
        layers.append({
            "title": f"{prefix_label}IEEE 802.3 Ethernet + LLC" + (" (STP BPDU)" if is_stp else ""),
            "fields": [
                f"Destination MAC: {_fmt_mac_annotated(dst_b)}  |  Source MAC: {src_mac}",
                f"802.3 Length: {ethertype}B",
            ],
        })
        return {
            "proto": "STP" if is_stp else "802.3/LLC",
            "src": src_mac,
            "dst": WELL_KNOWN_MACS.get(dst_mac, dst_mac),
            "info": "Spanning Tree BPDU" if is_stp else f"IEEE 802.3 LLC Frame ({ethertype}B)",
            "color": "l2",
        }

    layers.append({
        "title": f"{prefix_label}Ethernet II: {src_mac} -> {_fmt_mac_annotated(dst_b)}",
        "fields": [
            f"Destination MAC: {_fmt_mac_annotated(dst_b)}",
            f"Source MAC:      {_fmt_mac_annotated(src_b)}",
            f"EtherType:       0x{ethertype:04x} ({ETHERTYPE_NAMES.get(ethertype, 'Custom')})",
        ],
    })

    ethertype, payload, vlans = _peel_vlan_tags(ethertype, raw[14:], layers, prefix_label=prefix_label)
    res = _dissect_ethertype_payload(ethertype, payload, layers, depth=depth)
    res.setdefault("src", src_mac)
    res.setdefault("dst", WELL_KNOWN_MACS.get(dst_mac, dst_mac))
    if vlans:
        vlan_str = "VLAN " + ".".join(str(v) for v in vlans)
        res["vlan"] = f"{vlan_str} / {res['vlan']}" if res.get("vlan") else vlan_str
    return res


def dissect_pcap_packet(
    pkt_no: int,
    ts_sec: float,
    first_ts: float,
    orig_len: int,
    raw: bytes,
    linktype: int,
    ifindex_map: dict[int, str],
    default_ifname: str,
) -> dict:
    rel_ts = max(0.0, ts_sec - first_ts)
    abs_str = time.strftime("%H:%M:%S", time.localtime(ts_sec)) + f".{int((ts_sec % 1) * 1_000_000):06d}"
    dlt_name = {
        DLT_EN10MB: "Ethernet (DLT_EN10MB)",
        DLT_LINUX_SLL: "Linux Cooked v1 (DLT_LINUX_SLL)",
        DLT_LINUX_SLL2: "Linux Cooked v2 (DLT_LINUX_SLL2 - any)",
        DLT_RAW: "Raw IP (DLT_RAW)",
    }.get(linktype, f"DLT_{linktype}")

    layers: list[dict] = [{
        "title": f"Frame #{pkt_no}: {orig_len} bytes on wire ({len(raw)} bytes captured)",
        "fields": [
            f"Arrival Time: {abs_str}  (Relative: +{rel_ts:.6f}s)",
            f"Encapsulation: {dlt_name}",
        ],
    }]

    iface = default_ifname
    direction = ""

    if linktype == DLT_EN10MB:
        res = _dissect_ethernet(raw, layers)
    elif linktype == DLT_LINUX_SLL2 and len(raw) >= 20:
        proto_type, _, ifindex, arphrd, pkttype, halen = struct.unpack("!HHIHBB", raw[:12])
        ll_addr = _fmt_mac(raw[12:12 + min(halen, 6)]) if halen >= 6 else "-"
        iface = ifindex_map.get(ifindex, f"if#{ifindex}")
        direction = "TX" if pkttype == 4 else "RX"
        layers.append({
            "title": f"Linux Cooked Capture v2 (SLL2): 网口={iface} 方向={SLL_PKTTYPE.get(pkttype, str(pkttype))}",
            "fields": [
                f"Interface: {iface} (ifindex={ifindex})  |  Packet Type: {SLL_PKTTYPE.get(pkttype, str(pkttype))}",
                f"Link-Layer Addr: {ll_addr} (ARPHRD={arphrd})  |  Protocol: 0x{proto_type:04x}",
            ],
        })
        ethertype, payload, vlans = _peel_vlan_tags(proto_type, raw[20:], layers)
        res = _dissect_ethertype_payload(ethertype, payload, layers)
        res.setdefault("src", ll_addr)
        res.setdefault("dst", "-")
        if vlans:
            vlan_str = "VLAN " + ".".join(str(v) for v in vlans)
            res["vlan"] = f"{vlan_str} / {res['vlan']}" if res.get("vlan") else vlan_str
    elif linktype == DLT_LINUX_SLL and len(raw) >= 16:
        pkttype, arphrd, halen = struct.unpack("!HHH", raw[:6])
        ll_addr = _fmt_mac(raw[6:12]) if halen >= 6 else "-"
        proto_type = struct.unpack("!H", raw[14:16])[0]
        direction = "TX" if pkttype == 4 else "RX"
        layers.append({
            "title": f"Linux Cooked Capture v1 (SLL): 方向={SLL_PKTTYPE.get(pkttype, str(pkttype))}",
            "fields": [f"Link-Layer Addr: {ll_addr}  |  Protocol: 0x{proto_type:04x}"],
        })
        ethertype, payload, vlans = _peel_vlan_tags(proto_type, raw[16:], layers)
        res = _dissect_ethertype_payload(ethertype, payload, layers)
        res.setdefault("src", ll_addr)
        res.setdefault("dst", "-")
        if vlans:
            res["vlan"] = "VLAN " + ".".join(str(v) for v in vlans)
    elif linktype == DLT_RAW and len(raw) >= 1:
        ip_ver = (raw[0] >> 4) & 0xF
        res = _dissect_ethertype_payload(0x0800 if ip_ver == 4 else 0x86DD, raw, layers)
    else:
        res = {"proto": f"DLT-{linktype}", "src": "-", "dst": "-", "info": f"Raw frame ({len(raw)}B)", "color": "other"}

    return {
        "no": pkt_no,
        "ts_rel": round(rel_ts, 6),
        "ts_abs": abs_str,
        "len": orig_len,
        "iface": iface,
        "dir": direction,
        "src": res.get("src", "-"),
        "dst": res.get("dst", "-"),
        "proto": res.get("proto", "OTHER"),
        "vlan": res.get("vlan", ""),
        "info": res.get("info", ""),
        "color": res.get("color", "other"),
        "layers": layers,
        "hex": format_hex_dump(raw),
    }


# ==================== 后台抓包会话管理器 ====================

class PacketCaptureManager:
    def __init__(self):
        self.lock = threading.Lock()
        self.proc: subprocess.Popen | None = None
        self.timer: threading.Timer | None = None
        self.session_id: int = 0
        self.scope: str = ""
        self.ifname: str = ""
        self.bpf_filter: str = ""
        self.max_packets: int = 500
        self.duration_sec: int = 60
        self.started_at: float = 0.0
        self.stopped_at: float = 0.0
        self.stop_reason: str = ""
        self.cmd_str: str = ""
        self.pcap_path: str = ""
        self.stderr_path: str = ""
        self.ifindex_map: dict[int, str] = {}

        # PCAP 增量解析游标
        self._file_offset: int = 0
        self._endian: str = "<"
        self._nano_ts: bool = False
        self._linktype: int = DLT_EN10MB
        self._header_parsed: bool = False
        self._first_pkt_ts: float | None = None
        self.packets: list[dict] = []
        self.proto_counts: dict[str, int] = {}

    def _build_exec_prefix(self, scope: str) -> list[str]:
        if scope == "host":
            return []
        if ":" not in scope:
            raise ValueError(f"非法的空间标识: {scope}")
        kind, name = scope.split(":", 1)
        if not name or not SAFE_TOKEN_RE.match(name):
            raise ValueError(f"非法的空间名称: {name!r}")
        if kind == "netns":
            return ["ip", "netns", "exec", name]
        if kind == "docker" and lab_nodes.is_managed(name):
            lab_nodes.ensure_handle(name)
            return ["ip", "netns", "exec", name]
        if kind == "docker":
            # 通过 nsenter 进入容器网络命名空间直接调用宿主机 tcpdump 并写宿主机 /tmp 文件
            p = subprocess.run(
                ["docker", "inspect", "-f", "{{.State.Pid}}", name],
                capture_output=True,
                text=True,
                timeout=3,
            )
            pid = p.stdout.strip()
            if p.returncode != 0 or not pid.isdigit() or int(pid) <= 0:
                raise ValueError(f"无法获取容器 {name} 的运行 PID，请确认容器已启动")
            return ["nsenter", "-t", pid, "-n"]
        raise ValueError(f"不支持的空间类型: {kind}")

    def _load_ifindex_map(self, prefix: list[str]) -> dict[int, str]:
        mapping: dict[int, str] = {}
        try:
            p = subprocess.run(prefix + ["ip", "-j", "link", "show"], capture_output=True, text=True, timeout=2.5)
            if p.returncode == 0 and p.stdout.strip():
                raw = re.sub(r"fan-map\s*(?:[0-9./:]+\s*)*(?=[,}])", "", p.stdout)
                for item in json.loads(raw):
                    idx = item.get("ifindex")
                    ifn = item.get("ifname")
                    if isinstance(idx, int) and ifn:
                        mapping[idx] = ifn
        except Exception:
            pass
        return mapping

    def _terminate_proc_locked(self, reason: str = "手动停止"):
        if self.timer:
            self.timer.cancel()
            self.timer = None
        if self.proc and self.proc.poll() is None:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGINT)
            except Exception:
                try:
                    self.proc.terminate()
                except Exception:
                    pass
            try:
                self.proc.wait(timeout=1.8)
            except Exception:
                try:
                    os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
                except Exception:
                    pass
            self.stopped_at = time.time()
            self.stop_reason = reason

    def _read_new_packets_locked(self):
        if not self.pcap_path or not os.path.isfile(self.pcap_path):
            return
        try:
            with open(self.pcap_path, "rb") as f:
                if not self._header_parsed:
                    ghdr = f.read(24)
                    if len(ghdr) < 24:
                        return
                    magic_le = struct.unpack("<I", ghdr[:4])[0]
                    if magic_le == 0xA1B2C3D4:
                        self._endian, self._nano_ts = "<", False
                    elif magic_le == 0xA1B23C4D:
                        self._endian, self._nano_ts = "<", True
                    elif magic_le == 0xD4C3B2A1:
                        self._endian, self._nano_ts = ">", False
                    elif magic_le == 0x4D3CB2A1:
                        self._endian, self._nano_ts = ">", True
                    else:
                        return
                    _, _, _, _, _, self._linktype = struct.unpack(self._endian + "HHIIII", ghdr[4:24])
                    self._header_parsed = True
                    self._file_offset = 24

                f.seek(self._file_offset)
                rec_fmt = self._endian + "IIII"
                while True:
                    pos_before = f.tell()
                    rhdr = f.read(16)
                    if len(rhdr) < 16:
                        f.seek(pos_before)
                        break
                    ts_sec, ts_sub, incl_len, orig_len = struct.unpack(rec_fmt, rhdr)
                    if incl_len > 262144:
                        break
                    raw = f.read(incl_len)
                    if len(raw) < incl_len:
                        # tcpdump 尚未写完当前包，回退等待下次轮询
                        f.seek(pos_before)
                        break
                    self._file_offset = f.tell()

                    ts_float = ts_sec + (ts_sub / (1_000_000_000.0 if self._nano_ts else 1_000_000.0))
                    if self._first_pkt_ts is None:
                        self._first_pkt_ts = ts_float

                    pkt_no = len(self.packets) + 1
                    item = dissect_pcap_packet(
                        pkt_no=pkt_no,
                        ts_sec=ts_float,
                        first_ts=self._first_pkt_ts,
                        orig_len=orig_len,
                        raw=raw,
                        linktype=self._linktype,
                        ifindex_map=self.ifindex_map,
                        default_ifname=self.ifname,
                    )
                    self.packets.append(item)
                    p_key = item["proto"]
                    self.proto_counts[p_key] = self.proto_counts.get(p_key, 0) + 1
        except Exception:
            pass

    def start(self, body: dict) -> dict:
        scope = str(body.get("scope", "host")).strip()
        ifname = str(body.get("ifname", "")).strip()
        bpf_filter = str(body.get("bpf_filter", "")).strip()
        max_packets = max(10, min(int(body.get("max_packets", 500) or 500), 5000))
        duration_sec = max(5, min(int(body.get("duration_sec", 60) or 60), 300))

        if not ifname or not SAFE_TOKEN_RE.match(ifname):
            raise ValueError(f"非法的抓包接口名: {ifname!r}")
        if len(bpf_filter) > 256 or any(ch in bpf_filter for ch in ("\n", "\r", "\x00")):
            raise ValueError("BPF 过滤表达式包含非法控制字符或过长")

        try:
            bpf_tokens = shlex.split(bpf_filter) if bpf_filter else []
        except ValueError as e:
            raise ValueError(f"BPF 过滤表达式引号不匹配: {e}")

        prefix = self._build_exec_prefix(scope)
        ifindex_map = self._load_ifindex_map(prefix)
        if ifname != "any" and ifindex_map and ifname not in ifindex_map.values():
            raise ValueError(f"节点 {scope} 中不存在接口 {ifname}")

        os.makedirs(CAPTURE_DIR, exist_ok=True)

        with self.lock:
            self._terminate_proc_locked("切换新抓包任务")
            # 清理旧临时文件（含服务重启前遗留的 cap_* 临时文件）
            for old_f in (self.pcap_path, self.stderr_path):
                if old_f and os.path.exists(old_f):
                    try:
                        os.remove(old_f)
                    except Exception:
                        pass
            try:
                for fn in os.listdir(CAPTURE_DIR):
                    if fn.startswith("cap_") and fn.endswith((".pcap", ".err")):
                        os.remove(os.path.join(CAPTURE_DIR, fn))
            except OSError:
                pass

            self.session_id = int(time.time() * 1000)
            safe_sc = re.sub(r"[^a-zA-Z0-9_-]", "_", scope)
            safe_if = re.sub(r"[^a-zA-Z0-9_-]", "_", ifname)
            self.pcap_path = os.path.join(CAPTURE_DIR, f"cap_{safe_sc}_{safe_if}_{self.session_id}.pcap")
            self.stderr_path = os.path.join(CAPTURE_DIR, f"cap_{self.session_id}.err")

            cmd = prefix + [
                "tcpdump",
                "-i", ifname,
                "-nn",
                "-U",
                "-s", "0",
                "-c", str(max_packets),
                "-w", self.pcap_path,
            ]
            if bpf_tokens:
                cmd.extend(bpf_tokens)

            self.scope = scope
            self.ifname = ifname
            self.bpf_filter = bpf_filter
            self.max_packets = max_packets
            self.duration_sec = duration_sec
            self.ifindex_map = ifindex_map
            self.cmd_str = " ".join(shlex.quote(x) for x in cmd)

            self._file_offset = 0
            self._header_parsed = False
            self._first_pkt_ts = None
            self.packets = []
            self.proto_counts = {}
            self.stopped_at = 0.0
            self.stop_reason = ""

            err_f = open(self.stderr_path, "wb")
            try:
                self.proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=err_f,
                    start_new_session=True,
                )
            finally:
                err_f.close()

            self.started_at = time.time()

        # 短暂等待 180ms 检查 BPF 语法错误或权限立即退出
        time.sleep(0.18)
        with self.lock:
            if self.proc and self.proc.poll() is not None and self.proc.returncode != 0:
                err_txt = self._read_stderr_locked()
                rc_val = self.proc.returncode
                self.proc = None
                cmd_logger.log_command(cmd, returncode=rc_val, stderr=err_txt or "启动 tcpdump 失败", category="PCAP")
                raise ValueError(f"启动 tcpdump 失败（请检查 BPF 过滤语法）：\n{err_txt or '未知错误'}")

            sid = self.session_id
            pid_val = self.proc.pid if self.proc else 0
            self.timer = threading.Timer(duration_sec, self._on_timeout, args=(sid,))
            self.timer.daemon = True
            self.timer.start()

        cmd_logger.log_command(
            cmd,
            returncode="BG",
            stdout=f"后台抓包已启动 (PID={pid_val}, scope={scope}, iface={ifname}, max={max_packets}pkts/{duration_sec}s)",
            category="PCAP",
        )
        _emit_cap_log(f">>> [开始抓包] {scope}/{ifname} filter={bpf_filter or 'ALL'} max={max_packets}pkts/{duration_sec}s")
        return {"ok": True, "session_id": self.session_id, "cmd": self.cmd_str}

    def _on_timeout(self, sid: int):
        with self.lock:
            if self.session_id == sid and self.proc and self.proc.poll() is None:
                self._terminate_proc_locked(f"达到最大抓包时长 ({self.duration_sec}s) 自动停止")
                self._read_new_packets_locked()
                _emit_cap_log(f">>> [抓包自动完成] {self.scope}/{self.ifname} 共捕获 {len(self.packets)} 个报文")

    def _read_stderr_locked(self) -> str:
        if not self.stderr_path or not os.path.exists(self.stderr_path):
            return ""
        try:
            with open(self.stderr_path, "r", encoding="utf-8", errors="replace") as f:
                return f.read().strip()[-600:]
        except Exception:
            return ""

    def stop(self) -> dict:
        with self.lock:
            was_running = self.proc is not None and self.proc.poll() is None
            self._terminate_proc_locked("手动停止")
            self._read_new_packets_locked()
            cnt = len(self.packets)
            sc, ifn = self.scope, self.ifname
        if was_running:
            cmd_logger.log_command(
                f"# 停止抓包 ({sc}/{ifn})",
                returncode=0,
                stdout=f"已停止 tcpdump，共捕获 {cnt} 个报文",
                category="PCAP",
            )
            _emit_cap_log(f">>> [停止抓包] {sc}/{ifn} 共捕获 {cnt} 个报文")
        return {"ok": True, "running": False, "total_packets": cnt}

    def clear(self) -> dict:
        with self.lock:
            self._terminate_proc_locked("已清空")
            for old_f in (self.pcap_path, self.stderr_path):
                if old_f and os.path.exists(old_f):
                    try:
                        os.remove(old_f)
                    except Exception:
                        pass
            self.session_id = 0
            self.pcap_path = ""
            self.stderr_path = ""
            self._file_offset = 0
            self._header_parsed = False
            self._first_pkt_ts = None
            self.packets = []
            self.proto_counts = {}
            self.stop_reason = ""
            return {"ok": True}

    def status(self, after_idx: int = 0) -> dict:
        with self.lock:
            running = self.proc is not None and self.proc.poll() is None
            if not running and self.proc is not None:
                # 进程自己结束（例如抓够了 -c max_packets）
                self.proc = None
                if self.timer:
                    self.timer.cancel()
                    self.timer = None
                self.stopped_at = time.time()
                if not self.stop_reason:
                    self.stop_reason = f"已抓满上限 ({self.max_packets} 包) 自动完成"

            self._read_new_packets_locked()

            after_idx = max(0, after_idx)
            new_pkts = self.packets[after_idx:] if after_idx < len(self.packets) else []
            elapsed = 0.0
            if self.started_at > 0:
                end_t = time.time() if running else (self.stopped_at or time.time())
                elapsed = round(max(0.0, end_t - self.started_at), 1)
            fsize = os.path.getsize(self.pcap_path) if (self.pcap_path and os.path.exists(self.pcap_path)) else 0

            return {
                "ok": True,
                "session_id": self.session_id,
                "running": running,
                "scope": self.scope,
                "ifname": self.ifname,
                "bpf_filter": self.bpf_filter,
                "max_packets": self.max_packets,
                "duration_sec": self.duration_sec,
                "elapsed_sec": elapsed,
                "stop_reason": self.stop_reason,
                "cmd": self.cmd_str,
                "total_packets": len(self.packets),
                "file_bytes": fsize,
                "has_pcap": fsize >= 24,
                "proto_counts": dict(self.proto_counts),
                "after_idx": after_idx,
                "new_packets": new_pkts,
            }

    def get_pcap_download(self) -> tuple[str, bytes]:
        with self.lock:
            if not self.pcap_path or not os.path.isfile(self.pcap_path):
                raise FileNotFoundError("当前暂无可下载的抓包文件，请先执行一次抓包")
            safe_sc = re.sub(r"[^a-zA-Z0-9_-]", "-", self.scope or "host")
            safe_if = re.sub(r"[^a-zA-Z0-9_-]", "-", self.ifname or "any")
            ts_str = time.strftime("%Y%m%d_%H%M%S", time.localtime(self.started_at or time.time()))
            fname = f"sonic_lab_{safe_sc}_{safe_if}_{ts_str}.pcap"
            with open(self.pcap_path, "rb") as f:
                data = f.read()
            return fname, data
