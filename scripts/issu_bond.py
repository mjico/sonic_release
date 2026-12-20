"""Server1 802.3ad MUX selection for Lab C, including iproute2 before coupled_control.

Run inside the target network namespace. Only a DOWN bond0 can be changed;
never lower a link here. UAPI: linux/if_link.h, IFLA_BOND_COUPLED_CONTROL.
"""
import argparse
import os
import socket
import struct


RTM_NEWLINK, RTM_GETLINK = 16, 18
NLM_F_REQUEST, NLM_F_ACK = 1, 4
NLMSG_ERROR = 2
IFLA_LINKINFO, IFLA_INFO_KIND, IFLA_INFO_DATA = 18, 1, 2
IFLA_BOND_MODE, IFLA_BOND_COUPLED_CONTROL = 1, 32
IFF_UP = 1


def _attr(kind, data):
    return struct.pack("=HH", len(data) + 4, kind) + data + bytes(-len(data) % 4)


def _attrs(data):
    result = {}
    while data:
        if len(data) < 4:
            raise ValueError("truncated netlink attribute")
        size, kind = struct.unpack_from("=HH", data)
        if not 4 <= size <= len(data):
            raise ValueError("invalid netlink length")
        result[kind & 0x3fff] = data[4:size]
        data = data[(size + 3) & ~3:]
    return result


def _request(index, change=b""):
    cmd = RTM_NEWLINK if change else RTM_GETLINK
    flags = NLM_F_REQUEST | (NLM_F_ACK if change else 0)
    payload = struct.pack("=BBHiII", 0, 0, 0, index, 0, 0) + change
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as sock:
        sock.settimeout(3)
        sock.sendto(struct.pack("=IHHII", len(payload) + 16, cmd, flags, 1, 0) + payload, (0, 0))
        response, sender = sock.recvfrom(65536)
    length, kind, _, seq, _ = struct.unpack_from("=IHHII", response)
    if sender[0] or seq != 1 or length > len(response):
        raise RuntimeError("unexpected netlink reply")
    if kind == NLMSG_ERROR:
        code = -struct.unpack_from("=i", response, 16)[0]
        if code:
            raise OSError(code, os.strerror(code))
        if change:
            return
    if change or kind != RTM_NEWLINK or length < 32:
        raise RuntimeError("unexpected bond link response")
    return response[16:length]


def _state(index):
    reply = _request(index)
    flags = struct.unpack_from("=I", reply, 8)[0]
    info = _attrs(_attrs(reply[16:])[IFLA_LINKINFO])
    bond = _attrs(info[IFLA_INFO_DATA])
    if info[IFLA_INFO_KIND].rstrip(b"\0") != b"bond" or bond[IFLA_BOND_MODE] != b"\x04":
        raise RuntimeError("bond0 不是 802.3ad")
    coupled = bond.get(IFLA_BOND_COUPLED_CONTROL)
    if coupled not in (b"\0", b"\1"):
        raise RuntimeError("内核未报告 IFLA_BOND_COUPLED_CONTROL，无法验证收发解耦")
    return bool(flags & IFF_UP), coupled[0]


def configure(independent=False):
    index = socket.if_nametoindex("bond0")
    up, coupled = _state(index)
    if independent and coupled:
        if up:
            raise RuntimeError("拒绝修改运行中的 bond0；请在实验创建阶段设置")
        data = _attr(IFLA_BOND_COUPLED_CONTROL, b"\0")
        _request(index, _attr(IFLA_LINKINFO, _attr(IFLA_INFO_KIND, b"bond\0") + _attr(IFLA_INFO_DATA, data)))
        up, coupled = _state(index)
        if up or coupled:
            raise RuntimeError("bond0 收发解耦未生效")
    return coupled


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--independent", action="store_true")
    print("coupled_control=" + str(configure(parser.parse_args().independent)))
