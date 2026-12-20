"""Lab C only: restart one drained container, retaining its network holder."""
import hashlib
import subprocess
import time

import issu_validation as validation
import mclag_vs_lab as lab
import sonic_node_cfg as cfg


STRATEGY = "cold-roll"


def configuration(node):
    if node not in lab.LEAVES:
        raise ValueError("仅支持实验 C Leaf")
    # Only return a digest. Do not put CONFIG_DB or FRR contents in reports.
    digest = subprocess.check_output(["docker", "exec", node, "python3", "-c", """
import hashlib, json, subprocess
saved = json.load(open('/etc/sonic/config_db.json'))
live = json.loads(subprocess.check_output(['sonic-cfggen','-d','--print-data']))
keys = ['DEVICE_METADATA','PORT','PORTCHANNEL','PORTCHANNEL_MEMBER','VLAN','VLAN_MEMBER',
        'VLAN_INTERFACE','INTERFACE','LOOPBACK_INTERFACE','MCLAG_DOMAIN','MCLAG_INTERFACE']
bad = [k for k in keys if not saved.get(k) or saved[k] != live.get(k)]
if bad: raise RuntimeError('unsaved CONFIG_DB: ' + ','.join(bad))
print(hashlib.sha256(json.dumps({k:saved[k] for k in keys}, sort_keys=True).encode()).hexdigest())
"""], text=True, timeout=20, stderr=subprocess.PIPE).strip()
    frr = cfg._frr_running(node) or ""
    c = lab.LEAVES[node]
    if not digest or not {f"router bgp {c['asn']}", f"neighbor {c['spine_ip']} remote-as {lab.SPINE_ASN}",
                          f"network {lab.VLAN_SUBNET}"} <= {line.strip() for line in frr.splitlines()}:
        raise RuntimeError("实验 C 持久配置或 BGP 基线不完整")
    return hashlib.sha256((digest + frr).encode()).hexdigest(), frr


def checked_identity(before, node, after):
    i = list(lab.LEAVES).index(node)
    if len(before) != 5 or len(after) != 5:
        raise RuntimeError("实验 C 身份不完整")
    expected = list(before)
    expected[i] = after[i]
    if (expected != after or before[i] == after[i] or
            before[i].partition(":")[0] != after[i].partition(":")[0]):
        raise RuntimeError("冷重启未生效、容器被替换或对端/网络实例变化")
    return after


def drained(node):
    if node not in lab.LEAVES:
        raise ValueError("仅支持实验 C Leaf")
    peer = next(n for n in lab.LEAVES if n != node)
    ip = lambda n: lab.LEAVES[n]["uplink"].split("/")[0]
    links = [x for x in lab.links_state() if x["leaf"] == node and x["leaf_if"] == "eth1"]
    peers = lab._spine_bgp()
    if (len(links) != 1 or links[0]["leaf_admin_up"] is not False or
            peers.get(ip(node), {}).get("state") not in ("Idle", "Idle (Admin)", "Shutdown") or
            peers.get(ip(peer), {}).get("state") != "Established" or lab._spine_ecmp() != [ip(peer)]):
        raise RuntimeError("目标未排空或对端未接管，禁止冷重启")


def restart(node, instance, config, frr, digest, snapshot, running_sha):
    drained(node)
    if validation.identity() != instance:
        raise RuntimeError("重启前实验实例变化")
    cid = instance[list(lab.LEAVES).index(node)].split(":")[0]
    # Prevent startup scripts bringing eth1 back into the bond prematurely.
    member = next(remote for n, port, _, ns, remote, _ in lab.LINKS
                  if n == node and port == "eth1" and ns == "Server1")
    def server_link(state):
        subprocess.run(["ip", "-n", "Server1", "link", "set", member, state], check=True, timeout=8)

    server_link("down")
    try:
        subprocess.run(["docker", "restart", "--time", "15", cid], check=True, timeout=60,
                       stdout=subprocess.DEVNULL)
        updated = checked_identity(instance, node, validation.identity())
        instance[:] = updated
        lab._wait_leaves_ready([node])
        lab._ensure_mclag_procs(node)
        lab._wait_bgpd(node)
        cfg.replay_frr(node, frr, [])
        deadline = time.monotonic() + 90
        while True:
            try:
                state = snapshot(node, "orchagent")
                if state["sha"] != digest or running_sha(node) != digest:
                    raise RuntimeError("orchagent 文件或运行版本不一致")
                if configuration(node)[0] != config:
                    raise RuntimeError("CONFIG_DB / FRR 恢复不一致")
                if len(state.get("bridge", {}).get("lag_ports", [])) != 2:
                    raise RuntimeError("两条 LAG 桥端口尚未恢复")
                break
            except Exception:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(2)
    finally:
        # If the holder cannot be fenced, leave the server member disabled.
        lab.set_link(node, "eth1", False)
        server_link("up")
    drained(node)
    return state
