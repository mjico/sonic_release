"""Server-owned inventory. Templates may reference IDs but never supply SSH targets."""
import datetime
import hashlib
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import secrets
import shutil
import threading
import time


class DeviceError(ValueError):
    def __init__(self, message, code="CONFLICT"):
        super().__init__(message)
        self.code = code


def check(ok, message):
    if not ok:
        raise DeviceError(message)


def profile_signature(profile):
    if not profile:
        return ""
    raw = json.dumps(profile, sort_keys=True).encode()
    return hashlib.sha256(raw + Path(profile["known_hosts"]).read_bytes()).hexdigest()


def load_profiles(path):
    if not path.exists():
        return {}
    check(path.stat().st_uid == os.geteuid() and not path.stat().st_mode & 0o077, "设备配置权限应为 0600")
    profiles = json.loads(path.read_text("utf8"))
    for alias, item in profiles.items():
        check(re.fullmatch(r"[\w.-]{1,64}", alias), "无效的配置别名")
        addr = ipaddress.ip_address(item["host"])
        simulated = item.setdefault("simulated", False)
        check(isinstance(simulated, bool) and addr.is_loopback == simulated and
              not (addr.is_multicast or addr.is_unspecified or addr.is_link_local or "%" in str(addr)),
              "管理地址无效，模拟服务仅限回环")
        check(type(item["port"]) is int and 0 < item["port"] <= 65535 and
              re.fullmatch(r"[A-Za-z_][\w.-]{0,63}", item["user"]), "SSH 账号或端口无效")
        for key in ("identity_file", "known_hosts"):
            p = Path(item[key])
            check(p.is_absolute() and p.is_file() and re.fullmatch(r"/[\w./-]+", str(p))
                  and p.stat().st_uid == os.geteuid() and not p.stat().st_mode & 0o077,
                  "SSH 文件须为服务账号专有的绝对路径，权限 0600")
    return profiles


def mapping(ports, links):
    check(isinstance(ports, dict) and set(ports) <= {"member_a", "member_b", "access"}
          and isinstance(links, list) and len(links) <= 256, "端口映射格式错误")
    ports = {k: v for k, v in ports.items() if v != ""}
    check(all(isinstance(v, str) and re.fullmatch(r"[\w./:-]{1,64}", v) for v in ports.values())
          and len(set(ports.values())) == len(ports), "角色端口必须有效且互不重复")
    for link in links:
        check(isinstance(link, dict) and set(link) == {"local", "port"}
              and isinstance(link["local"], str) and isinstance(link["port"], str)
              and re.fullmatch(r"[\w.:-]+/[\w./:-]+", link["local"])
              and re.fullmatch(r"[\w./:-]{1,64}", link["port"]), "接线格式错误")
    for key in ("local", "port"):
        check(len({v[key] for v in links}) == len(links), "接线端点重复")
    return dict(ports=ports, links=links)


def check_wires(rows):
    """One record per cable, owned by one physical end. Reserve both ends."""
    used = set()
    for key, row in rows.items():
        if not row["bound"]:
            continue
        for link in row["links"]:
            peer, iface = link["local"].split("/", 1)
            if peer.startswith("physical:"):
                check(peer != key and peer in rows and rows[peer]["bound"], "对端物理设备未关联或指向自身")
            elif ":" not in peer and peer != "host":
                # Legacy bare node names use the same netns-first resolution as the canvas.
                peer = "netns:" + peer
            for end in ((key, link["port"]), (peer, iface)):
                check(end not in used, f"接线端口已占用：{rows.get(end[0], {}).get('label', end[0])}/{end[1]}")
                used.add(end)


class Registry:
    def __init__(self, root="/var/lib/sonic-lab-devices", allow_ssh=False):
        self.lock = threading.RLock()
        self.path = Path(root) / "devices.json"
        self.rows = {}
        self.profiles = {}
        self.verified = set()
        self.busy = {}
        self.error = ""
        try:
            if self.path.exists():
                self.rows = json.loads(self.path.read_text("utf8"))
                check(isinstance(self.rows, dict) and all(isinstance(d.get("bound"), bool)
                      for d in self.rows.values()), "无效设备记录")
        except Exception:
            self.rows = {}
            self.error = "设备登记损坏，已阻止自动重建，请检查 devices.json"
        if allow_ssh and shutil.which("ssh"):
            try:
                self.profiles = load_profiles(self.path.with_name("profiles.json"))
            except Exception:
                logging.exception("物理 SSH 配置无效，已关闭远程查询")
        self.busy = {a: threading.BoundedSemaphore(2) for a in self.profiles}

    def _save(self, rows):
        check(not self.error, self.error)
        check_wires(rows)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(rows, ensure_ascii=False), encoding="utf8")
        tmp.replace(self.path)
        self.rows = rows

    def _public(self, d):
        p = self.profiles.get(d["alias"])
        try:
            missing = bool(d["alias"] and (not p or profile_signature(p) != d["signature"]))
        except OSError:
            missing = True
        return {**{k: v for k, v in d.items() if k != "signature"}, "missing": missing,
                "verified": not missing and d["id"] in self.verified,
                "simulated": bool(p and p["simulated"])}

    def status(self):
        with self.lock:
            return dict(ok=not self.error, error=self.error, enabled=not self.error, ssh_enabled=bool(self.profiles),
                        profiles=[dict(alias=a, simulated=p["simulated"]) for a, p in self.profiles.items()],
                        devices=[self._public(d) for d in self.rows.values()])

    def has_bindings(self):
        with self.lock:
            return bool(self.error or any(d["bound"] for d in self.rows.values()))

    def _row(self, key, revision):
        check(not self.error, self.error)
        if key not in self.rows:
            raise DeviceError("未找到设备引用，请重新绑定：" + str(key), "NOT_FOUND")
        row = self.rows[key]
        check(type(revision) is int and row["revision"] == revision, "设备绑定版本变化，请刷新")
        return row

    def change(self, action, key, body):
        with self.lock:
            if action == "wire":
                return self._wire(key, body)
            if action == "register":
                check(set(body) <= {"alias", "label"}, "只接受显示名称与预置别名")
                alias = body.get("alias") or ""
                label = body["label"].strip()
                check(0 < len(label) <= 64 and (not alias or alias in self.profiles), "名称或预置配置无效")
                check(not any(d["label"] == label or (alias and d["alias"] == alias)
                              for d in self.rows.values()), "设备已登记，请使用现有设备")
                key = "physical:" + secrets.token_hex(8)
                d = dict(id=key, alias=alias, label=label, bound=True, revision=1, ports={}, links=[],
                         signature=profile_signature(self.profiles.get(alias)))
            else:
                d = dict(self._row(key, body.get("revision")))
                check(action in ("bind", "detach"), "未知设备操作")
                d["bound"] = action == "bind"
                if d["bound"]:
                    check(not self._public(d)["missing"], "设备身份已变化，请管理员核验")
                    d.update(mapping(body.get("ports", d["ports"]), body.get("links", d["links"])))
                d["revision"] += 1
            rows = {**self.rows, key: d}
            if action == "detach":
                for name, row in list(rows.items()):
                    kept = [l for l in row["links"] if not (l["local"].startswith(key + "/") or
                            (key == name and l["local"].startswith("physical:")))]
                    if kept != row["links"]:
                        rows[name] = {**row, "links": kept, "revision": row["revision"] + int(name != key)}
            self._save(rows)
            d = rows[key]
            return dict(ok=True, device=self._public(d))

    def _wire(self, key, body):
        # Edits may move both endpoints. Check every revision before the single atomic write.
        versions = body.get("versions")
        check(isinstance(versions, dict), "缺少接线版本")
        old, new = body.get("old"), body.get("new")
        check(old is not None or new is not None, "缺少接线")
        rows = dict(self.rows)
        touched = set()
        for item, adding in ((old, False), (new, True)):
            if item is None:
                continue
            check(isinstance(item, dict) and set(item) == {"owner", "link"}, "接线格式错误")
            owner, link = item["owner"], item["link"]
            check(isinstance(owner, str) and (adding and old is not None or key == owner), "接线归属错误")
            mapping({}, [link])
            peer = link["local"].split("/", 1)[0]
            for end in [owner] + ([peer] if peer.startswith("physical:") else []):
                row = self._row(end, versions.get(end))
                check(row["bound"] and (not adding or not self._public(row)["missing"]), "端点未关联或身份冲突")
                touched.add(end)
            links = list(rows[owner]["links"])
            if adding:
                links.append(link)
            else:
                check(link in links, "原接线已变化，请刷新")
                links.remove(link)
            rows[owner] = {**rows[owner], **mapping(rows[owner]["ports"], links)}
        for end in touched:
            rows[end] = {**rows[end], "revision": rows[end]["revision"] + 1}
        self._save(rows)
        return dict(ok=True)

    def snapshot(self):
        with self.lock:
            check(not self.error, self.error)
            return [{k: d[k] for k in ("id", "revision", "ports", "links")}
                    for d in self.rows.values() if d["bound"]]

    def restore(self, refs, replace, *, validate_only=False):
        with self.lock:
            check(isinstance(refs, list), "设备引用格式错误")
            target = {}
            for ref in refs:
                key = ref["id"]
                check(key not in target and key in self.rows, f"引用重复或缺失：{key}，未清空拓扑")
                d = self.rows[key]
                check(not self._public(d)["missing"], "设备身份变化，未清空拓扑")
                target[key] = mapping(ref["ports"], ref["links"])
                check(replace or not d["bound"] or all(d[k] == v for k, v in target[key].items()),
                      "设备已绑定其他接线，不能合并")
            if not (target or replace and self.has_bindings()):
                return
            rows = dict(self.rows)
            for key, d in self.rows.items():
                if key in target or replace and d["bound"]:
                    rows[key] = {**d, **target.get(key, {}), "bound": key in target, "revision": d["revision"] + 1}
                    if key not in target:
                        rows[key]["links"] = [l for l in d["links"] if not l["local"].startswith("physical:")]
            if validate_only:
                check_wires(rows)
                return
            self._save(rows)

    def query(self, key, revision, operation, params=None, *, verify=False):
        check(isinstance(operation, str) and re.fullmatch(r"get_[a-z_]{1,32}", operation),
              "无效的设备查询类型")
        check(not verify or operation == "get_version", "核验仅允许读取版本")
        started = time.monotonic()
        request_id = secrets.token_hex(6)
        with self.lock:
            d = self._row(key, revision)
            check(d["alias"] and not self._public(d)["missing"], "未配置 SSH 或身份变化")
            check(verify or (d["bound"] and key in self.verified), "请先绑定并核验身份")
            profile = dict(self.profiles[d["alias"]], id=key, revision=revision)
            slot = self.busy[d["alias"]]
            check(slot.acquire(blocking=False), "设备查询繁忙")
        result = "ERROR"
        try:
            from physical_sonic import PhysicalSonicAdapter
            adapter = PhysicalSonicAdapter(profile)
            check(operation in adapter.capabilities() and isinstance(params, (dict, type(None))), "不支持的查询")
            data = adapter.query(operation, params or {})
            with self.lock:
                check(not self._public(self._row(key, revision))["missing"], "设备身份变化")
                if verify:
                    self.verified.add(key)
            result = "OK"
            return dict(ok=True, device_id=key, revision=revision, operation=operation, data=data,
                        source="simulated_ssh" if profile["simulated"] else "ssh", stale=False,
                        observed_at=datetime.datetime.now(datetime.timezone.utc).isoformat(), error=None)
        except Exception as exc:
            result = getattr(exc, "code", "ERROR")
            with self.lock:
                if verify or "HOST" in result or "IDENTITY" in result:
                    self.verified.discard(key)
            raise
        finally:
            slot.release()
            logging.getLogger("sonic.devices").info(
                "request=%s caller=local device=%s operation=%s result=%s duration_ms=%d",
                request_id, key, operation, result, (time.monotonic() - started) * 1000)
