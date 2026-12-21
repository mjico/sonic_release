"""Read-only TEAM/LACP kernel check shared by setup-env and the workbench."""
import gzip
import os
from pathlib import Path
import subprocess
import sys


MODES = {
    "CONFIG_NET_TEAM": "team",
    "CONFIG_NET_TEAM_MODE_LOADBALANCE": "team_mode_loadbalance",
}


def _config():
    for path, reader in (("/proc/config.gz", gzip.open), ("/boot/config-" + os.uname().release, open)):
        try:
            with reader(path, "rt", errors="replace") as stream:
                options = {}
                for line in stream:
                    if line.startswith("CONFIG_NET_TEAM"):
                        key, _, value = line.strip().partition("=")
                        options[key] = value
                    elif line.startswith("# CONFIG_NET_TEAM") and line.rstrip().endswith(" is not set"):
                        options[line.split()[1]] = "n"
                return options
        except (OSError, EOFError):
            continue
    return {}


def _available(module, configured):
    if configured == "y" or Path("/sys/module", module).is_dir():
        return True
    if configured == "n":
        return False
    # A configured module (=m) may be absent from this WSL installation.
    try:
        probe = subprocess.run(["modprobe", "--dry-run", "--ignore-install", module],
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=3)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if probe.returncode == 0:
        return True
    return False if configured == "m" else None


def check():
    options = _config()
    missing, unknown = [], []
    for key, module in MODES.items():
        available = _available(module, options.get(key))
        if available is not True:
            (missing if available is False else unknown).append(f"{key} ({module})")
    if not missing and not unknown:
        return "ready", "TEAM 与 LOADBALANCE 均已内建、已加载或可由模块提供"
    details = []
    if missing:
        details.append("缺少 " + "、".join(missing))
    if unknown:
        details.append("无法确认 " + "、".join(unknown))
    return ("missing" if missing else "unknown"), "；".join(details)


if __name__ == "__main__":
    state, message = check()
    print(message)
    sys.exit({"ready": 0, "missing": 1, "unknown": 2}[state])
