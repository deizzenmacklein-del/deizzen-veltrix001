"""Multi-server management over SSH keys.

Only key authentication is used. A password is never stored. Every remote
command runs with BatchMode, so a missing key fails fast and says why.
"""

import os
import time

from core.db import get_db
from core.log import audit
from core.run import run, which

SSH_OPTS = ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
            "-o", "ConnectTimeout=6", "-o", "LogLevel=ERROR"]


def _ssh(row) -> list[str]:
    argv = ["ssh", *SSH_OPTS, "-p", str(row["port"])]
    if row["key_path"]:
        argv += ["-i", row["key_path"]]
    argv += [f"{row['user']}@{row['host']}"]
    return argv


def add(name: str, host: str, port: int = 22, user: str = "root",
        key_path: str = "", group_name: str = "default") -> tuple[bool, str]:
    if not name or not host:
        return False, "A name and a host are needed."
    if key_path:
        path = os.path.expanduser(key_path)
        if not os.path.isfile(path):
            return False, f"The key {path} does not exist."
        mode = os.stat(path).st_mode & 0o777
        if mode & 0o077:
            return False, f"The key {path} is readable by others. Run chmod 600 on it."
        key_path = path
    try:
        get_db().execute(
            "INSERT INTO servers(name, host, port, user, key_path, group_name, created) "
            "VALUES(?,?,?,?,?,?,?)",
            (name, host, int(port), user, key_path, group_name, int(time.time())))
    except Exception as exc:
        if "UNIQUE" in str(exc):
            return False, "That server name already exists."
        return False, str(exc)
    ok, message = test(name)
    audit("multiserver", "add", "ok", f"{name} {user}@{host}:{port}")
    return True, f"{name} registered. Connection: {message}"


def all_servers() -> list[dict]:
    return [dict(row) for row in get_db().query("SELECT * FROM servers ORDER BY group_name, name")]


def get(name: str):
    return get_db().one("SELECT * FROM servers WHERE name=?", (name,))


def remove(name: str) -> tuple[bool, str]:
    cur = get_db().execute("DELETE FROM servers WHERE name=?", (name,))
    return bool(cur.rowcount), "Removed." if cur.rowcount else "No such server."


def run_remote(name: str, command: str) -> tuple[bool, str]:
    row = get(name)
    if not row:
        return False, "No such server."
    if not which("ssh"):
        return False, "ssh is not installed."
    result = run([*_ssh(row), command], timeout=40)
    if result.ok:
        return True, result.out.strip()
    return False, (result.err or result.out).strip() or "the remote command failed"


def test(name: str) -> tuple[bool, str]:
    ok, out = run_remote(name, "echo veltrix-ok")
    if ok and "veltrix-ok" in out:
        return True, "reachable with key authentication"
    return False, out[:200]


def info(name: str) -> dict:
    ok, out = run_remote(
        name,
        "hostname; uname -r; . /etc/os-release && echo $PRETTY_NAME; "
        "uptime -p; nproc; free -m | awk '/Mem:/{print $2}'; df -h / | tail -1")
    if not ok:
        return {"ok": False, "detail": out}
    lines = out.splitlines()
    return {"ok": True, "hostname": lines[0] if lines else "",
            "kernel": lines[1] if len(lines) > 1 else "",
            "os": lines[2] if len(lines) > 2 else "",
            "uptime": lines[3] if len(lines) > 3 else "",
            "cpus": lines[4] if len(lines) > 4 else "",
            "ram_mb": lines[5] if len(lines) > 5 else "",
            "disk": lines[6] if len(lines) > 6 else "",
            "detail": out}


def service_state(name: str, unit: str) -> str:
    ok, out = run_remote(name, f"systemctl is-active {unit} 2>/dev/null || true")
    return out.strip() or ("NOT INSTALLED" if ok else "UNREACHABLE")


def managed_services(name: str) -> list[tuple[str, str]]:
    units = ("ssh", "xray", "nginx", "apache2", "dropbear", "veltrix-ws")
    return [(unit, service_state(name, unit)) for unit in units]


def account_stats(name: str) -> dict:
    ok, out = run_remote(
        name, "python3 - <<'PY'\n"
        "import sqlite3\n"
        "try:\n"
        "    c = sqlite3.connect('/etc/deizzen-veltrix/veltrix.db')\n"
        "    for proto, count in c.execute('select protocol, count(*) from accounts group by protocol'):\n"
        "        print(proto, count)\n"
        "except Exception as exc:\n"
        "    print('error', exc)\n"
        "PY")
    if not ok:
        return {"ok": False, "detail": out}
    data = {"ok": True, "counts": {}}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            data["counts"][parts[0]] = int(parts[1])
    return data


def remote_backup(name: str) -> tuple[bool, str]:
    ok, out = run_remote(name, "test -x /usr/local/bin/veltrix && "
                               "/usr/local/bin/veltrix backup create || echo no-veltrix")
    if "no-veltrix" in out:
        return False, "DEIZZEN VELTRIX is not installed on that server."
    return ok, out[-300:]


def groups() -> dict:
    out: dict[str, list[str]] = {}
    for row in all_servers():
        out.setdefault(row["group_name"], []).append(row["name"])
    return out


def compare() -> list[dict]:
    rows = []
    for server in all_servers():
        detail = info(server["name"])
        rows.append({"name": server["name"], "host": server["host"],
                     "reachable": detail.get("ok", False),
                     "os": detail.get("os", ""), "uptime": detail.get("uptime", ""),
                     "load": detail.get("detail", "").splitlines()[:0] or ""})
    return rows
