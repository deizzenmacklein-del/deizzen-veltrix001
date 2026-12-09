"""Live SSH session data from the kernel and the process table.

One user can have several sessions. The two counts stay separate on purpose.
"""

import os
import re
import time
from dataclasses import dataclass, field

from core.log import audit
from core.run import run, which


@dataclass
class Session:
    user: str
    tty: str
    host: str
    login: str
    idle: str
    pid: int = 0
    proto: str = "ssh"
    seconds: int = 0

    @property
    def duration(self) -> str:
        if self.seconds <= 0:
            return self.idle or "-"
        hours, rem = divmod(self.seconds, 3600)
        minutes, seconds = divmod(rem, 60)
        if hours:
            return f"{hours}h {minutes}m"
        if minutes:
            return f"{minutes}m {seconds}s"
        return f"{seconds}s"


def current_session_user() -> str:
    return os.environ.get("SUDO_USER") or os.environ.get("USER") or ""


def _who_rows() -> list[Session]:
    if not which("who"):
        return []
    result = run(["who", "-u"], timeout=20)
    if not result.ok:
        return []
    rows: list[Session] = []
    # user  pts/0  2026-12-08 10:01  00:05  12345 (1.2.3.4)
    pattern = re.compile(
        r"^(?P<user>\S+)\s+(?P<tty>\S+)\s+(?P<date>\S+)\s+(?P<time>\S+)"
        r"(?:\s+(?P<idle>\S+))?(?:\s+(?P<pid>\d+))?(?:\s+\((?P<host>[^)]*)\))?"
    )
    for line in result.out.splitlines():
        match = pattern.match(line.strip())
        if not match:
            continue
        data = match.groupdict()
        rows.append(
            Session(
                user=data["user"],
                tty=data["tty"],
                host=data.get("host") or "local",
                login=f"{data['date']} {data['time']}",
                idle=data.get("idle") or "",
                pid=int(data["pid"]) if data.get("pid") else 0,
            )
        )
    return rows


def _sshd_sessions() -> list[Session]:
    """Sessions that exist but are not in utmp (rare, but real).

    Only the session leader counts: one login shows several processes,
    so counting every process made 1 login look like 2 or 3 sessions.
    """
    if not which("ps"):
        return []
    result = run(["ps", "-eo", "pid=,user=,etimes=,tty=,args=", "--no-headers"], timeout=25)
    if not result.ok:
        return []
    rows = []
    pattern = re.compile(r"^\s*(\d+)\s+(\S+)\s+(\d+)\s+(\S+)\s+(.*)$")
    for line in result.out.splitlines():
        match = pattern.match(line)
        if not match:
            continue
        pid, user, etimes, tty, args = match.groups()
        if not re.search(r"sshd(-session)?:\s+\S+", args) and "dropbear" not in args:
            continue
        if user in ("root", "sshd", "messagebus"):
            continue
        # Session leader only: on Ubuntu 24.04 the login is `sshd-session:
        # user [priv]`; the shell (`-bash`) is a child, not a session.
        is_leader = bool(re.search(r"sshd(-session)?:\s+\S+\s*\[", args)) or (
            "dropbear" in args and re.search(r"dropbear\s*\(auth\)", args)
        )
        if not is_leader:
            continue
        rows.append(
            Session(user=user, tty=tty, host="", login="", idle="",
                    pid=int(pid), seconds=int(etimes),
                    proto="dropbear" if "dropbear" in args else "ssh")
        )
    return rows


def sessions() -> list[Session]:
    """One row per login session. utmp is the truth; ps only fills gaps.

    A login already counted from `who -u` is never added again, even when
    it has no TTY (ps shows `?`).
    """
    rows = _who_rows()
    seen = {(row.user, row.tty) for row in rows if row.tty and row.tty != "?"}
    seen_users = {row.user for row in rows}
    for extra in _sshd_sessions():
        if (extra.user, extra.tty) in seen:
            continue
        if extra.user in seen_users and (not extra.tty or extra.tty == "?"):
            continue
        rows.append(extra)
        seen.add((extra.user, extra.tty))
        seen_users.add(extra.user)
    return rows


def sessions_of(user: str) -> list[Session]:
    return [row for row in sessions() if row.user == user]


def online_users() -> list[str]:
    return sorted({row.user for row in sessions()})


def counts() -> dict:
    rows = sessions()
    devices: dict[str, set[str]] = {}
    for row in rows:
        if row.host and row.host not in ("local", ":", ""):
            devices.setdefault(row.user, set()).add(row.host)
    return {
        "users": len({row.user for row in rows}),
        "sessions": len(rows),
        "devices": sum(len(hosts) for hosts in devices.values()),
        "devices_known": bool(devices),
        "names": sorted({row.user for row in rows}),
        "details": rows,
    }


def disconnect(user: str, pid: int | None = None, protect_admin: bool = True) -> tuple[bool, str]:
    if protect_admin and user == current_session_user():
        return False, "That is your own session. It was kept."
    targets = []
    if pid:
        targets = [pid]
    else:
        targets = [row.pid for row in sessions_of(user) if row.pid]
    if not targets:
        return False, f"No session with a PID was found for {user}."
    killed = 0
    for target in targets:
        if run(["kill", "-HUP", str(target)], timeout=15).ok:
            killed += 1
    audit("ssh", "disconnect", "ok" if killed else "fail", f"{user}: {killed}")
    if not killed:
        return False, "The session could not be closed. It may belong to another user."
    return True, f"Closed {killed} session(s) of {user}."


def history(limit: int = 25) -> list[dict]:
    """Recent SSH logins from the journal, when it is available."""
    if not which("journalctl"):
        return []
    result = run(
        ["journalctl", "-u", "ssh", "-u", "sshd", "-u", "dropbear", "-n", "400", "--no-pager", "-o", "short-iso"],
        timeout=40,
    )
    if not result.ok:
        return []
    rows = []
    for line in result.out.splitlines()[::-1]:
        if "Accepted" not in line and "Failed" not in line:
            continue
        if "Accepted" in line:
            status = "accepted"
        else:
            status = "failed"
        match = re.search(r"for (\S+) from (\S+) port (\d+)", line)
        user = match.group(1) if match else "?"
        host = match.group(2) if match else "?"
        when = line.split(" ", 1)[0]
        rows.append({"when": when, "status": status, "user": user, "host": host})
        if len(rows) >= limit:
            break
    return rows


def failed_logins(limit: int = 20) -> list[dict]:
    return [row for row in history(200) if row["status"] == "failed"][:limit]


def login_timestamp(user: str) -> float:
    """Best-effort login time for one user, as a Unix time."""
    for row in sessions_of(user):
        if not row.login:
            continue
        try:
            return time.mktime(time.strptime(row.login, "%Y-%m-%d %H:%M"))
        except ValueError:
            continue
    return 0.0
