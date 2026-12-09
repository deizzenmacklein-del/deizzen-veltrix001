"""systemd and socket helpers.

A service is only reported as RUNNING when systemd says active AND, when a
port is known, that port is really listening.
"""

import os
import re
from pathlib import Path

from .log import get
from .run import Result, run, which

log = get("service")

UNIT_DIR = Path("/etc/systemd/system")


def systemd_available() -> bool:
    return Path("/run/systemd/system").is_dir() and bool(which("systemctl"))


def reload_daemon() -> Result:
    if not systemd_available():
        return Result(["systemctl", "daemon-reload"], 1, "", "systemd is not available")
    return run(["systemctl", "daemon-reload"], timeout=60)


def unit_exists(unit: str) -> bool:
    if not systemd_available():
        return False
    result = run(["systemctl", "list-unit-files", f"{unit}.service", "--no-legend"], timeout=30)
    return result.ok and bool(result.out.strip())


def is_active(unit: str) -> bool:
    if not systemd_available():
        return False
    return run(["systemctl", "is-active", "--quiet", unit], timeout=20).ok


def is_enabled(unit: str) -> bool:
    if not systemd_available():
        return False
    return run(["systemctl", "is-enabled", "--quiet", unit], timeout=20).ok


def state(unit: str) -> str:
    """RUNNING, STOPPED, NOT INSTALLED, ERROR or UNKNOWN."""
    if not systemd_available():
        if Path(f"/etc/systemd/system/{unit}.service").exists():
            return "NOT CHECKED"
        return "NOT INSTALLED"
    if not unit_exists(unit):
        return "NOT INSTALLED"
    result = run(["systemctl", "is-active", unit], timeout=20)
    value = result.out.strip()
    if value == "active":
        return "RUNNING"
    if value in ("inactive", "deactivating"):
        return "STOPPED"
    if value in ("failed", "error"):
        return "ERROR"
    return "STOPPED"


def control(unit: str, action: str) -> Result:
    if action not in ("start", "stop", "restart", "reload", "enable", "disable", "status"):
        return Result(["systemctl"], 2, "", f"bad action {action}")
    if not systemd_available():
        return Result(["systemctl", action, unit], 3, "", "systemd is not available")
    result = run(["systemctl", action, unit], timeout=90)
    log.info("systemctl %s %s -> %s", action, unit, result.rc)
    return result


def service_logs(unit: str, lines: int = 60) -> str:
    if not which("journalctl"):
        return "journalctl is not available"
    result = run(["journalctl", "-u", unit, "-n", str(lines), "--no-pager", "--output=short-iso"], timeout=40)
    return (result.out or result.err).strip() or "No log lines."


def find_unit(candidates: list[str], patterns: list[str] | None = None) -> str | None:
    """Find a real unit name instead of assuming one."""
    for name in candidates:
        if unit_exists(name):
            return name
    if not systemd_available() or not patterns:
        return None
    result = run(["systemctl", "list-unit-files", "--type=service", "--no-legend"], timeout=30)
    if not result.ok:
        return None
    compiled = [re.compile(p) for p in patterns]
    for line in result.out.splitlines():
        parts = line.split()
        if not parts:
            continue
        name = parts[0].removesuffix(".service")
        if any(regex.search(name) for regex in compiled):
            return name
    return None


# -- sockets ----------------------------------------------------------------

def _listeners_from_proc() -> list[tuple[int, str, str]]:
    """Read TCP/TCP6 listeners from /proc, as (port, proto, address)."""
    found = []
    for name, proto in (("/proc/net/tcp", "tcp"), ("/proc/net/tcp6", "tcp6")):
        try:
            lines = Path(name).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) < 4 or fields[3] != "0A":  # 0A = LISTEN
                continue
            try:
                port = int(fields[1].split(":")[1], 16)
            except (IndexError, ValueError):
                continue
            found.append((port, proto, fields[1].split(":")[0]))
    return found


def listening_ports() -> dict[int, list[str]]:
    """Map port -> list of protocols that listen on it."""
    ports: dict[int, list[str]] = {}
    if which("ss"):
        result = run(["ss", "-lntuH"], timeout=20)
        if result.ok:
            for line in result.out.splitlines():
                fields = line.split()
                if len(fields) < 5:
                    continue
                proto = fields[0]
                local = fields[4]
                port_text = local.rsplit(":", 1)[-1]
                if port_text.isdigit():
                    ports.setdefault(int(port_text), []).append(proto)
            return ports
    for port, proto, _ in _listeners_from_proc():
        ports.setdefault(port, []).append(proto)
    return ports


def port_listening(port: int, proto: str = "tcp") -> bool:
    ports = listening_ports()
    if port not in ports:
        return False
    if proto == "any":
        return True
    return any(p.startswith(proto) for p in ports[port])


def port_owner(port: int) -> str:
    if which("ss"):
        result = run(["ss", "-lntupH"], timeout=20)
        if result.ok:
            for line in result.out.splitlines():
                if f":{port} " in line + " ":
                    match = re.search(r'users:\(\("([^"]+)"', line)
                    if match:
                        return match.group(1)
    return ""


def health(unit: str, port: int | None = None, process: str | None = None) -> dict:
    """Real health check. Returns a dict with state and detail."""
    if not unit and not process:
        return {"state": "NOT CONFIGURED", "detail": "no unit or process"}

    detail = []
    state_value = "UNKNOWN"
    if unit:
        state_value = state(unit)
        detail.append(f"unit {unit}: {state_value.lower()}")
    if process and not unit:
        found = run(["pgrep", "-f", process], timeout=15)
        state_value = "RUNNING" if found.ok else "STOPPED"
        detail.append(f"process {process}: {state_value.lower()}")
    if port:
        live = port_listening(port)
        detail.append(f"port {port}: {'listening' if live else 'closed'}")
        if state_value == "RUNNING" and not live:
            state_value = "ERROR"
    if state_value == "RUNNING" and not port:
        detail.append("port not checked")
    return {"state": state_value, "detail": "; ".join(detail)}


def write_unit(name: str, content: str) -> Path:
    UNIT_DIR.mkdir(parents=True, exist_ok=True)
    path = UNIT_DIR / f"{name}.service"
    tmp = path.with_suffix(".tmp")
    tmp.write_text(content, encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    reload_daemon()
    log.info("wrote unit %s", path)
    return path


def write_timer(name: str, calendar: str, description: str, command: str) -> Path:
    service = UNIT_DIR / f"{name}.service"
    timer = UNIT_DIR / f"{name}.timer"
    service.write_text(
        "[Unit]\n"
        f"Description={description}\n"
        "After=network-online.target\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"ExecStart={command}\n"
        "Nice=10\n",
        encoding="utf-8",
    )
    timer.write_text(
        "[Unit]\n"
        f"Description=Timer for {description}\n\n"
        "[Timer]\n"
        f"OnCalendar={calendar}\n"
        "Persistent=true\n"
        "AccuracySec=1min\n\n"
        "[Install]\n"
        "WantedBy=timers.target\n",
        encoding="utf-8",
    )
    reload_daemon()
    control(f"{name}.timer", "enable")
    control(f"{name}.timer", "start")
    return timer
