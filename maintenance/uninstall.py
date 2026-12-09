"""Remove the application. The services it manages stay installed."""

import shutil
from pathlib import Path

from core import paths, service
from core.log import audit
from core.run import run

UNITS = ("veltrix-ws", "veltrix-expiry.timer", "veltrix-backup.timer", "veltrix-health.timer")


def preview() -> list[str]:
    lines = ["These units will be stopped and removed:"]
    for unit in UNITS:
        if service.unit_exists(unit):
            lines.append(f"  - {unit}")
    lines.append(f"Code directory: {paths.OPT}")
    lines.append(f"Launcher: /usr/local/bin/veltrix")
    lines.append(f"State directory (optional): {paths.ETC}")
    lines.append("Xray, Nginx, Apache, Dropbear and Stunnel stay installed.")
    return lines


def run_uninstall(remove_state: bool = False, remove_xray: bool = False) -> tuple[bool, str]:
    steps = []
    for unit in UNITS:
        if service.unit_exists(unit):
            service.control(unit, "stop")
            service.control(unit, "disable")
            for suffix in (".service", ".timer"):
                path = Path("/etc/systemd/system") / f"{unit}{suffix}"
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass
            steps.append(f"removed {unit}")
    if remove_xray:
        binary = Path("/usr/local/bin/xray")
        if binary.exists():
            try:
                binary.unlink()
                steps.append("removed the xray binary")
            except OSError:
                pass
        for suffix in (".service",):
            path = Path("/etc/systemd/system") / f"xray{suffix}"
            try:
                path.unlink(missing_ok=True)
                steps.append("removed the xray unit")
            except OSError:
                pass
    service.reload_daemon()

    launcher = Path("/usr/local/bin/veltrix")
    if launcher.exists() or launcher.is_symlink():
        try:
            launcher.unlink()
            steps.append("removed the launcher")
        except OSError:
            pass
    if paths.OPT.exists():
        shutil.rmtree(paths.OPT, ignore_errors=True)
        steps.append(f"removed {paths.OPT}")
    if remove_state and paths.ETC.exists():
        shutil.rmtree(paths.ETC, ignore_errors=True)
        steps.append(f"removed {paths.ETC}")

    if not remove_xray:
        run(["systemctl", "daemon-reload"], timeout=60)
    audit("maintenance", "uninstall", "ok", f"state={remove_state} xray={remove_xray}")
    return True, "\n".join(steps)
