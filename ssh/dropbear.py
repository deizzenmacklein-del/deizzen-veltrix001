"""Dropbear: second SSH daemon on a separate port.

Dropbear is light and it works well as a backup way in. It uses the same
Linux accounts as OpenSSH.
"""

import os
from pathlib import Path

from core import service
from core.log import audit
from core.run import run, which

UNIT_CANDIDATES = ("dropbear", "dropbear.service")
OWN_UNIT = "veltrix-dropbear"
DROPBEAR_DIR = Path("/etc/dropbear")


def installed() -> bool:
    return bool(which("dropbear") or which("dropbearmulti"))


def unit() -> str | None:
    # Our own unit first: on Ubuntu 24.04 the `dropbear-bin` package ships no
    # systemd unit, so /etc/default/dropbear is ignored and the daemon never
    # starts. The `dropbear` package unit is accepted when it exists.
    if service.unit_exists(OWN_UNIT):
        return OWN_UNIT
    return service.find_unit(["dropbear", "dropbear.service"], [r"^dropbear$"])


def status() -> dict:
    if not installed():
        return {"state": "NOT INSTALLED", "detail": "dropbear binary not found"}
    unit_name = unit()
    health = service.health(unit_name or "dropbear", current_port())
    if health["state"] == "RUNNING":
        return health
    # The binary exists and listens, but systemd has no unit or it is stopped
    # (Ubuntu 24.04 dropbear-bin has no unit). The port is the truth.
    if service.port_listening(current_port()):
        return {"state": "RUNNING", "detail": f"port {current_port()}: listening"}
    if health["state"] == "NOT INSTALLED":
        return {"state": "STOPPED", "detail": "installed, but no service is running"}
    return health


def current_port() -> int:
    for path in ("/etc/default/dropbear", "/etc/conf.d/dropbear"):
        try:
            with open(path, encoding="utf-8") as handle:
                for line in handle:
                    if line.strip().startswith("DROPBEAR_PORT="):
                        value = line.split("=", 1)[1].strip().strip('"')
                        if value.isdigit():
                            return int(value)
        except OSError:
            continue
    ports = service.listening_ports()
    if which("dropbearkey"):
        pass
    # Fall back to the first port that dropbear owns, if ss is available.
    for port in sorted(ports):
        if service.port_owner(port).endswith("dropbear"):
            return port
    return 143


def install() -> tuple[bool, str]:
    if installed():
        return True, "Dropbear is already installed."
    if not which("apt-get"):
        return False, "apt-get is not available."
    result = run(["apt-get", "update", "-qq"], timeout=300)
    for package in ("dropbear-bin", "dropbear"):
        candidate = run(["apt-get", "install", "-y", "-qq", package], timeout=300)
        if candidate.ok:
            audit("dropbear", "install", "ok", package)
            return True, f"Installed {package}."
    audit("dropbear", "install", "fail", "")
    return False, "apt-get could not install dropbear-bin or dropbear."


def _unit_content(port: int) -> str:
    binary = service.which("dropbear") or "dropbear"
    return (
        "[Unit]\n"
        "Description=Dropbear SSH Server (DEIZZEN VELTRIX)\n"
        "After=network.target\n\n"
        "[Service]\n"
        "Type=forking\n"
        f"ExecStart={binary} -p {port} -F -R\n"
        "Restart=on-failure\n"
        "KillMode=process\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def _ensure_unit(port: int) -> None:
    """Write our own dropbear unit when the system has none (dropbear-bin)."""
    if service.unit_exists(OWN_UNIT):
        content = _unit_content(port)
        path = Path(f"/etc/systemd/system/{OWN_UNIT}.service")
        if not path.exists() or path.read_text(encoding="utf-8") != content:
            service.write_unit(OWN_UNIT, content)
        return
    if not unit():
        service.write_unit(OWN_UNIT, _unit_content(port))


def configure(port: int = 143, allow_root: bool = False) -> tuple[bool, str]:
    """Write the port setting, write/update the unit, and start it."""
    if not installed():
        return False, "Dropbear is not installed."
    default_file = "/etc/default/dropbear"
    try:
        content = ""
        try:
            with open(default_file, encoding="utf-8") as handle:
                content = handle.read()
        except FileNotFoundError:
            content = ""
        lines = []
        saw_start = saw_port = False
        for line in content.splitlines():
            if line.startswith("NO_START="):
                lines.append("NO_START=0")
                saw_start = True
            elif line.startswith("DROPBEAR_PORT="):
                lines.append(f"DROPBEAR_PORT={port}")
                saw_port = True
            else:
                lines.append(line)
        if not saw_start:
            lines.append("NO_START=0")
        if not saw_port:
            lines.append(f"DROPBEAR_PORT={port}")
        if allow_root:
            lines = [line for line in lines if not line.startswith("DROPBEAR_EXTRA_ARGS=")]
            lines.append('DROPBEAR_EXTRA_ARGS="-B"')
        with open(default_file, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    except OSError as exc:
        return False, f"Cannot write {default_file}: {exc}"

    _ensure_host_keys()
    try:
        _ensure_unit(port)
    except OSError as exc:
        return False, f"Cannot write the dropbear unit: {exc}"
    unit_name = unit() or OWN_UNIT
    service.control(unit_name, "enable")
    # Stop a dropbear that was started another way (e.g. socket activation)
    # so the port is not already taken when our process starts.
    run(["pkill", "-x", "dropbear"], timeout=15)
    service.control(unit_name, "restart")
    if not service.port_listening(port):
        return False, f"Dropbear did not open port {port}. Check: journalctl -u {unit_name}"
    return True, f"Dropbear listens on port {port} (unit {unit_name})."


def _ensure_host_keys() -> None:
    """Dropbear needs host keys. Create them with dropbearkey when missing."""
    if not which("dropbearkey"):
        return
    try:
        DROPBEAR_DIR.mkdir(parents=True, exist_ok=True)
    except OSError:
        return
    for key_type in ("rsa", "ecdsa", "ed25519"):
        key = DROPBEAR_DIR / f"dropbear_{key_type}_host_key"
        if not key.exists():
            run(["dropbearkey", "-t", key_type, "-f", str(key)], timeout=60)


def start() -> tuple[bool, str]:
    unit_name = unit()
    if not unit_name:
        return False, "There is no dropbear systemd unit."
    result = service.control(unit_name, "start")
    return result.ok, "Dropbear started." if result.ok else result.err.strip()


def stop() -> tuple[bool, str]:
    unit_name = unit()
    if not unit_name:
        return False, "There is no dropbear systemd unit."
    result = service.control(unit_name, "stop")
    return result.ok, "Dropbear stopped." if result.ok else result.err.strip()


def change_port(port: int) -> tuple[bool, str]:
    if not 1 <= int(port) <= 65535:
        return False, "Bad port."
    ok, message = configure(int(port))
    if ok:
        audit("dropbear", "change_port", "ok", str(port))
    return ok, message


def version() -> str:
    if not installed():
        return ""
    result = run(["dropbear", "-V"], timeout=15)
    text = (result.out or result.err).strip()
    return text.splitlines()[0] if text else ""
