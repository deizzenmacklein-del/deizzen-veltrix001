"""Dropbear: second SSH daemon on a separate port.

Dropbear is light and it works well as a backup way in. It uses the same
Linux accounts as OpenSSH.
"""

from core import service
from core.log import audit
from core.run import run, which

UNIT_CANDIDATES = ("dropbear", "dropbear.service")


def installed() -> bool:
    return bool(which("dropbear") or which("dropbearmulti"))


def unit() -> str | None:
    return service.find_unit(["dropbear", "dropbear.service"], [r"^dropbear$"])


def status() -> dict:
    if not installed():
        return {"state": "NOT INSTALLED", "detail": "dropbear binary not found"}
    unit_name = unit()
    port = current_port()
    return service.health(unit_name or "dropbear", port)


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


def configure(port: int = 143, allow_root: bool = False) -> tuple[bool, str]:
    """Write the port setting and start the unit."""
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

    _ensure_host_key()
    unit_name = unit() or "dropbear"
    service.control(unit_name, "enable")
    service.control(unit_name, "restart")
    return True, f"Dropbear listens on port {port}."


def _ensure_host_key() -> None:
    key = "/etc/dropbear/dropbear_ed25519_host_key"
    if which("dropbearkey") and not run(["test", "-f", key]).ok:
        run(["dropbearkey", "-t", "ed25519", "-f", key], timeout=30)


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
