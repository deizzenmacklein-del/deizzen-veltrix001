"""Stunnel: TLS in front of SSH, on its own port."""

import shutil
from pathlib import Path

from core import paths, service
from core.log import audit
from core.run import run, which

CONFIG = Path("/etc/stunnel/stunnel.conf")
PEM = paths.CERT_DIR / "stunnel.pem"
DEFAULT_FILE = Path("/etc/default/stunnel4")


def installed() -> bool:
    return bool(which("stunnel4") or which("stunnel"))


def unit() -> str | None:
    return service.find_unit(["stunnel4", "stunnel"], [r"^stunnel4?$"])


def status(port: int = 777) -> dict:
    if not installed():
        return {"state": "NOT INSTALLED", "detail": "stunnel is not installed"}
    return service.health(unit() or "stunnel4", port)


def install() -> tuple[bool, str]:
    if installed():
        return True, "stunnel is already installed."
    if not which("apt-get"):
        return False, "apt-get is not available."
    result = run(["apt-get", "install", "-y", "-qq", "stunnel4", "openssl"], timeout=300)
    if result.ok:
        audit("stunnel", "install", "ok", "")
        return True, "stunnel4 installed."
    return False, (result.err or result.out).strip()


def ensure_certificate() -> tuple[bool, str]:
    if PEM.exists():
        return True, "The stunnel certificate already exists."
    if not which("openssl"):
        return False, "openssl is not installed."
    paths.CERT_DIR.mkdir(parents=True, exist_ok=True)
    tmp = paths.CERT_DIR / "tmp-stunnel"
    tmp.mkdir(exist_ok=True)
    key = tmp / "key.pem"
    cert = tmp / "cert.pem"
    result = run(
        ["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "3650",
         "-keyout", str(key), "-out", str(cert), "-subj", "/CN=DEIZZEN-VELTRIX"],
        timeout=90,
    )
    if not result.ok:
        shutil.rmtree(tmp, ignore_errors=True)
        return False, f"openssl failed: {(result.err or result.out).strip()}"
    with open(PEM, "wb") as out:
        for part in (key, cert):
            out.write(part.read_bytes())
    PEM.chmod(0o600)
    shutil.rmtree(tmp, ignore_errors=True)
    return True, f"Created {PEM}"


def configure(port: int = 777, ssh_port: int = 22) -> tuple[bool, str]:
    if not installed():
        return False, "stunnel is not installed."
    ok, message = ensure_certificate()
    if not ok:
        return False, message

    content = (
        "; Managed by DEIZZEN VELTRIX. Changes are overwritten.\n"
        "pid = /var/run/stunnel4/stunnel4.pid\n"
        f"cert = {PEM}\n"
        "sslVersion = TLSv1.2\n"
        "client = no\n"
        "[ssh-tls]\n"
        f"accept = 0.0.0.0:{port}\n"
        f"connect = 127.0.0.1:{ssh_port}\n"
    )
    try:
        CONFIG.parent.mkdir(parents=True, exist_ok=True)
        if CONFIG.exists():
            shutil.copy2(CONFIG, CONFIG.with_suffix(".conf.bak"))
        tmp = CONFIG.with_suffix(".tmp")
        tmp.write_text(content, encoding="utf-8")
        tmp.chmod(0o644)
        CONFIG.write_text(content, encoding="utf-8")
    except OSError as exc:
        return False, f"Cannot write {CONFIG}: {exc}"

    if DEFAULT_FILE.exists():
        try:
            text = DEFAULT_FILE.read_text(encoding="utf-8")
            lines = []
            for line in text.splitlines():
                if line.startswith("ENABLED="):
                    lines.append("ENABLED=1")
                else:
                    lines.append(line)
            if not any(line.startswith("ENABLED=") for line in lines):
                lines.append("ENABLED=1")
            DEFAULT_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
        except OSError:
            pass

    unit_name = unit() or "stunnel4"
    service.control(unit_name, "enable")
    service.control(unit_name, "restart")
    if not service.port_listening(port):
        return False, f"stunnel did not open port {port}. Check: journalctl -u {unit_name}"
    audit("stunnel", "configure", "ok", f"port {port}")
    return True, f"Stunnel accepts TLS on port {port} and forwards to SSH port {ssh_port}."


def restart() -> tuple[bool, str]:
    unit_name = unit()
    if not unit_name:
        return False, "There is no stunnel systemd unit."
    result = service.control(unit_name, "restart")
    return result.ok, "stunnel restarted." if result.ok else result.err.strip()
