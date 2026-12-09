"""Server message shown after a connection.

Two channels are written:

1. The SSH banner file. sshd sends it before authentication, and every client
   that shows the SSH handshake text (HTTP Custom, HTTP Injector, Dark Tunnel,
   OpenSSH, Dropbear) prints it.
2. A shell start-up script for interactive logins, with the account details.

Placeholders: {domain} {ip} {hostname} {date} {user} {expiry} {quota}
Every placeholder except {user} is filled when the message is saved. {user} is
filled at login time.
"""

import os
import shutil
import time
from pathlib import Path

from core import paths
from core.log import audit
from monitoring import metrics

MESSAGE_FILE = paths.ETC / "message.txt"
BANNER_FILE = paths.ETC / "banner.txt"
PROFILE_SCRIPT = Path("/etc/profile.d/90-veltrix-message.sh")
SSHD_SNIPPET = paths.SSHD_CONFIG_DIR / "89-veltrix-banner.conf"
PROFILE_HEADER = "# Managed by DEIZZEN VELTRIX. Do not edit by hand.\n"

DEFAULT_MESSAGE = """
  ============================================
        WELCOME TO DEIZZEN VELTRIX
  ============================================
   Server  : {hostname}
   Domain  : {domain}
   Address : {ip}
   Date    : {date}

   Your account is ready. Use it with care.
   ============================================
"""


def values() -> dict:
    from core import config as config_module

    cfg = config_module.load()
    domain = cfg.get("domain") or ""
    ip = metrics.public_ip() or metrics.local_ipv4() or "unknown"
    return {
        "domain": domain or "(not configured)",
        "ip": ip,
        "hostname": metrics.os_info()["hostname"],
        "date": time.strftime("%Y-%m-%d %H:%M"),
    }


def render(text: str | None = None, extra: dict | None = None) -> str:
    data = values()
    data.update(extra or {})
    text = DEFAULT_MESSAGE if text is None else text
    for key, value in data.items():
        text = text.replace("{" + key + "}", str(value))
    return text


def current() -> str:
    try:
        return MESSAGE_FILE.read_text(encoding="utf-8")
    except OSError:
        return DEFAULT_MESSAGE


def save(text: str) -> tuple[bool, str]:
    """Store the message and apply it to sshd and the shell profile."""
    try:
        paths.ETC.mkdir(parents=True, exist_ok=True)
        if MESSAGE_FILE.exists():
            shutil.copy2(MESSAGE_FILE, MESSAGE_FILE.with_suffix(".bak"))
        MESSAGE_FILE.write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
        MESSAGE_FILE.chmod(0o644)
        BANNER_FILE.write_text(render(text), encoding="utf-8")
        BANNER_FILE.chmod(0o644)
    except OSError as exc:
        return False, f"Cannot save the message: {exc}"

    problems = []
    if not _install_banner():
        problems.append("the sshd banner snippet was not applied")
    if not _install_profile():
        problems.append("the login script was not applied")
    audit("message", "save", "ok" if not problems else "partial", "; ".join(problems))
    if problems:
        return False, "Message saved, but " + " and ".join(problems) + "."
    return True, "Message saved. It is shown before and after login."


def _install_banner() -> bool:
    if not paths.SSHD_CONFIG_DIR.exists():
        return False
    content = (
        "# Managed by DEIZZEN VELTRIX\n"
        f"Banner {BANNER_FILE}\n"
    )
    try:
        tmp = SSHD_SNIPPET.with_suffix(".tmp")
        tmp.write_text(content, encoding="utf-8")
        os.chmod(tmp, 0o644)
        from core.run import run, which

        if which("sshd"):
            test = run(["sshd", "-t"], timeout=30)
            if not test.ok:
                tmp.unlink(missing_ok=True)
                return False
        os.replace(tmp, SSHD_SNIPPET)
    except OSError:
        return False
    from ssh import users

    users.reload_ssh()
    return True


def _install_profile() -> bool:
    banner = str(BANNER_FILE)
    script = (
        PROFILE_HEADER
        + 'if [ -n "$PS1" ] && [ -r "' + banner + '" ]; then\n'
        + '    sed "s/{user}/${USER}/g" "' + banner + '"\n'
        + '    echo "  Account : ${USER}"\n'
        + '    echo "  Server  : $(hostname)"\n'
        + "    echo \"  Date    : $(date '+%Y-%m-%d %H:%M')\"\n"
        + "fi\n"
    )
    try:
        tmp = PROFILE_SCRIPT.with_suffix(".tmp")
        tmp.write_text(script, encoding="utf-8")
        os.chmod(tmp, 0o644)
        os.replace(tmp, PROFILE_SCRIPT)
    except OSError:
        return False
    return True


def reset() -> tuple[bool, str]:
    return save(DEFAULT_MESSAGE)


def status() -> dict:
    return {
        "saved": MESSAGE_FILE.exists(),
        "banner": BANNER_FILE.exists(),
        "sshd_snippet": SSHD_SNIPPET.exists(),
        "profile": PROFILE_SCRIPT.exists(),
        "text": current(),
    }
