"""SSH security settings, login audit and the integrity check."""

import os
import pwd
import shutil
import time
from pathlib import Path

from core import config as config_module
from core import service
from core.log import audit as audit_log, get
from core.run import run, which
from ssh import sessions as ssh_sessions

log = get("security")

SSHD_SNIPPET = Path("/etc/ssh/sshd_config.d/88-veltrix-security.conf")
SOCKET_DROPIN = Path("/etc/systemd/system/ssh.socket.d/10-veltrix.conf")
CRITICAL_FILES = {
    "/etc/shadow": 0o640,
    "/etc/passwd": 0o644,
    "/etc/ssh/sshd_config": 0o644,
}


def sshd_effective() -> dict:
    if not which("sshd"):
        return {}
    result = run(["sshd", "-T"], timeout=40)
    if not result.ok:
        return {}
    values = {}
    for line in result.out.splitlines():
        key, _, value = line.partition(" ")
        if key:
            values[key.lower()] = value.strip()
    return values


def current_settings() -> dict:
    effective = sshd_effective()
    cfg = config_module.load()
    return {
        "port": effective.get("port", str(cfg.get("ssh.port", 22))),
        "root_login": effective.get("permitrootlogin", "unknown"),
        "password_auth": effective.get("passwordauthentication", "unknown"),
        "pubkey_auth": effective.get("pubkeyauthentication", "unknown"),
        "max_auth_tries": effective.get("maxauthtries", "unknown"),
        "x11": effective.get("x11forwarding", "unknown"),
        "source": "sshd -T (effective)" if effective else "not available",
    }


def socket_activation() -> bool:
    return service.is_active("ssh.socket")


def change_port(port: int) -> tuple[bool, str]:
    """Change the real listening port, including socket activation."""
    if not 1 <= int(port) <= 65535:
        return False, "Bad port."
    port = int(port)
    cfg = config_module.load()
    old_port = int(cfg.get("ssh.port", 22))
    if port == old_port:
        return True, f"SSH already uses port {port}."

    if not which("sshd"):
        return False, "sshd is not installed."
    if socket_activation():
        try:
            SOCKET_DROPIN.parent.mkdir(parents=True, exist_ok=True)
            SOCKET_DROPIN.write_text(
                "[Socket]\n"
                "ListenStream=\n"
                f"ListenStream={port}\n",
                encoding="utf-8",
            )
        except OSError as exc:
            return False, f"Cannot write the socket drop-in: {exc}"
        service.reload_daemon()
        result = service.control("ssh.socket", "restart")
        if not result.ok:
            SOCKET_DROPIN.unlink(missing_ok=True)
            service.reload_daemon()
            service.control("ssh.socket", "restart")
            return False, (result.err or "ssh.socket did not restart").strip()
    else:
        backup = SSHD_SNIPPET.read_text() if SSHD_SNIPPET.exists() else ""
        content = f"# Managed by DEIZZEN VELTRIX\nPort {port}\n"
        try:
            SSHD_SNIPPET.parent.mkdir(parents=True, exist_ok=True)
            SSHD_SNIPPET.write_text(content, encoding="utf-8")
        except OSError as exc:
            return False, f"Cannot write the snippet: {exc}"
        test = run(["sshd", "-t"], timeout=40)
        if not test.ok:
            if backup:
                SSHD_SNIPPET.write_text(backup, encoding="utf-8")
            else:
                SSHD_SNIPPET.unlink(missing_ok=True)
            return False, f"sshd rejected the new port: {(test.err or '').strip()[:300]}"
        unit = "ssh" if service.is_active("ssh") else "sshd"
        result = service.control(unit, "restart")
        if not result.ok:
            if backup:
                SSHD_SNIPPET.write_text(backup, encoding="utf-8")
            else:
                SSHD_SNIPPET.unlink(missing_ok=True)
            service.control(unit, "restart")
            return False, (result.err or "SSH did not restart").strip()

    if not service.port_listening(port):
        return False, (f"SSH did not open port {port}. Your old session is still open. "
                       f"Old port: {old_port}.")

    cfg.set("ssh.port", port)
    cfg.save()
    try:
        from security import firewall

        if firewall.status()["active"]:
            firewall.allow(port, "tcp", "new ssh port")
    except Exception:
        pass
    audit_log("security", "change_ssh_port", "ok", f"{old_port} -> {port}")
    return True, (f"SSH listens on port {port}. Keep this session open until you "
                  f"confirm a new login on port {port}.")


def set_option(key: str, value: str) -> tuple[bool, str]:
    """Write one sshd option with validation and rollback."""
    mapping = {
        "root_login": ("PermitRootLogin", value),
        "password_auth": ("PasswordAuthentication", value),
        "pubkey_auth": ("PubkeyAuthentication", value),
        "max_auth_tries": ("MaxAuthTries", value),
    }
    if key not in mapping:
        return False, f"Unknown setting: {key}"
    option, option_value = mapping[key]
    existing = SSHD_SNIPPET.read_text(encoding="utf-8") if SSHD_SNIPPET.exists() else ""
    lines = [line for line in existing.splitlines()
             if not line.strip().lower().startswith(option.lower())]
    lines = [line for line in lines if line.strip() != "# Managed by DEIZZEN VELTRIX"]
    lines.insert(0, "# Managed by DEIZZEN VELTRIX")
    lines.append(f"{option} {option_value}")
    try:
        SSHD_SNIPPET.parent.mkdir(parents=True, exist_ok=True)
        SSHD_SNIPPET.write_text("\n".join(lines) + "\n", encoding="utf-8")
    except OSError as exc:
        return False, f"Cannot write the snippet: {exc}"
    test = run(["sshd", "-t"], timeout=40)
    if not test.ok:
        SSHD_SNIPPET.write_text(existing, encoding="utf-8")
        return False, f"sshd rejected the change: {(test.err or '').strip()[:300]}"

    if key == "root_login" and option_value.lower() == "no":
        cfg = config_module.load()
        cfg.set("ssh.allow_root_login", False)
        cfg.save()
    unit = "ssh" if service.is_active("ssh") else "sshd"
    reload_result = service.control(unit, "reload")
    if not reload_result.ok:
        reload_result = service.control(unit, "restart")
    audit_log("security", "sshd_option", "ok" if reload_result.ok else "fail",
              f"{option} {option_value}")
    return reload_result.ok, (f"{option} set to {option_value}."
                              if reload_result.ok else (reload_result.err or "").strip())


def checklist() -> list[dict]:
    effective = sshd_effective()
    out = []
    root = effective.get("permitrootlogin", "")
    out.append({"name": "Root login", "ok": root in ("no", "prohibit-password"),
                "detail": root or "unknown"})
    password = effective.get("passwordauthentication", "")
    out.append({"name": "Password login", "ok": True,
                "detail": f"{password or 'unknown'} (accounts use passwords)"})
    max_tries = effective.get("maxauthtries", "")
    out.append({"name": "MaxAuthTries", "ok": max_tries.isdigit() and int(max_tries) <= 6,
                "detail": max_tries or "unknown"})
    port = effective.get("port", "")
    out.append({"name": "SSH port", "ok": bool(port) and port != "22",
                "detail": port or "unknown"})
    from security import firewall

    fw = firewall.status()
    out.append({"name": "Firewall", "ok": fw["active"],
                "detail": f"{fw['backend']} {'active' if fw['active'] else 'not active'}"})

    failures = len(ssh_sessions.failed_logins(50))
    out.append({"name": "Recent failed logins", "ok": failures < 20,
                "detail": f"{failures} in the journal"})

    weird = []
    for entry in pwd.getpwall():
        if entry.pw_uid == 0 and entry.pw_name != "root":
            weird.append(entry.pw_name)
    out.append({"name": "Extra root accounts", "ok": not weird,
                "detail": ", ".join(weird) or "none"})
    return out


def integrity() -> list[dict]:
    out = []
    for path, mode in CRITICAL_FILES.items():
        try:
            actual = os.stat(path).st_mode & 0o777
            out.append({"name": path, "ok": actual <= mode + 0o040,
                        "detail": f"mode {oct(actual)}"})
        except OSError:
            out.append({"name": path, "ok": False, "detail": "missing"})
    from core import paths

    if paths.ETC.exists():
        bad = [p for p in paths.ETC.rglob("*") if p.is_file() and (p.stat().st_mode & 0o004)]
        out.append({"name": "State directory", "ok": not bad,
                    "detail": f"{len(bad)} world-readable file(s)" if bad else "private"})
    if which("dpkg"):
        result = run(["dpkg", "--verify", "openssh-server"], timeout=60)
        lines = [line for line in result.out.splitlines() if line.strip()]
        out.append({"name": "openssh-server files", "ok": not lines,
                    "detail": f"{len(lines)} changed file(s)" if lines else "unchanged"})
    out.append({"name": "Disk space", "ok": True,
                "detail": "see the dashboard"})
    return out


def disable_root_login() -> tuple[bool, str]:
    if pwd.getpwuid(0).pw_name != "root":
        return False, "The root account is unusual on this system. Change it by hand."
    return set_option("root_login", "no")
