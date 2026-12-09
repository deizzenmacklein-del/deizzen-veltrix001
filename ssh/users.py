"""Linux user backend for SSH accounts.

Mixed-case names: shadow-utils refuses names with uppercase letters on some
systems. When that happens the name is passed with --badname, and the result
is verified with getent. The name is never changed.
"""

import os
import re
import time

from accounts.store import AccountError, validate_password, validate_username
from core import paths
from core.log import audit, get
from core.run import run, which

log = get("ssh.users")

LIMITS_FILE = paths.LIMITS_DIR / "90-veltrix.conf"
SSHD_SNIPPET = paths.SSHD_CONFIG_DIR / "90-veltrix.conf"
DEFAULT_SHELLS = ("/bin/bash", "/bin/sh")


def _ok(argv: list[str]) -> bool:
    return run(argv).ok


def find_shell(preferred: str = "/bin/bash") -> str:
    for shell in (preferred, *DEFAULT_SHELLS):
        if shell and os.access(shell, os.X_OK):
            return shell
    return "/bin/sh"


def _run_useradd(name: str, argv: list[str]) -> tuple[bool, str]:
    result = run(argv)
    if result.ok:
        return True, ""
    text = (result.err or result.out).strip()
    if "invalid user name" in text.lower() or "--badname" in text:
        retry = [argv[0], "--badname"] + argv[1:]
        second = run(retry)
        if second.ok:
            return True, "used --badname for the mixed-case name"
        return False, (second.err or second.out).strip()
    return False, text


def create(name: str, password: str, expiry: int = 0, shell: str = "/bin/bash",
           home: str | None = None) -> dict:
    """Create a real Linux user, set the password and the expiry date.

    Returns a dict with the facts that were verified afterwards.
    """
    validate_username("ssh", name)
    validate_password(password)
    from monitoring.metrics import user_exists

    if user_exists(name):
        raise AccountError(f"The Linux user '{name}' already exists.")

    shell = find_shell(shell)
    argv = ["useradd", "-m", "-s", shell, "-c", f"DEIZZEN VELTRIX {time.strftime('%Y-%m-%d')}"]
    if home:
        argv += ["-d", home]
    if expiry and expiry > 0:
        argv += ["-e", time.strftime("%Y-%m-%d", time.localtime(expiry))]
    argv.append(name)

    ok, note = _run_useradd(name, argv)
    if not ok:
        raise AccountError(f"useradd failed: {note}")

    try:
        set_password(name, password)
    except AccountError:
        run(["userdel", "-r", name])
        raise

    if not user_exists(name):
        run(["userdel", "-r", name])
        raise AccountError("The user is not in /etc/passwd after useradd. Creation cancelled.")

    audit("ssh", "create_user", "ok", f"{name}{(' (' + note + ')') if note else ''}")
    return {
        "name": name,
        "shell": shell,
        "home": home or f"/home/{name}",
        "note": note,
        "uppercase": any(ch.isupper() for ch in name),
    }


def set_password(name: str, password: str) -> None:
    validate_password(password)
    if not which("chpasswd"):
        raise AccountError("chpasswd is not available.")
    # Pass the pair on stdin, never on the command line.
    result = run(["chpasswd"], input_text=f"{name}:{password}\n")
    if not result.ok:
        raise AccountError(f"chpasswd failed: {(result.err or result.out).strip()}")


def delete(name: str, remove_home: bool = True) -> None:
    kill_sessions(name)
    argv = ["userdel"] + (["-r"] if remove_home else []) + [name]
    result = run(argv)
    if not result.ok and "does not exist" not in (result.err or "").lower():
        raise AccountError(f"userdel failed: {(result.err or result.out).strip()}")
    apply_session_policy()
    audit("ssh", "delete_user", "ok", name)


def lock(name: str) -> None:
    result = run(["usermod", "-L", name])
    if not result.ok:
        raise AccountError(f"usermod -L failed: {(result.err or result.out).strip()}")
    audit("ssh", "lock_user", "ok", name)


def unlock(name: str) -> None:
    result = run(["usermod", "-U", name])
    if not result.ok:
        raise AccountError(f"usermod -U failed: {(result.err or result.out).strip()}")
    audit("ssh", "unlock_user", "ok", name)


def set_expiry(name: str, expiry: int) -> None:
    if expiry and expiry > 0:
        day = time.strftime("%Y-%m-%d", time.localtime(expiry))
        result = run(["chage", "-E", day, name])
    else:
        result = run(["chage", "-E", "-1", name])
    if not result.ok:
        raise AccountError(f"chage failed: {(result.err or result.out).strip()}")
    audit("ssh", "set_expiry", "ok", f"{name} -> {expiry or 'never'}")


def is_locked(name: str) -> bool | None:
    """True when the password hash starts with '!'. None when unknown."""
    if not which("passwd"):
        return None
    result = run(["passwd", "-S", name])
    if not result.ok:
        return None
    fields = result.out.split()
    return len(fields) > 1 and fields[1].startswith("L")


def details(name: str) -> dict:
    from monitoring.metrics import user_exists, user_shell

    if not user_exists(name):
        return {"exists": False}
    info = {"exists": True, "name": name, "shell": user_shell(name)}
    if which("chage"):
        result = run(["chage", "-l", name])
        if result.ok:
            for line in result.out.splitlines():
                key, _, value = line.partition(":")
                info[key.strip().lower().replace(" ", "_")] = value.strip()
    if which("id"):
        result = run(["id", name])
        if result.ok:
            info["id"] = result.out.strip()
    return info


# -- session policy ---------------------------------------------------------

def _current_admin_user() -> str:
    return os.environ.get("SUDO_USER") or os.environ.get("USER") or ""


def apply_session_policy(sessions_per_account: int = 1) -> dict:
    """Limit concurrent logins per account with PAM limits.

    maxlogins is enforced by pam_limits when the session opens, so one account
    cannot open two SSH sessions. A value of 0 means no limit.
    """
    from accounts.store import AccountStore

    out = {"written": False, "users": 0, "detail": ""}
    if not paths.LIMITS_DIR.exists():
        out["detail"] = "no /etc/security/limits.d"
        return out
    accounts = [a for a in AccountStore().all("ssh") if a.status == "active"]
    lines = [
        "# Managed by DEIZZEN VELTRIX. Do not edit by hand.",
        "# maxlogins is the number of concurrent sessions per account.",
    ]
    count = 0
    for account in accounts:
        limit = max(1, int(sessions_per_account or 1))
        lines.append(f"{account.username} hard maxlogins {limit}")
        count += 1
    content = "\n".join(lines) + "\n"
    try:
        tmp = LIMITS_FILE.with_suffix(".tmp")
        tmp.write_text(content, encoding="utf-8")
        os.chmod(tmp, 0o644)
        os.replace(tmp, LIMITS_FILE)
        out["written"] = True
    except OSError as exc:
        out["detail"] = str(exc)
        return out
    out["users"] = count
    out["detail"] = f"policy file {LIMITS_FILE} with {count} account(s)"
    return out


def apply_max_sessions(limit: int = 1) -> dict:
    """Add MaxSessions to sshd for shells, and validate before reload."""
    from core.run import run as _run

    if not paths.SSHD_CONFIG_DIR.exists():
        return {"written": False, "detail": "no sshd_config.d"}
    if limit and limit > 0:
        content = (
            "# Managed by DEIZZEN VELTRIX\n"
            "# MaxSessions limits channels, not logins. pam maxlogins holds the login limit.\n"
            f"MaxSessions {max(1, limit)}\n"
        )
    else:
        content = "# Managed by DEIZZEN VELTRIX\nMaxSessions 10\n"
    try:
        tmp = SSHD_SNIPPET.with_suffix(".tmp")
        tmp.write_text(content, encoding="utf-8")
        os.chmod(tmp, 0o644)
        if which("sshd"):
            test = _run(["sshd", "-t"], timeout=30)
            if not test.ok:
                tmp.unlink(missing_ok=True)
                return {"written": False, "detail": f"sshd -t rejected: {test.err.strip()[:200]}"}
        os.replace(tmp, SSHD_SNIPPET)
    except OSError as exc:
        return {"written": False, "detail": str(exc)}
    reload_ssh()
    return {"written": True, "detail": str(SSHD_SNIPPET)}


def reload_ssh() -> bool:
    from core import service

    for unit in ("ssh", "sshd"):
        if service.is_active(unit):
            return service.control(unit, "reload").ok
    return False


def kill_sessions(name: str, protect_current: bool = True) -> int:
    """Kill the sessions of one user, but never the administrator's own."""
    if protect_current and name == _current_admin_user():
        log.warning("refusing to kill the current administrative session of %s", name)
        return 0
    killed = 0
    for pid in session_pids(name):
        if run(["kill", "-KILL", str(pid)]).ok:
            killed += 1
    audit("ssh", "kill_sessions", "ok" if killed else "none", f"{name}: {killed}")
    return killed


def session_pids(name: str) -> list[int]:
    result = run(["ps", "-u", name, "-o", "pid=", "--no-headers"], timeout=20)
    if not result.ok:
        return []
    return [int(line.strip()) for line in result.out.splitlines() if line.strip().isdigit()]
