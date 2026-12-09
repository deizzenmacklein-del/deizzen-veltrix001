"""Administrator accounts, password rules, 2FA and login history.

Root access is still the real gate: this layer adds named administrator
accounts and a trace of who did what. `veltrix admin-reset` always works from
a root shell, so an administrator can never be locked out.
"""

import base64
import hashlib
import hmac
import os
import secrets
import struct
import time

from core import paths, ui
from core.db import get_db
from core.log import audit, get

log = get("admins")

ITERATIONS = 210_000
MIN_PASSWORD = 4  # the user asked for no artificial complexity rules


def _hash(password: str, salt: str) -> str:
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), ITERATIONS)
    return digest.hex()


def create(username: str, password: str, role: str = "admin") -> tuple[bool, str]:
    if not username or not username.strip():
        return False, "The username is empty."
    if not password:
        return False, "The password is empty."
    salt = secrets.token_hex(16)
    try:
        get_db().execute(
            "INSERT INTO admins(username, pw_hash, salt, role, created) VALUES(?,?,?,?,?)",
            (username, _hash(password, salt), salt, role, int(time.time())),
        )
    except Exception as exc:
        if "UNIQUE" in str(exc):
            return False, "That administrator already exists."
        return False, str(exc)
    audit("admins", "create", "ok", username)
    return True, f"Administrator {username} created."


def verify(username: str, password: str, remote: str = "") -> bool:
    row = get_db().one("SELECT * FROM admins WHERE username=? AND active=1", (username,))
    ok = bool(row) and hmac.compare_digest(row["pw_hash"], _hash(password, row["salt"]))
    get_db().execute(
        "INSERT INTO login_history(username, ts, result, remote) VALUES(?,?,?,?)",
        (username, int(time.time()), "ok" if ok else "fail", remote),
    )
    if ok:
        get_db().execute("UPDATE admins SET last_login=? WHERE id=?", (int(time.time()), row["id"]))
    return ok


def set_password(username: str, password: str) -> bool:
    salt = secrets.token_hex(16)
    cur = get_db().execute(
        "UPDATE admins SET pw_hash=?, salt=? WHERE username=?",
        (_hash(password, salt), salt, username),
    )
    audit("admins", "set_password", "ok" if cur.rowcount else "fail", username)
    return bool(cur.rowcount)


def delete(username: str) -> tuple[bool, str]:
    count = get_db().one("SELECT COUNT(*) c FROM admins WHERE active=1")
    row = get_db().one("SELECT * FROM admins WHERE username=?", (username,))
    if not row:
        return False, "No such administrator."
    if row["role"] == "owner" and count and count["c"] <= 1:
        return False, "The last owner cannot be deleted."
    get_db().execute("DELETE FROM admins WHERE username=?", (username,))
    audit("admins", "delete", "ok", username)
    return True, f"{username} deleted."


def toggle(username: str, active: bool) -> None:
    get_db().execute("UPDATE admins SET active=? WHERE username=?", (1 if active else 0, username))


def list_admins() -> list:
    return get_db().query("SELECT * FROM admins ORDER BY username")


def history(limit: int = 30) -> list:
    return get_db().query("SELECT * FROM login_history ORDER BY id DESC LIMIT ?", (limit,))


# -- two factor -------------------------------------------------------------

def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp_code(secret: str, step: int = 30, at: float | None = None) -> str:
    key = base64.b32decode(secret + "=" * ((8 - len(secret) % 8) % 8))
    counter = int((at or time.time()) // step)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{number % 1000000:06d}"


def verify_totp(secret: str, code: str, window: int = 1) -> bool:
    if not secret or not code:
        return False
    now = time.time()
    for shift in range(-window, window + 1):
        if hmac.compare_digest(totp_code(secret, at=now + shift * 30), code.strip()):
            return True
    return False


def enable_totp(username: str) -> tuple[bool, str]:
    secret = new_totp_secret()
    get_db().execute("UPDATE admins SET totp=? WHERE username=?", (secret, username))
    audit("admins", "enable_totp", "ok", username)
    return True, secret


def disable_totp(username: str) -> None:
    get_db().execute("UPDATE admins SET totp='' WHERE username=?",)


# -- the gate ---------------------------------------------------------------

def gate() -> bool:
    """Ask for a login when administrators exist. Root can skip with --no-login."""
    db = get_db()
    row = db.one("SELECT COUNT(*) c FROM admins WHERE active=1")
    if not row or row["c"] == 0:
        return True
    if os.environ.get("VELTRIX_NO_LOGIN") == "1":
        return True
    remote = os.environ.get("SSH_CONNECTION", "").split(" ")[0]
    for attempt in range(3):
        ui.header("ADMINISTRATOR LOGIN", "DEIZZEN VELTRIX")
        username = ui.ask("Administrator")
        if not username:
            return False
        password = ui.ask_secret("Password")
        if password is None:
            return False
        if not verify(username, password, remote):
            ui.error("Wrong username or password.")
            continue
        admin = db.one("SELECT * FROM admins WHERE username=?", (username,))
        if admin and admin["totp"]:
            code = ui.ask("Two-factor code")
            if not verify_totp(admin["totp"], code or ""):
                ui.error("Wrong two-factor code.")
                continue
        os.environ["VELTRIX_ADMIN"] = username
        return True
    audit("admins", "login", "fail", remote)
    ui.error("Too many failed attempts.")
    return False


def current() -> str:
    return os.environ.get("VELTRIX_ADMIN") or os.environ.get("SUDO_USER") or "root"


def reset_from_root(username: str, password: str) -> tuple[bool, str]:
    """Emergency reset, used by `veltrix admin-reset` from a root shell."""
    if os.geteuid() != 0:
        return False, "Root is needed for this reset."
    if get_db().one("SELECT 1 FROM admins WHERE username=?", (username,)):
        set_password(username, password)
        get_db().execute("UPDATE admins SET active=1, totp='' WHERE username=?", (username,))
        return True, f"Password reset for {username}, two-factor disabled."
    return create(username, password, role="owner")
