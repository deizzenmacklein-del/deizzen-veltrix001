"""Service plans: duration, session limit, quota and protocols in one record."""

import json
import time

from core.db import get_db
from core.log import audit

PROTOCOL_KEYS = ("ssh", "vless", "vmess", "trojan", "shadowsocks")


def create(name: str, days: int = 30, sessions: int = 1, quota_gb: int = 0,
           protocols: tuple | list = ("ssh",)) -> tuple[bool, str]:
    if not name.strip():
        return False, "The name is empty."
    chosen = [p for p in protocols if p in PROTOCOL_KEYS]
    if not chosen:
        return False, "Pick at least one protocol."
    try:
        get_db().execute(
            "INSERT INTO packages(name, days, sessions, quota_gb, protocols, created) "
            "VALUES(?,?,?,?,?,?)",
            (name.strip(), max(1, int(days)), max(0, int(sessions)),
             max(0, int(quota_gb)), json.dumps(chosen), int(time.time())))
    except Exception as exc:
        if "UNIQUE" in str(exc):
            return False, "That package already exists."
        return False, str(exc)
    audit("packages", "create", "ok", name)
    return True, f"Package {name} created."


def all_packages() -> list[dict]:
    rows = get_db().query("SELECT * FROM packages ORDER BY name")
    out = []
    for row in rows:
        item = dict(row)
        try:
            item["protocol_list"] = json.loads(item["protocols"])
        except ValueError:
            item["protocol_list"] = []
        out.append(item)
    return out


def get(name: str):
    return get_db().one("SELECT * FROM packages WHERE name=?", (name,))


def update(name: str, **changes) -> bool:
    allowed = {"days", "sessions", "quota_gb", "protocols"}
    fields, args = [], []
    for key, value in changes.items():
        if key not in allowed:
            continue
        if key == "protocols":
            value = json.dumps([p for p in value if p in PROTOCOL_KEYS])
        elif key == "days":
            value = max(1, int(value))
        else:
            value = max(0, int(value))
        fields.append(f"{key}=?")
        args.append(value)
    if not fields:
        return False
    args.append(name)
    cur = get_db().execute(f"UPDATE packages SET {', '.join(fields)} WHERE name=?", tuple(args))
    return bool(cur.rowcount)


def delete(name: str) -> tuple[bool, str]:
    cur = get_db().execute("DELETE FROM packages WHERE name=?", (name,))
    return bool(cur.rowcount), "Deleted." if cur.rowcount else "No such package."


def assign(package_name: str, protocol: str, username: str) -> tuple[bool, str]:
    """Apply the plan to one existing account: expiry, quota and session limit."""
    from accounts.manager import Manager
    from accounts.store import AccountStore
    from core import config as config_module

    row = get(package_name)
    if not row:
        return False, "No such package."
    package = dict(row)
    try:
        allowed = json.loads(package["protocols"])
    except ValueError:
        allowed = []
    if protocol not in allowed:
        return False, f"Package {package_name} does not include {protocol}."
    account = AccountStore().get(protocol, username)
    if account is None:
        return False, "That account does not exist."

    manager = Manager()
    manager.renew(protocol, username, int(package["days"]))
    manager.set_quota(protocol, username, int(package["quota_gb"]))
    if protocol == "ssh" and package["sessions"]:
        cfg = config_module.load()
        cfg.set("ssh.per_account_sessions", int(package["sessions"]))
        cfg.save()
        from ssh import users
        users.apply_session_policy(int(package["sessions"]))
    audit("packages", "assign", "ok", f"{package_name} -> {protocol}:{username}")
    return True, (f"{package_name} applied to {username}: {package['days']} days, "
                  f"quota {package['quota_gb'] or 'unlimited'} GB.")


def usage() -> list[dict]:
    """Count assigned accounts per package from the account notes."""
    rows = get_db().query(
        "SELECT substr(note, 9) AS package, COUNT(*) c FROM accounts "
        "WHERE note LIKE 'package:%' GROUP BY package")
    return [dict(row) for row in rows]
