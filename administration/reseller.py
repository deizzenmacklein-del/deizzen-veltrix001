"""Resellers: delegated account owners with limits, never root access.

A reseller is a record in the database. Their accounts are normal accounts
that carry an owner link. A suspended reseller has all their accounts
disabled, so the limit is real and visible.
"""

from accounts.manager import Manager
from accounts.store import AccountStore, PROTOCOLS
from core.db import get_db
from core.log import audit


def create(username: str, limit_accounts: int = 0, note: str = "") -> tuple[bool, str]:
    if not username.strip():
        return False, "The username is empty."
    try:
        get_db().execute(
            "INSERT INTO resellers(username, limit_accounts, note, created) VALUES(?,?,?,?)",
            (username.strip(), max(0, int(limit_accounts)), note, __import__("time").time()),
        )
    except Exception as exc:
        if "UNIQUE" in str(exc):
            return False, "That reseller already exists."
        return False, str(exc)
    audit("reseller", "create", "ok", username)
    return True, f"Reseller {username} created. They have no root access."


def all_resellers() -> list:
    return get_db().query("SELECT * FROM resellers ORDER BY username")


def get(username: str):
    return get_db().one("SELECT * FROM resellers WHERE username=?", (username,))


def update(username: str, limit_accounts: int | None = None, note: str | None = None) -> bool:
    fields, args = [], []
    if limit_accounts is not None:
        fields.append("limit_accounts=?")
        args.append(max(0, int(limit_accounts)))
    if note is not None:
        fields.append("note=?")
        args.append(note)
    if not fields:
        return False
    args.append(username)
    cur = get_db().execute(f"UPDATE resellers SET {', '.join(fields)} WHERE username=?", tuple(args))
    return bool(cur.rowcount)


def accounts_of(reseller_id: int) -> list[dict]:
    rows = get_db().query(
        "SELECT ra.protocol, ra.username, a.status, a.expiry, a.quota "
        "FROM reseller_accounts ra LEFT JOIN accounts a "
        "ON a.protocol=ra.protocol AND a.username=ra.username "
        "WHERE ra.reseller_id=?", (reseller_id,))
    return [dict(row) for row in rows]


def assign(reseller_id: int, protocol: str, username: str) -> tuple[bool, str]:
    from accounts.store import AccountError

    if protocol not in PROTOCOLS:
        return False, "Unknown protocol."
    if AccountStore().get(protocol, username) is None:
        return False, "That account does not exist."
    used = len(accounts_of(reseller_id))
    row = get_db().one("SELECT limit_accounts FROM resellers WHERE id=?", (reseller_id,))
    limit = int(row["limit_accounts"]) if row else 0
    if limit and used >= limit:
        return False, f"The limit of {limit} account(s) is reached."
    try:
        get_db().execute(
            "INSERT INTO reseller_accounts(reseller_id, protocol, username) VALUES(?,?,?)",
            (reseller_id, protocol, username))
    except Exception as exc:
        if "UNIQUE" in str(exc) or "PRIMARY" in str(exc):
            return False, "That account is already assigned."
        return False, str(exc)
    return True, f"{protocol}:{username} is assigned."


def unassign(reseller_id: int, protocol: str, username: str) -> None:
    get_db().execute(
        "DELETE FROM reseller_accounts WHERE reseller_id=? AND protocol=? AND username=?",
        (reseller_id, protocol, username))


def suspend(reseller_id: int) -> tuple[bool, str]:
    """Disable every account of the reseller. Nothing is deleted."""
    row = get_db().one("SELECT * FROM resellers WHERE id=?", (reseller_id,))
    if not row:
        return False, "No such reseller."
    manager = Manager()
    disabled = 0
    for item in accounts_of(reseller_id):
        if item["status"] != "active":
            continue
        try:
            manager.disable(item["protocol"], item["username"])
            disabled += 1
        except Exception:
            continue
    get_db().execute("UPDATE resellers SET active=0 WHERE id=?", (reseller_id,))
    audit("reseller", "suspend", "ok", f"{row['username']}: {disabled} account(s)")
    return True, f"{row['username']} suspended, {disabled} account(s) disabled."


def reactivate(reseller_id: int) -> tuple[bool, str]:
    row = get_db().one("SELECT * FROM resellers WHERE id=?", (reseller_id,))
    if not row:
        return False, "No such reseller."
    manager = Manager()
    enabled = 0
    for item in accounts_of(reseller_id):
        if item["status"] != "disabled":
            continue
        try:
            manager.enable(item["protocol"], item["username"])
            enabled += 1
        except Exception:
            continue
    get_db().execute("UPDATE resellers SET active=1 WHERE id=?", (reseller_id,))
    return True, f"{row['username']} is active, {enabled} account(s) enabled."


def delete(reseller_id: int) -> tuple[bool, str]:
    row = get_db().one("SELECT * FROM resellers WHERE id=?", (reseller_id,))
    if not row:
        return False, "No such reseller."
    get_db().execute("DELETE FROM reseller_accounts WHERE reseller_id=?", (reseller_id,))
    get_db().execute("DELETE FROM resellers WHERE id=?", (reseller_id,))
    audit("reseller", "delete", "ok", row["username"])
    return True, f"{row['username']} deleted. The accounts stayed on the server."


def create_account_for(reseller_id: int, protocol: str, username: str, password: str = "",
                       days: int = 30, quota_gb: int = 0) -> tuple[bool, str]:
    """Create an account for a reseller and honour the account limit."""
    row = get_db().one("SELECT * FROM resellers WHERE id=?", (reseller_id,))
    if not row:
        return False, "No such reseller."
    if not row["active"]:
        return False, "That reseller is suspended."
    used = len(accounts_of(reseller_id))
    if row["limit_accounts"] and used >= row["limit_accounts"]:
        return False, f"The limit of {row['limit_accounts']} account(s) is reached."
    manager = Manager()
    try:
        if protocol == "ssh":
            manager.create_ssh(username, password or "changeme123", days, quota_gb)
        else:
            manager.create_protocol(protocol, username, days, quota_gb)
    except Exception as exc:
        return False, str(exc)
    assign(reseller_id, protocol, username)
    return True, f"{protocol}:{username} created for {row['username']}."
