"""Central account store.

One table holds every protocol. Records are separate per protocol, so a
Shadowsocks user named "Deizzen" and an SSH user named "Deizzen" are two
distinct rows. Usernames are case-sensitive.
"""

import re
import time
from dataclasses import dataclass, asdict

from core.db import get_db

PROTOCOLS = ("ssh", "vless", "vmess", "trojan", "shadowsocks")
PROTOCOL_LABELS = {
    "ssh": "SSH",
    "vless": "VLESS",
    "vmess": "VMess",
    "trojan": "Trojan",
    "shadowsocks": "Shadowsocks",
}
STATUSES = ("active", "disabled", "expired")

# Linux user names: start with a letter or underscore, then letters, digits,
# dot, dash or underscore. Uppercase letters are allowed on purpose.
SSH_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,31}$")
# Protocol names are not Linux names, so they can be a little wider.
PROTO_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")


class AccountError(Exception):
    pass


@dataclass
class Account:
    id: int
    protocol: str
    username: str
    secret: str
    uuid: str
    expiry: int
    quota: int
    status: str
    created: int
    updated: int
    note: str

    @property
    def label(self) -> str:
        return PROTOCOL_LABELS.get(self.protocol, self.protocol.upper())

    @property
    def expired(self) -> bool:
        return 0 < self.expiry < time.time()

    @property
    def days_left(self) -> int | None:
        if self.expiry == 0:
            return None
        return int((self.expiry - time.time()) // 86400)

    @property
    def expiry_text(self) -> str:
        if self.expiry == 0:
            return "never"
        return time.strftime("%Y-%m-%d", time.localtime(self.expiry))

    @property
    def effective_status(self) -> str:
        if self.expired and self.status == "active":
            return "expired"
        return self.status

    def as_dict(self) -> dict:
        data = asdict(self)
        data["label"] = self.label
        data["expiry_text"] = self.expiry_text
        data["days_left"] = self.days_left
        data["effective_status"] = self.effective_status
        return data


def validate_username(protocol: str, username: str) -> str:
    if not username:
        raise AccountError("The username is empty.")
    # Reject a leading dash: it would look like an option to useradd.
    if username.startswith("-") or username.startswith("."):
        raise AccountError("The username must not start with '-' or '.'.")
    pattern = SSH_PATTERN if protocol == "ssh" else PROTO_PATTERN
    if not pattern.match(username):
        raise AccountError(
            "Bad username. Use 1-32 characters: letters, digits, dot, dash "
            "or underscore. It must start with a letter."
        )
    if username.lower() in ("root", "admin", "daemon", "bin", "sys", "nobody"):
        raise AccountError(f"'{username}' is a reserved system name.")
    return username


def validate_password(password: str) -> str:
    """Any non-empty value is accepted. No complexity rules."""
    if password is None or password == "":
        raise AccountError("The password is empty.")
    if "\n" in password or "\r" in password:
        raise AccountError("The password must not contain a new line.")
    return password


def validate_expiry(expiry: int | None) -> int:
    if expiry in (None, ""):
        return 0
    try:
        value = int(expiry)
    except (TypeError, ValueError):
        raise AccountError("The expiry must be an epoch or 0")
    if value < 0:
        raise AccountError("The expiry must be zero or a future time")
    return value


class AccountStore:
    def __init__(self, db=None):
        self.db = db or get_db()

    # -- read ---------------------------------------------------------------
    def _row(self, row) -> Account | None:
        if row is None:
            return None
        return Account(
            id=row["id"], protocol=row["protocol"], username=row["username"],
            secret=row["secret"], uuid=row["uuid"], expiry=row["expiry"],
            quota=row["quota"] if "quota" in row.keys() else 0,
            status=row["status"], created=row["created"], updated=row["updated"],
            note=row["note"],
        )

    def get(self, protocol: str, username: str) -> Account | None:
        row = self.db.one(
            "SELECT * FROM accounts WHERE protocol=? AND username=?", (protocol, username)
        )
        return self._row(row)

    def by_id(self, account_id: int) -> Account | None:
        return self._row(self.db.one("SELECT * FROM accounts WHERE id=?", (int(account_id),)))

    def all(self, protocol: str | None = None, status: str | None = None) -> list[Account]:
        sql = "SELECT * FROM accounts"
        clauses, args = [], []
        if protocol:
            clauses.append("protocol=?")
            args.append(protocol)
        if status:
            clauses.append("status=?")
            args.append(status)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY protocol, username"
        return [self._row(r) for r in self.db.query(sql, tuple(args))]

    def search(self, text: str) -> list[Account]:
        pattern = f"%{text}%"
        rows = self.db.query(
            "SELECT * FROM accounts WHERE username LIKE ? OR note LIKE ? ORDER BY protocol, username",
            (pattern, pattern),
        )
        return [self._row(r) for r in rows]

    def count(self, protocol: str | None = None, status: str = "active") -> int:
        if protocol:
            row = self.db.one(
                "SELECT COUNT(*) c FROM accounts WHERE protocol=? AND status=?", (protocol, status)
            )
        else:
            row = self.db.one("SELECT COUNT(*) c FROM accounts WHERE status=?", (status,))
        return int(row["c"]) if row else 0

    def expired(self, now: int | None = None) -> list[Account]:
        now = int(now or time.time())
        rows = self.db.query(
            "SELECT * FROM accounts WHERE expiry>0 AND expiry<? AND status='active' ORDER BY expiry",
            (now,),
        )
        return [self._row(r) for r in rows]

    def expiring_soon(self, days: int = 3) -> list[Account]:
        now = int(time.time())
        rows = self.db.query(
            "SELECT * FROM accounts WHERE expiry>? AND expiry<? AND status='active' ORDER BY expiry",
            (now, now + days * 86400),
        )
        return [self._row(r) for r in rows]

    def username_in_use(self, username: str, protocol: str | None = None) -> bool:
        if protocol:
            return self.get(protocol, username) is not None
        row = self.db.one("SELECT 1 FROM accounts WHERE username=? LIMIT 1", (username,))
        return row is not None

    # -- write --------------------------------------------------------------
    def create(self, protocol: str, username: str, secret: str = "", uuid: str = "",
               expiry: int = 0, note: str = "", status: str = "active",
               quota: int = 0) -> Account:
        if protocol not in PROTOCOLS:
            raise AccountError(f"Unknown protocol: {protocol}")
        validate_username(protocol, username)
        expiry = validate_expiry(expiry)
        now = int(time.time())
        try:
            cursor = self.db.execute(
                "INSERT INTO accounts(protocol, username, secret, uuid, expiry, quota, status, "
                "created, updated, note) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (protocol, username, secret, uuid, expiry, int(quota or 0), status, now, now, note),
            )
        except Exception as exc:
            if "UNIQUE" in str(exc):
                raise AccountError(
                    f"{PROTOCOL_LABELS.get(protocol, protocol)} account '{username}' already exists."
                ) from None
            raise
        account = self.by_id(cursor.lastrowid)
        if account is None:
            raise AccountError("The account could not be read back after creation.")
        return account

    def update(self, account: Account, **changes) -> Account:
        allowed = {"secret", "uuid", "expiry", "status", "note", "username", "quota"}
        unknown = set(changes) - allowed
        if unknown:
            raise AccountError(f"Cannot change: {', '.join(sorted(unknown))}")
        if "username" in changes:
            validate_username(account.protocol, changes["username"])
        if "expiry" in changes:
            changes["expiry"] = validate_expiry(changes["expiry"])
        if "status" in changes and changes["status"] not in STATUSES:
            raise AccountError(f"Bad status: {changes['status']}")
        for key, value in changes.items():
            setattr(account, key, value)
        account.updated = int(time.time())
        self.db.execute(
            "UPDATE accounts SET username=?, secret=?, uuid=?, expiry=?, quota=?, status=?, "
            "updated=?, note=? WHERE id=?",
            (account.username, account.secret, account.uuid, account.expiry, account.quota,
             account.status, account.updated, account.note, account.id),
        )
        return account

    def renew(self, account: Account, expiry: int) -> Account:
        return self.update(account, expiry=expiry, status="active")

    def set_status(self, account: Account, status: str) -> Account:
        return self.update(account, status=status)

    def delete(self, account: Account) -> None:
        self.db.execute("DELETE FROM accounts WHERE id=?", (account.id,))

    def rename(self, account: Account, new_name: str) -> Account:
        return self.update(account, username=new_name)

    # -- aggregate ----------------------------------------------------------
    def stats(self) -> dict:
        data = {}
        for protocol in PROTOCOLS:
            active = self.count(protocol, "active")
            disabled = self.count(protocol, "disabled")
            total = self.count(protocol, "disabled") + active
            expired = len([a for a in self.all(protocol) if a.expired])
            data[protocol] = {
                "active": active, "disabled": disabled, "expired": expired,
                "total": max(total, active + disabled),
            }
        return data
