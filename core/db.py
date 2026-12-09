"""SQLite storage for accounts, traffic, events, domains and backups."""

import json
import sqlite3
import threading
import time

from . import paths

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    protocol  TEXT NOT NULL,
    username  TEXT NOT NULL,
    secret    TEXT NOT NULL DEFAULT '',
    uuid      TEXT NOT NULL DEFAULT '',
    expiry    INTEGER NOT NULL DEFAULT 0,
    quota     INTEGER NOT NULL DEFAULT 0,
    status    TEXT NOT NULL DEFAULT 'active',
    created   INTEGER NOT NULL,
    updated   INTEGER NOT NULL,
    note      TEXT NOT NULL DEFAULT '',
    UNIQUE (protocol, username)
);
CREATE INDEX IF NOT EXISTS accounts_proto ON accounts (protocol, status);

CREATE TABLE IF NOT EXISTS traffic (
    bucket  TEXT NOT NULL,
    scope   TEXT NOT NULL,
    name    TEXT NOT NULL,
    rx      INTEGER NOT NULL DEFAULT 0,
    tx      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket, scope, name)
);
CREATE INDEX IF NOT EXISTS traffic_bucket ON traffic (bucket);

CREATE TABLE IF NOT EXISTS events (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      INTEGER NOT NULL,
    module  TEXT NOT NULL,
    action  TEXT NOT NULL,
    result  TEXT NOT NULL,
    detail  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS events_ts ON events (ts);

CREATE TABLE IF NOT EXISTS domains (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    name    TEXT NOT NULL UNIQUE,
    kind    TEXT NOT NULL DEFAULT 'sub',
    created INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);


CREATE TABLE IF NOT EXISTS admins (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    username  TEXT NOT NULL UNIQUE,
    pw_hash   TEXT NOT NULL,
    salt      TEXT NOT NULL,
    role      TEXT NOT NULL DEFAULT 'admin',
    totp      TEXT NOT NULL DEFAULT '',
    active    INTEGER NOT NULL DEFAULT 1,
    created   INTEGER NOT NULL,
    last_login INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS login_history (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    ts     INTEGER NOT NULL,
    result TEXT NOT NULL,
    remote TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS resellers (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    note     TEXT NOT NULL DEFAULT '',
    limit_accounts INTEGER NOT NULL DEFAULT 0,
    active   INTEGER NOT NULL DEFAULT 1,
    created  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS reseller_accounts (
    reseller_id INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    username TEXT NOT NULL,
    PRIMARY KEY (reseller_id, protocol, username)
);
CREATE TABLE IF NOT EXISTS packages (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    name      TEXT NOT NULL UNIQUE,
    days      INTEGER NOT NULL DEFAULT 30,
    sessions  INTEGER NOT NULL DEFAULT 1,
    quota_gb  INTEGER NOT NULL DEFAULT 0,
    protocols TEXT NOT NULL DEFAULT 'ssh',
    created   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS api_keys (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    name     TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    created  INTEGER NOT NULL,
    last_used INTEGER NOT NULL DEFAULT 0,
    requests INTEGER NOT NULL DEFAULT 0,
    active   INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS payloads (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    name    TEXT NOT NULL UNIQUE,
    kind    TEXT NOT NULL,
    content TEXT NOT NULL,
    created INTEGER NOT NULL,
    updated INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS proxies (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    name    TEXT NOT NULL UNIQUE,
    domain  TEXT NOT NULL,
    path    TEXT NOT NULL DEFAULT '/',
    target  TEXT NOT NULL,
    kind    TEXT NOT NULL DEFAULT 'http',
    tls     INTEGER NOT NULL DEFAULT 0,
    created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS applications (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    name    TEXT NOT NULL UNIQUE,
    runtime TEXT NOT NULL,
    directory TEXT NOT NULL,
    command TEXT NOT NULL,
    port    INTEGER NOT NULL DEFAULT 0,
    env     TEXT NOT NULL DEFAULT '',
    unit    TEXT NOT NULL DEFAULT '',
    created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS servers (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    name    TEXT NOT NULL UNIQUE,
    host    TEXT NOT NULL,
    port    INTEGER NOT NULL DEFAULT 22,
    user    TEXT NOT NULL DEFAULT 'root',
    key_path TEXT NOT NULL DEFAULT '',
    group_name TEXT NOT NULL DEFAULT 'default',
    created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS templates (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    kind    TEXT NOT NULL,
    name    TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    content TEXT NOT NULL,
    created INTEGER NOT NULL,
    UNIQUE (kind, name, version)
);
CREATE TABLE IF NOT EXISTS automation_tasks (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    name    TEXT NOT NULL UNIQUE,
    kind    TEXT NOT NULL,
    schedule TEXT NOT NULL,
    last_run INTEGER NOT NULL DEFAULT 0,
    last_result TEXT NOT NULL DEFAULT '',
    active  INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS service_checks (
    ts     INTEGER NOT NULL,
    unit   TEXT NOT NULL,
    state  TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
"""


class Database:
    def __init__(self, path=None):
        self.path = str(path or paths.DB_FILE)
        if self.path != ":memory:":
            paths.ETC.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._init()

    # -- connection ---------------------------------------------------------
    @property
    def conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.path, timeout=10, isolation_level=None)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA busy_timeout=8000")
            conn.execute("PRAGMA foreign_keys=ON")
            self._local.conn = conn
        return conn

    def _init(self) -> None:
        self.conn.executescript(SCHEMA)
        try:
            paths.DB_FILE.chmod(0o600)
        except OSError:
            pass

    def close(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None

    # -- generic helpers ----------------------------------------------------
    def query(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        return list(self.conn.execute(sql, args).fetchall())

    def one(self, sql: str, args: tuple = ()):
        return self.conn.execute(sql, args).fetchone()

    def execute(self, sql: str, args: tuple = ()) -> sqlite3.Cursor:
        return self.conn.execute(sql, args)

    def setting(self, key: str, default=None):
        row = self.one("SELECT value FROM settings WHERE key=?", (key,))
        return row["value"] if row else default

    def set_setting(self, key: str, value) -> None:
        self.execute(
            "INSERT INTO settings(key, value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(value)),
        )

    # -- events -------------------------------------------------------------
    def add_event(self, module: str, action: str, result: str, detail: str = "") -> None:
        self.execute(
            "INSERT INTO events(ts, module, action, result, detail) VALUES(?,?,?,?,?)",
            (int(time.time()), module[:40], action[:120], result[:20], detail[:1000]),
        )

    def recent_events(self, limit: int = 20, module: str | None = None):
        if module:
            return self.query(
                "SELECT * FROM events WHERE module=? ORDER BY id DESC LIMIT ?",
                (module, limit),
            )
        return self.query("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))

    # -- traffic ------------------------------------------------------------
    def add_traffic(self, bucket: str, scope: str, name: str, rx: int, tx: int) -> None:
        self.execute(
            "INSERT INTO traffic(bucket, scope, name, rx, tx) VALUES(?,?,?,?,?) "
            "ON CONFLICT(bucket, scope, name) DO UPDATE SET "
            "rx=rx+excluded.rx, tx=tx+excluded.tx",
            (bucket, scope, name, int(rx), int(tx)),
        )

    def traffic_between(self, start_bucket: str, end_bucket: str, scope: str | None = None):
        sql = "SELECT scope, name, SUM(rx) rx, SUM(tx) tx FROM traffic WHERE bucket>=? AND bucket<=?"
        args: list = [start_bucket, end_bucket]
        if scope:
            sql += " AND scope=?"
            args.append(scope)
        sql += " GROUP BY scope, name ORDER BY scope, name"
        return self.query(sql, tuple(args))

    def traffic_total(self, start_bucket: str, end_bucket: str, scope: str | None = None) -> int:
        rows = self.traffic_between(start_bucket, end_bucket, scope)
        return sum(int(r["rx"]) + int(r["tx"]) for r in rows)

    # -- domains ------------------------------------------------------------
    def domains(self):
        return self.query("SELECT * FROM domains ORDER BY kind='primary' DESC, name")

    def add_domain(self, name: str, kind: str = "sub") -> None:
        self.execute(
            "INSERT INTO domains(name, kind, created) VALUES(?,?,?) "
            "ON CONFLICT(name) DO UPDATE SET kind=excluded.kind",
            (name.lower(), kind, int(time.time())),
        )

    def remove_domain(self, name: str) -> None:
        self.execute("DELETE FROM domains WHERE name=?", (name.lower(),))

    # -- maintenance --------------------------------------------------------
    def prune(self, days: int = 180) -> int:
        cut = int(time.time()) - days * 86400
        cur = self.execute("DELETE FROM events WHERE ts < ?", (cut,))
        removed = cur.rowcount or 0
        horizon = time.strftime("%Y%m%d%H", time.gmtime(cut))
        cur = self.execute("DELETE FROM traffic WHERE bucket < ?", (horizon[:8],))
        return removed + (cur.rowcount or 0)

    def integrity(self) -> tuple[bool, str]:
        row = self.one("PRAGMA integrity_check")
        text = row[0] if row else "no result"
        return text == "ok", text

    def stats(self) -> dict:
        out = {}
        for row in self.query("SELECT protocol, COUNT(*) c FROM accounts GROUP BY protocol"):
            out[row["protocol"]] = row["c"]
        return out

    def dump(self) -> dict:
        return {
            "accounts": [dict(r) for r in self.query("SELECT * FROM accounts")],
            "domains": [dict(r) for r in self.query("SELECT * FROM domains")],
            "settings": {r["key"]: r["value"] for r in self.query("SELECT * FROM settings")},
        }


_db: Database | None = None
_db_path: str | None = None


def get_db(path=None) -> Database:
    global _db, _db_path
    wanted = str(path or paths.DB_FILE)
    if _db is None or _db_path != wanted:
        if _db is not None:
            _db.close()
        _db = Database(wanted)
        _db_path = wanted
    return _db


def reset(path=None) -> Database:
    """Force a new connection (used by tests)."""
    global _db, _db_path
    if _db is not None:
        _db.close()
    _db = None
    _db_path = None
    return get_db(path)


def as_json(rows) -> str:
    return json.dumps([dict(r) for r in rows], indent=2, default=str)
