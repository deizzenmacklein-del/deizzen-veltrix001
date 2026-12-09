"""Database engines: detect, create, back up and check MariaDB, MySQL, PostgreSQL."""

import re
import secrets
import time
from pathlib import Path

from core import paths, service
from core.log import audit
from core.run import run, which

NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,31}$")
BACKUP_DIR = paths.BACKUP_DIR / "databases"


def engines() -> dict:
    """Which engines are installed and running on this host."""
    out = {}
    if which("mysql") or which("mariadb"):
        client = which("mysql") or which("mariadb")
        unit = "mariadb" if service.unit_exists("mariadb") else "mysql"
        version = run([client, "--version"], timeout=20)
        out["mysql"] = {"client": client, "unit": unit,
                        "state": service.state(unit),
                        "version": (version.out or version.err).strip()[:60]}
    if which("psql"):
        unit = "postgresql"
        version = run(["psql", "--version"], timeout=20)
        out["postgresql"] = {"client": "psql", "unit": unit,
                             "state": service.state(unit),
                             "version": (version.out or version.err).strip()[:60]}
    return out


def _mysql(sql: str) -> tuple[bool, str]:
    client = which("mysql") or which("mariadb")
    if not client:
        return False, "The MySQL client is not installed."
    result = run([client, "-N", "-B", "-e", sql], timeout=60)
    return result.ok, (result.out or result.err).strip()


def _psql(sql: str, database: str = "postgres") -> tuple[bool, str]:
    if not which("psql"):
        return False, "psql is not installed."
    result = run(["runuser", "-u", "postgres", "--", "psql", "-tAc", sql, database], timeout=60)
    return result.ok, (result.out or result.err).strip()


def status() -> list[dict]:
    rows = []
    for name, info in engines().items():
        ok, detail = (False, "")
        if info["state"] == "RUNNING":
            if name == "mysql":
                ok, detail = _mysql("SELECT VERSION();")
                count = _mysql("SHOW DATABASES;")[1].splitlines()
                detail = f"{detail}; {len(count)} database(s)"
            else:
                ok, detail = _psql("SELECT version();")
                count = _psql("SELECT datname FROM pg_database;")[1].splitlines()
                detail = f"{ok}; {len(count)} database(s)"
        rows.append({"engine": name, "state": info["state"], "version": info["version"],
                     "ok": ok, "detail": detail})
    if not rows:
        rows.append({"engine": "none", "state": "NOT INSTALLED",
                     "version": "", "ok": False, "detail": "No database engine is installed."})
    return rows


def list_databases(engine: str = "mysql") -> list[str]:
    if engine == "mysql":
        ok, out = _mysql("SHOW DATABASES;")
    else:
        ok, out = _psql("SELECT datname FROM pg_database WHERE datistemplate = false;")
    if not ok:
        return []
    skip = {"information_schema", "performance_schema", "mysql", "sys", "postgres", "template0",
            "template1"}
    return [line.strip() for line in out.splitlines()
            if line.strip() and line.strip() not in skip]


def create_database(name: str, engine: str = "mysql") -> tuple[bool, str]:
    if not NAME_RE.match(name or ""):
        return False, "Use 1-32 letters, digits or underscore, starting with a letter."
    if name in list_databases(engine):
        return False, "That database already exists."
    if engine == "mysql":
        ok, out = _mysql(f"CREATE DATABASE `{name}` CHARACTER SET utf8mb4;")
    else:
        ok, out = _psql(f'CREATE DATABASE "{name}";')
    audit("database", "create_db", "ok" if ok else "fail", f"{engine}:{name}")
    return ok, f"{name} created." if ok else out


def drop_database(name: str, engine: str = "mysql") -> tuple[bool, str]:
    if not NAME_RE.match(name or ""):
        return False, "Bad database name."
    if engine == "mysql":
        ok, out = _mysql(f"DROP DATABASE `{name}`;")
    else:
        ok, out = _psql(f'DROP DATABASE "{name}";')
    audit("database", "drop_db", "ok" if ok else "fail", f"{engine}:{name}")
    return ok, f"{name} dropped." if ok else out


def create_user(user: str, password: str, engine: str = "mysql",
                database: str = "") -> tuple[bool, str]:
    if not NAME_RE.match(user or ""):
        return False, "Bad user name."
    if not password:
        return False, "The password is empty."
    safe = password.replace("'", "''")
    if engine == "mysql":
        host = "localhost"
        ok, out = _mysql(f"CREATE USER IF NOT EXISTS '{user}'@'{host}' IDENTIFIED BY '{safe}';")
        if ok and database:
            ok, out = _mysql(f"GRANT ALL ON `{database}`.* TO '{user}'@'{host}'; FLUSH PRIVILEGES;")
    else:
        ok, out = _psql(f"CREATE USER \"{user}\" WITH PASSWORD '{safe}';")
        if ok and database:
            ok, out = _psql(f'GRANT ALL PRIVILEGES ON DATABASE "{name_quote(database)}" TO "{user}";')
    audit("database", "create_user", "ok" if ok else "fail", f"{engine}:{user}")
    return ok, f"User {user} created." if ok else out


def name_quote(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "", name)


def backup(database: str, engine: str = "mysql") -> tuple[bool, str]:
    if not NAME_RE.match(database or ""):
        return False, "Bad database name."
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    target = BACKUP_DIR / f"{engine}-{database}-{time.strftime('%Y%m%d-%H%M%S')}.sql.gz"
    if engine == "mysql":
        tool = which("mysqldump") or which("mariadb-dump")
        if not tool:
            return False, "mysqldump is not installed."
        script = f"{tool} --single-transaction {database} | gzip > {target}"
    else:
        tool = which("pg_dump")
        if not tool:
            return False, "pg_dump is not installed."
        script = (f"runuser -u postgres -- {tool} {database} | gzip > {target}")
    result = run(["bash", "-c", script], timeout=900)
    if not result.ok or not target.exists():
        return False, (result.err or "the dump failed").strip()[:300]
    audit("database", "backup", "ok", str(target))
    return True, f"Backup written to {target} ({target.stat().st_size // 1024} KB)"


def restore(path: str, database: str, engine: str = "mysql") -> tuple[bool, str]:
    if not Path(path).exists():
        return False, "The file does not exist."
    if engine == "mysql":
        client = which("mysql") or which("mariadb")
        script = f"gunzip -c {path} | {client} {database}"
    else:
        client = which("psql")
        script = f"gunzip -c {path} | runuser -u postgres -- {client} {database}"
    result = run(["bash", "-c", script], timeout=1800)
    audit("database", "restore", "ok" if result.ok else "fail", database)
    return result.ok, f"{database} restored." if result.ok else (result.err or "")[:300]


def optimize(engine: str = "mysql") -> tuple[bool, str]:
    if engine == "mysql":
        tool = which("mysqlcheck")
        if not tool:
            return False, "mysqlcheck is not installed."
        result = run([tool, "--optimize", "--all-databases"], timeout=1800)
    else:
        result = run(["runuser", "-u", "postgres", "--", "vacuumdb", "--all", "--analyze"],
                     timeout=1800)
    return result.ok, "Optimisation finished." if result.ok else (result.err or "")[:300]


def health(engine: str = "mysql") -> tuple[bool, str]:
    if engine == "mysql":
        return _mysql("SELECT 1;")
    return _psql("SELECT 1;")


def logs(engine: str = "mysql", lines: int = 40) -> str:
    unit = engines().get(engine, {}).get("unit", "")
    if not unit:
        return "No engine is installed."
    return service.service_logs(unit, lines)


def install(engine: str = "mysql") -> tuple[bool, str]:
    package = "mariadb-server" if engine == "mysql" else "postgresql"
    result = run(["apt-get", "install", "-y", "-qq", package], timeout=1200)
    if result.ok:
        return True, f"{package} installed. Start it from the service centre."
    return False, (result.err or result.out)[-300:]


def random_password(length: int = 16) -> str:
    alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def quick_setup() -> list[tuple[str, str]]:
    """One example database and user per installed engine, real commands."""
    out = []
    for engine in engines():
        result = create_database("veltrix_test", engine)
        out.append((f"{engine} database", result[1]))
    return out
