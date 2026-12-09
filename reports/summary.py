"""Reports and statistics, exported to CSV or JSON."""

import csv
import json
import time

from accounts.store import AccountStore, PROTOCOL_LABELS
from core import paths, service
from core.db import get_db
from monitoring import metrics
from networking import online, traffic
from ssh import sessions as ssh_sessions


def headline() -> str:
    store = AccountStore()
    active = sum(item["active"] for item in store.stats().values())
    return (f"{active} active account(s), {ssh_sessions.counts()['users']} SSH user(s) online, "
            f"{traffic.today() // 1024 ** 2} MB today")


def totals() -> list[list]:
    store = AccountStore()
    rows = []
    for protocol, data in store.stats().items():
        rows.append([PROTOCOL_LABELS[protocol], data["active"], data["disabled"],
                     data["expired"], data["total"]])
    return rows


def expired() -> list[list]:
    return [[a.protocol, a.username, a.expiry_text] for a in AccountStore().expired()]


def online_now() -> list[list]:
    rows = []
    for session in ssh_sessions.sessions():
        rows.append([session.user, session.tty, session.host, session.duration])
    return rows


def protocol_usage() -> list[list]:
    return [[row["protocol"], row["total"]] for row in traffic.per_protocol("month")]


def traffic_consumption() -> list[list]:
    return [["Hour", traffic.this_hour()], ["Today", traffic.today()],
            ["Month", traffic.this_month()], ["Stored total", traffic.lifetime()]]


def performance() -> list[list]:
    cpu = metrics.cpu_info()
    mem = metrics.memory()
    disk_info = metrics.disk("/")
    return [["CPU cores", cpu["cores"]], ["CPU model", cpu["model"]],
            ["RAM used", round(mem["percent"], 1)], ["Disk used", round(disk_info["percent"], 1)],
            ["Load 1m", round(metrics.load()[0], 2)]]


def availability() -> list[list]:
    rows = []
    for unit in ("ssh", "xray", "veltrix-ws", "nginx", "apache2", "dropbear"):
        if service.unit_exists(unit):
            rows.append([unit, service.state(unit), service.is_enabled(unit)])
    return rows


def security_events(limit: int = 20) -> list[list]:
    rows = get_db().query(
        "SELECT ts, action, result, detail FROM events WHERE module IN "
        "('security','admins','firewall') ORDER BY id DESC LIMIT ?", (limit,))
    return [[time.strftime("%Y-%m-%d %H:%M", time.localtime(r["ts"])), r["action"],
             r["result"], r["detail"][:50]] for r in rows]


def backup_history(limit: int = 15) -> list[list]:
    from backups import manager

    return [[row["name"], row["when"], row["size"], row["integrity"]]
            for row in manager.list_backups()[:limit]]


def reseller_statistics() -> list[list]:
    from administration import reseller

    rows = []
    for item in reseller.all_resellers():
        accounts = reseller.accounts_of(item["id"])
        rows.append([item["username"], "active" if item["active"] else "suspended",
                     item["limit_accounts"] or "unlimited", len(accounts)])
    return rows


SECTIONS = {
    "totals": ("Total accounts", ["Protocol", "Active", "Disabled", "Expired", "Total"]),
    "expired": ("Expired accounts", ["Protocol", "Username", "Expired on"]),
    "online": ("Online users", ["User", "TTY", "Remote", "Duration"]),
    "protocol": ("Protocol usage this month", ["Protocol", "Bytes"]),
    "traffic": ("Traffic", ["Period", "Bytes"]),
    "performance": ("Server performance", ["Item", "Value"]),
    "availability": ("Service availability", ["Unit", "State", "Enabled"]),
    "security": ("Security events", ["Time", "Action", "Result", "Detail"]),
    "backups": ("Backup history", ["Name", "Created", "Size", "Integrity"]),
    "resellers": ("Reseller statistics", ["Reseller", "State", "Limit", "Accounts"]),
}

BUILDERS = {
    "totals": totals, "expired": expired, "online": online_now, "protocol": protocol_usage,
    "traffic": traffic_consumption, "performance": performance, "availability": availability,
    "security": security_events, "backups": backup_history, "resellers": reseller_statistics,
}


def section(name: str) -> tuple[str, list[str], list[list]]:
    title, headers = SECTIONS[name]
    return title, headers, BUILDERS[name]()


def all_sections() -> list[tuple[str, list[str], list[list]]]:
    return [section(name) for name in SECTIONS]


def export_all(folder: str | None = None) -> str:
    """Write every section to one JSON file and one CSV per section."""
    folder = folder or str(paths.ETC / "reports")
    from pathlib import Path

    target = Path(folder)
    target.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    payload = {"generated": time.strftime("%Y-%m-%d %H:%M:%S"),
               "version": paths.APP_VERSION, "sections": {}}
    for name, headers, rows in all_sections():
        payload["sections"][name] = {"headers": headers, "rows": rows}
        with open(target / f"{name}-{stamp}.csv", "w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(headers)
            writer.writerows(rows)
    out = target / f"report-{stamp}.json"
    out.write_text(json.dumps(payload, indent=2, default=str))
    return str(out)


def export_section(name: str) -> str:
    from pathlib import Path

    title, headers, rows = section(name)
    folder = Path(paths.ETC / "reports")
    folder.mkdir(parents=True, exist_ok=True)
    out = folder / f"{name}-{time.strftime('%Y%m%d-%H%M%S')}.csv"
    with open(out, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(headers)
        writer.writerows(rows)
    return str(out)
