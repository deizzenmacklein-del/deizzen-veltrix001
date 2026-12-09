"""Automation tasks on systemd timers."""

import time

from core import service
from core.db import get_db
from core.log import audit, get
from core.run import run, which

log = get("automation")

TASKS = {
    "expiry": ("Automatic account expiry", "*-*-* *:00/5:00", "expire"),
    "backup": ("Automatic backup", "*-*-* 03:15:00", "backup"),
    "ssl-renew": ("Automatic certificate renewal", "*-*-* 04:10:00", "ssl"),
    "health": ("Automatic health check", "*-*-* *:07/15:00", "health"),
    "log-cleanup": ("Automatic log cleanup", "*-*-* 05:20:00", "logs"),
    "security-audit": ("Automatic security audit", "*-*-* 06:30:00", "security"),
    "report": ("Scheduled report", "*-*-* 07:00:00", "report"),
    "traffic": ("Traffic sampling", "*-*-* *:00/5:00", "traffic"),
}


def run_task(kind: str, notify: bool = True) -> tuple[bool, str]:
    """Run one automation task now and record the result."""
    if kind not in TASKS:
        return False, f"Unknown task: {kind}"
    started = time.time()
    if kind == "expiry":
        from maintenance import expiry

        result = expiry.run(notify=notify)
        message = (f"expired={len(result['expired'])} deleted={len(result['deleted'])} "
                   f"errors={len(result['errors'])}")
        ok = not result["errors"]
    elif kind == "backup":
        from backups import manager

        ok, info = manager.create("full", note="automation")
        message = info.get("path") or info.get("error", "failed")
        if ok:
            manager.remote_copy(info["path"])
    elif kind == "ssl-renew":
        from domains import tls

        ok, message = tls.renew_all()
        message = message[-200:]
    elif kind == "health":
        from monitoring import health

        result = health.run(notify=notify)
        ok = result["ok"]
        message = f"{result['failed']} check(s) failed"
    elif kind == "log-cleanup":
        lines = []
        if which("journalctl"):
            run(["journalctl", "--vacuum-time=14d"], timeout=120)
            lines.append("journal older than 14 days removed")
        run(["logrotate", "-f", "/etc/logrotate.d/veltrix"], timeout=120)
        lines.append("veltrix logs rotated")
        removed = get_db().prune(180)
        lines.append(f"{removed} old database row(s) removed")
        ok, message = True, "; ".join(lines)
    elif kind == "security-audit":
        from security import audit as security_audit

        rows = security_audit.checklist()
        bad = [row for row in rows if not row["ok"]]
        ok = not bad
        message = f"{len(bad)} item(s) need attention: " + ", ".join(r["name"] for r in bad)
        if bad and notify:
            try:
                from notifications import notify as notify_module

                notify_module.send("Security audit: " + message)
            except Exception:
                pass
    elif kind == "report":
        from reports import summary

        path = summary.export_all()
        ok, message = True, f"report written to {path}"
        if notify:
            from notifications import notify as notify_module

            notify_module.send(f"DEIZZEN VELTRIX daily report: {summary.headline()}")
    else:  # traffic
        from networking import traffic

        result = traffic.sample()
        ok = True
        message = (f"{result['system']['rx'] + result['system']['tx']} bytes, "
                   f"{len(result['xray'])} user counter(s)")

    duration = int(time.time() - started)
    get_db().execute(
        "INSERT INTO automation_tasks(name, kind, schedule, last_run, last_result) "
        "VALUES(?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET last_run=excluded.last_run, "
        "last_result=excluded.last_result",
        (TASKS[kind][0], kind, TASKS[kind][1], int(time.time()),
         f"{'ok' if ok else 'FAIL'} {message[:200]} ({duration}s)"))
    audit("automation", f"run:{kind}", "ok" if ok else "fail", message[:200])
    return ok, message


def install(kind: str) -> tuple[bool, str]:
    if kind not in TASKS:
        return False, f"Unknown task: {kind}"
    label, schedule, _ = TASKS[kind]
    unit = f"veltrix-auto-{kind}"
    try:
        service.write_timer(unit, schedule, f"DEIZZEN VELTRIX {label}",
                            f"/usr/local/bin/veltrix automation run {kind}")
    except OSError as exc:
        return False, str(exc)
    get_db().execute(
        "INSERT INTO automation_tasks(name, kind, schedule, active) VALUES(?,?,?,1) "
        "ON CONFLICT(name) DO UPDATE SET schedule=excluded.schedule, active=1",
        (label, kind, schedule))
    return True, f"{label} runs on {schedule}."


def disable(kind: str) -> tuple[bool, str]:
    unit = f"veltrix-auto-{kind}"
    service.control(f"{unit}.timer", "stop")
    service.control(f"{unit}.timer", "disable")
    get_db().execute("UPDATE automation_tasks SET active=0 WHERE kind=?", (kind,))
    return True, f"{TASKS[kind][0]} stopped."


def status() -> list[dict]:
    rows = []
    stored = {row["kind"]: row for row in get_db().query("SELECT * FROM automation_tasks")}
    for kind, (label, schedule, _) in TASKS.items():
        entry = stored.get(kind)
        rows.append({
            "kind": kind, "name": label, "schedule": schedule,
            "timer": service.state(f"veltrix-auto-{kind}.timer"),
            "last_run": int(entry["last_run"]) if entry else 0,
            "last_result": entry["last_result"] if entry else "",
            "active": bool(entry["active"]) if entry else False,
        })
    return rows


def history(limit: int = 20) -> list:
    return get_db().recent_events(limit, module="automation")
