"""Whole-system health check, used by the timer and the menus."""

import json
import time

from core import config as config_module
from core import paths, service
from core.db import get_db
from monitoring import metrics
from protocols import wsbridge, xray

CHECKS = ("disk", "memory", "database", "services", "certificates", "backup", "expiry")


def checks() -> list[dict]:
    cfg = config_module.load()
    out = []

    disk_info = metrics.disk("/")
    warn_at = float(cfg.get("notify.disk_warn_percent", 85) or 85)
    out.append({"name": "Disk space", "ok": disk_info["percent"] < warn_at,
                "detail": f"{disk_info['percent']:.0f}% used, "
                          f"{ui_bytes(disk_info['available'])} free"})

    mem = metrics.memory()
    out.append({"name": "Memory", "ok": mem["percent"] < 95,
                "detail": f"{mem['percent']:.0f}% used"})

    db_ok, db_text = get_db().integrity()
    out.append({"name": "Database", "ok": db_ok, "detail": db_text[:80]})

    if xray.installed():
        state = xray.status()
        out.append({"name": "Xray", "ok": state["state"] == "RUNNING",
                    "detail": state["detail"]})
    else:
        out.append({"name": "Xray", "ok": True, "detail": "not installed, skipped"})

    if cfg.get("ssh_ws.enabled", True):
        bridge = wsbridge.service_status(cfg)
        out.append({"name": "WebSocket bridge", "ok": bridge["state"] == "RUNNING",
                    "detail": bridge["detail"]})

    for unit in ("nginx", "apache2", "dropbear", "stunnel4"):
        if service.unit_exists(unit):
            state = service.state(unit)
            out.append({"name": unit, "ok": state == "RUNNING", "detail": state})

    domain = cfg.get("domain") or ""
    if domain:
        from domains import tls

        cert = tls.certificate_info(domain)
        if cert["exists"]:
            out.append({"name": "Certificate", "ok": cert["days"] > 7,
                        "detail": f"{cert['days']} days left ({cert['expires']})"})
        else:
            out.append({"name": "Certificate", "ok": False,
                        "detail": "no certificate for the primary domain"})

    backups = []
    try:
        backups = [p.stat().st_mtime for p in paths.BACKUP_DIR.glob("veltrix-*.tar.gz")]
    except OSError:
        pass
    if backups:
        age_days = (time.time() - max(backups)) / 86400
        out.append({"name": "Last backup", "ok": age_days < 8,
                    "detail": f"{age_days:.1f} day(s) ago"})
    else:
        out.append({"name": "Backup", "ok": False, "detail": "no backup yet"})

    from accounts.store import AccountStore

    expired = len(AccountStore().expired())
    out.append({"name": "Expired accounts", "ok": expired == 0,
                "detail": f"{expired} still marked active"})
    timer = service.is_active("veltrix-expiry.timer")
    out.append({"name": "Expiry timer", "ok": timer or not service.systemd_available(),
                "detail": "active" if timer else "not active"})
    return out


def ui_bytes(value: float) -> str:
    from core.ui import human_bytes

    return human_bytes(value)


def run(save: bool = True, notify: bool = True, quiet: bool = False) -> dict:
    rows = checks()
    failed = [row for row in rows if not row["ok"]]
    result = {"when": int(time.time()), "checks": rows, "failed": len(failed),
              "ok": not failed}
    if save:
        try:
            paths.STATE_DIR.mkdir(parents=True, exist_ok=True)
            paths.HEALTH_STATE.write_text(json.dumps(result, indent=2))
        except OSError:
            pass
    if failed and notify:
        try:
            from notifications import notify as notify_module

            for row in failed:
                notify_module.service_alert(row["name"], "FAILED", row["detail"])
        except Exception:
            pass
    return result


def last() -> dict:
    try:
        return json.loads(paths.HEALTH_STATE.read_text())
    except (OSError, ValueError):
        return {"checks": [], "ok": None, "when": 0}


def install_timer(interval_minutes: int = 15) -> tuple[bool, str]:
    command = "/usr/local/bin/veltrix health --quiet"
    try:
        service.write_timer("veltrix-health", f"*-*-* *:00/{max(1, interval_minutes)}:00",
                            "DEIZZEN VELTRIX health check", command)
    except OSError as exc:
        return False, str(exc)
    return True, f"The health check runs every {interval_minutes} minutes."
