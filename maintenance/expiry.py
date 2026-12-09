"""The expiry engine.

It runs from a systemd timer, so it also works after a reboot. It never
deletes an account unless auto-delete is switched on.
"""

import time

from accounts.store import AccountStore
from core import config as config_module
from core.log import audit, get
from protocols import xray
from ssh import users as ssh_users

log = get("expiry")


def run(auto_delete: bool | None = None, notify: bool = True) -> dict:
    store = AccountStore()
    cfg = config_module.load()
    if auto_delete is None:
        auto_delete = str(cfg.get("ssh.auto_delete_expired", "no")).lower() in ("yes", "true", "1")

    summary = {"expired": [], "deleted": [], "quota_hit": [], "remaining": 0, "errors": []}
    expired = store.expired()
    xray_changed = False

    for account in expired:
        try:
            if auto_delete:
                if account.protocol == "ssh":
                    ssh_users.delete(account.username)
                store.delete(account)
                summary["deleted"].append(f"{account.protocol}:{account.username}")
                continue
            if account.protocol == "ssh":
                ssh_users.lock(account.username)
                ssh_users.kill_sessions(account.username)
                store.set_status(account, "expired")
            else:
                store.set_status(account, "expired")
                xray_changed = True
            summary["expired"].append(f"{account.protocol}:{account.username}")
        except Exception as exc:  # one bad account must not stop the rest
            summary["errors"].append(f"{account.protocol}:{account.username}: {exc}")
            log.warning("expiry failed for %s: %s", account.username, exc)

    if xray_changed and xray.installed():
        ok, message = xray.rebuild()
        if not ok:
            summary["errors"].append(f"xray rebuild: {message}")

    if str(cfg.get("traffic.enforce_quota", False)).lower() in ("true", "1", "yes"):
        from networking import traffic

        for row in traffic.quota_report(store):
            if not row["over"]:
                continue
            account = store.get(row["protocol"], row["username"])
            if not account or account.status != "active":
                continue
            try:
                if account.protocol == "ssh":
                    ssh_users.lock(account.username)
                    ssh_users.kill_sessions(account.username)
                else:
                    xray_changed = True
                store.set_status(account, "expired")
                summary["quota_hit"].append(f"{account.protocol}:{account.username}")
            except Exception as exc:
                summary["errors"].append(f"quota {account.username}: {exc}")
        if xray_changed and xray.installed():
            xray.rebuild()

    soon = store.expiring_soon(int(cfg.get("notify.expiry_days", 3) or 3))
    summary["remaining"] = len(soon)
    if notify:
        try:
            from notifications import notify as notify_module

            notify_module.expiry_digest(soon, store.expired())
        except Exception as exc:
            summary["errors"].append(f"notify: {exc}")

    summary["when"] = int(time.time())
    audit("expiry", "run", "ok",
          f"expired={len(summary['expired'])} deleted={len(summary['deleted'])} "
          f"quota={len(summary['quota_hit'])} errors={len(summary['errors'])}")
    return summary


def install_timer() -> tuple[bool, str]:
    from core import service

    command = "/usr/local/bin/veltrix expire --quiet"
    try:
        service.write_timer("veltrix-expiry", "*-*-* *:00/5:00",
                            "DEIZZEN VELTRIX expiry check", command)
    except OSError as exc:
        return False, str(exc)
    return True, "The expiry timer runs every five minutes and catches up after a reboot."


def timer_status() -> dict:
    from core import service

    return {"active": service.is_active("veltrix-expiry.timer"),
            "enabled": service.is_enabled("veltrix-expiry.timer")}
