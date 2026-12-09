"""Notifications through Telegram.

A notification is only sent when the token and the chat id are set and the
channel is enabled. Failures are logged and never stop an operation.
"""

import json

from core import config as config_module
from core.log import get
from monitoring import metrics
from core.run import run, which

log = get("notify")


def enabled() -> bool:
    cfg = config_module.load()
    return bool(cfg.get("notify.enabled") and cfg.get("notify.telegram_token")
                and cfg.get("notify.telegram_chat"))


def send(text: str, silent: bool = False) -> tuple[bool, str]:
    cfg = config_module.load()
    token = cfg.get("notify.telegram_token") or ""
    chat = str(cfg.get("notify.telegram_chat") or "")
    if not enabled():
        log.info("notification skipped, channel is off: %s", text[:80])
        return False, "Notifications are off. Set the token and the chat id first."
    if not which("curl"):
        return False, "curl is not installed."
    payload = {"chat_id": chat, "text": text[:4000], "disable_notification": silent}
    result = run(["curl", "-sS", "--max-time", "20", "-X", "POST",
                  f"https://api.telegram.org/bot{token}/sendMessage",
                  "-H", "Content-Type: application/json",
                  "--data", json.dumps(payload)], timeout=30)
    if not result.ok:
        log.warning("telegram send failed: %s", (result.err or "").strip())
        return False, (result.err or "the request failed").strip()
    try:
        body = json.loads(result.out)
    except json.JSONDecodeError:
        return False, "Telegram sent an answer that is not JSON."
    if body.get("ok"):
        return True, "Notification sent."
    return False, body.get("description", "Telegram refused the message.")


def test() -> tuple[bool, str]:
    info = metrics.os_info()
    text = ("DEIZZEN VELTRIX test message\n"
            f"Server: {info['hostname']}\n"
            f"Time: {__import__('time').strftime('%Y-%m-%d %H:%M')}")
    return send(text)


def expiry_digest(expiring: list, expired: list) -> bool:
    if not expiring and not expired:
        return False
    lines = ["DEIZZEN VELTRIX account report"]
    if expired:
        lines.append(f"Expired now: {len(expired)}")
        for account in expired[:10]:
            lines.append(f"  - {account.protocol}:{account.username}")
    if expiring:
        lines.append(f"Expiring soon: {len(expiring)}")
        for account in expiring[:10]:
            lines.append(f"  - {account.protocol}:{account.username} in "
                         f"{account.days_left} day(s)")
    ok, _ = send("\n".join(lines))
    return ok


def service_alert(name: str, state: str, detail: str = "") -> bool:
    ok, _ = send(f"Service alert: {name} is {state}.\n{detail}", silent=False)
    return ok


def disk_alert(percent: float) -> bool:
    ok, _ = send(f"Disk warning: {percent:.0f}% used. Free space is low.")
    return ok


def backup_alert(ok_result: bool, path: str) -> bool:
    text = ("Backup finished: " + path) if ok_result else ("Backup failed: " + path)
    sent, _ = send(text, silent=True)
    return sent
