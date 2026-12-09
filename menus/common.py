"""Shared menu helpers: error handling, account pickers and cards."""

import functools

from accounts.store import Account, AccountError, AccountStore, PROTOCOL_LABELS
from core import ui
from core.log import get

log = get("menu")


def guarded(title: str):
    """Run a menu handler and keep the application alive on any error."""
    def decorator(func):
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            try:
                return func(*args, **kwargs)
            except AccountError as exc:
                ui.error(str(exc))
            except KeyboardInterrupt:
                ui.blank()
                ui.info("Cancelled.")
            except PermissionError as exc:
                ui.error(f"Permission denied: {exc}. Run with sudo.")
            except Exception as exc:  # last resort, so the menu never dies
                log.exception("menu handler %s failed", title)
                ui.error(f"{title} failed: {exc}")
            ui.pause()
            return None
        return wrapper
    return decorator


def require_root() -> bool:
    import os

    if os.geteuid() == 0:
        return True
    ui.error("This action needs root. Start the menu with sudo.")
    return False


def success(message: str = "Operation completed.") -> None:
    ui.blank()
    ui.safe_print(ui.paint(f"[SUCCESS] {message}", "ok"))


def show_card(lines: list[str]) -> None:
    ui.blank()
    for line in lines:
        if line.startswith("━"):
            ui.safe_print(ui.paint(line, "deep"))
        elif line.isupper() and len(line) < 40 and line:
            ui.safe_print(ui.paint(line, "title", bold=True))
        else:
            ui.safe_print(line)
    ui.blank()


def account_rows(accounts: list[Account]) -> list[list]:
    rows = []
    for account in accounts:
        rows.append([
            account.username,
            PROTOCOL_LABELS.get(account.protocol, account.protocol),
            account.effective_status,
            account.expiry_text,
            "never" if account.days_left is None else str(account.days_left),
            (str(account.quota) + " GB") if account.quota else "unlimited",
        ])
    return rows


def list_accounts(protocol: str | None = None, status: str | None = None) -> list[Account]:
    store = AccountStore()
    accounts = store.all(protocol, status)
    if not accounts:
        ui.info("No accounts yet.")
        return []
    ui.table(["Username", "Protocol", "Status", "Expires", "Days", "Quota"],
             account_rows(accounts))
    return accounts


def pick_account(protocol: str | None = None, status: str | None = None,
                 prompt: str = "Username") -> Account | None:
    accounts = AccountStore().all(protocol, status)
    if not accounts:
        ui.info("No accounts yet.")
        return None
    if len(accounts) <= 20:
        options = [f"{a.username}  ({a.label}, {a.effective_status}, expires {a.expiry_text})"
                   for a in accounts]
        choice = ui.choose("Choose an account", options)
        if choice is None:
            return None
        return accounts[choice - 1]
    ui.table(["Username", "Protocol", "Status", "Expires"],
             [[a.username, a.label, a.effective_status, a.expiry_text] for a in accounts])
    name = ui.ask(prompt)
    if not name:
        return None
    matches = [a for a in accounts if a.username == name]
    if not matches:
        matches = [a for a in accounts if a.username.lower() == name.lower()]
    if not matches:
        ui.error(f"No account named {name}.")
        return None
    return matches[0]


def service_lines(name: str, health: dict) -> list[str]:
    return [f"{name:<16}{ui.status_text(health.get('state', 'UNKNOWN'))}",
            f"{'detail':<16}{health.get('detail', '')}"]


def ask_days(default: int = 30) -> int:
    return ui.ask_int("Expired (days)", default, 1, 3650)


def ask_quota() -> int:
    return ui.ask_int("Bandwidth quota (GB, lifetime; 0 = unlimited)", 0, 0, 1000000)


def confirm_destructive(text: str) -> bool:
    ui.warn(text)
    answer = ui.ask("Type YES to continue", "")
    return (answer or "").strip() == "YES"


def show_key_values(title: str, pairs: list[tuple[str, str]]) -> None:
    ui.section(title)
    ui.key_values([(k, str(v)) for k, v in pairs])
