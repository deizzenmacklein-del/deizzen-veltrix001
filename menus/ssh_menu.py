"""SSH account management menu."""

from accounts.manager import Manager, new_password
from accounts.store import AccountError, AccountStore
from core import config as config_module
from core import ui
from menus.common import (ask_days, ask_quota, confirm_destructive, guarded,
                          list_accounts, pick_account, require_root, show_card, success)
from monitoring import metrics
from ssh import dropbear, sessions, stunnel
from ssh import users as ssh_users


def menu() -> None:
    while True:
        choice = ui.choose("SSH ACCOUNT MANAGEMENT", [
            "Create SSH Account",
            "List SSH Accounts",
            "View Account Details",
            "Renew Account",
            "Change Password",
            "Enable Account",
            "Disable Account",
            "Delete Account",
            "Search Account",
            "Check Expiry",
            "View Online SSH Users",
            "View Active SSH Sessions",
            "Disconnect a Session",
            "Account Statistics",
            "SSH Configuration",
            "SSH Port Management",
            "SSH Login History",
        ])
        if choice is None:
            return
        handler = [
            create, list_all, details, renew, change_password, enable, disable, delete,
            search, expiry, online, active_sessions, disconnect, statistics, configuration,
            port_management, login_history,
        ][choice - 1]
        handler()


@guarded("Create SSH account")
def create() -> None:
    if not require_root():
        return
    ui.header("Create SSH Account", "DEIZZEN VELTRIX")
    username = ui.ask("Username")
    if not username:
        return
    password = ui.ask("Password")
    if not password:
        return
    days = ask_days()
    quota = ask_quota()
    manager = Manager()
    result = manager.create_ssh(username, password, days, quota)
    account = result["account"]
    show_card(manager.ssh_card(account, show_prompt={
        "username": username, "password": password, "days": days, "quota": quota}))
    if result["user"].get("note"):
        ui.info(result["user"]["note"])
    success()


@guarded("List SSH accounts")
def list_all() -> None:
    accounts = AccountStore().all("ssh")
    if not accounts:
        ui.info("No SSH accounts yet.")
        return
    rows = []
    online = set(sessions.online_users())
    for account in accounts:
        rows.append([account.username, account.effective_status, account.expiry_text,
                     "never" if account.days_left is None else account.days_left,
                     "yes" if account.username in online else "-",
                     "yes" if metrics.user_exists(account.username) else "MISSING"])
    ui.table(["Username", "Status", "Expires", "Days", "Online", "Linux user"], rows)
    missing = [a for a in accounts if not metrics.user_exists(a.username)]
    if missing:
        ui.warn(f"{len(missing)} account(s) exist in the database but not in /etc/passwd.")


@guarded("Account details")
def details() -> None:
    account = pick_account("ssh")
    if not account:
        return
    info = ssh_users.details(account.username)
    cfg = config_module.load()
    ui.section("Account")
    ui.key_values([
        ("Username", account.username),
        ("Password", account.secret),
        ("Status", account.effective_status),
        ("Expires", account.expiry_text),
        ("Days left", "never" if account.days_left is None else account.days_left),
        ("Quota", f"{account.quota} GB" if account.quota else "unlimited"),
        ("Created", __import__("time").strftime("%Y-%m-%d %H:%M",
                                                __import__("time").localtime(account.created))),
        ("Linux user", "yes" if info.get("exists") else "MISSING"),
        ("Shell", info.get("shell", "-")),
        ("Locked", str(ssh_users.is_locked(account.username))),
        ("Home", f"/home/{account.username}"),
        ("SSH port", cfg.get("ssh.port", 22)),
    ])


@guarded("Renew account")
def renew() -> None:
    account = pick_account("ssh")
    if not account:
        return
    days = ask_days()
    Manager().renew("ssh", account.username, days)
    ui.ok(f"{account.username} is renewed for {days} day(s).")


@guarded("Change password")
def change_password() -> None:
    account = pick_account("ssh")
    if not account:
        return
    choice = ui.choose("Password", ["Enter a new password", "Generate a random password"])
    if choice is None:
        return
    if choice == 1:
        password = ui.ask("New password")
        if not password:
            return
    else:
        password = new_password(12)
    Manager().change_ssh_password(account.username, password)
    ui.ok(f"The new password for {account.username} is: {password}")


@guarded("Enable account")
def enable() -> None:
    account = pick_account("ssh", "disabled")
    if not account:
        return
    Manager().enable("ssh", account.username)
    ui.ok(f"{account.username} is active again.")


@guarded("Disable account")
def disable() -> None:
    account = pick_account("ssh", "active")
    if not account:
        return
    if account.username == sessions.current_session_user():
        ui.warn("That is your own account. Disabling it can lock you out.")
        if not confirm_destructive("Disable your own account?"):
            return
    Manager().disable("ssh", account.username)
    ui.ok(f"{account.username} is locked and its sessions are closed.")


@guarded("Delete account")
def delete() -> None:
    account = pick_account("ssh")
    if not account:
        return
    if not confirm_destructive(f"Delete {account.username} and its home directory?"):
        return
    if account.username == sessions.current_session_user():
        ui.error("That is your own account. It was kept.")
        return
    Manager().delete("ssh", account.username)
    ui.ok(f"{account.username} is deleted.")


@guarded("Search account")
def search() -> None:
    text = ui.ask("Search (username or note)")
    if not text:
        return
    accounts = [a for a in AccountStore().search(text) if a.protocol == "ssh"]
    if not accounts:
        ui.info("No match.")
        return
    ui.table(["Username", "Status", "Expires"],
             [[a.username, a.effective_status, a.expiry_text] for a in accounts])


@guarded("Check expiry")
def expiry() -> None:
    store = AccountStore()
    expired = [a for a in store.all("ssh") if a.expired]
    soon = [a for a in store.expiring_soon(7) if a.protocol == "ssh"]
    ui.section("Expired")
    if expired:
        ui.table(["Username", "Expired on"],
                 [[a.username, a.expiry_text] for a in expired])
    else:
        ui.info("No expired SSH account.")
    ui.section("Expiring within 7 days")
    if soon:
        ui.table(["Username", "Expires", "Days"],
                 [[a.username, a.expiry_text, a.days_left] for a in soon])
    else:
        ui.info("No account expires in the next 7 days.")


@guarded("Online users")
def online() -> None:
    rows = sessions.counts()
    ui.key_values([
        ("Online users", rows["users"]),
        ("Sessions", rows["sessions"]),
        ("Devices", rows["devices"] if rows["devices_known"] else "not visible"),
    ])
    if rows["names"]:
        ui.table(["User"], [[name] for name in rows["names"]])


@guarded("Active sessions")
def active_sessions() -> None:
    rows = sessions.sessions()
    if not rows:
        ui.info("No active SSH session.")
        return
    ui.table(["User", "TTY", "Remote", "Login", "Idle", "PID"],
             [[r.user, r.tty, r.host or "-", r.login or "-", r.duration, r.pid] for r in rows])


@guarded("Disconnect session")
def disconnect() -> None:
    rows = sessions.sessions()
    if not rows:
        ui.info("No active SSH session.")
        return
    choice = ui.choose("Choose a session",
                       [f"{r.user}  {r.tty}  {r.host or 'local'}  pid {r.pid}" for r in rows])
    if choice is None:
        return
    target = rows[choice - 1]
    ok, message = sessions.disconnect(target.user, target.pid)
    (ui.ok if ok else ui.error)(message)


@guarded("Account statistics")
def statistics() -> None:
    data = AccountStore().stats()["ssh"]
    cfg = config_module.load()
    total_accounts = len(AccountStore().all("ssh"))
    ui.key_values([
        ("Active", data["active"]),
        ("Disabled", data["disabled"]),
        ("Expired", data["expired"]),
        ("Total", total_accounts),
        ("Linux users", len(metrics.system_users())),
        ("Sessions now", sessions.counts()["sessions"]),
        ("Per-account limit", cfg.get("ssh.per_account_sessions", 1)),
        ("Dropbear", dropbear.status()["state"]),
        ("Stunnel", stunnel.status(int(cfg.get("ssh.stunnel_port", 777)))["state"]),
    ])


@guarded("SSH configuration")
def configuration() -> None:
    from security import audit as security_audit

    settings = security_audit.current_settings()
    ui.key_values([(k.replace("_", " ").title(), v) for k, v in settings.items()])
    choice = ui.choose("SSH settings", [
        "Show the effective sshd configuration",
        "Disable root login",
        "Enable root login",
        "Turn password login on",
        "Turn password login off",
        "Set MaxAuthTries",
        "Test the SSH banner",
        "Apply the session limit file",
    ])
    if choice is None:
        return
    if choice == 1:
        from core.run import run

        result = run(["sshd", "-T"], timeout=40)
        ui.safe_print(result.out or result.err)
        return
    if choice in (2, 3):
        ok, message = security_audit.set_option("root_login", "no" if choice == 2 else "yes")
    elif choice in (4, 5):
        ok, message = security_audit.set_option(
            "password_auth", "yes" if choice == 4 else "no")
    elif choice == 6:
        value = ui.ask_int("MaxAuthTries", 4, 1, 20)
        ok, message = security_audit.set_option("max_auth_tries", str(value))
    elif choice == 7:
        from reports import diagnostics

        result = diagnostics.ssh_banner_test()
        ui.info(result["detail"])
        return
    else:
        info = ssh_users.apply_session_policy(
            int(config_module.load().get("ssh.per_account_sessions", 1)))
        ok, message = info["written"], info["detail"]
    (ui.ok if ok else ui.error)(message)


@guarded("SSH port management")
def port_management() -> None:
    from security import audit as security_audit

    cfg = config_module.load()
    current = int(cfg.get("ssh.port", 22))
    ui.key_values([
        ("SSH port", current),
        ("Socket activation", "yes" if security_audit.socket_activation() else "no"),
        ("Dropbear port", cfg.get("ssh.dropbear_port", 143)),
        ("Stunnel port", cfg.get("ssh.stunnel_port", 777)),
    ])
    ui.warn("Keep this session open. Test the new port from a second terminal.")
    port = ui.ask_int("New SSH port", current, 1, 65535)
    if port == current:
        ui.info("The port did not change.")
        return
    if not confirm_destructive(f"Change the SSH port from {current} to {port}?"):
        return
    ok, message = security_audit.change_port(port)
    (ui.ok if ok else ui.error)(message)


@guarded("Login history")
def login_history() -> None:
    rows = sessions.history(30)
    if not rows:
        ui.info("No login lines were found in the journal.")
        return
    ui.table(["When", "Result", "User", "Remote"],
             [[r["when"], r["status"], r["user"], r["host"]] for r in rows])
