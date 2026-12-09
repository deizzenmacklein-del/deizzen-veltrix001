"""Backup, installation, logs, notifications, settings, update, uninstall."""

import json
import os
import time

from accounts.store import AccountStore
from backups import manager as backups
from core import config as config_module
from core import paths, service, ui
from core.db import get_db
from core.run import run
from menus.common import confirm_destructive, guarded, require_root
from monitoring import health, metrics
from notifications import notify
from protocols import wsbridge, xray
from reports import diagnostics
from ssh import message as message_module
from ssh import dropbear, stunnel


# -- backup -----------------------------------------------------------------

def backup_menu() -> None:
    while True:
        choice = ui.choose("BACKUP AND RECOVERY", [
            "Create Full Backup", "Backup Configuration", "Backup SSH Accounts",
            "Backup Protocol Accounts", "Backup Xray Configuration",
            "Backup Domain Configuration", "List Backups", "Restore Backup",
            "Delete Backup", "Configure Backup Destination", "Automatic Backup Settings",
            "Backup Integrity Check",
        ])
        if choice is None:
            return
        [backup_create, backup_config, backup_ssh, backup_accounts, backup_xray,
         backup_domains, backup_list, backup_restore, backup_delete, backup_destination,
         backup_auto, backup_verify][choice - 1]()


@guarded("Create backup")
def backup_create() -> None:
    ok, info = backups.create("full")
    if not ok:
        ui.error(info.get("error", "The backup failed."))
        return
    ui.ok(f"Backup created: {info['path']} ({ui.human_bytes(info['size'])})")
    notify.backup_alert(True, info["path"])
    if notify.enabled():
        ui.info("A notification was sent.")


def _scoped_backup(scope: str) -> None:
    ok, info = backups.create(scope)
    (ui.ok if ok else ui.error)(
        f"Backup created: {info['path']}" if ok else info.get("error", "failed"))


@guarded("Backup configuration")
def backup_config() -> None:
    _scoped_backup("config")


@guarded("Backup SSH accounts")
def backup_ssh() -> None:
    accounts = AccountStore().all("ssh")
    target = paths.ETC / f"ssh-accounts-{time.strftime('%Y%m%d-%H%M%S')}.json"
    target.write_text(json.dumps([a.as_dict() for a in accounts], indent=2, default=str))
    target.chmod(0o600)
    ui.ok(f"{len(accounts)} SSH account(s) written to {target}")


@guarded("Backup protocol accounts")
def backup_accounts() -> None:
    accounts = [a for a in AccountStore().all() if a.protocol != "ssh"]
    target = paths.ETC / f"protocol-accounts-{time.strftime('%Y%m%d-%H%M%S')}.json"
    target.write_text(json.dumps([a.as_dict() for a in accounts], indent=2, default=str))
    target.chmod(0o600)
    ui.ok(f"{len(accounts)} protocol account(s) written to {target}")


@guarded("Backup Xray")
def backup_xray() -> None:
    _scoped_backup("xray")


@guarded("Backup domains")
def backup_domains() -> None:
    _scoped_backup("domains")


@guarded("List backups")
def backup_list() -> None:
    rows = backups.list_backups()
    if not rows:
        ui.info("No backup yet.")
        return
    ui.table(["Name", "Created", "Size", "Integrity"],
             [[r["name"], r["when"], ui.human_bytes(r["size"]), r["integrity"]] for r in rows])


@guarded("Restore backup")
def backup_restore() -> None:
    rows = backups.list_backups()
    if not rows:
        ui.info("No backup yet.")
        return
    choice = ui.choose("Restore which backup?",
                       [f"{r['name']}  ({r['when']})" for r in rows])
    if choice is None:
        return
    if not confirm_destructive("Restore this backup over the current configuration?"):
        return
    ok, message = backups.restore(rows[choice - 1]["path"])
    (ui.ok if ok else ui.error)(message)


@guarded("Delete backup")
def backup_delete() -> None:
    rows = backups.list_backups()
    if not rows:
        ui.info("No backup yet.")
        return
    choice = ui.choose("Delete which backup?", [r["name"] for r in rows])
    if choice is None:
        return
    if not confirm_destructive("Delete this backup file?"):
        return
    ok, message = backups.delete(rows[choice - 1]["path"])
    (ui.ok if ok else ui.error)(message)


@guarded("Backup destination")
def backup_destination() -> None:
    cfg = config_module.load()
    ui.key_values([("Directory", cfg.get("backup.dir") or str(paths.BACKUP_DIR)),
                   ("Remote", cfg.get("backup.remote") or "none"),
                   ("Keep", cfg.get("backup.keep"))])
    folder = ui.ask("Local directory (empty keeps the default)", cfg.get("backup.dir") or "")
    remote = ui.ask("Remote destination (user@host:/path, empty = none)",
                    cfg.get("backup.remote") or "", allow_empty=True)
    cfg.set("backup.dir", folder or "")
    cfg.set("backup.remote", remote or "")
    cfg.save()
    ui.ok("Backup destination saved.")


@guarded("Automatic backup")
def backup_auto() -> None:
    cfg = config_module.load()
    ui.key_values([("Enabled", cfg.get("backup.auto")), ("Hour", cfg.get("backup.hour")),
                   ("Keep", cfg.get("backup.keep"))])
    choice = ui.choose("Automatic backup", ["Turn it on", "Turn it off", "Change the hour"])
    if choice is None:
        return
    if choice == 1:
        ok, message = backups.install_timer()
    elif choice == 2:
        service.control("veltrix-backup.timer", "stop")
        service.control("veltrix-backup.timer", "disable")
        cfg.set("backup.auto", False)
        cfg.save()
        ok, message = True, "Automatic backup is off."
    else:
        hour = ui.ask_int("Hour (0-23)", int(cfg.get("backup.hour", 3)), 0, 23)
        cfg.set("backup.hour", hour)
        cfg.save()
        ok, message = backups.install_timer()
    (ui.ok if ok else ui.error)(message)


@guarded("Backup integrity")
def backup_verify() -> None:
    rows = backups.list_backups()
    if not rows:
        ui.info("No backup yet.")
        return
    choice = ui.choose("Check which backup?", [r["name"] for r in rows])
    if choice is None:
        return
    ok, message = backups.verify(rows[choice - 1]["path"])
    (ui.ok if ok else ui.error)(message)


# -- installation -----------------------------------------------------------

def installation_menu() -> None:
    while True:
        choice = ui.choose("INSTALLATION AND MAINTENANCE", [
            "System Dependency Check", "Install Missing Dependencies",
            "Install Required Services", "Update DEIZZEN VELTRIX", "Repair Installation",
            "Check System Compatibility", "Validate Configuration", "Check File Permissions",
            "Check systemd Services", "View Installation Logs", "Rebuild Configuration",
            "Reinstall Components",
        ])
        if choice is None:
            return
        [deps_check, deps_install, services_install, update_app, repair_app, compatibility,
         validate_config, permission_check, unit_check, install_logs, rebuild_config,
         reinstall][choice - 1]()


@guarded("Dependency check")
def deps_check() -> None:
    from maintenance import checks

    rows = checks.dependency_status()
    ui.table(["Command", "Package", "Required", "Status"],
             [[r["name"], r["package"], "yes" if r["required"] else "optional",
               "ok" if r["ok"] else "MISSING"] for r in rows])


@guarded("Install dependencies")
def deps_install() -> None:
    from maintenance import checks

    if not require_root():
        return
    choice = ui.choose("Install", ["Required packages only", "Required and optional"])
    if choice is None:
        return
    ok, message = checks.install_missing(include_optional=(choice == 2))
    (ui.ok if ok else ui.error)(message)


@guarded("Install services")
def services_install() -> None:
    from menus import protocol_menu

    protocol_menu.install()


@guarded("Update")
def update_app() -> None:
    update_menu()


@guarded("Repair")
def repair_app() -> None:
    from maintenance import checks

    if not require_root():
        return
    ok, message = checks.repair()
    (ui.ok if ok else ui.error)(message)


@guarded("Compatibility")
def compatibility() -> None:
    from maintenance import checks

    rows = checks.compatibility()
    ui.table(["Check", "Result", "Detail"],
             [[r["name"], "ok" if r["ok"] else "FAIL", r["detail"]] for r in rows])


@guarded("Validate configuration")
def validate_config() -> None:
    from maintenance import checks

    rows = checks.validate_config()
    ui.table(["Config", "Result", "Detail"],
             [[r["name"], "ok" if r["ok"] else "FAIL", r["detail"]] for r in rows])


@guarded("File permissions")
def permission_check() -> None:
    from maintenance import checks

    rows = checks.permission_check()
    ui.table(["Path", "Result", "Mode"],
             [[r["name"], "ok" if r["ok"] else "FAIL", r["detail"]] for r in rows])
    if ui.confirm("Fix the permissions now?", False):
        ok, message = checks.fix_permissions()
        (ui.ok if ok else ui.error)(message)


@guarded("systemd services")
def unit_check() -> None:
    from maintenance import checks

    rows = checks.unit_check()
    ui.table(["Unit", "Result", "Detail"],
             [[r["name"], "ok" if r["ok"] else "NOT OK", r["detail"]] for r in rows])


@guarded("Install logs")
def install_logs() -> None:
    path = paths.LOG_DIR / "install.log"
    try:
        text = path.read_text(errors="replace").splitlines()
    except OSError:
        ui.info("No installation log was written.")
        return
    ui.safe_print("\n".join(text[-50:]))


@guarded("Rebuild configuration")
def rebuild_config() -> None:
    if not require_root():
        return
    cfg = config_module.load()
    steps = []
    if cfg.get("ssh_ws.enabled", True):
        ok, message = wsbridge.install_service(cfg, str(paths.OPT))
        steps.append(("bridge", ok, message))
    if xray.installed():
        ok, message = xray.rebuild()
        steps.append(("xray", ok, message))
    for name, ok, message in steps:
        (ui.ok if ok else ui.error)(f"{name}: {message}")


@guarded("Reinstall components")
def reinstall() -> None:
    if not require_root():
        return
    if not confirm_destructive("Rebuild every generated service file and config?"):
        return
    repair_app()


# -- logs -------------------------------------------------------------------

def logs_menu() -> None:
    while True:
        choice = ui.choose("LOGS, DIAGNOSTICS AND REPORTS", [
            "SSH Logs", "WebSocket Logs", "Xray Logs", "Nginx Logs", "Apache Logs",
            "Installation Logs", "Account Operation History", "Authentication Failures",
            "System Diagnostics", "Service Failure Report", "Configuration Validation",
            "Traffic Report", "Account Expiry Report", "Generate Support Report",
        ])
        if choice is None:
            return
        [logs_ssh, logs_ws, logs_xray, logs_nginx, logs_apache, install_logs,
         account_history, auth_failures, system_diagnostics, service_failures,
         validate_config, traffic_report, expiry_report, support][choice - 1]()


def _show_service_log(unit: str) -> None:
    ui.safe_print(service.service_logs(unit, 60))


@guarded("SSH logs")
def logs_ssh() -> None:
    _show_service_log("ssh" if service.unit_exists("ssh") else "sshd")


@guarded("WebSocket logs")
def logs_ws() -> None:
    _show_service_log(paths.WS_UNIT)


@guarded("Xray logs")
def logs_xray() -> None:
    ui.safe_print(xray.error_log(60))


@guarded("Nginx logs")
def logs_nginx() -> None:
    from core.run import which

    if which("nginx"):
        _show_service_log("nginx")


@guarded("Apache logs")
def logs_apache() -> None:
    if service.unit_exists("apache2"):
        _show_service_log("apache2")


@guarded("Account history")
def account_history() -> None:
    rows = get_db().recent_events(40)
    ui.table(["When", "Module", "Action", "Result"],
             [[time.strftime("%m-%d %H:%M", time.localtime(r["ts"])), r["module"], r["action"],
               r["result"]] for r in rows])


@guarded("Auth failures")
def auth_failures() -> None:
    from menus.system_menu import failed_logins

    failed_logins()


@guarded("Diagnostics")
def system_diagnostics() -> None:
    diagnostics.print_report()
    ui.safe_print()
    for row in diagnostics.port_conflicts():
        ui.safe_print(f"  {row['name']:<18}{row['port']:<8}"
                      f"{'ok' if row['ok'] else 'CONFLICT'}  {row['detail']}")


@guarded("Service failures")
def service_failures() -> None:
    rows = [row for row in health.checks() if not row["ok"]]
    if not rows:
        ui.ok("Every check passed.")
        return
    ui.table(["Check", "Detail"], [[r["name"], r["detail"]] for r in rows])


@guarded("Traffic report")
def traffic_report() -> None:
    from menus.system_menu import traffic_report as menu

    menu()


@guarded("Expiry report")
def expiry_report() -> None:
    store = AccountStore()
    ui.section(f"Expired ({len(store.expired())})")
    for account in store.expired():
        ui.safe_print(f"  {account.protocol:<12}{account.username:<20}{account.expiry_text}")
    soon = store.expiring_soon(7)
    ui.section(f"Expiring within 7 days ({len(soon)})")
    for account in soon:
        ui.safe_print(f"  {account.protocol:<12}{account.username:<20}{account.expiry_text}"
                      f"  {account.days_left} day(s)")


@guarded("Support report")
def support() -> None:
    path = diagnostics.support_report()
    ui.ok(f"Support report written to {path}")


# -- notifications ----------------------------------------------------------

def notify_menu() -> None:
    while True:
        choice = ui.choose("NOTIFICATIONS AND AUTOMATION", [
            "Show Notification Settings", "Set the Telegram Token", "Set the Chat ID",
            "Turn Notifications On", "Turn Them Off", "Send a Test Message",
            "Run the Expiry Check Now", "Install the Expiry Timer",
            "Install the Health Timer", "Health Check Now", "Recent Alerts",
        ])
        if choice is None:
            return
        [notify_show, notify_token, notify_chat, notify_on, notify_off, notify_test,
         notify_expire, notify_expiry_timer, notify_health_timer, notify_health,
         notify_recent][choice - 1]()


@guarded("Notification settings")
def notify_show() -> None:
    cfg = config_module.load()
    ui.key_values([
        ("Enabled", cfg.get("notify.enabled")),
        ("Token saved", "yes" if cfg.get("notify.telegram_token") else "no"),
        ("Chat id", cfg.get("notify.telegram_chat") or "not set"),
        ("Expiry warning", f"{cfg.get('notify.expiry_days')} days"),
        ("Disk warning", f"{cfg.get('notify.disk_warn_percent')} %"),
    ])


@guarded("Telegram token")
def notify_token() -> None:
    value = ui.ask_secret("Bot token (input is hidden)")
    if not value:
        return
    cfg = config_module.load()
    cfg.set("notify.telegram_token", value)
    cfg.save()
    ui.ok("Token saved.")


@guarded("Chat id")
def notify_chat() -> None:
    value = ui.ask("Chat id", str(config_module.load().get("notify.telegram_chat") or ""))
    if not value:
        return
    cfg = config_module.load()
    cfg.set("notify.telegram_chat", value)
    cfg.save()
    ui.ok("Chat id saved.")


@guarded("Notifications on")
def notify_on() -> None:
    cfg = config_module.load()
    if not (cfg.get("notify.telegram_token") and cfg.get("notify.telegram_chat")):
        ui.error("Set the token and the chat id first.")
        return
    cfg.set("notify.enabled", True)
    cfg.save()
    ui.ok("Notifications are on.")


@guarded("Notifications off")
def notify_off() -> None:
    cfg = config_module.load()
    cfg.set("notify.enabled", False)
    cfg.save()
    ui.ok("Notifications are off.")


@guarded("Test message")
def notify_test() -> None:
    ok, message = notify.test()
    (ui.ok if ok else ui.error)(message)


@guarded("Expiry check")
def notify_expire() -> None:
    from maintenance import expiry

    result = expiry.run()
    ui.ok(f"Expired: {len(result['expired'])}, deleted: {len(result['deleted'])}, "
          f"quota: {len(result['quota_hit'])}, errors: {len(result['errors'])}")
    for line in result["errors"]:
        ui.error(line)


@guarded("Expiry timer")
def notify_expiry_timer() -> None:
    from maintenance import expiry

    ok, message = expiry.install_timer()
    (ui.ok if ok else ui.error)(message)


@guarded("Health timer")
def notify_health_timer() -> None:
    ok, message = health.install_timer()
    (ui.ok if ok else ui.error)(message)


@guarded("Health check")
def notify_health() -> None:
    result = health.run(notify=True)
    for row in result["checks"]:
        ui.safe_print(f"  {'ok  ' if row['ok'] else 'FAIL'}  {row['name']:<20}{row['detail']}")
    ui.ok(f"{result['failed']} check(s) failed.")


@guarded("Recent alerts")
def notify_recent() -> None:
    rows = get_db().recent_events(20, module="health")
    if not rows:
        ui.info("No health event yet.")
        return
    ui.table(["When", "Result", "Detail"],
             [[time.strftime("%m-%d %H:%M", time.localtime(r["ts"])), r["result"],
               r["detail"][:60]] for r in rows])


# -- server message ---------------------------------------------------------

def message_menu() -> None:
    """Create the text that a client sees after a successful connection."""
    while True:
        status = message_module.status()
        ui.header("SERVER MESSAGE", "Text shown after a connection")
        ui.key_values([
            ("Saved message", "yes" if status["saved"] else "no (default text)"),
            ("SSH banner file", str(message_module.BANNER_FILE)),
            ("sshd snippet", "installed" if status["sshd_snippet"] else "missing"),
            ("Login script", "installed" if status["profile"] else "missing"),
        ])
        choice = ui.choose("Server message", [
            "Show the current message", "Set a new message", "Reset to the default",
            "Show the placeholders", "Preview with real values", "Apply it again",
        ])
        if choice is None:
            return
        if choice == 1:
            ui.blank()
            ui.safe_print(message_module.current())
        elif choice == 2:
            message_set()
        elif choice == 3:
            ok, message = message_module.reset()
            (ui.ok if ok else ui.error)(message)
        elif choice == 4:
            ui.info("Placeholders: {domain} {ip} {hostname} {date} {user} "
                    "{expiry} {quota}")
            ui.info("{user} is filled when the user logs in. The others are filled now.")
        elif choice == 5:
            ui.blank()
            ui.safe_print(message_module.render())
        else:
            ok, message = message_module.save(message_module.current())
            (ui.ok if ok else ui.error)(message)
        ui.pause()


@guarded("Set server message")
def message_set() -> None:
    if not require_root():
        return
    ui.info("Type the message. One empty line finishes it.")
    lines = []
    while True:
        line = ui._read("| ")
        if line == "":
            break
        lines.append(line)
    if not lines:
        ui.info("Nothing changed.")
        return
    ok, message = message_module.save("\n".join(lines))
    (ui.ok if ok else ui.error)(message)


# -- settings ---------------------------------------------------------------

def settings_menu() -> None:
    while True:
        choice = ui.choose("SYSTEM SETTINGS", [
            "Show All Settings", "Set the Primary Domain", "Set the Contact Email",
            "Choose the Web Server", "Set the SSH Port", "Set the SSH-WS Port and Path",
            "Set the Protocol Ports", "Set the Login Session Limit",
            "Server Message (login text)", "Set the Theme Width", "Export Configuration",
            "Import Configuration",
        ])
        if choice is None:
            return
        [settings_show, settings_domain, settings_email, settings_web, settings_ssh_port,
         settings_ws, settings_ports, settings_sessions, message_menu, settings_width,
         settings_export, settings_import][choice - 1]()


@guarded("All settings")
def settings_show() -> None:
    cfg = config_module.load()
    ui.safe_print(cfg.to_json())


@guarded("Set domain")
def settings_domain() -> None:
    from menus import system_menu

    system_menu.set_primary()


@guarded("Set email")
def settings_email() -> None:
    value = ui.ask("Email", config_module.load().get("email") or "")
    if not value:
        return
    cfg = config_module.load()
    cfg.set("email", value)
    cfg.save()
    ui.ok("Email saved.")


@guarded("Web server")
def settings_web() -> None:
    choice = ui.choose("Web server", ["nginx", "apache", "caddy", "none"])
    if choice is None:
        return
    name = ["nginx", "apache", "caddy", "none"][choice - 1]
    cfg = config_module.load()
    cfg.set("web_server", name)
    cfg.save()
    ui.ok(f"Web server set to {name}.")


@guarded("SSH port")
def settings_ssh_port() -> None:
    from menus import ssh_menu

    ssh_menu.port_management()


@guarded("SSH-WS port and path")
def settings_ws() -> None:
    cfg = config_module.load()
    ui.key_values([("Enabled", cfg.get("ssh_ws.enabled")),
                   ("Local port", cfg.get("ssh_ws.port")),
                   ("Path", cfg.get("ssh_ws.path")),
                   ("Public port", cfg.get("ssh_ws.public_port") or "auto")])
    port = ui.ask_int("Local bridge port", int(cfg.get("ssh_ws.port", 10015)), 1, 65535)
    path = ui.ask("WebSocket path", cfg.get("ssh_ws.path", "/sshws") or "/sshws")
    public = ui.ask("Public port shown to clients (80/443/empty = auto)",
                    str(cfg.get("ssh_ws.public_port") or ""), allow_empty=True)
    cfg.set("ssh_ws.port", port)
    cfg.set("ssh_ws.path", path if path.startswith("/") else "/" + path)
    cfg.set("ssh_ws.public_port", int(public) if public else 0)
    cfg.save()
    if require_root():
        ok, msg = wsbridge.install_service(cfg, str(paths.OPT))
        (ui.ok if ok else ui.error)(msg)
    if cfg.get("domain"):
        from domains import manager as domains

        ok, msg = domains.apply_web(cfg.get("domain"))
        (ui.ok if ok else ui.error)(msg)


@guarded("Protocol ports")
def settings_ports() -> None:
    from menus import protocol_menu

    protocol_menu.change_port()


@guarded("Session limit")
def settings_sessions() -> None:
    cfg = config_module.load()
    ui.info("0 means no limit. The default is one session per account.")
    limit = ui.ask_int("Sessions per SSH account",
                       int(cfg.get("ssh.per_account_sessions", 1)), 0, 100)
    cfg.set("ssh.per_account_sessions", limit)
    cfg.save()
    from ssh import users

    info = users.apply_session_policy(limit or 1)
    (ui.ok if info["written"] else ui.error)(info["detail"])


@guarded("Theme width")
def settings_width() -> None:
    cfg = config_module.load()
    width = ui.ask_int("Screen width used by the menus",
                       int(cfg.get("theme.width", 96)), 60, 120)
    cfg.set("theme.width", width)
    cfg.save()
    ui.ok("Width saved. It applies to the next screen.")


@guarded("Export configuration")
def settings_export() -> None:
    target = paths.ETC / f"veltrix-config-{time.strftime('%Y%m%d-%H%M%S')}.json"
    target.write_text(json.dumps(config_module.load().data, indent=2))
    target.chmod(0o600)
    ui.ok(f"Written to {target}")


@guarded("Import configuration")
def settings_import() -> None:
    source = ui.ask("Path to a configuration JSON file", str(paths.ETC / "config.json"))
    if not source or not os.path.exists(source):
        ui.error("The file does not exist.")
        return
    try:
        data = json.loads(open(source, encoding="utf-8").read())
        config_module.validate(data)
    except ValueError as exc:
        ui.error(f"Invalid configuration: {exc}")
        return
    cfg = config_module.load()
    backup, info = backups.create("config")
    if not backup:
        ui.error("The current configuration could not be backed up.")
        return
    cfg.data = config_module.deep_merge(config_module.DEFAULTS, data)
    cfg.save()
    ui.ok("Configuration imported. The old file is in the backup named above.")


# -- update and uninstall ---------------------------------------------------

def update_menu() -> None:
    from maintenance import update

    info = update.check()
    ui.key_values([("Version", info["version"]), ("Source", "git checkout" if info["git"]
                                                  else "installed copy"),
                   ("Detail", info["detail"])])
    choice = ui.choose("Updates", ["Check again", "Install the update",
                                   "Restart the services", "Show the changelog"])
    if choice is None:
        return
    if choice == 1:
        update_menu()
    elif choice == 2:
        if not confirm_destructive("Update the files from the git remote?"):
            return
        ok, message = update.apply()
        (ui.ok if ok else ui.error)(message)
    elif choice == 3:
        ok, message = update.restart_services()
        (ui.ok if ok else ui.error)(message)
    else:
        try:
            ui.safe_print((paths.OPT / "CHANGELOG.md").read_text()[:3000])
        except OSError:
            ui.info("No changelog is installed.")


def uninstall_menu() -> None:
    from maintenance import uninstall

    for line in uninstall.preview():
        ui.safe_print("  " + line)
    if not confirm_destructive("Remove DEIZZEN VELTRIX from this server?"):
        return
    remove_state = ui.confirm("Also delete the account database and settings?", False)
    remove_xray = ui.confirm("Also remove the Xray binary?", False)
    if not require_root():
        return
    ok, message = uninstall.run_uninstall(remove_state=remove_state, remove_xray=remove_xray)
    (ui.ok if ok else ui.error)(message)
    if ok:
        ui.info("The menu closes now.")
        raise SystemExit(0)


# -- advanced ---------------------------------------------------------------

def advanced_menu() -> None:
    while True:
        choice = ui.choose("ADVANCED MANAGEMENT", [
            "Global System Health Check", "Complete Service Audit",
            "Account Database Integrity Check", "Configuration Backup and Migration",
            "Port Conflict Detector", "Network Diagnostics", "DNS Diagnostics",
            "SSL Diagnostics", "Xray Configuration Validator", "WebSocket Handshake Tester",
            "SSH Authentication Tester", "HTTP Custom Payload Tester",
            "Protocol Connectivity Tester", "Service Dependency Inspector", "Disk Cleanup",
            "Log Rotation", "Resource Optimisation", "Configuration Export",
            "Configuration Import", "System Update Checker", "Full System Repair",
            "Generate Support Report", "Advanced Settings",
        ])
        if choice is None:
            return
        handlers = [
            notify_health, service_audit, db_integrity, backup_migration, port_conflicts,
            network_diagnostics, dns_diag, ssl_diagnostics, xray_validator, ws_tester,
            ssh_tester, payload_tester, protocol_tester, dependency_inspector, disk_cleanup,
            log_rotation, resource_tuning, settings_export, settings_import, update_menu,
            repair_app, support, advanced_settings,
        ]
        handlers[choice - 1]()


@guarded("Service audit")
def service_audit() -> None:
    rows = diagnostics.full_report()
    for title, items in rows:
        ui.section(title)
        ui.table(["Item", "Value", "Extra"], items)


@guarded("Database integrity")
def db_integrity() -> None:
    ok, text = get_db().integrity()
    (ui.ok if ok else ui.error)(f"SQLite says: {text}")
    counts = get_db().stats()
    ui.table(["Protocol", "Rows"], [[k, str(v)] for k, v in counts.items()])
    for account in AccountStore().all("ssh"):
        if not metrics.user_exists(account.username):
            ui.warn(f"SSH account {account.username} has no Linux user.")
    from protocols import xray as xray_module

    if xray_module.installed():
        config_text = ""
        try:
            config_text = open(xray_module.config_path(), encoding="utf-8").read()
        except OSError:
            pass
        for account in AccountStore().all():
            if account.protocol in ("vless", "vmess") and account.uuid not in config_text:
                ui.warn(f"{account.protocol}:{account.username} is not in the live config.")
            if account.protocol == "trojan" and account.secret not in config_text:
                ui.warn(f"trojan:{account.username} is not in the live config.")


@guarded("Backup and migration")
def backup_migration() -> None:
    backup_menu()


@guarded("Port conflicts")
def port_conflicts() -> None:
    rows = diagnostics.port_conflicts()
    ui.table(["Component", "Port", "Result", "Detail"],
             [[r["name"], str(r["port"]), "ok" if r["ok"] else "CONFLICT", r["detail"]]
              for r in rows])


@guarded("Network diagnostics")
def network_diagnostics() -> None:
    rows = []
    for host, port in (("1.1.1.1", 53), ("8.8.8.8", 53), ("github.com", 443)):
        import socket as socket_module

        start = time.time()
        try:
            socket_module.create_connection((host, port), timeout=4).close()
            rows.append([host, str(port), "ok", f"{int((time.time()-start)*1000)} ms"])
        except OSError as exc:
            rows.append([host, str(port), "FAIL", str(exc)])
    ui.table(["Host", "Port", "Result", "Detail"], rows)
    speed = metrics.net_speed(1.0)
    ui.key_values([("Interface", speed["interface"]),
                   ("Download", ui.human_bytes(speed["rx_rate"]) + "/s"),
                   ("Upload", ui.human_bytes(speed["tx_rate"]) + "/s")])


@guarded("SSL diagnostics")
def ssl_diagnostics() -> None:
    from domains import manager as domains

    rows = domains.diagnostics()
    ui.table(["Check", "Result", "Detail"],
             [[r["name"], "ok" if r["ok"] else "FAIL", r["detail"]] for r in rows])
    for cert in __import__("domains.tls", fromlist=["tls"]).list_certificates():
        ui.safe_print(f"  {cert['domains']:<40}{cert['expiry']}")


@guarded("Xray validator")
def xray_validator() -> None:
    if not xray.installed():
        ui.error("Xray is not installed.")
        return
    result = xray.validate()
    (ui.ok if result.ok else ui.error)((result.out or result.err).strip() or "no output")


@guarded("WebSocket tester")
def ws_tester() -> None:
    result = diagnostics.ws_handshake_test()
    (ui.ok if result["ok"] else ui.error)(result["detail"])
    if ui.confirm("Also test the HTTP Custom payload through port 80?", False):
        host, _ = __import__("accounts.manager", fromlist=["manager"]).public_host()
        cfg = config_module.load()
        payload = diagnostics.http_payload_test(host or "127.0.0.1",
                                                 cfg.get("ssh_ws.path", "/sshws"), 80)
        (ui.ok if payload["ok"] else ui.error)(payload["detail"])


@guarded("SSH tester")
def ssh_tester() -> None:
    result = diagnostics.ssh_banner_test()
    (ui.ok if result["ok"] else ui.error)(result["detail"])
    ui.info("A full password login cannot be tested from inside the menu. "
            "Use a second terminal with: ssh -p <port> <user>@<host>")


@guarded("Payload tester")
def payload_tester() -> None:
    from accounts.manager import public_host

    cfg = config_module.load()
    host, _ = public_host()
    path = cfg.get("ssh_ws.path", "/sshws")
    ui.info(f"Host: {host}   Path: {path}")
    port = ui.ask_int("Port to test", int(cfg.get("ssh_ws.public_port") or 80), 1, 65535)
    result = diagnostics.http_payload_test(host or "127.0.0.1", path, port)
    ui.safe_print(result["payload"])
    (ui.ok if result["ok"] else ui.error)(result["detail"])


@guarded("Protocol tester")
def protocol_tester() -> None:
    choice = ui.choose("Test which protocol?", ["VLESS", "VMess", "Trojan", "Shadowsocks"])
    if choice is None:
        return
    protocol = ["vless", "vmess", "trojan", "shadowsocks"][choice - 1]
    account = pick_account(protocol)
    if not account:
        return
    ui.info("Starting a local Xray client and sending a real request. Please wait.")
    result = diagnostics.protocol_loopback_test(protocol, account.username)
    (ui.ok if result["ok"] else ui.error)(result["detail"])


@guarded("Service dependencies")
def dependency_inspector() -> None:
    rows = []
    for name, health_info in (("Xray", xray.status()), ("Bridge", wsbridge.service_status()),
                              ("Dropbear", dropbear.status())):
        rows.append([name, health_info["state"], health_info.get("detail", "")])
    ui.table(["Service", "State", "Detail"], rows)


@guarded("Disk cleanup")
def disk_cleanup() -> None:
    ui.key_values([("Disk before", ui.human_bytes(metrics.disk("/")["available"]) + " free")])
    if not confirm_destructive("Remove old package files and journal entries older than 14 days?"):
        return
    run(["apt-get", "clean"], timeout=120)
    run(["journalctl", "--vacuum-time=14d"], timeout=120)
    ui.ok(f"Disk after: {ui.human_bytes(metrics.disk('/')['available'])} free")


@guarded("Log rotation")
def log_rotation() -> None:
    from core import service as service_module

    content = (
        f"{paths.LOG_DIR}/*.log {{\n"
        "    weekly\n    rotate 8\n    compress\n    delaycompress\n    missingok\n"
        "    notifempty\n    create 0640 root adm\n}\n"
    )
    target = "/etc/logrotate.d/veltrix"
    try:
        with open(target, "w", encoding="utf-8") as handle:
            handle.write(content)
        ui.ok(f"Log rotation written to {target}")
    except OSError as exc:
        ui.error(f"Cannot write the logrotate file: {exc}")


@guarded("Resource optimisation")
def resource_tuning() -> None:
    from core import service as service_module

    if not confirm_destructive("Apply the kernel tuning file (BBR, file limits)?"):
        return
    content = (
        "# Managed by DEIZZEN VELTRIX\n"
        "net.core.default_qdisc=fq\n"
        "net.ipv4.tcp_congestion_control=bbr\n"
        "net.core.somaxconn=4096\n"
        "fs.file-max=1000000\n"
    )
    path = "/etc/sysctl.d/99-veltrix.conf"
    try:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
    except OSError as exc:
        ui.error(str(exc))
        return
    result = run(["sysctl", "--system"], timeout=60)
    (ui.ok if result.ok else ui.error)("Kernel settings applied.")


@guarded("Advanced settings")
def advanced_settings() -> None:
    cfg = config_module.load()
    ui.key_values([("Quota enforcement", cfg.get("traffic.enforce_quota")),
                   ("Auto-delete expired", cfg.get("ssh.auto_delete_expired")),
                   ("Traffic keep days", cfg.get("traffic.keep_days"))])
    choice = ui.choose("Advanced settings", [
        "Turn auto-delete of expired accounts on", "Turn it off",
        "Change the traffic history length",
    ])
    if choice is None:
        return
    if choice == 1:
        cfg.set("ssh.auto_delete_expired", True)
        cfg.save()
        ui.warn("Expired accounts will now be deleted, not only locked.")
    elif choice == 2:
        cfg.set("ssh.auto_delete_expired", False)
        cfg.save()
        ui.ok("Expired accounts are locked, not deleted.")
    else:
        days = ui.ask_int("Keep traffic history (days)", int(cfg.get("traffic.keep_days", 180)),
                          7, 3650)
        cfg.set("traffic.keep_days", days)
        cfg.save()
        ui.ok("Saved.")
