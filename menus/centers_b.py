"""Templates, resellers, packages, identity, maintenance, version, automation,
service control, administrators and reports."""

import os
import time

from accounts.store import PROTOCOL_LABELS
from administration import admins
from administration import packages, reseller
from administration import systeminfo
from automation import center as automation
from backups import manager as backups
from core import config as config_module
from core import paths, service, ui
from core.db import get_db
from core.run import run, which
from maintenance import checks, expiry, uninstall, update
from menus.common import confirm_destructive, guarded, pick_account, require_root
from reports import summary
from templates import center as templates
from protocols import xray


# -- templates --------------------------------------------------------------

def templates_menu() -> None:
    while True:
        choice = ui.choose("CONFIGURATION & TEMPLATE CENTER", [
            "SSH Templates", "VLESS Templates", "VMess Templates", "Trojan Templates",
            "WebSocket Templates", "TLS Templates", "Nginx Templates", "Apache Templates",
            "Payload Templates", "Import Templates", "Export Templates",
            "Restore Previous Configuration", "All Templates",
        ])
        if choice is None:
            return
        kinds = ["ssh", "vless", "vmess", "trojan", "websocket", "tls", "nginx", "apache",
                 "payload"]
        if choice <= 9:
            template_kind(kinds[choice - 1])
        elif choice == 10:
            template_import()
        elif choice == 11:
            template_export()
        elif choice == 12:
            template_restore()
        else:
            template_all()


@guarded("Templates")
def template_kind(kind: str) -> None:
    rows = templates.list_templates(kind)
    if not rows:
        ui.info(f"No {kind} template yet.")
    else:
        ui.table(["Name", "Version", "Created"],
                 [[r["name"], r["version"],
                   time.strftime("%Y-%m-%d", time.localtime(r["created"]))] for r in rows])
    if not ui.confirm("Add or update a template?", False):
        return
    name = ui.ask("Name", f"{kind}.conf")
    if not name:
        return
    ui.info("Type the content. One empty line finishes it.")
    lines = []
    while True:
        line = ui._read("| ")
        if line == "":
            break
        lines.append(line)
    if lines:
        ok, message = templates.save(kind, name, "\n".join(lines))
        (ui.ok if ok else ui.error)(message)


@guarded("All templates")
def template_all() -> None:
    rows = templates.list_templates()
    if not rows:
        ui.info("No template yet. Use Import or add one from a kind menu.")
        return
    ui.table(["Kind", "Name", "Version"],
             [[r["kind"], r["name"], r["version"]] for r in rows])


@guarded("Import templates")
def template_import() -> None:
    path = ui.ask("File", str(paths.ETC / "templates-export.json"))
    if path:
        ok, message = templates.import_all(path)
        (ui.ok if ok else ui.error)(message)


@guarded("Export templates")
def template_export() -> None:
    path = ui.ask("File", str(paths.ETC / "templates-export.json"))
    if path:
        ok, message = templates.export_all(path)
        (ui.ok if ok else ui.error)(message)


@guarded("Restore template")
def template_restore() -> None:
    rows = templates.list_templates()
    if not rows:
        ui.info("No template yet.")
        return
    pick = ui.choose("Which template?", [f"{r['kind']}/{r['name']}" for r in rows])
    if not pick:
        return
    item = rows[pick - 1]
    versions = templates.versions(item["kind"], item["name"])
    pick_version = ui.choose("Which version?", [f"version {v}" for v in versions])
    if not pick_version:
        return
    target = ui.ask("Write it to this file", str(paths.ETC / "restored" / item["name"]))
    if target:
        ok, message = templates.restore_to(item["kind"], item["name"],
                                           versions[pick_version - 1], target)
        (ui.ok if ok else ui.error)(message)


# -- resellers --------------------------------------------------------------

def reseller_menu() -> None:
    while True:
        choice = ui.choose("RESELLER & DELEGATED ADMINISTRATION", [
            "Create Reseller", "List Resellers", "View Reseller Details", "Edit Reseller",
            "Suspend Reseller", "Reactivate Reseller", "Delete Reseller",
            "Assign Account Permissions", "Set Account Limits", "Reseller Activity History",
            "Reseller Account Statistics", "Reseller Reports",
        ])
        if choice is None:
            return
        [reseller_create, reseller_list, reseller_details, reseller_edit, reseller_suspend,
         reseller_reactivate, reseller_delete, reseller_assign, reseller_limits,
         reseller_activity, reseller_stats, reseller_reports][choice - 1]()


def _pick_reseller():
    rows = reseller.all_resellers()
    if not rows:
        ui.info("No reseller yet.")
        return None
    pick = ui.choose("Choose a reseller",
                     [f"{r['username']}  ({'active' if r['active'] else 'suspended'}, "
                      f"{len(reseller.accounts_of(r['id']))} account(s))" for r in rows])
    return None if pick is None else rows[pick - 1]


@guarded("Create reseller")
def reseller_create() -> None:
    name = ui.ask("Reseller name")
    if not name:
        return
    limit = ui.ask_int("Account limit (0 = unlimited)", 0, 0, 100000)
    ok, message = reseller.create(name, limit)
    (ui.ok if ok else ui.error)(message)


@guarded("List resellers")
def reseller_list() -> None:
    rows = reseller.all_resellers()
    if not rows:
        ui.info("No reseller yet.")
        return
    ui.table(["Name", "State", "Limit", "Accounts", "Note"],
             [[r["username"], "active" if r["active"] else "suspended",
               r["limit_accounts"] or "unlimited", len(reseller.accounts_of(r["id"])),
               r["note"][:20]] for r in rows])


@guarded("Reseller details")
def reseller_details() -> None:
    row = _pick_reseller()
    if not row:
        return
    ui.key_values([("Name", row["username"]), ("State", "active" if row["active"] else "suspended"),
                   ("Limit", row["limit_accounts"] or "unlimited"),
                   ("Note", row["note"] or "-")])
    accounts = reseller.accounts_of(row["id"])
    if accounts:
        ui.table(["Protocol", "Username", "Status", "Expiry"],
                 [[a["protocol"], a["username"], a["status"], a["expiry"]] for a in accounts])


@guarded("Edit reseller")
def reseller_edit() -> None:
    row = _pick_reseller()
    if not row:
        return
    limit = ui.ask_int("New account limit (0 = unlimited)", int(row["limit_accounts"]), 0, 100000)
    note = ui.ask("Note", row["note"] or "", allow_empty=True)
    ok = reseller.update(row["username"], limit, note)
    (ui.ok if ok else ui.error)("Updated." if ok else "Nothing changed.")


@guarded("Suspend reseller")
def reseller_suspend() -> None:
    row = _pick_reseller()
    if not row:
        return
    if not confirm_destructive(f"Suspend {row['username']} and disable their accounts?"):
        return
    ok, message = reseller.suspend(row["id"])
    (ui.ok if ok else ui.error)(message)


@guarded("Reactivate reseller")
def reseller_reactivate() -> None:
    row = _pick_reseller()
    if not row:
        return
    ok, message = reseller.reactivate(row["id"])
    (ui.ok if ok else ui.error)(message)


@guarded("Delete reseller")
def reseller_delete() -> None:
    row = _pick_reseller()
    if not row:
        return
    if not confirm_destructive(f"Delete {row['username']}? Their accounts stay on the server."):
        return
    ok, message = reseller.delete(row["id"])
    (ui.ok if ok else ui.error)(message)


@guarded("Assign account")
def reseller_assign() -> None:
    row = _pick_reseller()
    if not row:
        return
    account = pick_account()
    if not account:
        return
    ok, message = reseller.assign(row["id"], account.protocol, account.username)
    (ui.ok if ok else ui.error)(message)


@guarded("Set limits")
def reseller_limits() -> None:
    row = _pick_reseller()
    if not row:
        return
    limit = ui.ask_int("Account limit (0 = unlimited)", int(row["limit_accounts"]), 0, 100000)
    reseller.update(row["username"], limit, None)
    ui.ok(f"Limit is now {limit or 'unlimited'}.")


@guarded("Reseller activity")
def reseller_activity() -> None:
    rows = get_db().recent_events(30, module="reseller")
    ui.table(["Time", "Action", "Result", "Detail"],
             [[time.strftime("%m-%d %H:%M", time.localtime(r["ts"])), r["action"],
               r["result"], r["detail"][:50]] for r in rows])


@guarded("Reseller statistics")
def reseller_stats() -> None:
    for such in summary.reseller_statistics():
        ui.safe_print("  " + "  ".join(str(x) for x in such))


@guarded("Reseller report")
def reseller_reports() -> None:
    ui.safe_print(summary.export_section("resellers"))


# -- packages ---------------------------------------------------------------

def packages_menu() -> None:
    while True:
        choice = ui.choose("SERVICE PLANS & PACKAGES CENTER", [
            "Create Package", "List Packages", "Edit Package", "Delete Package",
            "Assign Package", "Package Validity", "Connection Limits", "Traffic Quotas",
            "Protocol Availability", "Package Statistics", "Package Migration",
        ])
        if choice is None:
            return
        [package_create, package_list, package_edit, package_delete, package_assign,
         package_validity, package_sessions, package_quotas, package_protocols,
         package_stats, package_migration][choice - 1]()


@guarded("Create package")
def package_create() -> None:
    name = ui.ask("Package name")
    if not name:
        return
    days = ui.ask_int("Days", 30, 1, 3650)
    sessions = ui.ask_int("Sessions per SSH account", 1, 0, 100)
    quota = ui.ask_int("Traffic quota in GB (0 = unlimited)", 0, 0, 1000000)
    ui.info("Protocols: ssh, vless, vmess, trojan, shadowsocks")
    protocols = (ui.ask("Protocols (comma separated)", "ssh") or "ssh").split(",")
    ok, message = packages.create(name, days, sessions, quota,
                                  [p.strip() for p in protocols if p.strip()])
    (ui.ok if ok else ui.error)(message)


@guarded("List packages")
def package_list() -> None:
    rows = packages.all_packages()
    if not rows:
        ui.info("No package yet.")
        return
    ui.table(["Name", "Days", "Sessions", "Quota GB", "Protocols"],
             [[r["name"], r["days"], r["sessions"], r["quota_gb"] or "unlimited",
               ",".join(r["protocol_list"])] for r in rows])


def _pick_package():
    rows = packages.all_packages()
    if not rows:
        ui.info("No package yet.")
        return None
    pick = ui.choose("Choose a package", [r["name"] for r in rows])
    return None if pick is None else rows[pick - 1]


@guarded("Edit package")
def package_edit() -> None:
    row = _pick_package()
    if not row:
        return
    days = ui.ask_int("Days", int(row["days"]), 1, 3650)
    quota = ui.ask_int("Quota GB (0 = unlimited)", int(row["quota_gb"]), 0, 1000000)
    packages.update(row["name"], days=days, quota_gb=quota)
    ui.ok("Package updated.")


@guarded("Delete package")
def package_delete() -> None:
    row = _pick_package()
    if not row:
        return
    if not confirm_destructive(f"Delete package {row['name']}?"):
        return
    ok, message = packages.delete(row["name"])
    (ui.ok if ok else ui.error)(message)


@guarded("Assign package")
def package_assign() -> None:
    row = _pick_package()
    if not row:
        return
    account = pick_account()
    if not account:
        return
    ok, message = packages.assign(row["name"], account.protocol, account.username)
    (ui.ok if ok else ui.error)(message)


@guarded("Package validity")
def package_validity() -> None:
    rows = packages.all_packages()
    ui.table(["Package", "Validity", "Quota", "Sessions"],
             [[r["name"], f"{r['days']} days",
               f"{r['quota_gb']} GB" if r["quota_gb"] else "unlimited",
               r["sessions"] or "unlimited"] for r in rows])


@guarded("Connection limits")
def package_sessions() -> None:
    cfg = config_module.load()
    ui.info(f"The current limit is {cfg.get('ssh.per_account_sessions')} session(s) per account.")
    if ui.confirm("Change it for every account?", False):
        limit = ui.ask_int("Sessions per account", int(cfg.get("ssh.per_account_sessions", 1)),
                           0, 100)
        cfg.set("ssh.per_account_sessions", limit)
        cfg.save()
        from ssh import users

        info = users.apply_session_policy(limit or 1)
        (ui.ok if info["written"] else ui.error)(info["detail"])


@guarded("Traffic quotas")
def package_quotas() -> None:
    from networking import traffic

    for row in traffic.quota_report():
        ui.safe_print(f"  {row['protocol']:<12}{row['username']:<20}"
                      f"{ui.human_bytes(row['used']):<12}"
                      f"{'unlimited' if not row['quota'] else str(row['quota'] // 1024**3) + ' GB'}")


@guarded("Protocol availability")
def package_protocols() -> None:
    cfg = config_module.load()
    for key, value in cfg.protocols().items():
        ui.safe_print(f"  {key:<14}{'on' if value.get('enabled') else 'off':<6}"
                      f"port {value.get('port')}")


@guarded("Package statistics")
def package_stats() -> None:
    rows = packages.usage()
    if not rows:
        ui.info("No account carries a package tag yet.")
        return
    ui.table(["Package", "Accounts"], [[r["package"] or "?", r["c"]] for r in rows])


@guarded("Package migration")
def package_migration() -> None:
    ui.info("Package assignment changes expiry and quota only. Accounts never move.")
    package_assign()


# -- identity and license ---------------------------------------------------

def identity_menu() -> None:
    while True:
        choice = ui.choose("LICENSE & SYSTEM IDENTITY CENTER", [
            "System Identity", "Installation Information", "License Activation",
            "License Verification", "License Status", "License Expiry", "System Version",
            "Configuration Export", "Installation ID",
        ])
        if choice is None:
            return
        [identity_show, installation_info, license_activate, license_verify, license_status,
         license_expiry, version_show, config_export, install_id][choice - 1]()


@guarded("System identity")
def identity_show() -> None:
    ui.key_values(systeminfo.installation_info())


@guarded("Installation information")
def installation_info() -> None:
    identity_show()


@guarded("License activation")
def license_activate() -> None:
    path = ui.ask("License file")
    if path:
        ok, message = systeminfo.activate_license(path)
        (ui.ok if ok else ui.error)(message)


@guarded("License verification")
def license_verify() -> None:
    ok, message = systeminfo.verify_license()
    (ui.ok if ok else ui.error)(message)


@guarded("License status")
def license_status() -> None:
    state = systeminfo.license_state()
    ok, message = systeminfo.verify_license()
    ui.key_values([("Record", "present" if state["present"] else "none"),
                   ("Valid", state["valid"]), ("Note", state["note"] or "-")])
    (ui.ok if ok else ui.warn)(message)


@guarded("License expiry")
def license_expiry() -> None:
    state = systeminfo.license_state()
    ui.info(f"Expiry: {state['expiry'] or 'not set'} ({state['days']} day(s))")


@guarded("System version")
def version_show() -> None:
    info = update.check()
    ui.key_values([("Version", info["version"]), ("Detail", info["detail"])])


@guarded("Configuration export")
def config_export() -> None:
    target = paths.ETC / f"config-{time.strftime('%Y%m%d-%H%M%S')}.json"
    target.write_text(config_module.load().to_json())
    target.chmod(0o600)
    ui.ok(f"Written to {target}")


@guarded("Installation ID")
def install_id() -> None:
    ui.safe_print(systeminfo.system_id())
    ui.info("Send this ID with a license request. It contains no secret.")


# -- maintenance and announcements ------------------------------------------

def announcement_menu() -> None:
    while True:
        state = systeminfo.maintenance_mode()
        ui.header("MAINTENANCE & ANNOUNCEMENT CENTER",
                  f"maintenance mode: {'ON' if state else 'off'}")
        choice = ui.choose("Maintenance", [
            "Enable Maintenance Mode", "Disable Maintenance Mode", "Create Announcement",
            "Edit Announcement", "Schedule Maintenance", "Maintenance History",
            "Administrator Notifications", "Service Maintenance Status",
        ])
        if choice is None:
            return
        [maintenance_on, maintenance_off, announcement_create, announcement_edit,
         maintenance_schedule, maintenance_history, notification_admins,
         maintenance_status][choice - 1]()


@guarded("Maintenance on")
def maintenance_on() -> None:
    if not require_root():
        return
    text = ui.ask("Message for visitors", systeminfo.announcement() or "")
    ok, message = systeminfo.set_maintenance(True, text or "")
    (ui.ok if ok else ui.error)(message)


@guarded("Maintenance off")
def maintenance_off() -> None:
    ok, message = systeminfo.set_maintenance(False)
    (ui.ok if ok else ui.error)(message)


@guarded("Create announcement")
def announcement_create() -> None:
    ui.info("Type the announcement. One empty line finishes it.")
    lines = []
    while True:
        line = ui._read("| ")
        if line == "":
            break
        lines.append(line)
    if lines:
        ok, message = systeminfo.set_announcement("\n".join(lines))
        (ui.ok if ok else ui.error)(message)


@guarded("Edit announcement")
def announcement_edit() -> None:
    current = systeminfo.announcement()
    ui.safe_print(current or "(empty)")
    if not ui.confirm("Replace it?", False):
        return
    announcement_create()


@guarded("Schedule maintenance")
def maintenance_schedule() -> None:
    from system import linuxadmin

    when = ui.ask("When (5 cron fields)", "0 3 * * 0")
    if not when:
        return
    ok, message = linuxadmin.add_cron(
        "maintenance", when,
        "/usr/local/bin/veltrix maintenance on --message 'Scheduled maintenance'")
    (ui.ok if ok else ui.error)(message)


@guarded("Maintenance history")
def maintenance_history() -> None:
    rows = systeminfo.history(20)
    ui.table(["Time", "Action", "Result", "Detail"],
             [[time.strftime("%m-%d %H:%M", time.localtime(r["ts"])), r["action"],
               r["result"], r["detail"][:40]] for r in rows])


@guarded("Notify administrators")
def notification_admins() -> None:
    text = ui.ask("Message")
    if not text:
        return
    from notifications import notify

    ok, message = notify.send(text)
    (ui.ok if ok else ui.error)(message)


@guarded("Maintenance status")
def maintenance_status() -> None:
    ui.key_values([("Maintenance mode", systeminfo.maintenance_mode()),
                   ("Announcement", systeminfo.announcement()[:80] or "-"),
                   ("Web page", str(systeminfo.WEB_INDEX))])


# -- version and release ----------------------------------------------------

def version_menu() -> None:
    while True:
        choice = ui.choose("VERSION & RELEASE MANAGEMENT", [
            "Current Version", "Check for Updates", "Release History", "Changelog",
            "Pre-Update Backup", "Update Application", "Verify Update", "Rollback Version",
            "Update Logs",
        ])
        if choice is None:
            return
        [version_show, update_check, release_history, changelog, pre_update_backup,
         update_apply, verify_update, rollback, update_logs][choice - 1]()


@guarded("Check updates")
def update_check() -> None:
    info = update.check()
    ui.key_values([("Version", info["version"]), ("Git", info["git"]),
                   ("Update available", info["update"]), ("Detail", info["detail"])])


@guarded("Release history")
def release_history() -> None:
    if not update.is_git_checkout():
        ui.info("This copy has no git history.")
        return
    result = run(["git", "-C", str(update.ROOT), "log", "--oneline", "-15"], timeout=60)
    ui.safe_print(result.out or result.err)


@guarded("Changelog")
def changelog() -> None:
    path = paths.OPT / "CHANGELOG.md"
    try:
        ui.safe_print(path.read_text()[:4000])
    except OSError:
        ui.info("No changelog is installed.")


@guarded("Pre-update backup")
def pre_update_backup() -> None:
    ok, info = backups.create("config", note="pre-update")
    (ui.ok if ok else ui.error)(info.get("path") or info.get("error", "failed"))


@guarded("Update application")
def update_apply() -> None:
    if not confirm_destructive("Update the files from the git remote?"):
        return
    pre_update_backup()
    ok, message = update.apply()
    (ui.ok if ok else ui.error)(message)


@guarded("Verify update")
def verify_update() -> None:
    ok, message = checks.validate_config()
    rows = message if isinstance(message, str) else ""
    run_result = run(["/usr/bin/python3", str(paths.OPT / "veltrix.py"), "version"], timeout=30)
    ui.info((run_result.out or run_result.err).strip())
    ui.info("The configuration was validated by Installation & Maintenance.")


@guarded("Rollback version")
def rollback() -> None:
    if not update.is_git_checkout():
        ui.error("No git history to roll back to.")
        return
    if not confirm_destructive("Move the code back one commit?"):
        return
    result = run(["git", "-C", str(update.ROOT), "reset", "--hard", "HEAD~1"], timeout=120)
    if result.ok:
        checks.repair()
    (ui.ok if result.ok else ui.error)("Rolled back one commit." if result.ok
                                       else (result.err or "").strip())


@guarded("Update logs")
def update_logs() -> None:
    rows = get_db().recent_events(20, module="update")
    ui.table(["Time", "Action", "Result"],
             [[time.strftime("%m-%d %H:%M", time.localtime(r["ts"])), r["action"], r["result"]]
              for r in rows])


# -- automation -------------------------------------------------------------

def automation_menu() -> None:
    while True:
        choice = ui.choose("AUTOMATION CENTER", [
            "Show All Tasks", "Install a Task Timer", "Stop a Task", "Run a Task Now",
            "Task History", "Automation Settings",
        ])
        if choice is None:
            return
        [automation_list, automation_install, automation_stop, automation_run,
         automation_history, automation_settings][choice - 1]()


@guarded("Automation tasks")
def automation_list() -> None:
    rows = automation.status()
    ui.table(["Task", "Schedule", "Timer", "Active", "Last run", "Result"],
             [[r["name"], r["schedule"], r["timer"], "yes" if r["active"] else "no",
               time.strftime("%m-%d %H:%M", time.localtime(r["last_run"]))
               if r["last_run"] else "-", r["last_result"][:30]] for r in rows])


def _pick_task():
    keys = list(automation.TASKS)
    pick = ui.choose("Task", [automation.TASKS[k][0] for k in keys])
    return None if pick is None else keys[pick - 1]


@guarded("Install task")
def automation_install() -> None:
    key = _pick_task()
    if key:
        ok, message = automation.install(key)
        (ui.ok if ok else ui.error)(message)


@guarded("Stop task")
def automation_stop() -> None:
    key = _pick_task()
    if key:
        ok, message = automation.disable(key)
        (ui.ok if ok else ui.error)(message)


@guarded("Run task")
def automation_run() -> None:
    key = _pick_task()
    if key:
        ok, message = automation.run_task(key, notify=False)
        (ui.ok if ok else ui.error)(message)


@guarded("Task history")
def automation_history() -> None:
    rows = automation.history(20)
    ui.table(["Time", "Action", "Result", "Detail"],
             [[time.strftime("%m-%d %H:%M", time.localtime(r["ts"])), r["action"],
               r["result"], r["detail"][:40]] for r in rows])


@guarded("Automation settings")
def automation_settings() -> None:
    cfg = config_module.load()
    ui.key_values([("Expiry timer", expiry.timer_status()["active"]),
                   ("Traffic sample", f"{cfg.get('traffic.sample_seconds')} s"),
                   ("Backup hour", cfg.get("backup.hour")),
                   ("Quota enforcement", cfg.get("traffic.enforce_quota"))])
    ui.info("Each task runs from its own systemd timer, so a reboot is safe.")


# -- service control --------------------------------------------------------

def service_control_menu() -> None:
    while True:
        choice = ui.choose("SERVICE CONTROL CENTER", [
            "Start Managed Services", "Stop Managed Services", "Restart Managed Services",
            "Restart SSH", "Restart Xray", "Restart WebSocket", "Restart Nginx",
            "Restart Apache", "Service Dependency Checker", "Failed Service Recovery",
            "Service Health Report", "Service Logs",
        ])
        if choice is None:
            return
        [services_start, services_stop, services_restart, restart_ssh, restart_xray,
         restart_ws, restart_nginx, restart_apache, dependency_check, failed_recovery,
         health_report, service_logs][choice - 1]()


def _managed() -> list[str]:
    units = []
    for unit in ("ssh", "sshd", "dropbear", "stunnel4", paths.WS_UNIT, "xray", "nginx",
                 "apache2", "caddy", "veltrix-api"):
        if service.unit_exists(unit):
            units.append(unit)
    return units


@guarded("Start services")
def services_start() -> None:
    for unit in _managed():
        if service.state(unit) != "RUNNING":
            result = service.control(unit, "start")
            ui.safe_print(f"  {unit:<16}{'started' if result.ok else 'failed'}")


@guarded("Stop services")
def services_stop() -> None:
    ui.warn("This stops SSH too. Keep a console open.")
    if not confirm_destructive("Stop every managed service?"):
        return
    for unit in _managed():
        result = service.control(unit, "stop")
        ui.safe_print(f"  {unit:<16}{'stopped' if result.ok else 'failed'}")


@guarded("Restart services")
def services_restart() -> None:
    for unit in _managed():
        result = service.control(unit, "restart")
        ui.safe_print(f"  {unit:<16}{'restarted' if result.ok else 'failed'}")


def _restart(unit: str) -> None:
    if not service.unit_exists(unit):
        ui.error(f"{unit} is not installed.")
        return
    result = service.control(unit, "restart")
    (ui.ok if result.ok else ui.error)(f"{unit} restarted." if result.ok else result.err.strip())


@guarded("Restart SSH")
def restart_ssh() -> None:
    _restart("ssh" if service.unit_exists("ssh") else "sshd")


@guarded("Restart Xray")
def restart_xray() -> None:
    if xray.installed():
        ok, message = xray.rebuild()
        (ui.ok if ok else ui.error)(message)
    else:
        ui.error("Xray is not installed.")


@guarded("Restart WebSocket")
def restart_ws() -> None:
    _restart(paths.WS_UNIT)


@guarded("Restart Nginx")
def restart_nginx() -> None:
    _restart("nginx")


@guarded("Restart Apache")
def restart_apache() -> None:
    _restart("apache2")


@guarded("Dependencies")
def dependency_check() -> None:
    rows = []
    for unit in _managed():
        want = {"xray": [paths.WS_UNIT], "veltrix-ws": ["xray"],
                "nginx": [], "apache2": []}.get(unit, [])
        missing = [w for w in want if not service.is_active(w)]
        rows.append([unit, service.state(unit), ", ".join(missing) or "ok"])
    ui.table(["Unit", "State", "Missing dependency"], rows)


@guarded("Failed recovery")
def failed_recovery() -> None:
    broken = [u for u in _managed() if service.state(u) in ("ERROR", "STOPPED")]
    if not broken:
        ui.ok("No failed service.")
        return
    for unit in broken:
        result = service.control(unit, "restart")
        ui.safe_print(f"  {unit:<16}{'recovered' if result.ok else 'still failed'}")


@guarded("Health report")
def health_report() -> None:
    from monitoring import health

    result = health.run(notify=False)
    for row in result["checks"]:
        ui.safe_print(f"  {'ok  ' if row['ok'] else 'FAIL'}  {row['name']:<22}{row['detail']}")


@guarded("Service logs")
def service_logs() -> None:
    units = _managed()
    if not units:
        ui.info("No managed unit.")
        return
    pick = ui.choose("Unit", units)
    if pick:
        ui.safe_print(service.service_logs(units[pick - 1], 60))


# -- administrators ---------------------------------------------------------

def admins_menu() -> None:
    while True:
        choice = ui.choose("ADMINISTRATOR MANAGEMENT", [
            "Change Admin Password", "Create Administrator", "Edit Administrator",
            "Delete Administrator", "Administrator Permissions", "Login History",
            "Activity Logs", "Session Management", "Security Settings",
            "Two-Factor Authentication",
        ])
        if choice is None:
            return
        [admin_password, admin_create, admin_edit, admin_delete, admin_permissions,
         admin_logins, admin_activity, admin_sessions, admin_security, admin_2fa][choice - 1]()


def _pick_admin():
    rows = admins.list_admins()
    if not rows:
        ui.info("No administrator record yet. The menu runs as root.")
        return None
    pick = ui.choose("Administrator",
                     [f"{r['username']} ({r['role']}{'' if r['active'] else ', disabled'})"
                      for r in rows])
    return None if pick is None else rows[pick - 1]


@guarded("Change password")
def admin_password() -> None:
    username = admins.current()
    row = get_db().one("SELECT * FROM admins WHERE username=?", (username,))
    if not row:
        ui.info("You are not logged in as a named administrator.")
        return
    password = ui.ask("New password")
    if password:
        admins.set_password(username, password)
        ui.ok("Password changed.")


@guarded("Create administrator")
def admin_create() -> None:
    name = ui.ask("Username")
    if not name:
        return
    password = ui.ask("Password")
    if not password:
        return
    role = "owner" if ui.confirm("Make this the owner role?", False) else "admin"
    ok, message = admins.create(name, password, role)
    (ui.ok if ok else ui.error)(message)


@guarded("Edit administrator")
def admin_edit() -> None:
    row = _pick_admin()
    if not row:
        return
    choice = ui.choose("Change", ["Enable", "Disable", "Set a new password", "Change the role"])
    if choice is None:
        return
    if choice in (1, 2):
        admins.toggle(row["username"], choice == 1)
        ui.ok("State changed.")
    elif choice == 3:
        password = ui.ask("New password")
        if password:
            admins.set_password(row["username"], password)
            ui.ok("Password changed.")
    else:
        role = ui.ask("Role (owner or admin)", row["role"])
        get_db().execute("UPDATE admins SET role=? WHERE username=?", (role, row["username"]))
        ui.ok("Role changed.")


@guarded("Delete administrator")
def admin_delete() -> None:
    row = _pick_admin()
    if not row:
        return
    if not confirm_destructive(f"Delete {row['username']}?"):
        return
    ok, message = admins.delete(row["username"])
    (ui.ok if ok else ui.error)(message)


@guarded("Permissions")
def admin_permissions() -> None:
    rows = admins.list_admins()
    ui.table(["Name", "Role", "Active", "2FA"],
             [[r["username"], r["role"], "yes" if r["active"] else "no",
               "on" if r["totp"] else "off"] for r in rows])
    ui.info("Only root and a named owner can change server settings.")


@guarded("Login history")
def admin_logins() -> None:
    rows = admins.history(30)
    ui.table(["Time", "User", "Result", "Remote"],
             [[time.strftime("%m-%d %H:%M", time.localtime(r["ts"])), r["username"],
               r["result"], r["remote"] or "-"] for r in rows])


@guarded("Activity logs")
def admin_activity() -> None:
    rows = get_db().recent_events(30)
    ui.table(["Time", "Module", "Action", "Result"],
             [[time.strftime("%m-%d %H:%M", time.localtime(r["ts"])), r["module"],
               r["action"], r["result"]] for r in rows])


@guarded("Sessions")
def admin_sessions() -> None:
    from ssh import sessions as ssh_sessions

    for row in ssh_sessions.sessions():
        ui.safe_print(f"  {row.user:<16}{row.tty:<8}{row.host or 'local':<20}{row.duration}")


@guarded("Security settings")
def admin_security() -> None:
    from security import audit as security_audit

    for row in security_audit.checklist():
        ui.safe_print(f"  {'ok  ' if row['ok'] else 'WARN'}  {row['name']:<24}{row['detail']}")


@guarded("Two-factor")
def admin_2fa() -> None:
    row = _pick_admin()
    if not row:
        return
    if row["totp"]:
        if ui.confirm("Turn two-factor off for this administrator?", False):
            admins.disable_totp(row["username"])
            ui.ok("Two-factor is off.")
        return
    ok, secret = admins.enable_totp(row["username"])
    if not ok:
        ui.error(secret)
        return
    ui.warn("Add this secret to an authenticator app:")
    ui.safe_print("  " + secret)
    code = ui.ask("Enter the current 6-digit code to confirm")
    if admins.verify_totp(secret, code or ""):
        ui.ok("Two-factor is on.")
    else:
        admins.disable_totp(row["username"])
        ui.error("Wrong code. Two-factor was not enabled.")


# -- reports ----------------------------------------------------------------

def reports_menu() -> None:
    while True:
        choice = ui.choose("REPORTS AND STATISTICS", [
            "Total Accounts Report", "Active Accounts", "Expired Accounts", "Online Users",
            "Protocol Usage", "Traffic Consumption", "Server Performance",
            "Service Availability", "Security Events", "Backup History",
            "Reseller Statistics", "Export Reports",
        ])
        if choice is None:
            return
        keys = ["totals", "totals", "expired", "online", "protocol", "traffic", "performance",
                "availability", "security", "backups", "resellers"]
        if choice <= len(keys):
            report_section(keys[choice - 1])
        else:
            export_reports()


@guarded("Report")
def report_section(key: str) -> None:
    title, headers, rows = summary.section(key)
    ui.section(title)
    if not rows:
        ui.info("No data for this report.")
        return
    ui.table(headers, rows)
    target = summary.export_section(key)
    ui.info(f"CSV: {target}")


@guarded("Export reports")
def export_reports() -> None:
    path = summary.export_all()
    ui.ok(f"All reports written to {path}")
