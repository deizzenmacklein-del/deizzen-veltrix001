"""The main menu: dashboard first, then every management section."""

import os

from core import paths, ui
from dashboard import render as dashboard
from menus import centers_a, centers_b, maintenance_menu, payload_menu, protocol_menu
from menus import ssh_menu, system_menu
from menus import common as menu_common

OPTIONS = [
    ("SSH Account Management", lambda: ssh_menu.menu()),
    ("VLESS Account Management", lambda: protocol_menu.account_menu("vless")),
    ("VMess Account Management", lambda: protocol_menu.account_menu("vmess")),
    ("Trojan Account Management", lambda: protocol_menu.account_menu("trojan")),
    ("Shadowsocks Management", lambda: protocol_menu.account_menu("shadowsocks")),
    ("Protocol Management", lambda: protocol_menu.management()),
    ("Domain & Subdomain Management", lambda: system_menu.domain_menu()),
    ("Traffic & Bandwidth Management", lambda: system_menu.traffic_menu()),
    ("Online Users & Connection Monitoring", lambda: system_menu.online_menu()),
    ("Server Management", lambda: system_menu.server_menu()),
    ("Security Management", lambda: system_menu.security_menu()),
    ("Backup & Recovery", lambda: maintenance_menu.backup_menu()),
    ("DNS Management", lambda: system_menu.dns_menu()),
    ("Installation & Maintenance", lambda: maintenance_menu.installation_menu()),
    ("Logs & Diagnostics", lambda: maintenance_menu.logs_menu()),
    ("Notifications & Reports", lambda: maintenance_menu.notify_menu()),
    ("System Settings", lambda: maintenance_menu.settings_menu()),
    ("Server Message (login text)", lambda: maintenance_menu.message_menu()),
    ("Update & Upgrade Management", lambda: maintenance_menu.update_menu()),
    ("Advanced Management", lambda: maintenance_menu.advanced_menu()),
    ("Payload Generator Studio", lambda: payload_menu.menu()),
    ("Linux Administration Center", lambda: centers_a.linux_menu()),
    ("Reverse Proxy & Application Gateway", lambda: centers_a.proxy_menu()),
    ("Application Deployment Center", lambda: centers_a.apps_menu()),
    ("Multi-Server Management Center", lambda: centers_a.multiserver_menu()),
    ("API & Integration Center", lambda: centers_a.api_menu()),
    ("Database Management Center", lambda: centers_a.database_menu()),
    ("Configuration & Template Center", lambda: centers_b.templates_menu()),
    ("Reseller & Delegated Administration", lambda: centers_b.reseller_menu()),
    ("Service Plans & Packages Center", lambda: centers_b.packages_menu()),
    ("License & System Identity Center", lambda: centers_b.identity_menu()),
    ("Maintenance & Announcement Center", lambda: centers_b.announcement_menu()),
    ("Version & Release Management Center", lambda: centers_b.version_menu()),
    ("Automation Center", lambda: centers_b.automation_menu()),
    ("Service Control Center", lambda: centers_b.service_control_menu()),
    ("Administrator Management", lambda: centers_b.admins_menu()),
    ("Reports & Statistics", lambda: centers_b.reports_menu()),
    ("Uninstall & Cleanup", lambda: maintenance_menu.uninstall_menu()),
]


def menu_block() -> None:
    width = ui.term_width()
    ui.blank()
    ui.safe_print(ui.paint("+" + "-" * (width - 2) + "+", "primary"))
    ui.safe_print(ui.paint("| " + ui.pad("MAIN MENU", width - 4), "title", bold=True))
    ui.safe_print(ui.paint("+" + "-" * (width - 2) + "+", "primary"))
    for index, (label, _) in enumerate(OPTIONS, start=1):
        ui.safe_print(f"  {ui.paint(f'{index:>2}.', 'primary')} {label}")
    ui.safe_print(f"  {ui.paint(' S.', 'accent')} Search the menu")
    ui.safe_print(f"  {ui.paint(' R.', 'accent')} Refresh the dashboard")
    ui.safe_print(f"  {ui.paint(' 0.', 'muted')} Exit")


def search() -> None:
    text = ui.ask("Search the menu")
    if not text:
        return
    matches = [(index, label) for index, (label, _) in enumerate(OPTIONS, start=1)
               if text.lower() in label.lower()]
    if not matches:
        ui.info("No match.")
        return
    for index, label in matches:
        ui.safe_print(f"  {index:>2}. {label}")
    choice = ui.ask("Open a number (empty = back)")
    if not choice or not choice.isdigit():
        return
    number = int(choice)
    if 1 <= number <= len(OPTIONS):
        OPTIONS[number - 1][1]()


def loop(show_dashboard: bool = True) -> None:
    from administration import admins

    if not admins.gate():
        return
    if not os.geteuid() == 0:
        ui.warn("You are not root. Read-only entries work; changes will fail.")
    while True:
        if show_dashboard:
            try:
                dashboard.render(interactive=True)
            except Exception as exc:
                ui.error(f"The dashboard failed: {exc}")
        menu_block()
        raw = ui._read(f"{ui.paint('>', 'accent')} Select: ").strip()
        if raw in ("0", "q", "exit", "quit"):
            ui.blank()
            ui.safe_print(ui.paint("Goodbye.", "muted"))
            return
        if raw.lower() == "r":
            show_dashboard = True
            continue
        if raw.lower() == "s":
            search()
            show_dashboard = False
            continue
        if not raw.isdigit():
            ui.warn("Enter a menu number.")
            ui.pause()
            show_dashboard = False
            continue
        number = int(raw)
        if not 1 <= number <= len(OPTIONS):
            ui.warn("No such option.")
            ui.pause()
            show_dashboard = False
            continue
        label, handler = OPTIONS[number - 1]
        try:
            handler()
        except SystemExit:
            raise
        except KeyboardInterrupt:
            ui.blank()
            ui.info("Cancelled.")
            ui.pause()
        except Exception as exc:
            ui.error(f"{label} failed: {exc}")
            ui.pause()
        show_dashboard = number in (17, 18, 19, 31, 32, 33)


def run() -> None:
    loop(show_dashboard=True)
