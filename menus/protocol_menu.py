"""VLESS, VMess, Trojan, Shadowsocks and the protocol centre."""

import json

from accounts.manager import Manager
from accounts.store import AccountStore, PROTOCOL_LABELS
from core import config as config_module
from core import service, ui
from menus.common import (ask_days, ask_quota, confirm_destructive, guarded,
                          pick_account, require_root, show_card, success)
from networking import online, traffic
from protocols import links, wsbridge, xray

CONFIG_KEY = {"vless": "vless_ws", "vmess": "vmess_ws", "trojan": "trojan_ws",
              "shadowsocks": "shadowsocks"}


def account_menu(protocol: str) -> None:
    label = PROTOCOL_LABELS[protocol]
    while True:
        options = [
            f"Create {label} Account",
            f"List {label} Accounts",
            "View Account Details",
            "Renew Account",
            "Disable Account",
            "Enable Account",
            "Delete Account",
            "Search Account",
            "View Active Connections",
            f"{label} Configuration",
        ]
        if protocol == "vless":
            options.append("VLESS Transport (WebSocket / gRPC)")
        options += [
            "Generate Connection Link",
            "Generate Client Configuration",
            "Account Statistics",
        ]
        choice = ui.choose(f"{label.upper()} ACCOUNT MANAGEMENT", options)
        if choice is None:
            return
        name = options[choice - 1]
        if name.startswith("Create"):
            create(protocol)
        elif name.startswith("List"):
            list_accounts(protocol)
        elif name == "View Account Details":
            details(protocol)
        elif name == "Renew Account":
            renew(protocol)
        elif name == "Disable Account":
            toggle(protocol, disable=True)
        elif name == "Enable Account":
            toggle(protocol, disable=False)
        elif name == "Delete Account":
            delete(protocol)
        elif name == "Search Account":
            search(protocol)
        elif name == "View Active Connections":
            connections(protocol)
        elif name.endswith("Configuration"):
            configuration(protocol)
        elif name.startswith("VLESS Transport"):
            transport_menu()
        elif name == "Generate Connection Link":
            show_link(protocol)
        elif name == "Generate Client Configuration":
            show_client(protocol)
        else:
            statistics(protocol)


@guarded("Create protocol account")
def create(protocol: str) -> None:
    if not require_root():
        return
    label = PROTOCOL_LABELS[protocol]
    ui.header(f"Create {label} Account", "DEIZZEN VELTRIX")
    username = ui.ask("Username")
    if not username:
        return
    days = ask_days()
    quota = ask_quota()
    manager = Manager()
    result = manager.create_protocol(protocol, username, days, quota)
    account = result["account"]
    show_card(manager.protocol_card(account))
    ui.info(result["xray"])
    success()


@guarded("List accounts")
def list_accounts(protocol: str) -> None:
    accounts = AccountStore().all(protocol)
    if not accounts:
        ui.info(f"No {PROTOCOL_LABELS[protocol]} accounts yet.")
        return
    ui.table(["Username", "Status", "Expires", "Days", "Quota"],
             [[a.username, a.effective_status, a.expiry_text,
               "never" if a.days_left is None else a.days_left,
               f"{a.quota} GB" if a.quota else "unlimited"] for a in accounts])


@guarded("Account details")
def details(protocol: str) -> None:
    account = pick_account(protocol)
    if not account:
        return
    show_card(Manager().protocol_card(account))


@guarded("Renew account")
def renew(protocol: str) -> None:
    account = pick_account(protocol)
    if not account:
        return
    days = ask_days()
    Manager().renew(protocol, account.username, days)
    ui.ok(f"{account.username} is renewed for {days} day(s).")


@guarded("Toggle account")
def toggle(protocol: str, disable: bool) -> None:
    status = "active" if disable else "disabled"
    account = pick_account(protocol, status)
    if not account:
        return
    if disable:
        Manager().disable(protocol, account.username)
        ui.ok(f"{account.username} is disabled and removed from the live config.")
    else:
        Manager().enable(protocol, account.username)
        ui.ok(f"{account.username} is active again and back in the live config.")


@guarded("Delete account")
def delete(protocol: str) -> None:
    account = pick_account(protocol)
    if not account:
        return
    if not confirm_destructive(f"Delete the {PROTOCOL_LABELS[protocol]} account "
                               f"{account.username}?"):
        return
    Manager().delete(protocol, account.username)
    ui.ok(f"{account.username} is deleted and Xray was reloaded.")


@guarded("Search account")
def search(protocol: str) -> None:
    text = ui.ask("Search (username or note)")
    if not text:
        return
    accounts = [a for a in AccountStore().search(text) if a.protocol == protocol]
    if not accounts:
        ui.info("No match.")
        return
    ui.table(["Username", "Status", "Expires"],
             [[a.username, a.effective_status, a.expiry_text] for a in accounts])


@guarded("Active connections")
def connections(protocol: str) -> None:
    cfg = config_module.load()
    key = CONFIG_KEY[protocol]
    entry = online.xray_snapshot()["protocols"].get(key, {})
    state = xray.protocol_status(key)
    rows = []
    try:
        for email, data in xray.user_traffic().items():
            if not email.startswith(protocol + ":"):
                continue
            rows.append([email.split(":", 1)[1], ui.human_bytes(data["up"]),
                         ui.human_bytes(data["down"]), "seen in stats"])
    except Exception:
        pass
    ui.key_values([
        (PROTOCOL_LABELS[protocol], state["state"]),
        ("Inbound port", entry.get("port", "-")),
        ("Established connections", entry.get("connections", 0)),
        ("Detail", state["detail"]),
    ])
    ui.info("Xray does not name the account of each live connection. The connection "
            "count is per inbound, and the user list below comes from the stats API.")
    if rows:
        ui.table(["Account", "Uploaded", "Downloaded", "Source"], rows)


@guarded("Protocol configuration")
def configuration(protocol: str) -> None:
    cfg = config_module.load()
    key = CONFIG_KEY[protocol]
    settings = cfg.protocols().get(key, {}) or {}
    ui.key_values([(k, str(v)) for k, v in settings.items()])
    ui.key_values([("Xray core", xray.status()["state"]),
                   ("Config file", xray.config_path())])
    choice = ui.choose("Settings", [
        "Turn this protocol on" if not settings.get("enabled") else "Turn this protocol off",
        "Change the inbound port",
        "Change the WebSocket path",
        "Validate the Xray configuration",
        "Rebuild the Xray configuration",
    ])
    if choice is None:
        return
    if choice == 1:
        ok, message = xray.toggle_protocol(key, not settings.get("enabled"))
    elif choice == 2:
        port = ui.ask_int("New inbound port", int(settings.get("port", 10000)), 1, 65535)
        ok, message = xray.change_port(key, port)
    elif choice == 3:
        if protocol == "shadowsocks":
            ui.info("Shadowsocks has no WebSocket path.")
            return
        path = ui.ask("New path", settings.get("path", "/"))
        if not path.startswith("/"):
            path = "/" + path
        cfg.set(f"xray.protocols.{key}.path", path)
        try:
            cfg.save()
        except ValueError as exc:
            ui.error(str(exc))
            return
        ok, message = xray.rebuild()
    elif choice == 4:
        result = xray.validate()
        ui.safe_print((result.out or result.err).strip() or "no output")
        return
    else:
        ok, message = xray.rebuild()
    (ui.ok if ok else ui.error)(message)


@guarded("VLESS transport")
def transport_menu() -> None:
    cfg = config_module.load()
    grpc = cfg.protocols().get("vless_grpc", {})
    ui.key_values([("WebSocket inbound", cfg.protocols().get("vless_ws", {}).get("enabled")),
                   ("gRPC inbound", grpc.get("enabled")),
                   ("gRPC service name", grpc.get("service")),
                   ("gRPC port", grpc.get("port"))])
    choice = ui.choose("VLESS transport", [
        "Turn the gRPC inbound on" if not grpc.get("enabled") else "Turn the gRPC inbound off",
        "Change the gRPC service name",
        "Change the gRPC port",
    ])
    if choice is None:
        return
    if choice == 1:
        ok, message = xray.toggle_protocol("vless_grpc", not grpc.get("enabled"))
    elif choice == 2:
        name = ui.ask("Service name", grpc.get("service", "vlessgrpc"))
        cfg.set("xray.protocols.vless_grpc.service", name)
        cfg.save()
        ok, message = xray.rebuild()
    else:
        port = ui.ask_int("gRPC port", int(grpc.get("port", 10004)), 1, 65535)
        ok, message = xray.change_port("vless_grpc", port)
    (ui.ok if ok else ui.error)(message)


@guarded("Connection link")
def show_link(protocol: str) -> None:
    account = pick_account(protocol)
    if not account:
        return
    for line in Manager().protocol_card(account):
        if line.startswith(("vless://", "vmess://", "trojan://", "ss://")):
            ui.safe_print(ui.paint(line, "accent"))
            return
    ui.error("No link was built. Check the protocol settings.")


@guarded("Client configuration")
def show_client(protocol: str) -> None:
    account = pick_account(protocol)
    if not account:
        return
    lines = Manager().protocol_card(account)
    start = lines.index("CLIENT CONFIGURATION:") + 1
    ui.safe_print("\n".join(lines[start:]))


@guarded("Account statistics")
def statistics(protocol: str) -> None:
    data = AccountStore().stats()[protocol]
    usage = [row for row in traffic.per_user("month") if row["username"]]
    ui.key_values([
        ("Active", data["active"]),
        ("Disabled", data["disabled"]),
        ("Expired", data["expired"]),
        ("Total", data["total"]),
        ("Traffic this month", ui.human_bytes(
            sum(row["total"] for row in traffic.per_protocol("month")
                if row["protocol"] == protocol))),
    ])
    if usage:
        ui.table(["Account", "This month"],
                 [[row["username"], ui.human_bytes(row["total"])] for row in usage[:15]])


# -- protocol centre --------------------------------------------------------

def management() -> None:
    while True:
        choice = ui.choose("PROTOCOL MANAGEMENT", [
            "View Installed Protocols",
            "Install Protocol",
            "Update Protocol",
            "Start Protocol",
            "Stop Protocol",
            "Restart Protocol",
            "Check Protocol Status",
            "View Listening Ports",
            "Change Protocol Port",
            "View Protocol Configuration",
            "Validate Configuration",
            "Repair Protocol",
            "Remove Protocol",
            "View Protocol Logs",
        ])
        if choice is None:
            return
        [installed, install, update, start, stop, restart, status, ports, change_port,
         show_config, validate, repair, remove, logs][choice - 1]()


def _protocol_units() -> dict:
    cfg = config_module.load()
    out = {"xray": xray.unit() or "xray",
           "ssh-ws": paths_ws_unit(),
           "dropbear": "dropbear",
           "stunnel": "stunnel4"}
    if cfg.get("web_server") == "nginx":
        out["nginx"] = "nginx"
    elif cfg.get("web_server") == "apache":
        out["apache"] = "apache2"
    elif cfg.get("web_server") == "caddy":
        out["caddy"] = "caddy"
    return out


def paths_ws_unit() -> str:
    from core import paths

    return paths.WS_UNIT


@guarded("Installed protocols")
def installed() -> None:
    cfg = config_module.load()
    rows = []
    ws = wsbridge.service_status(cfg)
    rows.append(["SSH WebSocket bridge", ws["state"], cfg.get("ssh_ws.port", 10015)])
    for key, label in (("vless_ws", "VLESS"), ("vless_grpc", "VLESS gRPC"),
                       ("vmess_ws", "VMess"), ("trojan_ws", "Trojan"),
                       ("shadowsocks", "Shadowsocks")):
        state = xray.protocol_status(key)
        rows.append([label, state["state"], state.get("port", "-")])
    if xray.installed():
        info = xray.status()
        rows.append(["Xray core", info["state"], info["version"] or "-"])
    else:
        rows.append(["Xray core", "NOT INSTALLED", "-"])
    ui.table(["Component", "State", "Port"], rows)


@guarded("Install protocol")
def install() -> None:
    if not require_root():
        return
    choice = ui.choose("Install", [
        "Xray core (VLESS, VMess, Trojan, Shadowsocks)",
        "Dropbear (second SSH daemon)",
        "Stunnel (TLS in front of SSH)",
        "SSH WebSocket bridge",
        "Nginx",
        "Apache",
        "Caddy",
    ])
    if choice is None:
        return
    from core.run import run

    if choice == 1:
        ok, message = xray.install()
        if ok:
            ok, message = xray.rebuild()
    elif choice == 2:
        from ssh import dropbear

        ok, message = dropbear.install()
        ok, message = dropbear.configure(int(config_module.load().get("ssh.dropbear_port", 143)))
    elif choice == 3:
        from ssh import stunnel

        ok, message = stunnel.install()
        if ok:
            cfg = config_module.load()
            ok, message = stunnel.configure(int(cfg.get("ssh.stunnel_port", 777)),
                                            int(cfg.get("ssh.port", 22)))
    elif choice == 4:
        cfg = config_module.load()
        ok, message = wsbridge.install_service(
            cfg, __import__("pathlib").Path(__file__).resolve().parent.parent.as_posix())
    elif choice in (5, 6, 7):
        package = {5: "nginx", 6: "apache2", 7: "caddy"}[choice]
        result = run(["apt-get", "install", "-y", "-qq", package], timeout=900)
        ok, message = result.ok, f"{package} installed." if result.ok else (result.err or "")[-300:]
    else:
        return
    (ui.ok if ok else ui.error)(message)


@guarded("Update protocol")
def update() -> None:
    if not require_root():
        return
    choice = ui.choose("Update", ["Xray core", "DEIZZEN VELTRIX files"])
    if choice is None:
        return
    if choice == 1:
        ok, message = xray.update_core() if hasattr(xray, "update_core") else (
            False, "The update helper is not available.")
    else:
        from maintenance import checks

        ok, message = checks.repair()
    (ui.ok if ok else ui.error)(message)


@guarded("Start protocol")
def start() -> None:
    unit = _pick_unit()
    if not unit:
        return
    result = service.control(unit, "start")
    (ui.ok if result.ok else ui.error)(f"{unit} started." if result.ok else result.err.strip())


@guarded("Stop protocol")
def stop() -> None:
    unit = _pick_unit()
    if not unit:
        return
    if not confirm_destructive(f"Stop {unit}? Clients will be disconnected."):
        return
    result = service.control(unit, "stop")
    (ui.ok if result.ok else ui.error)(f"{unit} stopped." if result.ok else result.err.strip())


@guarded("Restart protocol")
def restart() -> None:
    unit = _pick_unit()
    if not unit:
        return
    result = service.control(unit, "restart")
    (ui.ok if result.ok else ui.error)(f"{unit} restarted." if result.ok else result.err.strip())


def _pick_unit() -> str | None:
    units = _protocol_units()
    names = list(units)
    choice = ui.choose("Choose a service", names)
    if choice is None:
        return None
    return units[names[choice - 1]]


@guarded("Protocol status")
def status() -> None:
    cfg = config_module.load()
    rows = []
    for label, health in (
        ("Xray", xray.status()),
        ("SSH bridge", wsbridge.service_status(cfg)),
    ):
        rows.append([label, health["state"], health.get("detail", "")])
    ui.table(["Service", "State", "Detail"], rows, aligns=["left", "left", "left"])


@guarded("Listening ports")
def ports() -> None:
    data = service.listening_ports()
    rows = [[str(port), ",".join(sorted(set(protos))), service.port_owner(port)]
            for port, protos in sorted(data.items())]
    ui.table(["Port", "Proto", "Process"], rows)


@guarded("Change port")
def change_port() -> None:
    cfg = config_module.load()
    keys = [key for key, value in cfg.protocols().items()]
    label_map = {"vless_ws": "VLESS WebSocket", "vless_grpc": "VLESS gRPC",
                 "vmess_ws": "VMess", "trojan_ws": "Trojan", "shadowsocks": "Shadowsocks"}
    choice = ui.choose("Which port?", [label_map.get(k, k) for k in keys] + ["SSH WebSocket bridge"])
    if choice is None:
        return
    if choice <= len(keys):
        key = keys[choice - 1]
        current = int(cfg.protocols()[key].get("port", 0))
        port = ui.ask_int("New port", current, 1, 65535)
        ok, message = xray.change_port(key, port)
    else:
        current = int(cfg.get("ssh_ws.port", 10015))
        port = ui.ask_int("New bridge port", current, 1, 65535)
        cfg.set("ssh_ws.port", port)
        cfg.save()
        ok, message = wsbridge.install_service(
            cfg, __import__("pathlib").Path(__file__).resolve().parent.parent.as_posix())
    (ui.ok if ok else ui.error)(message)


@guarded("View configuration")
def show_config() -> None:
    choice = ui.choose("View", ["Xray server config", "Bridge settings", "Dropbear", "Stunnel"])
    if choice is None:
        return
    if choice == 1:
        try:
            data = json.loads(open(xray.config_path(), encoding="utf-8").read())
        except (OSError, ValueError) as exc:
            ui.error(f"Cannot read the config: {exc}")
            return
        ui.safe_print(json.dumps(data, indent=2))
    elif choice == 2:
        cfg = config_module.load()
        ui.key_values([(k, str(v)) for k, v in (cfg.get("ssh_ws") or {}).items()])
    elif choice == 3:
        try:
            ui.safe_print(open("/etc/default/dropbear", encoding="utf-8").read())
        except OSError as exc:
            ui.error(str(exc))
    else:
        try:
            ui.safe_print(open("/etc/stunnel/stunnel.conf", encoding="utf-8").read())
        except OSError as exc:
            ui.error(str(exc))


@guarded("Validate configuration")
def validate() -> None:
    rows = []
    if xray.installed():
        result = xray.validate()
        rows.append(["Xray", "ok" if result.ok else "FAILED",
                     (result.out or result.err).strip()[-120:]])
    if service.unit_exists("nginx"):
        from core.run import run

        result = run(["nginx", "-t"], timeout=40)
        rows.append(["Nginx", "ok" if result.ok else "FAILED", (result.err or "").strip()[-120:]])
    if not rows:
        ui.info("Nothing to validate yet.")
        return
    ui.table(["Component", "Result", "Message"], rows)


@guarded("Repair protocol")
def repair() -> None:
    from maintenance import checks

    ok, message = checks.repair()
    (ui.ok if ok else ui.error)(message)


@guarded("Remove protocol")
def remove() -> None:
    if not require_root():
        return
    cfg = config_module.load()
    keys = list(cfg.protocols())
    label_map = {"vless_ws": "VLESS WebSocket", "vless_grpc": "VLESS gRPC",
                 "vmess_ws": "VMess", "trojan_ws": "Trojan", "shadowsocks": "Shadowsocks"}
    choice = ui.choose("Remove (accounts are kept in the database)",
                       [label_map.get(k, k) for k in keys] + ["SSH WebSocket bridge"])
    if choice is None:
        return
    if not confirm_destructive("Remove this protocol from the live configuration?"):
        return
    if choice <= len(keys):
        ok, message = xray.toggle_protocol(keys[choice - 1], False)
    else:
        cfg.set("ssh_ws.enabled", False)
        cfg.save()
        service.control(wsbridge_units(), "stop")
        ok, message = True, "The SSH WebSocket bridge is switched off."
    (ui.ok if ok else ui.error)(message)


def wsbridge_units() -> str:
    from core import paths

    return paths.WS_UNIT


@guarded("Protocol logs")
def logs() -> None:
    choices = ["Xray", "SSH WebSocket bridge", "Dropbear", "Stunnel", "Nginx", "Apache"]
    choice = ui.choose("Logs", choices)
    if choice is None:
        return
    if choice == 1:
        ui.safe_print(xray.error_log(60))
        return
    unit = {2: paths_ws_unit(), 3: "dropbear", 4: "stunnel4", 5: "nginx", 6: "apache2"}[choice]
    ui.safe_print(service.service_logs(unit, 60))
