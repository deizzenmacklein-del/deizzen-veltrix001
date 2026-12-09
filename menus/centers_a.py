"""Linux administration, reverse proxy, applications, multi-server, API, database."""

import json
import os
from pathlib import Path

from api import server as api_server
from applications import deploy
from core import paths, ui
from database import manager as db_manager
from domains import proxy
from menus.common import confirm_destructive, guarded, require_root
from networking import multiserver
from system import linuxadmin


# -- Linux administration ---------------------------------------------------

def linux_menu() -> None:
    while True:
        choice = ui.choose("LINUX ADMINISTRATION CENTER", [
            "Kernel Information", "Kernel Update Manager", "Package Repository Manager",
            "Package Installation", "Package Removal", "Environment Variables",
            "Swap Memory Manager", "Disk Mount Manager", "Filesystem Information",
            "System Time and Timezone", "NTP Synchronization", "Linux Resource Limits",
            "System Configuration Editor", "Scheduled Tasks Manager", "Linux System Report",
        ])
        if choice is None:
            return
        [kernel, kernel_update, repositories, package_install, package_remove, environment,
         swap, mounts, filesystem, system_time, ntp, limits, config_editor, cron,
         linux_report][choice - 1]()


@guarded("Kernel information")
def kernel() -> None:
    info = linuxadmin.kernel_info()
    ui.key_values([("Running kernel", info["release"]),
                   ("Installed", ", ".join(info["installed"]) or "unknown")])
    ui.safe_print(info["version"])


@guarded("Kernel update")
def kernel_update() -> None:
    if not require_root():
        return
    if not confirm_destructive("Upgrade the kernel package? A reboot is needed later."):
        return
    ok, message = linuxadmin.kernel_update()
    (ui.ok if ok else ui.error)(message)


@guarded("Repositories")
def repositories() -> None:
    rows = linuxadmin.repositories()
    for line in rows:
        ui.safe_print("  " + line)
    ui.info(f"{len(rows)} repository line(s).")


@guarded("Install package")
def package_install() -> None:
    name = ui.ask("Package name")
    if not name:
        return
    ok, message = linuxadmin.install_package(name)
    (ui.ok if ok else ui.error)(message)


@guarded("Remove package")
def package_remove() -> None:
    name = ui.ask("Package name")
    if not name:
        return
    if not confirm_destructive(f"Remove {name}?"):
        return
    ok, message = linuxadmin.remove_package(name)
    (ui.ok if ok else ui.error)(message)


@guarded("Environment variables")
def environment() -> None:
    data = linuxadmin.environment()
    for key, value in sorted(data.items()):
        ui.safe_print(f"  {key}={value}")
    if ui.confirm("Set one now?", False):
        key = ui.ask("Name")
        value = ui.ask("Value")
        if key and value is not None:
            ok, message = linuxadmin.set_environment(key, value)
            (ui.ok if ok else ui.error)(message)


@guarded("Swap")
def swap() -> None:
    info = linuxadmin.swap_info()
    ui.key_values([("Total", f"{info['total'] // 1024 ** 2} MB"),
                   ("Free", f"{info['free'] // 1024 ** 2} MB"),
                   ("Files", ", ".join(f["file"] for f in info["files"]) or "none")])
    if ui.confirm("Create a 1 GB swap file?", False):
        ok, message = linuxadmin.create_swap(1024)
        (ui.ok if ok else ui.error)(message)


@guarded("Mounts")
def mounts() -> None:
    rows = linuxadmin.mounts()
    ui.table(["Device", "Mount", "Type"],
             [[row["device"][:26], row["mount"], row["type"]] for row in rows])


@guarded("Filesystem")
def filesystem() -> None:
    info = linuxadmin.filesystem_info()
    ui.safe_print(info["lsblk"])
    ui.safe_print()
    ui.safe_print(info["df"])


@guarded("Time")
def system_time() -> None:
    info = linuxadmin.time_info()
    for key, value in info.items():
        ui.safe_print(f"  {key:<26}{value}")
    zone = ui.ask("New timezone (empty keeps it)", "")
    if zone:
        ok, message = linuxadmin.set_timezone(zone)
        (ui.ok if ok else ui.error)(message)


@guarded("NTP")
def ntp() -> None:
    ok, message = linuxadmin.sync_time()
    (ui.ok if ok else ui.error)(message)


@guarded("Limits")
def limits() -> None:
    for line in linuxadmin.user_limits():
        ui.safe_print("  " + line)
    ui.section("sysctl")
    for key, value in linuxadmin.sysctl_values().items():
        ui.safe_print(f"  {key:<34}{value}")
    if ui.confirm("Change one sysctl value?", False):
        key = ui.ask("Key")
        value = ui.ask("Value")
        if key and value:
            ok, message = linuxadmin.set_sysctl(key, value)
            (ui.ok if ok else ui.error)(message)


@guarded("Configuration editor")
def config_editor() -> None:
    path = ui.ask("File path", "/etc/sysctl.conf")
    if not path or not os.path.exists(path):
        ui.error("The file does not exist.")
        return
    try:
        text = Path(path).read_text(errors="replace")
    except OSError as exc:
        ui.error(str(exc))
        return
    ui.safe_print(text[:3000])
    ui.info(f"{len(text.splitlines())} line(s). A backup is kept before a write.")
    if not ui.confirm("Append a line to this file?", False):
        return
    line = ui.ask("Line to append")
    if not line:
        return
    try:
        Path(path + ".bak-veltrix").write_text(text, encoding="utf-8")
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(line.rstrip("\n") + "\n")
    except OSError as exc:
        ui.error(str(exc))
        return
    ui.ok(f"Line added. The old file is {path}.bak-veltrix")


@guarded("Scheduled tasks")
def cron() -> None:
    rows = linuxadmin.cron_jobs()
    if rows:
        ui.table(["Source", "Line"], [[r["file"], r["line"][:70]] for r in rows])
    else:
        ui.info("No cron job found.")
    if ui.confirm("Add a job?", False):
        name = ui.ask("Name")
        schedule = ui.ask("Schedule (5 fields)", "0 4 * * *")
        command = ui.ask("Command")
        if name and schedule and command:
            ok, message = linuxadmin.add_cron(name, schedule, command)
            (ui.ok if ok else ui.error)(message)


@guarded("Linux report")
def linux_report() -> None:
    for key, value in linuxadmin.report():
        ui.safe_print(f"  {key:<26}{value}")


# -- reverse proxy ----------------------------------------------------------

def proxy_menu() -> None:
    while True:
        choice = ui.choose("REVERSE PROXY & APPLICATION GATEWAY", [
            "Create Reverse Proxy", "Manage Proxy Targets", "Apache Virtual Host Manager",
            "Nginx Server Block Manager", "Jenkins Proxy Integration",
            "Application Port Mapping", "WebSocket Proxy Configuration", "TLS Termination",
            "Proxy Health Checks", "Proxy Configuration Validation", "Proxy Access Logs",
            "Proxy Migration",
        ])
        if choice is None:
            return
        [proxy_create, proxy_manage, proxy_apache, proxy_nginx, proxy_jenkins, proxy_mapping,
         proxy_ws, proxy_tls, proxy_health, proxy_validate, proxy_logs,
         proxy_migration][choice - 1]()


@guarded("Create proxy")
def proxy_create() -> None:
    name = ui.ask("Name")
    if not name:
        return
    target = ui.ask("Target host:port", "127.0.0.1:8080")
    if not target:
        return
    path = ui.ask("Path", "/")
    kind = "websocket" if ui.confirm("Is it a WebSocket service?", False) else "http"
    tls = ui.confirm("Forward over HTTPS?", False)
    ok, message = proxy.add(name, target, path or "/", kind=kind, tls=tls)
    (ui.ok if ok else ui.error)(message)


@guarded("Manage targets")
def proxy_manage() -> None:
    rows = proxy.all_targets()
    if not rows:
        ui.info("No proxy target yet.")
        return
    ui.table(["Name", "Path", "Target", "Kind", "TLS"],
             [[r["name"], r["path"], r["target"], r["kind"], "yes" if r["tls"] else "no"]
              for r in rows])
    if ui.confirm("Remove one?", False):
        name = ui.ask("Name")
        if name:
            ok, message = proxy.remove(name)
            (ui.ok if ok else ui.error)(message)


@guarded("Apache vhosts")
def proxy_apache() -> None:
    rows = proxy.vhosts()["apache"]
    if not rows:
        ui.info("No Apache virtual host was found.")
        return
    ui.table(["File", "Server name"], [[r["file"], r["name"]] for r in rows])


@guarded("Nginx server blocks")
def proxy_nginx() -> None:
    rows = proxy.vhosts()["nginx"]
    if not rows:
        ui.info("No Nginx server block was found.")
        return
    ui.table(["File", "Server name"], [[r["file"], r["name"]] for r in rows])


@guarded("Jenkins proxy")
def proxy_jenkins() -> None:
    target = ui.ask("Jenkins address", "127.0.0.1:8080")
    if not target:
        return
    ok, message = proxy.jenkins("jenkins", target)
    (ui.ok if ok else ui.error)(message)


@guarded("Port mapping")
def proxy_mapping() -> None:
    rows = proxy.all_targets()
    ui.table(["Path", "Local port"], [[r["path"], r["target"]] for r in rows])


@guarded("WebSocket proxy")
def proxy_ws() -> None:
    name = ui.ask("Name")
    if not name:
        return
    target = ui.ask("Target host:port", "127.0.0.1:3000")
    if not target:
        return
    path = ui.ask("Path", "/ws")
    ok, message = proxy.add(name, target, path or "/ws", kind="websocket")
    (ui.ok if ok else ui.error)(message)


@guarded("TLS termination")
def proxy_tls() -> None:
    cfg = __import__("core.config", fromlist=["config"]).load()
    domain = cfg.get("domain") or ""
    ui.info(f"TLS for {domain or 'the server'} is terminated by "
            f"{cfg.get('web_server')} with the certificate from Certbot.")
    ui.info("Use Domain Management to issue or renew the certificate.")
    if domain:
        from domains import tls

        info = tls.certificate_info(domain)
        if info["exists"]:
            ui.ok(f"Certificate valid until {info['expires']} ({info['days']} days).")
        else:
            ui.warn("No certificate yet.")


@guarded("Proxy health")
def proxy_health() -> None:
    rows = proxy.health()
    if not rows:
        ui.info("No proxy target yet.")
        return
    ui.table(["Name", "URL", "Result", "Detail"],
             [[r["name"], r["url"][:40], "ok" if r["ok"] else "FAIL", r["detail"]]
              for r in rows])


@guarded("Proxy validation")
def proxy_validate() -> None:
    ok, message = proxy.apply()
    (ui.ok if ok else ui.error)(message)


@guarded("Proxy logs")
def proxy_logs() -> None:
    ui.safe_print(proxy.logs(50))


@guarded("Proxy migration")
def proxy_migration() -> None:
    choice = ui.choose("Migration", ["Export the targets", "Import the targets"])
    if choice is None:
        return
    path = ui.ask("File path", str(paths.ETC / "proxies.json"))
    if not path:
        return
    if choice == 1:
        try:
            Path(path).write_text(json.dumps(proxy.all_targets(), indent=2))
            ui.ok(f"Written to {path}")
        except OSError as exc:
            ui.error(str(exc))
        return
    try:
        data = json.loads(Path(path).read_text())
    except (OSError, ValueError) as exc:
        ui.error(str(exc))
        return
    count = 0
    for item in data:
        ok, _ = proxy.add(item.get("name", "imported"), item.get("target", ""),
                          item.get("path", "/"), item.get("domain", ""),
                          item.get("kind", "http"), bool(item.get("tls")))
        count += 1 if ok else 0
    ui.ok(f"{count} target(s) imported.")


# -- applications -----------------------------------------------------------

def apps_menu() -> None:
    while True:
        choice = ui.choose("APPLICATION DEPLOYMENT CENTER", [
            "Deploy Web Application", "Deploy Node.js Application",
            "Deploy Python Application", "Deploy PHP Application",
            "Deploy Java Application", "Configure Application Port", "Environment Variables",
            "Create Application Service", "Start Application", "Stop Application",
            "Restart Application", "Application Logs", "Application Health Check",
            "Remove Application",
        ])
        if choice is None:
            return
        if choice <= 5:
            deploy_app(["static", "node", "python", "php", "java"][choice - 1])
        elif choice == 6:
            app_edit_port()
        elif choice == 7:
            app_env()
        elif choice == 8:
            app_service()
        else:
            [None, None, None, None, None, None, None, None,
             app_start, app_stop, app_restart, app_logs, app_health, app_remove][choice - 1]()


def _pick_app():
    rows = deploy.all_apps()
    if not rows:
        ui.info("No application is deployed.")
        return None
    if len(rows) == 1:
        return rows[0]
    choice = ui.choose("Choose an application",
                       [f"{r['name']}  ({r['runtime']}, port {r['port']})" for r in rows])
    return None if choice is None else rows[choice - 1]


@guarded("Deploy application")
def deploy_app(runtime: str) -> None:
    if not require_root():
        return
    ui.header(f"Deploy {runtime} application")
    for name, example in deploy.templates():
        ui.info(f"{name:<8} {example}")
    name = ui.ask("Application name")
    if not name:
        return
    directory = ui.ask("Project directory", f"/opt/{name}")
    command = "" if runtime == "static" else ui.ask("Start command",
                                                    deploy.templates()[0][1] if runtime == "node" else "")
    port = ui.ask_int("Port", 3000, 0, 65535)
    proxy_path = ui.ask("Public path (empty = no proxy)", "")
    ok, message = deploy.create(name, runtime, directory or "", command or "", port,
                                proxy_path=proxy_path if proxy_path else "")
    (ui.ok if ok else ui.error)(message)


@guarded("Application port")
def app_edit_port() -> None:
    row = _pick_app()
    if not row:
        return
    port = ui.ask_int("New port", int(row["port"]), 1, 65535)
    ok, message = deploy.set_port(row["name"], port)
    (ui.ok if ok else ui.error)(message)


@guarded("Application environment")
def app_env() -> None:
    row = _pick_app()
    if not row:
        return
    ui.safe_print(row["env"] or "(empty)")
    ui.info(f"The environment file is {paths.ETC}/apps/{row['name']}.env")


@guarded("Application service")
def app_service() -> None:
    row = _pick_app()
    if not row:
        return
    from core import service

    state = service.state(row["unit"])
    ui.info(f"{row['name']} uses the unit {row['unit']}: {state}")


@guarded("Start application")
def app_start() -> None:
    row = _pick_app()
    if row:
        ok, message = deploy.start(row["name"])
        (ui.ok if ok else ui.error)(message)


@guarded("Stop application")
def app_stop() -> None:
    row = _pick_app()
    if row:
        ok, message = deploy.stop(row["name"])
        (ui.ok if ok else ui.error)(message)


@guarded("Restart application")
def app_restart() -> None:
    row = _pick_app()
    if row:
        ok, message = deploy.restart(row["name"])
        (ui.ok if ok else ui.error)(message)


@guarded("Application logs")
def app_logs() -> None:
    row = _pick_app()
    if row:
        ui.safe_print(deploy.logs(row["name"], 60))


@guarded("Application health")
def app_health() -> None:
    row = _pick_app()
    if not row:
        return
    info = deploy.health(row["name"])
    ui.key_values([("State", info["detail"]), ("HTTP", info["http"] or "-"),
                   ("Result", "ok" if info["ok"] else "FAIL")])


@guarded("Remove application")
def app_remove() -> None:
    row = _pick_app()
    if not row:
        return
    if not confirm_destructive(f"Remove {row['name']}? The unit stops and is deleted."):
        return
    delete_files = ui.confirm("Delete the project files too?", False)
    ok, message = deploy.remove(row["name"], delete_files)
    (ui.ok if ok else ui.error)(message)


# -- multi server -----------------------------------------------------------

def multiserver_menu() -> None:
    while True:
        choice = ui.choose("MULTI-SERVER MANAGEMENT CENTER", [
            "Register VPS", "List Registered VPS", "Server Connection Status",
            "Remote Server Information", "Remote Service Status", "Remote Account Statistics",
            "Remote Backup Management", "Server Comparison", "Server Group Management",
            "Remove Registered Server",
        ])
        if choice is None:
            return
        [server_add, server_list, server_test, server_info, server_services, server_accounts,
         server_backup, server_compare, server_groups, server_remove][choice - 1]()


@guarded("Register server")
def server_add() -> None:
    name = ui.ask("Name")
    if not name:
        return
    host = ui.ask("Host or IP")
    if not host:
        return
    port = ui.ask_int("SSH port", 22, 1, 65535)
    user = ui.ask("User", "root")
    key = ui.ask("Private key path (empty = the default key)", "")
    group = ui.ask("Group", "default")
    ok, message = multiserver.add(name, host, port, user or "root", key or "", group or "default")
    (ui.ok if ok else ui.error)(message)


@guarded("List servers")
def server_list() -> None:
    rows = multiserver.all_servers()
    if not rows:
        ui.info("No server registered.")
        return
    ui.table(["Name", "Host", "Port", "User", "Group"],
             [[r["name"], r["host"], r["port"], r["user"], r["group_name"]] for r in rows])


def _pick_server():
    rows = multiserver.all_servers()
    if not rows:
        ui.info("No server registered.")
        return None
    if len(rows) == 1:
        return rows[0]["name"]
    choice = ui.choose("Choose a server", [f"{r['name']} ({r['host']})" for r in rows])
    return None if choice is None else rows[choice - 1]["name"]


@guarded("Server status")
def server_test() -> None:
    name = _pick_server()
    if not name:
        return
    ok, message = multiserver.test(name)
    (ui.ok if ok else ui.error)(f"{name}: {message}")


@guarded("Remote information")
def server_info() -> None:
    name = _pick_server()
    if not name:
        return
    info = multiserver.info(name)
    if not info["ok"]:
        ui.error(info["detail"])
        return
    ui.key_values([("Host name", info["hostname"]), ("OS", info["os"]),
                   ("Kernel", info["kernel"]), ("Uptime", info["uptime"]),
                   ("CPU cores", info["cpus"]), ("RAM", info["ram_mb"] + " MB"),
                   ("Disk", info["disk"])])


@guarded("Remote services")
def server_services() -> None:
    name = _pick_server()
    if not name:
        return
    ui.table(["Unit", "State"], multiserver.managed_services(name))


@guarded("Remote accounts")
def server_accounts() -> None:
    name = _pick_server()
    if not name:
        return
    data = multiserver.account_stats(name)
    if not data["ok"]:
        ui.error(data["detail"])
        return
    ui.table(["Protocol", "Accounts"], [[k, v] for k, v in data["counts"].items()])


@guarded("Remote backup")
def server_backup() -> None:
    name = _pick_server()
    if not name:
        return
    ok, message = multiserver.remote_backup(name)
    (ui.ok if ok else ui.error)(message)


@guarded("Compare servers")
def server_compare() -> None:
    rows = multiserver.compare()
    ui.table(["Name", "Host", "Reachable", "OS", "Uptime"],
             [[r["name"], r["host"], "yes" if r["reachable"] else "no", r["os"], r["uptime"]]
              for r in rows])


@guarded("Server groups")
def server_groups() -> None:
    for group, names in multiserver.groups().items():
        ui.safe_print(f"  {group:<16}{', '.join(names)}")


@guarded("Remove server")
def server_remove() -> None:
    name = _pick_server()
    if not name:
        return
    if not confirm_destructive(f"Remove {name} from the list?"):
        return
    ok, message = multiserver.remove(name)
    (ui.ok if ok else ui.error)(message)


# -- API --------------------------------------------------------------------

def api_menu() -> None:
    while True:
        state = api_server.status()
        ui.header("API & INTEGRATION CENTER", f"state {state['state']}, keys {state['keys']}")
        choice = ui.choose("API", [
            "Enable Management API", "API Authentication", "API Key Management",
            "API Access Logs", "API Permissions", "API Health Check",
            "External Application Integration", "API Documentation", "API Backup",
            "Disable API",
        ])
        if choice is None:
            return
        [api_enable, api_auth, api_keys, api_logs, api_permissions, api_health,
         api_integration, api_docs, api_backup, api_disable][choice - 1]()


@guarded("Enable API")
def api_enable() -> None:
    port = ui.ask_int("Port", 8787, 1024, 65535)
    host = ui.ask("Listen address", "127.0.0.1")
    ok, message = api_server.enable_service(port, host or "127.0.0.1")
    (ui.ok if ok else ui.error)(message)


@guarded("API authentication")
def api_auth() -> None:
    ui.info("Every request needs a bearer token: Authorization: Bearer <token>")
    ui.info("Tokens are stored as SHA-256 hashes and shown only once.")
    ui.table(["Key", "Created", "Last used", "Requests", "Active"],
             [[r["name"], r["created"], r["last_used"], r["requests"],
               "yes" if r["active"] else "no"] for r in api_server.all_keys()])


@guarded("API keys")
def api_keys() -> None:
    choice = ui.choose("API keys", ["Create a key", "Revoke a key"])
    if choice is None:
        return
    if choice == 1:
        name = ui.ask("Key name", "mobile")
        ok, token = api_server.create_key(name or "key")
        if ok:
            ui.blank()
            ui.safe_print(ui.paint(token, "accent"))
            ui.warn("Copy the token now. It is not shown again.")
    else:
        rows = api_server.all_keys()
        if not rows:
            ui.info("No key.")
            return
        pick = ui.choose("Revoke which key?", [r["name"] for r in rows])
        if pick:
            api_server.revoke(int(rows[pick - 1]["id"]))
            ui.ok("Revoked.")


@guarded("API logs")
def api_logs() -> None:
    rows = __import__("core.db", fromlist=["get_db"]).get_db().recent_events(25, module="api")
    ui.table(["Time", "Action", "Detail"],
             [[__import__("time").strftime("%m-%d %H:%M",
                                           __import__("time").localtime(r["ts"])),
               r["action"], r["detail"][:40]] for r in rows])


@guarded("API permissions")
def api_permissions() -> None:
    ui.info("The API is read-only. It can read status, accounts, traffic and services.")
    ui.info("There is no endpoint that changes an account, a port or a service.")


@guarded("API health")
def api_health() -> None:
    from core.run import run

    result = run(["curl", "-sS", "-o", "/dev/null", "-m", "4", "-w", "%{http_code}",
                  "http://127.0.0.1:8787/api/v1/health"], timeout=10)
    code = (result.out or "").strip()
    if code in ("200",):
        ui.ok(f"The API answered with HTTP {code}.")
    else:
        ui.warn(f"No answer from 127.0.0.1:8787 (code {code or 'none'}). "
                "The API needs a token for real calls; this checks the port only.")


@guarded("External integration")
def api_integration() -> None:
    ui.info("Use these with a phone app or a web panel:")
    for line in ("GET /api/v1/status", "GET /api/v1/accounts", "GET /api/v1/traffic",
                 "GET /api/v1/services", "GET /api/v1/health"):
        ui.safe_print("  " + line)
    ui.info("Header: Authorization: Bearer <token>. Limit: 60 requests per minute.")


@guarded("API documentation")
def api_docs() -> None:
    path = Path(paths.OPT) / "docs" / "API.md"
    try:
        ui.safe_print(path.read_text()[:3000])
    except OSError:
        ui.info("See docs/API.md in the project.")


@guarded("API backup")
def api_backup() -> None:
    import json as json_module

    rows = [dict(r) for r in api_server.all_keys()]
    target = paths.ETC / "api-keys.json"
    target.write_text(json_module.dumps(rows, indent=2, default=str))
    target.chmod(0o600)
    ui.ok(f"Key metadata written to {target}. Tokens are not stored, only their hashes.")


@guarded("Disable API")
def api_disable() -> None:
    ok, message = api_server.disable_service()
    (ui.ok if ok else ui.error)(message)


# -- database ---------------------------------------------------------------

def database_menu() -> None:
    while True:
        choice = ui.choose("DATABASE MANAGEMENT CENTER", [
            "Database Installation", "Database Status", "Create Database",
            "Delete Database", "Database User Management", "Database Permissions",
            "Database Backup", "Database Restore", "Database Optimisation",
            "Database Logs", "Database Health Check",
        ])
        if choice is None:
            return
        [db_install, db_status, db_create, db_drop, db_user, db_perm, db_backup, db_restore,
         db_optimize, db_logs, db_health][choice - 1]()


def _engine() -> str:
    choice = ui.choose("Engine", ["MariaDB / MySQL", "PostgreSQL"])
    return "postgresql" if choice == 2 else "mysql"


@guarded("Database installation")
def db_install() -> None:
    if not require_root():
        return
    engine = _engine()
    ok, message = db_manager.install(engine)
    (ui.ok if ok else ui.error)(message)


@guarded("Database status")
def db_status() -> None:
    rows = db_manager.status()
    ui.table(["Engine", "State", "Version", "Detail"],
             [[r["engine"], r["state"], r["version"][:30], r["detail"][:50]] for r in rows])


@guarded("Create database")
def db_create() -> None:
    engine = _engine()
    name = ui.ask("Database name")
    if not name:
        return
    ok, message = db_manager.create_database(name, engine)
    (ui.ok if ok else ui.error)(message)


@guarded("Delete database")
def db_drop() -> None:
    engine = _engine()
    names = db_manager.list_databases(engine)
    if not names:
        ui.info("No database.")
        return
    pick = ui.choose("Drop which database?", names)
    if not pick:
        return
    if not confirm_destructive(f"Drop {names[pick - 1]} and lose its data?"):
        return
    ok, message = db_manager.drop_database(names[pick - 1], engine)
    (ui.ok if ok else ui.error)(message)


@guarded("Database user")
def db_user() -> None:
    engine = _engine()
    user = ui.ask("User name")
    if not user:
        return
    password = ui.ask("Password (empty = random)", "")
    database = ui.ask("Database to grant (empty = none)", "", allow_empty=True)
    ok, message = db_manager.create_user(user, password or db_manager.random_password(),
                                         engine, database or "")
    (ui.ok if ok else ui.error)(message)


@guarded("Database permissions")
def db_perm() -> None:
    engine = _engine()
    if engine == "mysql":
        ok, out = db_manager._mysql("SELECT user, host FROM mysql.user;")
    else:
        ok, out = db_manager._psql("SELECT rolname FROM pg_roles;")
    ui.safe_print(out if ok else "Cannot read the user list.")


@guarded("Database backup")
def db_backup() -> None:
    engine = _engine()
    names = db_manager.list_databases(engine)
    if not names:
        ui.info("No database.")
        return
    pick = ui.choose("Back up which database?", names)
    if not pick:
        return
    ok, message = db_manager.backup(names[pick - 1], engine)
    (ui.ok if ok else ui.error)(message)


@guarded("Database restore")
def db_restore() -> None:
    engine = _engine()
    folder = paths.BACKUP_DIR / "databases"
    files = sorted(folder.glob("*.sql.gz")) if folder.exists() else []
    if not files:
        ui.info("No database backup yet.")
        return
    pick = ui.choose("Restore which file?", [f.name for f in files])
    if not pick:
        return
    name = ui.ask("Target database name")
    if not name:
        return
    if not confirm_destructive(f"Overwrite the data in {name}?"):
        return
    ok, message = db_manager.restore(str(files[pick - 1]), name, engine)
    (ui.ok if ok else ui.error)(message)


@guarded("Optimise database")
def db_optimize() -> None:
    engine = _engine()
    if not confirm_destructive("Run optimisation on every database?"):
        return
    ok, message = db_manager.optimize(engine)
    (ui.ok if ok else ui.error)(message)


@guarded("Database logs")
def db_logs() -> None:
    engine = _engine()
    ui.safe_print(db_manager.logs(engine, 50))


@guarded("Database health")
def db_health() -> None:
    engine = _engine()
    ok, message = db_manager.health(engine)
    (ui.ok if ok else ui.error)(message or "no answer")
