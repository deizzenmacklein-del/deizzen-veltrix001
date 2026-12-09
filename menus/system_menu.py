"""Server, security, domain, DNS, traffic and online menus."""

import socket
import time

from accounts.manager import Manager
from accounts.store import AccountStore
from core import config as config_module
from core import service, ui
from core.db import get_db
from core.run import run, which
from domains import cloudflare, manager as domains, tls, webserver
from menus.common import (confirm_destructive, guarded, pick_account, require_root,
                          show_key_values)
from monitoring import metrics
from networking import online, traffic
from security import audit as security_audit
from security import firewall
from ssh import sessions as ssh_sessions


# -- server -----------------------------------------------------------------

def server_menu() -> None:
    while True:
        choice = ui.choose("SERVER MANAGEMENT", [
            "Server Information", "CPU Monitoring", "RAM Monitoring", "Storage Monitoring",
            "Network Interfaces", "Listening Ports", "Running Processes", "System Services",
            "System Logs", "SSH Configuration", "Firewall Management", "Package Management",
            "System Resource Diagnostics", "Server Restart", "Server Shutdown",
        ])
        if choice is None:
            return
        [server_info, cpu, ram, storage, interfaces, ports, processes, services, syslog,
         ssh_config, firewall_menu, packages, resource_diag, restart_server,
         shutdown_server][choice - 1]()


@guarded("Server information")
def server_info() -> None:
    info = metrics.os_info()
    cfg = config_module.load()
    show_key_values("Server", [
        ("Distribution", info["distro"]), ("Kernel", info["release"]),
        ("Architecture", info["arch"]), ("Hostname", info["hostname"]),
        ("Domain", cfg.get("domain") or "not configured"),
        ("Public IPv4", metrics.public_ip() or "unknown"),
        ("IPv6", metrics.public_ip(6) or "not available"),
        ("Uptime", ui.human_duration(metrics.uptime_seconds())),
        ("Load", " / ".join(f"{x:.2f}" for x in metrics.load())),
        ("Virtualization", metrics.virtualization()),
        ("CPU", f"{metrics.cpu_info()['model']} ({metrics.cpu_info()['cores']} cores)"),
    ])


@guarded("CPU monitoring")
def cpu() -> None:
    info = metrics.cpu_info()
    ui.key_values([("Model", info["model"]), ("Cores", info["cores"]),
                   ("Load 1/5/15", " / ".join(f"{x:.2f}" for x in metrics.load()))])
    ui.safe_print("  " + ui.bar(metrics.cpu_percent(0.6), 32))


@guarded("RAM monitoring")
def ram() -> None:
    mem = metrics.memory()
    ui.key_values([("Total", ui.human_bytes(mem["total"])),
                   ("Used", ui.human_bytes(mem["used"])),
                   ("Available", ui.human_bytes(mem["available"])),
                   ("Swap used", ui.human_bytes(mem["swap_used"]))])
    ui.safe_print("  " + ui.bar(mem["percent"], 32))


@guarded("Storage")
def storage() -> None:
    for item in metrics.storage_summary():
        ui.safe_print(f"  {item['mount']:<20}{ui.human_bytes(item['used'])} / "
                      f"{ui.human_bytes(item['total'])}")
        ui.safe_print("  " + ui.bar(item["percent"], 32))


@guarded("Interfaces")
def interfaces() -> None:
    for name in metrics.interfaces():
        rx, tx = metrics.net_counters(name)
        ui.safe_print(f"  {name:<16} rx {ui.human_bytes(rx):<12} tx {ui.human_bytes(tx)}")
    ui.info(f"Default interface: {metrics.default_interface()}")


@guarded("Listening ports")
def ports() -> None:
    data = service.listening_ports()
    ui.table(["Port", "Proto", "Process"],
             [[port, ",".join(sorted(set(protos))), service.port_owner(port)]
              for port, protos in sorted(data.items())])


@guarded("Processes")
def processes() -> None:
    result = run(["ps", "-eo", "pid,user,pcpu,pmem,args", "--sort=-pcpu"], timeout=30)
    lines = result.out.splitlines()
    ui.safe_print("\n".join(lines[:1] + lines[1:21]))


@guarded("Services")
def services() -> None:
    rows = []
    for unit in ("ssh", "sshd", "dropbear", "stunnel4", "veltrix-ws", "xray", "nginx",
                 "apache2", "caddy", "docker", "vel trix-expiry.timer".replace(" ", "")):
        if service.unit_exists(unit):
            rows.append([unit, service.state(unit), str(service.is_enabled(unit))])
    if not rows:
        ui.info("systemd is not available on this host.")
        return
    ui.table(["Unit", "State", "Enabled"], rows)


@guarded("System log")
def syslog() -> None:
    choice = ui.choose("Which log?", ["System journal (last 40)", "Auth log (last 40)",
                                       "Kernel (last 40)"])
    if choice is None:
        return
    argv = {1: ["journalctl", "-n", "40", "--no-pager"],
            2: ["journalctl", "-u", "ssh", "-u", "sshd", "-n", "40", "--no-pager"],
            3: ["journalctl", "-k", "-n", "40", "--no-pager"]}[choice]
    result = run(argv, timeout=40)
    ui.safe_print((result.out or result.err).strip())


@guarded("SSH configuration")
def ssh_config() -> None:
    from menus import ssh_menu

    ssh_menu.configuration()


@guarded("Firewall")
def firewall_menu() -> None:
    info = firewall.status()
    ui.key_values([("Backend", info["backend"]),
                   ("Active", "yes" if info["active"] else "no"),
                   ("Detail", info["detail"][:60])])
    choice = ui.choose("Firewall", [
        "Show rules", "Allow a port", "Deny a port", "Turn the firewall on", "Turn it off",
    ])
    if choice is None:
        return
    if choice == 1:
        for rule in info["rules"]:
            ui.safe_print(f"  [{rule['number']}] {rule['rule']}")
        if not info["rules"]:
            ui.safe_print(info["detail"])
    elif choice in (2, 3):
        port = ui.ask_int("Port", 443, 1, 65535)
        proto = ui.ask("Protocol (tcp/udp)", "tcp")
        ok, message = (firewall.allow if choice == 2 else firewall.deny)(port, proto)
        (ui.ok if ok else ui.error)(message)
    elif choice == 4:
        if not confirm_destructive("Turn the firewall on? The current SSH port was allowed first."):
            return
        ok, message = firewall.enable()
        (ui.ok if ok else ui.error)(message)
    else:
        if not confirm_destructive("Turn the firewall off?"):
            return
        ok, message = firewall.disable()
        (ui.ok if ok else ui.error)(message)


@guarded("Packages")
def packages() -> None:
    if not which("apt-get"):
        ui.error("apt is not available.")
        return
    choice = ui.choose("Packages", ["Update the package list", "Upgrade installed packages",
                                     "Install a package", "Search a package"])
    if choice is None:
        return
    if choice == 1:
        result = run(["apt-get", "update"], timeout=600)
    elif choice == 2:
        if not confirm_destructive("Upgrade all packages now?"):
            return
        result = run(["apt-get", "upgrade", "-y"], timeout=900)
    elif choice == 3:
        name = ui.ask("Package name")
        if not name:
            return
        result = run(["apt-get", "install", "-y", name], timeout=900)
    else:
        name = ui.ask("Search")
        result = run(["apt-cache", "search", name or ""], timeout=60)
    ui.safe_print((result.out or result.err).strip()[-3000:])


@guarded("Resource diagnostics")
def resource_diag() -> None:
    from reports import diagnostics

    for title, rows in diagnostics.full_report():
        ui.section(title)
        widths = [14, 40, 10]
        ui.table(["Item", "Value", "Extra"], rows, widths=widths)


@guarded("Restart server")
def restart_server() -> None:
    if not confirm_destructive("Restart the whole server? Every session will drop."):
        return
    ui.warn("The restart starts now.")
    run(["systemctl", "reboot"], timeout=10)


@guarded("Shutdown server")
def shutdown_server() -> None:
    if not confirm_destructive("Power off the server? You cannot start it from here."):
        return
    run(["systemctl", "poweroff"], timeout=10)


# -- security ---------------------------------------------------------------

def security_menu() -> None:
    while True:
        choice = ui.choose("SECURITY MANAGEMENT", [
            "SSH Security Settings", "Root Login Settings", "Password Authentication",
            "Firewall Status", "Firewall Rules", "Open Ports", "Failed Login Attempts",
            "Login History", "Suspicious Connections", "Active Administrative Sessions",
            "Security Audit", "System Integrity Check",
        ])
        if choice is None:
            return
        [security_audit_settings, root_login, password_auth, firewall_status, firewall_rules,
         open_ports, failed_logins, login_history, suspicious, admin_sessions, audit,
         integrity][choice - 1]()


@guarded("SSH security")
def security_audit_settings() -> None:
    settings = security_audit.current_settings()
    ui.key_values([(k.replace("_", " ").title(), v) for k, v in settings.items()])
    ui.info(f"Root login: {settings['root_login']}  |  "
            f"Password auth: {settings['password_auth']}")


@guarded("Root login")
def root_login() -> None:
    current = security_audit.current_settings().get("root_login", "unknown")
    ui.info(f"Root login is currently: {current}")
    choice = ui.choose("Root login", ["Disable root login (safer)", "Enable root login"])
    if choice is None:
        return
    ok, message = security_audit.set_option("root_login", "no" if choice == 1 else "yes")
    (ui.ok if ok else ui.error)(message)


@guarded("Password authentication")
def password_auth() -> None:
    current = security_audit.current_settings().get("password_auth", "unknown")
    ui.info(f"Password authentication is currently: {current}")
    choice = ui.choose("Password authentication", ["Turn it on", "Turn it off"])
    if choice is None:
        return
    ok, message = security_audit.set_option("password_auth", "yes" if choice == 1 else "no")
    (ui.ok if ok else ui.error)(message)


@guarded("Firewall status")
def firewall_status() -> None:
    info = firewall.status()
    ui.key_values([("Backend", info["backend"]),
                   ("Active", "yes" if info["active"] else "no"),
                   ("Rules", len(info["rules"]))])
    ui.safe_print(info["detail"][:800])


@guarded("Firewall rules")
def firewall_rules() -> None:
    firewall_menu()


@guarded("Open ports")
def open_ports() -> None:
    ports()


@guarded("Failed logins")
def failed_logins() -> None:
    rows = ssh_sessions.failed_logins(25)
    if not rows:
        ui.info("No failed login in the journal.")
        return
    ui.table(["When", "User", "Remote"], [[r["when"], r["user"], r["host"]] for r in rows])


@guarded("Login history")
def login_history() -> None:
    rows = ssh_sessions.history(30)
    ui.table(["When", "Result", "User", "Remote"],
             [[r["when"], r["status"], r["user"], r["host"]] for r in rows])


@guarded("Suspicious connections")
def suspicious() -> None:
    rows = ssh_sessions.failed_logins(200)
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["host"]] = counts.get(row["host"], 0) + 1
    bad = sorted(((host, count) for host, count in counts.items() if count >= 5),
                 key=lambda item: -item[1])
    if not bad:
        ui.info("No address failed five times or more.")
        return
    ui.table(["Remote address", "Failures"], [[host, str(count)] for host, count in bad])


@guarded("Administrative sessions")
def admin_sessions() -> None:
    active_sessions()


@guarded("Security audit")
def audit() -> None:
    rows = security_audit.checklist()
    ui.table(["Check", "Result", "Detail"],
             [[row["name"], "ok" if row["ok"] else "ATTENTION", row["detail"]] for row in rows])


@guarded("Integrity check")
def integrity() -> None:
    rows = security_audit.integrity()
    ui.table(["Check", "Result", "Detail"],
             [[row["name"], "ok" if row["ok"] else "FAIL", row["detail"]] for row in rows])


def active_sessions() -> None:
    from menus import ssh_menu

    ssh_menu.active_sessions()


# -- domains ----------------------------------------------------------------

def domain_menu() -> None:
    while True:
        choice = ui.choose("DOMAIN AND SUBDOMAIN MANAGEMENT", [
            "Configure Primary Domain", "Add Subdomain", "List Configured Domains",
            "Change Primary Domain", "Change Subdomain", "Delete Subdomain",
            "Check DNS Resolution", "Check Domain Connectivity", "Configure SSL Certificate",
            "Renew SSL Certificate", "View SSL Information", "Configure Nginx",
            "Configure Apache", "Domain Diagnostics",
        ])
        if choice is None:
            return
        [set_primary, add_sub, list_domains, change_primary, change_sub, delete_sub,
         check_dns, connectivity, issue_cert, renew_cert, ssl_info, configure_nginx,
         configure_apache, domain_diagnostics][choice - 1]()


@guarded("Set primary domain")
def set_primary() -> None:
    current = config_module.load().get("domain") or "not set"
    ui.info(f"Current primary domain: {current}")
    name = ui.ask("Primary domain (for example vpn.example.com)")
    if not name:
        return
    cfg = config_module.load()
    cfg.set("domain", domains.validate(name))
    cfg.save()
    get_db().add_domain(cfg.get("domain"), "primary")
    ok, message = domains.apply_web(cfg.get("domain"))
    (ui.ok if ok else ui.error)(message)


@guarded("Add subdomain")
def add_sub() -> None:
    name = ui.ask("Subdomain (for example sg1.example.com)")
    if not name:
        return
    result = domains.add_subdomain(name)
    ui.ok(f"{result['name']} is added. {result['count']} subdomain(s) configured.")
    if ui.confirm("Create the web server config for it now?", True):
        ok, message = domains.apply_web(result["name"])
        (ui.ok if ok else ui.error)(message)


@guarded("List domains")
def list_domains() -> None:
    rows = domains.list_all()
    if not rows:
        ui.info("No domain is configured.")
        return
    ui.table(["Domain", "Role", "Primary"],
             [[row["name"], row["kind"], "yes" if row["primary"] else ""] for row in rows],
             [40, 10, 8])


@guarded("Change primary domain")
def change_primary() -> None:
    name = ui.ask("New primary domain")
    if not name:
        return
    ok, message = domains.change_primary(name)
    (ui.ok if ok else ui.error)(message)


@guarded("Change subdomain")
def change_sub() -> None:
    rows = [row for row in domains.list_all() if not row["primary"]]
    if not rows:
        ui.info("No subdomain is configured.")
        return
    choice = ui.choose("Which subdomain?", [row["name"] for row in rows])
    if choice is None:
        return
    old = rows[choice - 1]["name"]
    new = ui.ask("New name", old)
    if not new or new == old:
        return
    domains.remove_subdomain(old)
    result = domains.add_subdomain(new)
    ok, message = domains.apply_web(result["name"])
    (ui.ok if ok else ui.error)(message)


@guarded("Delete subdomain")
def delete_sub() -> None:
    rows = [row for row in domains.list_all() if not row["primary"]]
    if not rows:
        ui.info("No subdomain is configured.")
        return
    choice = ui.choose("Delete which subdomain?", [row["name"] for row in rows])
    if choice is None:
        return
    if not confirm_destructive(f"Delete {rows[choice - 1]['name']} from the list?"):
        return
    domains.remove_subdomain(rows[choice - 1]["name"])
    ui.ok("Subdomain removed.")


@guarded("DNS resolution")
def check_dns() -> None:
    cfg = config_module.load()
    name = ui.ask("Domain", cfg.get("domain") or "")
    if not name:
        return
    result = domains.check_dns(name)
    (ui.ok if result["ok"] else ui.error)(result["detail"])


@guarded("Connectivity")
def connectivity() -> None:
    cfg = config_module.load()
    name = ui.ask("Domain", cfg.get("domain") or "")
    if not name:
        return
    for row in domains.check_connectivity(name):
        (ui.ok if row["ok"] else ui.error)(f"Port {row['port']}: {row['detail']}")


@guarded("SSL certificate")
def issue_cert() -> None:
    cfg = config_module.load()
    domain = cfg.get("domain")
    if not domain:
        ui.error("Set the primary domain first.")
        return
    if not cfg.get("email"):
        email = ui.ask("Email for Let's Encrypt")
        if email:
            cfg.set("email", email)
            cfg.save()
    method = ui.choose("Certificate method", [
        "Automatic (Cloudflare DNS when configured, else webroot)",
        "Nginx plugin", "Webroot", "Cloudflare DNS",
    ])
    if method is None:
        return
    name = {1: "auto", 2: "nginx", 3: "webroot", 4: "cloudflare"}[method]
    ok, message = tls.issue(domain, cfg.get("email") or "", method=name)
    (ui.ok if ok else ui.error)(message)


@guarded("Renew certificates")
def renew_cert() -> None:
    choice = ui.choose("Renew", ["Renew now", "Dry run (no change)", "Show timer status"])
    if choice is None:
        return
    if choice == 3:
        info = tls.auto_renew_status()
        ui.key_values([("Timer", info["unit"]), ("Active", info["active"]),
                       ("Enabled", info["enabled"])])
        return
    ok, message = tls.renew_all(dry_run=(choice == 2))
    (ui.ok if ok else ui.error)(message[-400:])


@guarded("SSL information")
def ssl_info() -> None:
    cfg = config_module.load()
    name = ui.ask("Domain", cfg.get("domain") or "")
    info = tls.certificate_info(name or cfg.get("domain") or "")
    if not info["exists"]:
        ui.info("No certificate exists for this domain.")
        return
    ui.key_values([("Path", info["path"]), ("Expires", info["expires"]),
                   ("Days left", info["days"]), ("Issuer", info["issuer"])])


@guarded("Configure Nginx")
def configure_nginx() -> None:
    cfg = config_module.load()
    domain = cfg.get("domain")
    if not domain:
        ui.error("Set the primary domain first.")
        return
    ok, message = webserver.apply_nginx(domain)
    (ui.ok if ok else ui.error)(message)


@guarded("Configure Apache")
def configure_apache() -> None:
    cfg = config_module.load()
    domain = cfg.get("domain")
    if not domain:
        ui.error("Set the primary domain first.")
        return
    ok, message = webserver.apply_apache(domain)
    (ui.ok if ok else ui.error)(message)


@guarded("Domain diagnostics")
def domain_diagnostics() -> None:
    rows = domains.diagnostics()
    if not rows:
        ui.info("Configure a primary domain first.")
        return
    ui.table(["Check", "Result", "Detail"],
             [[row["name"], "ok" if row["ok"] else "FAIL", row["detail"]] for row in rows],
             [18, 8, 50])


# -- DNS --------------------------------------------------------------------

def dns_menu() -> None:
    while True:
        choice = ui.choose("DNS MANAGEMENT", [
            "DNS Configuration", "DNS Status", "Add DNS Record", "Check DNS Resolution",
            "Cloudflare Integration", "DNS Diagnostics", "DNS Cache",
        ])
        if choice is None:
            return
        [dns_config, dns_status, dns_add, dns_check, cloudflare_menu, dns_diag,
         dns_cache][choice - 1]()


@guarded("DNS configuration")
def dns_config() -> None:
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as handle:
            text = handle.read()
    except OSError as exc:
        ui.error(str(exc))
        return
    ui.safe_print(text.strip())
    if not confirm_destructive("Replace the resolvers with 1.1.1.1 and 8.8.8.8?"):
        return
    content = "# Managed by DEIZZEN VELTRIX\nnameserver 1.1.1.1\nnameserver 8.8.8.8\n"
    try:
        with open("/etc/resolv.conf", "w", encoding="utf-8") as handle:
            handle.write(content)
    except OSError as exc:
        ui.error(f"Cannot write /etc/resolv.conf: {exc}")
        return
    ui.ok("Resolvers updated.")


@guarded("DNS status")
def dns_status() -> None:
    from dashboard.render import _dns_state

    rows = [["Resolver state", _dns_state(), ""]]
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("nameserver"):
                    rows.append(["Nameserver", line.split()[1], ""])
    except OSError:
        pass
    if service.unit_exists("systemd-resolved"):
        rows.append(["systemd-resolved", service.state("systemd-resolved"), ""])
    ui.table(["Item", "Value", ""], rows)


@guarded("Add DNS record")
def dns_add() -> None:
    cfg = config_module.load()
    if not (cfg.get("cloudflare.enabled") and cloudflare.token()):
        ui.info("Cloudflare is not configured. Add the token in DNS > Cloudflare Integration.")
        return
    name = ui.ask("Record name", cfg.get("domain") or "")
    ip = ui.ask("IPv4 address", metrics.public_ip() or metrics.local_ipv4() or "")
    if not name or not ip:
        return
    proxied = ui.confirm("Proxy through Cloudflare?", False)
    ok, message = cloudflare.upsert_a_record(name, ip, proxied=proxied)
    (ui.ok if ok else ui.error)(message)


@guarded("Check DNS")
def dns_check() -> None:
    check_dns()


@guarded("Cloudflare")
def cloudflare_menu() -> None:
    cfg = config_module.load()
    has_token = bool(cloudflare.token())
    ui.key_values([("Token saved", "yes" if has_token else "no"),
                   ("Enabled", cfg.get("cloudflare.enabled"))])
    choice = ui.choose("Cloudflare", [
        "Save an API token", "Test the token", "List DNS records",
        "Point the primary domain to this server",
    ])
    if choice is None:
        return
    if choice == 1:
        value = ui.ask_secret("API token (input is hidden)")
        if not value:
            return
        ok, message = cloudflare.save_token(value)
        (ui.ok if ok else ui.error)(message)
    elif choice == 2:
        if not has_token:
            ui.error("No token is saved.")
            return
        ok, message = cloudflare.verify()
        (ui.ok if ok else ui.error)(message)
    elif choice == 3:
        domain = ui.ask("Domain", cfg.get("domain") or "")
        ok, records = cloudflare.list_records(domain or "")
        if not ok:
            ui.error("The records could not be read.")
            return
        ui.table(["Type", "Name", "Content"],
                 [[r.get("type", ""), r.get("name", ""), r.get("content", "")] for r in records])
    else:
        domain = cfg.get("domain")
        if not domain:
            ui.error("Set the primary domain first.")
            return
        ip = metrics.public_ip()
        if not ip:
            ui.error("The public IP is not known.")
            return
        ok, message = cloudflare.upsert_a_record(domain, ip)
        (ui.ok if ok else ui.error)(message)


@guarded("DNS diagnostics")
def dns_diag() -> None:
    rows = []
    for name in ("1.1.1.1", "8.8.8.8"):
        start = time.time()
        try:
            socket.create_connection((name, 53), timeout=3).close()
            rows.append([name, "reachable", f"{int((time.time()-start)*1000)} ms"])
        except OSError as exc:
            rows.append([name, "unreachable", str(exc)])
    for host in ("cloudflare.com", "github.com"):
        try:
            addresses = sorted({i[4][0] for i in socket.getaddrinfo(host, None)})
            rows.append([host, "resolves", ", ".join(addresses[:2])])
        except socket.gaierror as exc:
            rows.append([host, "failed", str(exc)])
    ui.table(["Target", "Result", "Detail"], rows)


@guarded("DNS cache")
def dns_cache() -> None:
    choice = ui.choose("DNS cache", ["Flush the systemd-resolved cache",
                                     "Restart systemd-resolved"])
    if choice is None:
        return
    if choice == 1:
        run(["resolvectl", "flush-caches"], timeout=30)
    else:
        service.control("systemd-resolved", "restart")
    ui.ok("Done.")


# -- traffic ----------------------------------------------------------------

def traffic_menu() -> None:
    while True:
        choice = ui.choose("TRAFFIC AND BANDWIDTH MANAGEMENT", [
            "View Daily Traffic", "View Monthly Traffic", "View Hourly Traffic",
            "View Total Traffic", "View User Traffic", "View Protocol Traffic",
            "Configure Traffic Limits", "Configure Account Quotas", "Reset Traffic Counters",
            "Traffic Reports", "Bandwidth Monitoring",
        ])
        if choice is None:
            return
        [traffic_day, traffic_month, traffic_hour, traffic_total, traffic_users,
         traffic_protocols, traffic_limits, traffic_quotas, traffic_reset, traffic_report,
         bandwidth][choice - 1]()


@guarded("Daily traffic")
def traffic_day() -> None:
    ui.key_values([("Today", ui.human_bytes(traffic.today())),
                   ("System total", ui.human_bytes(
                       get_db().traffic_total(traffic.buckets()["day"],
                                              traffic.buckets()["day"], "system")))])


@guarded("Monthly traffic")
def traffic_month() -> None:
    ui.key_values([("This month", ui.human_bytes(traffic.this_month())),
                   ("Lifetime stored", ui.human_bytes(traffic.lifetime()))])


@guarded("Hourly traffic")
def traffic_hour() -> None:
    ui.key_values([("This hour", ui.human_bytes(traffic.this_hour()))])
    rows = get_db().traffic_between(traffic.buckets()["hour"], traffic.buckets()["hour"])
    if rows:
        ui.table(["Scope", "Name", "Received", "Sent"],
                 [[r["scope"], r["name"], ui.human_bytes(r["rx"]), ui.human_bytes(r["tx"])]
                  for r in rows])


@guarded("Total traffic")
def traffic_total() -> None:
    ui.key_values([("Stored lifetime", ui.human_bytes(traffic.lifetime())),
                   ("Today", ui.human_bytes(traffic.today())),
                   ("This month", ui.human_bytes(traffic.this_month()))])
    ui.info(traffic.ssh_note())


@guarded("User traffic")
def traffic_users() -> None:
    period = ui.choose("Period", ["This month", "Today", "This hour"])
    if period is None:
        return
    key = {1: "month", 2: "day", 3: "hour"}[period]
    rows = traffic.per_user(key)
    if not rows:
        ui.info("No per-user traffic is stored yet. Run a sample first.")
        return
    ui.table(["Account", "Total", "Received", "Sent"],
             [[r["username"], ui.human_bytes(r["total"]), ui.human_bytes(r["rx"]),
               ui.human_bytes(r["tx"])] for r in rows])


@guarded("Protocol traffic")
def traffic_protocols() -> None:
    rows = traffic.per_protocol("month")
    if not rows:
        ui.info("No per-protocol traffic is stored yet.")
        return
    ui.table(["Protocol", "This month"],
             [[r["protocol"], ui.human_bytes(r["total"])] for r in rows])


@guarded("Traffic limits")
def traffic_limits() -> None:
    cfg = config_module.load()
    ui.key_values([("Sample interval", f"{cfg.get('traffic.sample_seconds')} s"),
                   ("Quota enforcement", cfg.get("traffic.enforce_quota")),
                   ("Keep history", f"{cfg.get('traffic.keep_days')} days")])
    choice = ui.choose("Traffic limits", [
        "Take a traffic sample now", "Turn quota enforcement on", "Turn it off",
    ])
    if choice is None:
        return
    if choice == 1:
        result = traffic.sample()
        ui.ok(f"Stored {ui.human_bytes(result['system']['rx'] + result['system']['tx'])} "
              f"for {result['system']['iface'] or 'the system'}.")
    else:
        cfg.set("traffic.enforce_quota", choice == 2)
        cfg.save()
        ui.ok(f"Quota enforcement is {'on' if choice == 2 else 'off'}.")


@guarded("Account quotas")
def traffic_quotas() -> None:
    account = pick_account()
    if not account:
        return
    current = account.quota
    ui.info(f"Current lifetime quota for {account.username}: "
            f"{current or 'unlimited'} GB")
    gb = ui.ask_int("New quota in GB (0 = unlimited)", int(current or 0), 0, 1000000)
    Manager().set_quota(account.protocol, account.username, gb)
    ui.ok(f"Quota set to {gb or 'unlimited'} GB.")


@guarded("Reset traffic")
def traffic_reset() -> None:
    if not confirm_destructive("Delete every stored traffic counter?"):
        return
    removed = traffic.reset_counters()
    ui.ok(f"Removed {removed} counter row(s).")


@guarded("Traffic report")
def traffic_report() -> None:
    ui.key_values([("Today", ui.human_bytes(traffic.today())),
                   ("This month", ui.human_bytes(traffic.this_month())),
                   ("This hour", ui.human_bytes(traffic.this_hour()))])
    for row in traffic.quota_report():
        quota = f"{row['quota'] // 1024**3} GB" if row["quota"] else "unlimited"
        ui.safe_print(f"  {row['protocol']:<12}{row['username']:<20}"
                      f"{ui.human_bytes(row['used']):<12}of {quota}"
                      f"{'  OVER' if row['over'] else ''}")
    ui.info(traffic.ssh_note())


@guarded("Bandwidth")
def bandwidth() -> None:
    for _ in range(5):
        speed = metrics.net_speed(1.0)
        ui.safe_print(f"  {speed['interface']:<10} down {ui.human_bytes(speed['rx_rate'])}/s  "
                      f"up {ui.human_bytes(speed['tx_rate'])}/s")
    return


# -- online -----------------------------------------------------------------

def online_menu() -> None:
    while True:
        choice = ui.choose("ONLINE USERS AND CONNECTION MONITORING", [
            "Online SSH Users", "Active SSH Sessions", "Connected Devices",
            "VLESS Connections", "VMess Connections", "Trojan Connections",
            "WebSocket Connections", "Connection Details", "Disconnect Session",
            "Connection History", "Suspicious Connections",
        ])
        if choice is None:
            return
        [online_ssh, online_sessions, online_devices, conn_vless, conn_vmess, conn_trojan,
         conn_ws, conn_details, conn_disconnect, conn_history,
         suspicious][choice - 1]()


@guarded("Online users")
def online_ssh() -> None:
    data = ssh_sessions.counts()
    ui.key_values([("Unique users", data["users"]), ("Sessions", data["sessions"]),
                   ("Devices", data["devices"] if data["devices_known"] else "not visible")])
    if data["names"]:
        ui.table(["User"], [[name] for name in data["names"]])
    if not data["devices_known"]:
        ui.info(data["note"])


@guarded("Active sessions")
def online_sessions() -> None:
    active_sessions()


@guarded("Devices")
def online_devices() -> None:
    rows = [row for row in ssh_sessions.sessions() if row.host not in ("", "local", ":")]
    if not rows:
        ui.info("Remote addresses are not visible. utmp holds no host for these sessions.")
        return
    groups: dict[str, set] = {}
    for row in rows:
        groups.setdefault(row.user, set()).add(row.host)
    ui.table(["User", "Devices", "Addresses"],
             [[user, len(hosts), ", ".join(sorted(hosts))] for user, hosts in groups.items()])


def _protocol_connections(label: str, key: str) -> None:
    snapshot = online.xray_snapshot()["protocols"].get(key, {})
    ui.key_values([(f"{label} inbound", snapshot.get("state", "NOT CONFIGURED")),
                   ("Port", snapshot.get("port", "-")),
                   ("Established connections", snapshot.get("connections", 0))])
    rows = []
    for email, data in __import__("protocols.xray", fromlist=["xray"]).user_traffic().items():
        if email.startswith(label.lower() + ":"):
            rows.append([email.split(":", 1)[1], ui.human_bytes(data["up"]),
                         ui.human_bytes(data["down"])])
    if rows:
        ui.table(["Account", "Uploaded", "Downloaded"], rows)
    ui.info("Xray reports traffic per account, not the account of each live socket.")


@guarded("VLESS connections")
def conn_vless() -> None:
    _protocol_connections("VLESS", "vless_ws")


@guarded("VMess connections")
def conn_vmess() -> None:
    _protocol_connections("VMess", "vmess_ws")


@guarded("Trojan connections")
def conn_trojan() -> None:
    _protocol_connections("Trojan", "trojan_ws")


@guarded("WebSocket connections")
def conn_ws() -> None:
    cfg = config_module.load()
    from protocols import xray as xray_module

    port = int(cfg.get("ssh_ws.port", 10015))
    ui.key_values([("Bridge port", port),
                   ("Established", xray_module.inbound_connections(port))])


@guarded("Connection details")
def conn_details() -> None:
    for row in ssh_sessions.sessions():
        ui.safe_print(f"  {row.user:<16}{row.tty:<8}{row.host or 'local':<20}{row.duration}")


@guarded("Disconnect")
def conn_disconnect() -> None:
    from menus import ssh_menu

    ssh_menu.disconnect()


@guarded("Connection history")
def conn_history() -> None:
    login_history()


# keep a local alias for the scheduler-facing names
def traffic_snapshot() -> None:
    traffic.sample()
