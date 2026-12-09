"""The terminal dashboard: six panels of real data.

Every value is measured or read from a service. A missing service shows
NOT INSTALLED. A service that is not checked shows NOT CHECKED.
"""

import os
import time

from accounts.store import AccountStore
from core import config as config_module
from core import service, ui
from core.db import get_db
from monitoring import metrics
from networking import online, traffic
from protocols import wsbridge, xray
from ssh import dropbear, sessions as ssh_sessions, stunnel


def _service_row(name: str, unit_candidates: list[str], count: str = "",
                 port: int | None = None) -> list:
    unit = service.find_unit(unit_candidates, [rf"^{unit_candidates[0]}$"])
    if not unit:
        return [name, ui.status_text("NOT INSTALLED"), count]
    health = service.health(unit, port)
    return [name, ui.status_text(health["state"]), count]


def services_table(store: AccountStore) -> list[list]:
    cfg = config_module.load()
    counts = store.stats()
    rows = []

    # SSH
    unit = service.find_unit(["ssh", "sshd"], [r"^ssh$", r"^sshd$"])
    ssh_state = service.health(unit, int(cfg.get("ssh.port", 22))) if unit else {
        "state": "NOT INSTALLED"}
    rows.append(["SSH", ui.status_text(ssh_state["state"]), str(counts["ssh"]["active"])])

    # Dropbear
    db_state = dropbear.status()
    rows.append(["Dropbear", ui.status_text(db_state["state"]), ""])

    # SSH over WebSocket
    ws_state = wsbridge.service_status(cfg)
    rows.append(["SSH-WebSocket", ui.status_text(ws_state["state"]), ""])

    # HTTP Custom uses the same bridge behind the web server.
    rows.append(["HTTP Custom", ui.status_text(ws_state["state"]), ""])

    for key, label, proto in (
        ("vless_ws", "VLESS", "vless"),
        ("vmess_ws", "VMess", "vmess"),
        ("trojan_ws", "Trojan", "trojan"),
        ("shadowsocks", "Shadowsocks", "shadowsocks"),
    ):
        state = xray.protocol_status(key)
        rows.append([label, ui.status_text(state["state"]), str(counts[proto]["active"])])

    xray_info = xray.status()
    rows.append(["Xray Core", ui.status_text(xray_info["state"]),
                 xray_info["version"].replace("Xray ", "") or "-"])

    st_state = stunnel.status(int(cfg.get("ssh.stunnel_port", 777)))
    st_label = "OPTIONAL" if st_state["state"] == "NOT INSTALLED" else st_state["state"]
    rows.append(["Stunnel", ui.status_text(st_label), ""])

    web = cfg.get("web_server", "nginx")
    if web == "nginx":
        rows.append(_service_row("Nginx", ["nginx"], "", 80))
    elif web == "apache":
        rows.append(_service_row("Apache", ["apache2"], "", 80))
    elif web == "caddy":
        rows.append(_service_row("Caddy", ["caddy"], "", 80))
    else:
        rows.append(["Web server", ui.status_text("NOT CONFIGURED"), ""])

    rows.append(["DNS", ui.status_text(_dns_state()), ""])
    cf = "CONFIGURED" if (cfg.get("cloudflare.enabled") and cfg.get("cloudflare.token")) \
        else "OPTIONAL"
    rows.append(["Cloudflare", ui.status_text(cf if cf == "CONFIGURED" else "OPTIONAL"), ""])

    ok, _detail = get_db().integrity()
    rows.append(["Database", ui.status_text("RUNNING" if ok else "ERROR"), "sqlite"])
    return rows


def _dns_state() -> str:
    if os.path.exists("/run/systemd/resolve/stub-resolv.conf"):
        if service.is_active("systemd-resolved"):
            return "RUNNING"
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as handle:
            nameservers = [line for line in handle if line.startswith("nameserver")]
    except OSError:
        return "ERROR"
    return "RUNNING" if nameservers else "ERROR"


def welcome() -> None:
    cfg = config_module.load()
    info = metrics.os_info()
    admin = os.environ.get("SUDO_USER") or os.environ.get("USER") or "root"
    last = get_db().recent_events(1)
    last_text = time.strftime("%Y-%m-%d %H:%M", time.localtime(last[0]["ts"])) if last else "first run"
    width = ui.term_width()
    ui.clear()
    ui.banner()
    ui.key_values([
        ("System", f"{info['distro']} ({info['arch']})"),
        ("Administrator", admin),
        ("Server", info["hostname"]),
        ("Domain", cfg.get("domain") or "not configured"),
        ("Last activity", last_text),
        ("System status", "reachable"),
    ], key_width=16)
    ui.safe_print()
    ui.safe_print(ui.paint("-" * width, "faint"))


def environment_panel() -> None:
    cfg = config_module.load()
    info = metrics.os_info()
    ident = metrics.hostname_identity()
    domains = [row["name"] for row in get_db().domains()]
    rows = [
        ("OS", info["distro"]),
        ("Kernel", info["release"]),
        ("Hostname", ident["hostname"]),
        ("FQDN", ident["fqdn"] or "-"),
        ("Primary domain", cfg.get("domain") or "not configured"),
        ("Subdomains", ", ".join(d for d in domains if d != cfg.get("domain")) or "none"),
        ("Public IPv4", metrics.public_ip() or "not available"),
        ("IPv6", metrics.public_ip(6) or "not available"),
        ("Uptime", ui.human_duration(metrics.uptime_seconds())),
        ("Load (1/5/15)", " / ".join(f"{x:.2f}" for x in metrics.load())),
        ("Virtualization", metrics.virtualization()),
    ]
    body = [f"{key:<18}{value}" for key, value in rows]
    ui.panel("A. SERVER INFORMATION", body)


def performance_panel() -> None:
    cpu = metrics.cpu_info()
    cpu_percent = metrics.cpu_percent(0.3)
    mem = metrics.memory()
    disk_info = metrics.disk("/")
    body = [
        f"CPU   {cpu['model'][:48]}",
        f"      {cpu['cores']} core(s)",
        f"      {ui.bar(cpu_percent, 28)}",
        "",
        f"RAM   {ui.human_bytes(mem['total'])} total   {ui.human_bytes(mem['used'])} used   "
        f"{ui.human_bytes(mem['available'])} free",
        f"      {ui.bar(mem['percent'], 28)}",
        "",
        f"DISK  {ui.human_bytes(disk_info['total'])} total   {ui.human_bytes(disk_info['used'])} used   "
        f"{ui.human_bytes(disk_info['available'])} free",
        f"      {ui.bar(disk_info['percent'], 28)}",
    ]
    ui.panel("B. SYSTEM PERFORMANCE", body)


def docker_panel() -> None:
    info = metrics.docker_info()
    if not info.get("installed"):
        ui.panel("C. DOCKER", [ui.status_text("OPTIONAL"), "Docker is not on this server."])
        return
    body = [
        f"Docker version   {info.get('version') or 'unknown'}",
        f"Service          {ui.status_text(info.get('service', 'UNKNOWN'))}",
        f"Running          {info.get('running', 0)}",
        f"Stopped          {info.get('stopped', 0)}",
    ]
    if info.get("containers"):
        body.append("")
        body.append(f"{'NAME':<24}{'STATE':<12}STATUS")
        for item in info["containers"][:6]:
            body.append(f"{item['name'][:23]:<24}{item['state']:<12}{item['status'][:30]}")
    ui.panel("C. DOCKER", body)


def network_panel() -> None:
    cfg = config_module.load()
    speed = metrics.net_speed(0.6)
    ssh_counts = ssh_sessions.counts()
    xr = online.xray_snapshot()
    rows = [
        ("Today", ui.human_bytes(traffic.today())),
        ("This month", ui.human_bytes(traffic.this_month())),
        ("This hour", ui.human_bytes(traffic.this_hour())),
        ("Download", ui.human_bytes(speed["rx_rate"]) + "/s"),
        ("Upload", ui.human_bytes(speed["tx_rate"]) + "/s"),
        ("Interface", speed["interface"] or "unknown"),
        ("Public IPv4", metrics.public_ip() or "not available"),
        ("SSH users online", str(ssh_counts["users"])),
        ("SSH sessions", str(ssh_counts["sessions"])),
        ("Connected devices", f"{ssh_counts['devices']}" if ssh_counts["devices_known"] else "not visible"),
    ]
    for key, label in (("vless_ws", "VLESS"), ("vmess_ws", "VMess"),
                       ("trojan_ws", "Trojan"), ("shadowsocks", "Shadowsocks")):
        entry = xr["protocols"].get(key, {})
        value = entry.get("connections")
        rows.append((f"{label} connections",
                     str(value) if entry.get("state") == "RUNNING" else
                     "0 (" + entry.get("state", "NOT CONFIGURED").lower() + ")"))
    rows.append(("SSH-WS bridge", str(xr.get("bridge", 0))))
    body = [f"{key:<22}{value}" for key, value in rows]
    ui.panel("D. NETWORK", body)
    ui.safe_print(ui.paint("  devices are counted per remote IP; a carrier NAT hides them",
                           "faint"))


def capability_panel(store: AccountStore) -> None:
    cpu = metrics.cpu_info()
    mem = metrics.memory()
    disk_info = metrics.disk("/")
    sessions = ssh_sessions.counts()
    stats = store.stats()
    installed = []
    if xray.installed():
        for key, label in (("vless_ws", "VLESS"), ("vmess_ws", "VMess"),
                           ("trojan_ws", "Trojan"), ("shadowsocks", "Shadowsocks")):
            if xray.protocol_status(key)["state"] == "RUNNING":
                installed.append(label)
    if dropbear.installed():
        installed.append("Dropbear")
    if stunnel.installed():
        installed.append("Stunnel")
    if wsbridge.service_status()["state"] == "RUNNING":
        installed.append("SSH-WS")
    last_backup = _last_backup()
    health = get_db().integrity()
    rows = [
        ("CPU capacity", f"{cpu['cores']} cores"),
        ("RAM capacity", ui.human_bytes(mem["total"])),
        ("Free disk", ui.human_bytes(disk_info["available"])),
        ("Active sessions", str(sessions["sessions"])),
        ("Accounts", str(sum(item["active"] for item in stats.values())) +
         " active / " + str(sum(item["total"] for item in stats.values())) + " total"),
        ("Protocols live", ", ".join(installed) or "none"),
        ("Database", "ok" if health[0] else f"error: {health[1][:40]}"),
        ("Last backup", last_backup),
        ("Last system check", _last_check()),
    ]
    ui.panel("F. SERVER CAPABILITY", [f"{k:<20}{v}" for k, v in rows])


def _last_backup() -> str:
    from core import paths

    try:
        newest = max((p.stat().st_mtime for p in paths.BACKUP_DIR.glob("*.tar.gz")), default=0)
    except OSError:
        newest = 0
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(newest)) if newest else "never"


def _last_check() -> str:
    from core import paths

    try:
        stamp = paths.HEALTH_STATE.stat().st_mtime
    except OSError:
        return "never"
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(stamp))


def render(interactive: bool = True) -> None:
    """Draw every panel once."""
    cfg = config_module.load()
    store = AccountStore()
    if interactive:
        welcome()
    else:
        ui.banner()
    environment_panel()
    performance_panel()
    docker_panel()
    network_panel()
    ui.section("E. SERVICES AND PROTOCOLS")
    ui.table(["Service / Protocol", "Status", "Accounts / Info"],
             services_table(store), aligns=["left", "left", "left"])
    capability_panel(store)
    ui.safe_print()
    ui.safe_print(ui.paint(f"Last updated: {ui.stamp()}   "
                           f"Domain: {cfg.get('domain') or 'not configured'}", "faint"))
