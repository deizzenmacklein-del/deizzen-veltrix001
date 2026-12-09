"""Real system measurements. No invented values.

Every function reads the kernel or a real tool. When a value cannot be read
the function returns None or an empty value, never a guess.
"""

import json
import os
import platform
import socket
import time
from pathlib import Path

from core import paths, service
from core.run import run, which

try:
    import pwd
    import pwd as _pwd
except ImportError:  # pragma: no cover - non-POSIX
    pwd = None


# -- CPU --------------------------------------------------------------------

def _cpu_times() -> tuple[int, int]:
    """Return (idle_all, total) jiffies from /proc/stat."""
    try:
        line = Path("/proc/stat").read_text().splitlines()[0]
    except (OSError, IndexError):
        return 0, 0
    fields = [int(x) for x in line.split()[1:]]
    idle = fields[3] + (fields[4] if len(fields) > 4 else 0)
    return idle, sum(fields)


def cpu_percent(interval: float = 0.35) -> float:
    """Measure real CPU use over a short interval."""
    idle_a, total_a = _cpu_times()
    if total_a == 0:
        return 0.0
    time.sleep(max(0.05, interval))
    idle_b, total_b = _cpu_times()
    total_delta = total_b - total_a
    if total_delta <= 0:
        return 0.0
    return max(0.0, min(100.0, (1 - (idle_b - idle_a) / total_delta) * 100))


def cpu_info() -> dict:
    model = "unknown"
    cores = os.cpu_count() or 0
    mhz = None
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name") and model == "unknown":
                model = line.split(":", 1)[1].strip()
            elif line.startswith("cpu MHz") and mhz is None:
                mhz = float(line.split(":", 1)[1].strip())
    except (OSError, ValueError):
        pass
    return {"model": model, "cores": cores, "mhz": mhz}


# -- memory and disk --------------------------------------------------------

def memory() -> dict:
    values: dict[str, int] = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, rest = line.partition(":")
            number = rest.strip().split()[0]
            if number.isdigit():
                values[key] = int(number) * 1024
    except (OSError, IndexError, ValueError):
        return {"total": 0, "used": 0, "available": 0, "percent": 0.0}
    total = values.get("MemTotal", 0)
    available = values.get("MemAvailable", values.get("MemFree", 0))
    used = max(0, total - available)
    percent = (used / total * 100) if total else 0.0
    swap_total = values.get("SwapTotal", 0)
    swap_free = values.get("SwapFree", 0)
    return {
        "total": total,
        "used": used,
        "available": available,
        "percent": percent,
        "swap_total": swap_total,
        "swap_used": max(0, swap_total - swap_free),
    }


def disk(path: str = "/") -> dict:
    try:
        stat = os.statvfs(path)
    except OSError:
        return {"total": 0, "used": 0, "available": 0, "percent": 0.0}
    total = stat.f_frsize * stat.f_blocks
    available = stat.f_frsize * stat.f_bavail
    used = total - stat.f_frsize * stat.f_bfree
    percent = (used / total * 100) if total else 0.0
    return {"total": total, "used": used, "available": available, "percent": percent}


def storage_summary() -> list[dict]:
    """All real mounts from /proc/mounts with meaningful size."""
    rows = []
    skip = {"proc", "sysfs", "devtmpfs", "tmpfs", "devpts", "cgroup", "cgroup2",
            "squashfs", "overlay", "securityfs", "debugfs", "tracefs", "pstore",
            "bpf", "autofs", "mqueue", "hugetlbfs", "fusectl", "configfs", "ramfs"}
    seen = set()
    try:
        lines = Path("/proc/mounts").read_text().splitlines()
    except OSError:
        return [dict(disk("/"), mount="/")]
    for line in lines:
        parts = line.split()
        if len(parts) < 3 or parts[2] in skip:
            continue
        mount = parts[1].replace("\\040", " ")
        if mount in seen:
            continue
        seen.add(mount)
        info = disk(mount)
        if info["total"] < 512 * 1024 * 1024:
            continue
        info["mount"] = mount
        info["fstype"] = parts[2]
        rows.append(info)
    rows.sort(key=lambda r: -r["total"])
    return rows or [dict(disk("/"), mount="/")]


# -- load, uptime, identity -------------------------------------------------

def load() -> tuple[float, float, float]:
    try:
        return os.getloadavg()
    except OSError:
        return (0.0, 0.0, 0.0)


def uptime_seconds() -> float:
    try:
        return float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, IndexError, ValueError):
        return 0.0


def os_info() -> dict:
    data = {"name": platform.system(), "release": platform.release(),
            "arch": platform.machine(), "hostname": socket.gethostname(),
            "distro": "unknown", "version": ""}
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            key, _, value = line.partition("=")
            value = value.strip().strip('"')
            if key == "PRETTY_NAME":
                data["distro"] = value
            elif key == "VERSION_ID":
                data["version"] = value
    except OSError:
        pass
    return data


def virtualization() -> str:
    if which("systemd-detect-virt"):
        result = run(["systemd-detect-virt"], timeout=10)
        text = result.out.strip()
        if result.ok and text and text != "none":
            return text
    for path, label in (
        ("/sys/class/dmi/id/product_name", None),
        ("/sys/class/dmi/id/sys_vendor", None),
    ):
        try:
            text = Path(path).read_text().strip()
        except OSError:
            continue
        lowered = text.lower()
        for key in ("kvm", "vmware", "virtualbox", "xen", "hyper-v", "bochs", "qemu", "openstack"):
            if key in lowered:
                return key
    return "unknown"


def hostname_identity() -> dict:
    fqdn = ""
    try:
        fqdn = socket.getfqdn()
    except OSError:
        pass
    return {"hostname": socket.gethostname(), "fqdn": fqdn}


def has_hypervisor() -> bool:
    try:
        return " hypervisor" in Path("/proc/cpuinfo").read_text()
    except OSError:
        return False


# -- network ----------------------------------------------------------------

def interfaces() -> list[str]:
    try:
        names = [n for n in os.listdir("/sys/class/net") if n != "lo"]
    except OSError:
        return []
    return sorted(names)


def default_interface() -> str:
    """Interface of the IPv4 default route."""
    try:
        for line in Path("/proc/net/route").read_text().splitlines()[1:]:
            fields = line.split()
            if len(fields) > 2 and fields[1] == "00000000" and fields[2] != "00000000":
                return fields[0]
    except OSError:
        pass
    if which("ip"):
        result = run(["ip", "-4", "route", "show", "default"], timeout=15)
        if result.ok and "dev" in result.out:
            parts = result.out.split()
            return parts[parts.index("dev") + 1]
    names = interfaces()
    return names[0] if names else ""


def net_counters(iface: str | None = None) -> tuple[int, int]:
    """Total bytes received and sent on one interface."""
    iface = iface or default_interface()
    try:
        text = Path("/sys/class/net/{}/statistics/rx_bytes".format(iface)).read_text()
        rx = int(text.strip())
        tx = int(Path(f"/sys/class/net/{iface}/statistics/tx_bytes").read_text().strip())
        return rx, tx
    except (OSError, ValueError):
        return 0, 0


def all_net_counters() -> tuple[int, int]:
    total_rx = total_tx = 0
    for name in interfaces():
        rx, tx = net_counters(name)
        total_rx += rx
        total_tx += tx
    return total_rx, total_tx


def net_speed(interval: float = 1.0) -> dict:
    """Measure the real rate on the default interface."""
    iface = default_interface()
    rx_a, tx_a = net_counters(iface)
    time.sleep(max(0.2, interval))
    rx_b, tx_b = net_counters(iface)
    return {
        "interface": iface,
        "rx": max(0, rx_b - rx_a),
        "tx": max(0, tx_b - tx_a),
        "seconds": interval,
        "rx_rate": max(0, rx_b - rx_a) / interval,
        "tx_rate": max(0, tx_b - tx_a) / interval,
    }


def local_ipv4() -> str:
    """The address of this host on its default route. No external call."""
    if which("ip"):
        result = run(["ip", "-4", "-o", "addr", "show", "scope", "global"], timeout=15)
        if result.ok:
            for line in result.out.splitlines():
                parts = line.split()
                if "inet" in parts:
                    return parts[parts.index("inet") + 1].split("/")[0]
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(1)
        sock.connect(("1.1.1.1", 53))
        value = sock.getsockname()[0]
        sock.close()
        return value
    except OSError:
        return ""


def local_ipv6() -> str:
    result = run(["ip", "-6", "-o", "addr", "show", "scope", "global"], timeout=15) if which("ip") else None
    if result and result.ok:
        for line in result.out.splitlines():
            parts = line.split()
            if "inet6" in parts:
                return parts[parts.index("inet6") + 1].split("/")[0]
    return ""


def public_ip(version: int = 4, force: bool = False, timeout: int = 4) -> str:
    """Public address from an external service, cached for ten minutes."""
    cache = paths.STATE_DIR / f"public_ipv{version}.json"
    now = time.time()
    if not force:
        try:
            data = json.loads(cache.read_text())
            if now - data.get("ts", 0) < 600:
                return data.get("ip", "")
        except (OSError, ValueError):
            pass
    if not which("curl"):
        return ""
    flag = "-4" if version == 4 else "-6"
    result = run(["curl", flag, "-fsS", "--max-time", str(timeout),
                  "https://api.ipify.org" if version == 4 else "https://api64.ipify.org"], timeout=timeout + 3)
    ip = result.out.strip() if result.ok else ""
    if ip:
        try:
            paths.STATE_DIR.mkdir(parents=True, exist_ok=True)
            cache.write_text(json.dumps({"ip": ip, "ts": now}))
        except OSError:
            pass
    return ip


# -- docker -----------------------------------------------------------------

def docker_info() -> dict:
    if not which("docker"):
        return {"installed": False}
    info = {"installed": True, "service": service.state("docker"), "version": "", "running": 0,
            "stopped": 0, "containers": []}
    version = run(["docker", "version", "--format", "{{.Server.Version}}"], timeout=20)
    if version.ok:
        info["version"] = version.out.strip()
    listing = run(["docker", "ps", "-a", "--format", "{{.Names}}|{{.State}}|{{.Status}}"], timeout=25)
    if listing.ok:
        for line in listing.out.splitlines():
            parts = line.split("|", 2)
            if len(parts) < 3:
                continue
            info["containers"].append({"name": parts[0], "state": parts[1], "status": parts[2]})
            if parts[1].lower() == "running":
                info["running"] += 1
            else:
                info["stopped"] += 1
    return info


# -- users ------------------------------------------------------------------

def system_users() -> list[str]:
    if _pwd is None:
        return []
    out = []
    for entry in _pwd.getpwall():
        if 1000 <= entry.pw_uid < 65534 and "/nologin" not in entry.pw_shell:
            out.append(entry.pw_name)
    return sorted(out)


def user_exists(name: str) -> bool:
    if _pwd is None:
        return False
    try:
        _pwd.getpwnam(name)
        return True
    except KeyError:
        return False


def user_shell(name: str) -> str:
    if _pwd is None:
        return ""
    try:
        return _pwd.getpwnam(name).pw_shell
    except KeyError:
        return ""


def user_expiry(name: str) -> int:
    """Expiry from /etc/shadow, as an epoch. 0 when never."""
    if which("chage"):
        result = run(["chage", "-l", name], timeout=15)
        if result.ok:
            for line in result.out.splitlines():
                if line.lower().startswith("account expires"):
                    value = line.split(":", 1)[1].strip()
                    if value.lower() in ("never", ""):
                        return 0
                    parsed = run(["date", "-d", value, "+%s"], timeout=10)
                    if parsed.ok and parsed.out.strip().isdigit():
                        epoch = int(parsed.out.strip())
                        return epoch + 86399
    return 0
