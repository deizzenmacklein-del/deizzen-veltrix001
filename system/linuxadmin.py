"""Linux administration: kernel, packages, swap, mounts, time, limits, cron."""

import os
import shutil
import subprocess
from pathlib import Path

from core import service
from core.run import run, which

ENV_FILE = Path("/etc/environment")
CRON_DIR = Path("/etc/cron.d")


def kernel_info() -> dict:
    try:
        release = Path("/proc/sys/kernel/osrelease").read_text().strip()
        version = Path("/proc/version").read_text().strip()
        cmdline = Path("/proc/cmdline").read_text().strip()
    except OSError:
        release = version = cmdline = ""
    installed = []
    result = run(["dpkg", "-l", "linux-image-*"], timeout=40)
    if result.ok:
        for line in result.out.splitlines():
            parts = line.split()
            if len(parts) > 1 and parts[0] == "ii" and "linux-image-" in parts[1]:
                installed.append(parts[1])
    return {"release": release, "version": version, "cmdline": cmdline,
            "installed": sorted(installed)[-4:]}


def kernel_update() -> tuple[bool, str]:
    if not which("apt-get"):
        return False, "apt is not available."
    result = run(["apt-get", "install", "-y", "--only-upgrade", "linux-image-generic"], timeout=900)
    return result.ok, ("Kernel package upgraded. Reboot to use it." if result.ok
                       else (result.err or result.out).strip()[-300:])


def repositories() -> list[str]:
    lines = []
    for path in ("/etc/apt/sources.list",):
        try:
            lines += [l.strip() for l in Path(path).read_text().splitlines()
                      if l.strip() and not l.startswith("#")]
        except OSError:
            pass
    for path in sorted(Path("/etc/apt/sources.list.d").glob("*.list")):
        try:
            lines += [l.strip() for l in path.read_text().splitlines()
                      if l.strip() and not l.startswith("#")]
        except OSError:
            pass
    return lines


def install_package(name: str) -> tuple[bool, str]:
    result = run(["apt-get", "install", "-y", name], timeout=900)
    return result.ok, (f"{name} installed." if result.ok else (result.err or result.out)[-300:])


def remove_package(name: str) -> tuple[bool, str]:
    result = run(["apt-get", "remove", "-y", name], timeout=600)
    return result.ok, (f"{name} removed." if result.ok else (result.err or result.out)[-300:])


def environment() -> dict:
    data = {}
    try:
        for line in ENV_FILE.read_text().splitlines():
            if "=" in line and not line.startswith("#"):
                key, value = line.split("=", 1)
                data[key.strip()] = value.strip()
    except OSError:
        pass
    return data


def set_environment(key: str, value: str) -> tuple[bool, str]:
    data = environment()
    data[key] = value
    try:
        if ENV_FILE.exists():
            shutil.copy2(ENV_FILE, ENV_FILE.with_suffix(".bak"))
        ENV_FILE.write_text("\n".join(f"{k}={v}" for k, v in sorted(data.items())) + "\n")
    except OSError as exc:
        return False, str(exc)
    return True, f"{key} saved. New logins see it."


def swap_info() -> dict:
    mem = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, rest = line.partition(":")
            number = rest.strip().split()[0]
            if number.isdigit():
                mem[key] = int(number) * 1024
    except (OSError, IndexError):
        pass
    files = []
    try:
        for line in Path("/proc/swaps").read_text().splitlines()[1:]:
            parts = line.split()
            if parts:
                files.append({"file": parts[0], "size": int(parts[2]) * 1024 if len(parts) > 2 else 0})
    except OSError:
        pass
    return {"total": mem.get("SwapTotal", 0), "free": mem.get("SwapFree", 0), "files": files}


def create_swap(size_mb: int = 1024) -> tuple[bool, str]:
    path = Path("/swapfile-veltrix")
    if path.exists():
        return False, f"{path} already exists."
    if not which("fallocate") and not which("dd"):
        return False, "Neither fallocate nor dd is available."
    if which("fallocate"):
        make = run(["fallocate", "-l", f"{size_mb}M", str(path)], timeout=120)
    else:
        make = run(["dd", "if=/dev/zero", f"of={path}", "bs=1M", f"count={size_mb}"], timeout=300)
    if not make.ok:
        return False, (make.err or "cannot create the file").strip()
    os.chmod(path, 0o600)
    run(["mkswap", str(path)], timeout=60)
    result = run(["swapon", str(path)], timeout=60)
    if result.ok:
        try:
            with open("/etc/fstab", "a", encoding="utf-8") as handle:
                handle.write(f"{path} none swap sw 0 0\n")
        except OSError:
            pass
        return True, f"{size_mb} MB swap is active and in /etc/fstab."
    return False, (result.err or "").strip()


def mounts() -> list[dict]:
    out = []
    try:
        for line in Path("/proc/mounts").read_text().splitlines():
            parts = line.split()
            if len(parts) < 3 or parts[2] in ("proc", "sysfs", "cgroup2", "devpts", "securityfs"):
                continue
            out.append({"device": parts[0], "mount": parts[1], "type": parts[2],
                        "options": parts[3]})
    except OSError:
        pass
    return out


def filesystem_info() -> dict:
    result = run(["lsblk", "-o", "NAME,SIZE,FSTYPE,MOUNTPOINT"], timeout=30)
    return {"lsblk": (result.out or "").strip(), "df": (run(["df", "-h"], timeout=30).out or "").strip()}


def time_info() -> dict:
    info = {}
    result = run(["timedatectl"], timeout=30)
    if result.ok:
        for line in result.out.splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                info[key.strip()] = value.strip()
    info["ntp_sync"] = service.state("systemd-timesyncd")
    return info


def set_timezone(zone: str) -> tuple[bool, str]:
    result = run(["timedatectl", "set-timezone", zone], timeout=60)
    return result.ok, (f"Timezone set to {zone}." if result.ok else (result.err or "").strip())


def sync_time() -> tuple[bool, str]:
    if service.unit_exists("systemd-timesyncd"):
        result = service.control("systemd-timesyncd", "restart")
    else:
        result = run(["chronyc", "makestep"], timeout=30)
    return result.ok, "Time sync started." if result.ok else "No time service was found."


def user_limits() -> list[str]:
    lines = []
    for path in sorted(Path("/etc/security/limits.d").glob("*.conf")):
        try:
            lines.append(f"# {path}")
            lines += [l for l in path.read_text().splitlines() if l.strip() and not l.startswith("#")]
        except OSError:
            continue
    return lines


def sysctl_values() -> dict:
    values = {}
    for key in ("net.core.default_qdisc", "net.ipv4.tcp_congestion_control",
                "net.core.somaxconn", "fs.file-max", "vm.swappiness"):
        result = run(["sysctl", "-n", key], timeout=15)
        values[key] = result.out.strip() if result.ok else "?"
    return values


def set_sysctl(key: str, value: str) -> tuple[bool, str]:
    result = run(["sysctl", "-w", f"{key}={value}"], timeout=30)
    if not result.ok:
        return False, (result.err or "").strip()
    try:
        with open("/etc/sysctl.d/99-veltrix-manual.conf", "a", encoding="utf-8") as handle:
            handle.write(f"{key}={value}\n")
    except OSError:
        pass
    return True, f"{key} is now {value}."


def cron_jobs() -> list[dict]:
    jobs = []
    for path in sorted(CRON_DIR.glob("*")):
        if not path.is_file():
            continue
        try:
            for line in path.read_text().splitlines():
                if line.strip() and not line.startswith("#") and "=" not in line.split(" ")[0]:
                    jobs.append({"file": path.name, "line": line.strip()})
        except OSError:
            continue
    result = run(["crontab", "-l"], timeout=20)
    for line in (result.out or "").splitlines():
        if line.strip() and not line.startswith("#"):
            jobs.append({"file": "root crontab", "line": line.strip()})
    return jobs


def add_cron(name: str, schedule: str, command: str) -> tuple[bool, str]:
    from core import paths

    safe = "".join(ch for ch in name if ch.isalnum() or ch in "-_")[:20] or "veltrix"
    content = (
        "# Managed by DEIZZEN VELTRIX\n"
        "SHELL=/bin/bash\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
        f"{schedule} root {command}\n")
    try:
        (CRON_DIR / f"veltrix-{safe}").write_text(content, encoding="utf-8")
    except OSError as exc:
        return False, str(exc)
    return True, f"Job written to /etc/cron.d/veltrix-{safe}"


def report() -> list[tuple[str, str]]:
    kernel = kernel_info()
    swap = swap_info()
    return [
        ("Kernel", kernel["release"]),
        ("Installed kernels", ", ".join(kernel["installed"]) or "unknown"),
        ("Kernel command line", kernel["cmdline"][:70]),
        ("Swap total", f"{swap['total'] // 1024 ** 2} MB"),
        ("Swap used", f"{(swap['total'] - swap['free']) // 1024 ** 2} MB"),
        ("Swap files", ", ".join(f["file"] for f in swap["files"]) or "none"),
        ("Timezone", time_info().get("Time zone", "unknown")),
        ("NTP service", time_info().get("NTP service", time_info().get("System clock synchronized", "?"))),
        ("Cron jobs", str(len(cron_jobs()))),
        ("Repositories", str(len(repositories()))),
    ]
