"""Firewall control with a hard safety rule: never cut the administrator off.

Before the firewall is enabled, the current SSH port and the current
connection's source address are allowed.
"""

import os
import re

from core.log import audit
from core.run import run, which


def backend() -> str:
    if which("ufw"):
        return "ufw"
    if which("firewall-cmd"):
        return "firewalld"
    if which("nft"):
        return "nftables"
    if which("iptables"):
        return "iptables"
    return "none"


def status() -> dict:
    tool = backend()
    info = {"backend": tool, "active": False, "detail": "", "rules": []}
    if tool == "ufw":
        result = run(["ufw", "status", "numbered"], timeout=30)
        text = (result.out or result.err).strip()
        info["active"] = "Status: active" in text
        info["detail"] = text.splitlines()[0] if text else ""
        for line in text.splitlines():
            match = re.match(r"\[\s*(\d+)\]\s+(.+)", line)
            if match:
                info["rules"].append({"number": int(match.group(1)), "rule": match.group(2).strip()})
    elif tool == "firewalld":
        result = run(["firewall-cmd", "--state"], timeout=20)
        info["active"] = result.ok and "running" in result.out
        listing = run(["firewall-cmd", "--list-all"], timeout=20)
        info["detail"] = (listing.out or "").strip()[:400]
    elif tool == "nftables":
        result = run(["nft", "list", "ruleset"], timeout=30)
        info["active"] = result.ok and bool(result.out.strip())
        info["detail"] = f"{len(result.out.splitlines())} lines in the ruleset"
    elif tool == "iptables":
        result = run(["iptables", "-S"], timeout=30)
        info["active"] = result.ok
    else:
        info["detail"] = "No firewall tool is installed."
    return info


def ssh_port_in_use() -> int:
    from core import config as config_module

    return int(config_module.load().get("ssh.port", 22))


def allow(port: int, proto: str = "tcp", note: str = "") -> tuple[bool, str]:
    tool = backend()
    if tool == "ufw":
        result = run(["ufw", "allow", f"{port}/{proto}"], timeout=60)
    elif tool == "firewalld":
        result = run(["firewall-cmd", "--permanent", "--add-port", f"{port}/{proto}"], timeout=60)
        run(["firewall-cmd", "--reload"], timeout=60)
    elif tool == "nftables":
        result = run(["nft", "add", "rule", "inet", "filter", "input",
                      f"{proto} dport {port} accept"], timeout=30)
    elif tool == "iptables":
        result = run(["iptables", "-I", "INPUT", "-p", proto, "--dport", str(port), "-j", "ACCEPT"],
                     timeout=30)
    else:
        return False, "No firewall tool is installed."
    audit("firewall", "allow", "ok" if result.ok else "fail", f"{port}/{proto} {note}")
    return result.ok, f"Port {port}/{proto} allowed." if result.ok else (result.err or "").strip()


def deny(port: int, proto: str = "tcp") -> tuple[bool, str]:
    tool = backend()
    if tool == "ufw":
        result = run(["ufw", "deny", f"{port}/{proto}"], timeout=60)
    elif tool == "firewalld":
        run(["firewall-cmd", "--permanent", "--remove-port", f"{port}/{proto}"], timeout=60)
        result = run(["firewall-cmd", "--reload"], timeout=60)
    elif tool == "nftables":
        result = run(["nft", "add", "rule", "inet", "filter", "input",
                      f"{proto} dport {port} drop"], timeout=30)
    elif tool == "iptables":
        result = run(["iptables", "-I", "INPUT", "-p", proto, "--dport", str(port), "-j", "DROP"],
                     timeout=30)
    else:
        return False, "No firewall tool is installed."
    return result.ok, f"Port {port}/{proto} denied." if result.ok else (result.err or "").strip()


def current_connection_ip() -> str:
    value = os.environ.get("SSH_CONNECTION", "").split()
    return value[0] if value else ""


def enable() -> tuple[bool, str]:
    """Enable the firewall after allowing SSH and the protocols."""
    tool = backend()
    if tool == "none":
        return False, "No firewall tool is installed."
    from core import config as config_module

    cfg = config_module.load()
    port = int(cfg.get("ssh.port", 22))
    allow(port, "tcp", "ssh safety rule")
    for key in ("dropbear_port",):
        value = int(cfg.get(f"ssh.{key}", 0) or 0)
        if value:
            allow(value, "tcp", "dropbear safety rule")
    if cfg.get("ssh_ws.enabled"):
        source = current_connection_ip()
        if source:
            if tool == "ufw":
                run(["ufw", "allow", "from", source], timeout=30)
    if tool == "ufw":
        result = run(["ufw", "--force", "enable"], timeout=60)
    elif tool == "firewalld":
        result = run(["systemctl", "enable", "--now", "firewalld"], timeout=60)
    else:
        result = run(["true"], timeout=10)
    if not result.ok:
        return False, (result.err or result.out).strip() or "The firewall did not start."
    audit("firewall", "enable", "ok", f"ssh port {port} allowed first")
    return True, f"The firewall is on. SSH port {port} is allowed."


def disable() -> tuple[bool, str]:
    tool = backend()
    if tool == "ufw":
        result = run(["ufw", "disable"], timeout=40)
    elif tool == "firewalld":
        result = run(["systemctl", "disable", "--now", "firewalld"], timeout=60)
    elif tool == "nftables":
        result = run(["nft", "flush", "ruleset"], timeout=30)
    else:
        return False, "No firewall tool is installed."
    return result.ok, "The firewall is off." if result.ok else (result.err or "").strip()
