"""Application deployment: a real systemd unit per application."""

import os
import re
import shlex
import time
from pathlib import Path

from core import config as config_module
from core import paths, service
from core.db import get_db
from core.log import audit
from core.run import run, which
from domains import proxy

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
RUNTIMES = ("static", "node", "python", "php", "java", "custom")
ENV_DIR = paths.ETC / "apps"


def unit_name(name: str) -> str:
    return f"veltrix-app-{name}"


def create(name: str, runtime: str, directory: str, command: str, port: int = 0,
           env: str = "", proxy_path: str = "") -> tuple[bool, str]:
    if not NAME_RE.match(name or ""):
        return False, "Use 1-32 letters, digits, dot, dash or underscore for the name."
    if runtime not in RUNTIMES:
        return False, f"Unknown runtime. Use one of: {', '.join(RUNTIMES)}."
    folder = Path(directory).expanduser()
    if not folder.is_dir():
        return False, f"The directory {folder} does not exist."
    if runtime != "static" and not command.strip():
        return False, "A start command is needed for this runtime."
    if service.unit_exists(unit_name(name)):
        return False, f"An application named {name} already exists."

    ENV_DIR.mkdir(parents=True, exist_ok=True)
    env_file = ENV_DIR / f"{name}.env"
    env_file.write_text(env.strip() + "\n" if env.strip() else "")
    env_file.chmod(0o600)

    if runtime == "static":
        exec_start = f"/usr/bin/python3 -m http.server {port or 8080} --bind 127.0.0.1 --directory {folder}"
    else:
        exec_start = command.strip()
    unit = (
        "[Unit]\n"
        f"Description=DEIZZEN VELTRIX application {name}\n"
        "After=network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"WorkingDirectory={folder}\n"
        f"EnvironmentFile=-{env_file}\n"
        f"ExecStart={exec_start}\n"
        "Restart=always\n"
        "RestartSec=3\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n")
    try:
        service.write_unit(unit_name(name), unit)
    except OSError as exc:
        return False, f"Cannot write the unit: {exc}"
    service.control(unit_name(name), "enable")
    started = service.control(unit_name(name), "start").ok
    try:
        get_db().execute(
            "INSERT INTO applications(name, runtime, directory, command, port, env, unit, created) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (name, runtime, str(folder), exec_start, int(port), env,
             unit_name(name), int(time.time())))
    except Exception as exc:
        return False, f"The service file is written, but the record failed: {exc}"

    message = f"{name} is deployed and {'running' if started else 'not running'}."
    if proxy_path:
        ok, text = proxy.add(name, f"127.0.0.1:{port}", path=proxy_path, kind="http")
        message += f" Proxy: {text}"
    audit("apps", "deploy", "ok" if started else "partial", name)
    return True, message


def all_apps() -> list[dict]:
    return [dict(row) for row in get_db().query("SELECT * FROM applications ORDER BY name")]


def get(name: str):
    return get_db().one("SELECT * FROM applications WHERE name=?", (name,))


def _state(row) -> str:
    unit = row["unit"] or unit_name(row["name"])
    return service.state(unit)


def start(name: str) -> tuple[bool, str]:
    row = get(name)
    if not row:
        return False, "No such application."
    result = service.control(row["unit"], "start")
    return result.ok, f"{name} started." if result.ok else result.err.strip()


def stop(name: str) -> tuple[bool, str]:
    row = get(name)
    if not row:
        return False, "No such application."
    result = service.control(row["unit"], "stop")
    return result.ok, f"{name} stopped." if result.ok else result.err.strip()


def restart(name: str) -> tuple[bool, str]:
    row = get(name)
    if not row:
        return False, "No such application."
    result = service.control(row["unit"], "restart")
    return result.ok, f"{name} restarted." if result.ok else result.err.strip()


def set_port(name: str, port: int) -> tuple[bool, str]:
    """Change the recorded port, write PORT into the env file and restart."""
    row = get(name)
    if not row:
        return False, "No such application."
    port = int(port)
    env_file = ENV_DIR / f"{name}.env"
    try:
        lines = [line for line in env_file.read_text().splitlines()
                 if not line.startswith("PORT=")] if env_file.exists() else []
        lines.append(f"PORT={port}")
        env_file.write_text("\n".join(lines) + "\n")
        env_file.chmod(0o600)
    except OSError as exc:
        return False, f"Cannot write the environment file: {exc}"
    if row["runtime"] == "static":
        unit = service.write_unit(unit_name(name), (
            "[Unit]\n"
            f"Description=DEIZZEN VELTRIX application {name}\n"
            "After=network-online.target\n\n[Service]\nType=simple\n"
            f"WorkingDirectory={row['directory']}\n"
            f"EnvironmentFile=-{env_file}\n"
            f"ExecStart=/usr/bin/python3 -m http.server {port} --bind 127.0.0.1 "
            f"--directory {row['directory']}\n"
            "Restart=always\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n"))
    get_db().execute("UPDATE applications SET port=? WHERE name=?", (port, name))
    service.control(row["unit"], "restart")
    return True, (f"{name} now uses port {port}. The app reads PORT from {env_file}; "
                  f"restart it after a change there.")


def logs(name: str, lines: int = 50) -> str:
    row = get(name)
    if not row:
        return "No such application."
    return service.service_logs(row["unit"], lines)


def health(name: str) -> dict:
    row = get(name)
    if not row:
        return {"ok": False, "detail": "no such application"}
    unit_state = service.state(row["unit"])
    info = {"ok": unit_state == "RUNNING", "detail": f"unit {unit_state}", "http": ""}
    if row["port"]:
        from core.service import port_listening

        listening = port_listening(int(row["port"]))
        info["detail"] += f", port {row['port']} {'open' if listening else 'closed'}"
        info["ok"] = info["ok"] and listening
        if which("curl"):
            result = run(["curl", "-sS", "-o", "/dev/null", "-m", "4", "-w", "%{http_code}",
                          f"http://127.0.0.1:{row['port']}/"], timeout=12)
            info["http"] = (result.out or "").strip()
    return info


def remove(name: str, delete_files: bool = False) -> tuple[bool, str]:
    row = get(name)
    if not row:
        return False, "No such application."
    unit = row["unit"] or unit_name(name)
    service.control(unit, "stop")
    service.control(unit, "disable")
    for suffix in (".service",):
        try:
            (Path("/etc/systemd/system") / f"{unit}{suffix}").unlink(missing_ok=True)
        except OSError:
            pass
    service.reload_daemon()
    try:
        (ENV_DIR / f"{name}.env").unlink(missing_ok=True)
    except OSError:
        pass
    get_db().execute("DELETE FROM applications WHERE name=?", (name,))
    if delete_files:
        import shutil

        shutil.rmtree(row["directory"], ignore_errors=True)
    audit("apps", "remove", "ok", name)
    return True, f"{name} removed{', files deleted' if delete_files else ', files kept'}."


def templates() -> list[tuple[str, str]]:
    return [
        ("node", "node server.js"),
        ("python", "python3 app.py"),
        ("php", "php -S 127.0.0.1:9000 -t ."),
        ("java", "java -jar app.jar"),
        ("static", "python3 -m http.server (built in)"),
        ("custom", "any command"),
    ]
