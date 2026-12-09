#!/usr/bin/env python3
"""DEIZZEN VELTRIX entry point.

Usage:
    python3 veltrix.py                # the full menu with the dashboard
    python3 veltrix.py status         # short status, no menu
    python3 veltrix.py expire         # run the expiry engine (timer)
    python3 veltrix.py health         # run the health check (timer)
    python3 veltrix.py traffic        # take one traffic sample (timer)
    python3 veltrix.py wsbridge ...   # the WebSocket bridge (systemd)
    python3 veltrix.py backup create  # create a backup (timer)
    python3 veltrix.py message        # print the server message
"""

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _boot(verbose: bool = False):
    from core import config as config_module
    from core import log, paths

    paths.ensure_layout()
    log.setup(verbose=verbose)
    try:
        config_module.load(force=True)
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return None
    return config_module


def cmd_status() -> int:
    cfg = _boot()
    if cfg is None:
        return 2
    from core import ui
    from dashboard import render

    try:
        render.render(interactive=False)
    except Exception as exc:
        ui.error(f"Status failed: {exc}")
        return 1
    return 0


def cmd_expire(quiet: bool = False) -> int:
    _boot()
    from maintenance import expiry

    result = expiry.run(notify=not quiet)
    if not quiet:
        print(f"expired={len(result['expired'])} deleted={len(result['deleted'])} "
              f"quota={len(result['quota_hit'])} errors={len(result['errors'])}")
        for line in result["errors"]:
            print("error: " + line)
    return 0


def cmd_health(quiet: bool = False) -> int:
    _boot()
    from monitoring import health
    from notifications import notify

    result = health.run(notify=not quiet and notify.enabled())
    if not quiet:
        for row in result["checks"]:
            print(f"{'ok  ' if row['ok'] else 'FAIL'}  {row['name']:<22}{row['detail']}")
        print(f"{result['failed']} check(s) failed.")
    return 0 if result["ok"] else 1


def cmd_traffic(quiet: bool = False) -> int:
    _boot()
    from networking import traffic

    result = traffic.sample()
    if not quiet:
        print(f"system {result['system']['rx'] + result['system']['tx']} bytes on "
              f"{result['system']['iface']}, {len(result['xray'])} user counter(s)")
        for error in result["errors"]:
            print("note: " + error)
    return 0


def cmd_backup(action: str) -> int:
    _boot()
    from backups import manager

    if action == "create":
        ok, info = manager.create("full", note="timer")
        print(info.get("path") or info.get("error"))
        return 0 if ok else 1
    if action == "list":
        for row in manager.list_backups():
            print(f"{row['name']:<40}{row['when']:<18}{row['size']:<12}{row['integrity']}")
        return 0
    if action == "restore":
        print("Restore from the menu only. It asks for confirmation.")
        return 2
    print("Usage: veltrix backup create|list")
    return 2


def cmd_message() -> int:
    _boot()
    from ssh import message

    print(message.render(message.current()))
    return 0


def cmd_version() -> int:
    from core import paths

    print(f"{paths.APP_NAME} {paths.APP_VERSION}")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(prog="veltrix", description="DEIZZEN VELTRIX")
    parser.add_argument("--verbose", action="store_true", help="debug logging on the console")
    parser.add_argument("--no-color", action="store_true")
    parser.add_argument("--no-login", action="store_true",
                        help="skip the administrator login prompt")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("menu", help="open the dashboard and the menu")
    sub.add_parser("status", help="print the dashboard once")
    sub.add_parser("version", help="print the version")
    sub.add_parser("message", help="print the login message")
    expire = sub.add_parser("expire", help="run the expiry engine")
    expire.add_argument("--quiet", action="store_true")
    health = sub.add_parser("health", help="run the health check")
    health.add_argument("--quiet", action="store_true")
    traffic = sub.add_parser("traffic", help="take one traffic sample")
    traffic.add_argument("--quiet", action="store_true")
    backup = sub.add_parser("backup", help="backup commands")
    backup.add_argument("action", choices=["create", "list", "restore"])
    sub.add_parser("wsbridge", help="run the WebSocket bridge").add_argument(
        "args", nargs=argparse.REMAINDER)
    api = sub.add_parser("api", help="run the read-only management API")
    api.add_argument("--host", default="127.0.0.1")
    api.add_argument("--port", type=int, default=8787)
    auto = sub.add_parser("automation", help="automation tasks")
    auto.add_argument("action", choices=["run", "list"])
    auto.add_argument("kind", nargs="?")
    reset = sub.add_parser("admin-reset", help="root-only administrator reset")
    reset.add_argument("--user", default="")
    reset.add_argument("--password", default="")
    maint = sub.add_parser("maintenance", help="maintenance mode on or off")
    maint.add_argument("state", choices=["on", "off"])
    maint.add_argument("--message", default="")

    if "wsbridge" in argv:
        index = argv.index("wsbridge")
    else:
        index = -1
    if index >= 0:
        from protocols import wsbridge

        return wsbridge.main(argv[index + 1:])
    known, _unknown = parser.parse_known_args(argv)
    if known.no_color:
        os.environ["VELTRIX_NO_COLOR"] = "1"
    if known.no_login:
        os.environ["VELTRIX_NO_LOGIN"] = "1"

    if known.command == "wsbridge":
        from protocols import wsbridge

        return wsbridge.main(_unknown)

    if known.command == "api":
        _boot(verbose=known.verbose)
        from api import server

        server.serve(known.host, known.port)
        return 0

    if known.command == "automation":
        _boot()
        from automation import center

        if known.action == "list":
            for row in center.status():
                print(f"{row['kind']:<14}{row['timer']:<12}{row['schedule']}")
            return 0
        if not known.kind:
            print("Usage: veltrix automation run <kind>")
            return 2
        ok, message = center.run_task(known.kind, notify=True)
        print(("ok   " if ok else "FAIL ") + message)
        return 0 if ok else 1

    if known.command == "admin-reset":
        _boot()
        from administration import admins

        user = known.user or input("Administrator name: ").strip()
        password = known.password or input("New password: ").strip()
        ok, message = admins.reset_from_root(user, password)
        print(("ok   " if ok else "FAIL ") + message)
        return 0 if ok else 1

    if known.command == "maintenance":
        _boot()
        from administration import systeminfo

        ok, message = systeminfo.set_maintenance(known.state == "on", known.message)
        print(("ok   " if ok else "FAIL ") + message)
        return 0 if ok else 1

    if known.command in (None, "menu"):
        cfg = _boot(verbose=known.verbose)
        if cfg is None:
            return 2
        from core import paths

        if not os.geteuid() == 0:
            print(f"{paths.APP_NAME}: some actions need root.", file=sys.stderr)
        from menus import main_menu

        try:
            main_menu.run()
        except KeyboardInterrupt:
            print()
        return 0

    if known.command == "version":
        return cmd_version()

    _boot(verbose=known.verbose)
    if known.command == "status":
        return cmd_status()
    if known.command == "expire":
        return cmd_expire(known.quiet)
    if known.command == "health":
        return cmd_health(known.quiet)
    if known.command == "traffic":
        return cmd_traffic(known.quiet)
    if known.command == "backup":
        return cmd_backup(known.action)
    if known.command == "message":
        return cmd_message()
    parser.print_help()
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print()
        sys.exit(130)
