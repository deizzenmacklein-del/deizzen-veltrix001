"""Structured logging and the audit trail."""

import logging
import os
import sys
from logging.handlers import RotatingFileHandler

from . import paths

_configured = False


class _ColorFormatter(logging.Formatter):
    COLORS = {
        logging.DEBUG: "38;5;240",
        logging.INFO: "38;5;39",
        logging.WARNING: "38;5;221",
        logging.ERROR: "38;5;203",
        logging.CRITICAL: "38;5;196",
    }

    def format(self, record: logging.LogRecord) -> str:
        text = super().format(record)
        if not sys.stderr.isatty() or os.environ.get("NO_COLOR"):
            return text
        color = self.COLORS.get(record.levelno, "0")
        return f"\x1b[{color}m{text}\x1b[0m"


def setup(verbose: bool = False) -> None:
    """Configure the root logger once."""
    global _configured
    if _configured:
        return
    root = logging.getLogger("veltrix")
    root.setLevel(logging.DEBUG)
    root.propagate = False

    console = logging.StreamHandler(sys.stderr)
    console.setLevel(logging.DEBUG if verbose else logging.WARNING)
    console.setFormatter(_ColorFormatter("%(levelname)s: %(message)s"))
    root.addHandler(console)

    try:
        paths.LOG_DIR.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(
            paths.LOG_FILE, maxBytes=2 * 1024 * 1024, backupCount=5, encoding="utf-8"
        )
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s")
        )
        root.addHandler(file_handler)
    except OSError:
        # A read-only filesystem must not stop the application.
        pass
    _configured = True


def get(name: str) -> logging.Logger:
    setup()
    return logging.getLogger(f"veltrix.{name}")


def audit(module: str, action: str, result: str = "ok", detail: str = "") -> None:
    """Write one audit line to the audit log and to the database."""
    line = f"{module}\t{action}\t{result}\t{detail}"
    try:
        paths.LOG_DIR.mkdir(parents=True, exist_ok=True)
        with open(paths.AUDIT_FILE, "a", encoding="utf-8") as handle:
            from datetime import datetime

            handle.write(datetime.now().strftime("%F %T") + "\t" + line + "\n")
    except OSError:
        pass
    try:
        from .db import get_db

        get_db().add_event(module, action, result, detail)
    except Exception:  # database problems must never break an action
        pass
