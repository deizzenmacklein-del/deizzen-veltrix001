"""Terminal user interface: blue theme, panels, tables, bars, prompts.

The width is capped so that lines stay readable on a narrow SSH client.
All helpers work without a TTY: colours are then disabled.
"""

import os
import re
import shutil
import sys
import unicodedata
from datetime import date, datetime, timedelta

RESET = "\x1b[0m"
BOLD = "\x1b[1m"
DIM = "\x1b[2m"

PALETTE = {
    "primary": "38;5;39",   # clear blue
    "deep": "38;5;33",
    "accent": "38;5;75",
    "cyan": "38;5;45",
    "text": "38;5;253",
    "muted": "38;5;244",
    "faint": "38;5;240",
    "ok": "38;5;114",
    "warn": "38;5;221",
    "err": "38;5;203",
    "title": "38;5;231",
}

_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def colour_enabled() -> bool:
    if os.environ.get("NO_COLOR") or os.environ.get("VELTRIX_NO_COLOR"):
        return False
    if os.environ.get("VELTRIX_FORCE_COLOR"):
        return True
    return sys.stdout.isatty()


def paint(text: str, colour: str = "text", bold: bool = False) -> str:
    if not colour_enabled():
        return text
    code = PALETTE.get(colour, colour)
    prefix = f"\x1b[{code}m"
    if bold:
        prefix = BOLD + prefix
    return f"{prefix}{text}{RESET}"


def strip_ansi(text: str) -> str:
    return _ANSI.sub("", text)


def visible_len(text: str) -> int:
    return len(strip_ansi(text))


def term_width() -> int:
    try:
        from .config import load

        cap = int(load().get("theme.width", 96) or 96)
    except Exception:
        cap = 96
    cap = max(60, min(cap, 120))
    return min(shutil.get_terminal_size((100, 30)).columns, cap)


def truncate(text: str, width: int) -> str:
    text = str(text)
    if visible_len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def pad(text: str, width: int, align: str = "left") -> str:
    text = truncate(text, width)
    gap = width - visible_len(text)
    if gap <= 0:
        return text
    if align == "right":
        return " " * gap + text
    if align == "center":
        left = gap // 2
        return " " * left + text + " " * (gap - left)
    return text + " " * gap


def clear() -> None:
    if sys.stdout.isatty():
        print("\x1b[2J\x1b[H", end="")


def safe_print(*args, **kwargs) -> None:
    try:
        print(*args, **kwargs)
    except UnicodeEncodeError:
        text = " ".join(str(a) for a in args)
        print(text.encode("ascii", "replace").decode("ascii"))


# -- messages ---------------------------------------------------------------

def info(message: str) -> None:
    safe_print(f"{paint('[i]', 'primary')} {message}")


def ok(message: str) -> None:
    safe_print(f"{paint('[+]', 'ok')} {message}")


def warn(message: str) -> None:
    safe_print(f"{paint('[!]', 'warn')} {message}")


def error(message: str) -> None:
    safe_print(f"{paint('[x]', 'err')} {message}")


def step(message: str) -> None:
    safe_print(f"{paint('::', 'accent')} {message}")


def blank() -> None:
    safe_print()


# -- layout -----------------------------------------------------------------

def rule(width: int | None = None, char: str = "=") -> str:
    return char * (width or term_width())


def banner(title: str = "DEIZZEN VELTRIX", subtitle: str = "VPS MANAGEMENT SYSTEM") -> None:
    width = term_width()
    inner = width - 2
    line = "=" * inner
    safe_print(paint("+" + line + "+", "primary"))
    safe_print(
        paint("|", "primary")
        + paint(pad(title, inner, "center"), "title", bold=True)
        + paint("|", "primary")
    )
    safe_print(
        paint("|", "primary")
        + paint(pad(subtitle, inner, "center"), "muted")
        + paint("|", "primary")
    )
    safe_print(paint("+" + line + "+", "primary"))


def header(title: str, subtitle: str = "") -> None:
    width = term_width()
    safe_print()
    safe_print(paint("+" + "-" * (width - 2) + "+", "primary"))
    safe_print(paint("| ", "primary") + paint(truncate(title, width - 4), "title", bold=True))
    if subtitle:
        safe_print(paint("| ", "primary") + paint(truncate(subtitle, width - 4), "muted"))
    safe_print(paint("+" + "-" * (width - 2) + "+", "primary"))


def section(title: str) -> None:
    width = term_width()
    label = f" {title} "
    side = max(0, width - visible_len(label) - 2)
    safe_print()
    safe_print(
        paint("--", "deep")
        + paint(label, "accent", bold=True)
        + paint("-" * side, "deep")
    )


def panel(title: str, lines: list[str], colour: str = "primary") -> None:
    """Draw a box with a title bar and pre-formatted content lines."""
    width = term_width()
    inner = width - 2
    title_text = f" {title} "
    bar = title_text + "-" * max(0, inner - visible_len(title_text) - 1)
    safe_print(paint("+" + truncate(bar, inner) + "+", colour))
    for line in lines:
        safe_print(
            paint("|", colour)
            + " "
            + pad(line, inner - 2)
            + " "
            + paint("|", colour)
        )
    safe_print(paint("+" + "-" * inner + "+", colour))


def table(headers: list[str], rows: list[list], aligns: list[str] | None = None,
          widths: list[int] | None = None, indent: int = 0) -> None:
    """Print a compact aligned table. Cells may contain colour codes."""
    if not rows and not headers:
        return
    cols = len(headers)
    aligns = aligns or ["left"] * cols
    if widths is None:
        widths = []
        for index in range(cols):
            longest = visible_len(headers[index])
            for row in rows:
                if index < len(row):
                    longest = max(longest, visible_len(str(row[index])))
            widths.append(longest)
    total = sum(widths) + 2 * (cols - 1) + indent
    limit = term_width()
    while total > limit and max(widths) > 6:
        widest = widths.index(max(widths))
        widths[widest] -= 1
        total = sum(widths) + 2 * (cols - 1) + indent

    prefix = " " * indent
    head = "  ".join(
        paint(pad(headers[i], widths[i], aligns[i]), "accent", bold=True) for i in range(cols)
    )
    safe_print(prefix + head)
    safe_print(prefix + paint("-" * min(term_width() - indent, sum(widths) + 2 * (cols - 1)), "faint"))
    for row in rows:
        cells = []
        for index in range(cols):
            value = str(row[index]) if index < len(row) else ""
            cells.append(pad(value, widths[index], aligns[index]))
        safe_print(prefix + "  ".join(cells))


def bar(percent: float, width: int = 24, label: str = "") -> str:
    percent = max(0.0, min(100.0, float(percent)))
    filled = int(round(percent / 100 * width))
    colour = "ok"
    if percent >= 90:
        colour = "err"
    elif percent >= 75:
        colour = "warn"
    elif percent < 25:
        colour = "primary"
    graph = paint("#" * filled, colour) + paint("." * (width - filled), "faint")
    text = f"[{graph}] {percent:5.1f}%"
    if label:
        text += "  " + paint(label, "muted")
    return text


def key_values(pairs: list[tuple[str, str]], key_width: int = 18) -> None:
    for key, value in pairs:
        safe_print(
            "  "
            + paint(pad(key, key_width), "muted")
            + paint(str(value), "text")
        )


def footer(text: str = "") -> None:
    safe_print()
    safe_print(paint(text or "Enter a number, or 0 to go back.", "faint"))


def status_text(state: str) -> str:
    mapping = {
        "RUNNING": "ok",
        "ACTIVE": "ok",
        "STOPPED": "warn",
        "NOT INSTALLED": "faint",
        "NOT CONFIGURED": "faint",
        "NOT CHECKED": "faint",
        "OPTIONAL": "faint",
        "ERROR": "err",
        "FAILED": "err",
        "CONFIGURED": "ok",
    }
    return paint(state, mapping.get(state.upper(), "text"))


# -- input ------------------------------------------------------------------

def _read(prompt: str) -> str:
    try:
        return input(prompt)
    except (EOFError, KeyboardInterrupt):
        print()
        return ""


def ask(prompt: str, default: str = "", allow_empty: bool = False) -> str | None:
    """Ask for text. Returns None on Ctrl-C. Empty input keeps the default."""
    suffix = paint(f" [{default}]", "muted") if default not in ("", None) else ""
    while True:
        value = _read(f"{paint('>', 'primary')} {prompt}{suffix}: ").strip()
        if value == "":
            if default not in ("", None):
                return str(default)
            if allow_empty:
                return ""
            warn("This value is required.")
            continue
        return value


def ask_secret(prompt: str, allow_empty: bool = False) -> str | None:
    import getpass

    try:
        value = getpass.getpass(f"{paint('>', 'primary')} {prompt}: ")
    except (EOFError, KeyboardInterrupt):
        print()
        return None
    if not value and not allow_empty:
        warn("The value is required.")
        return ask_secret(prompt, allow_empty)
    return value


def ask_int(prompt: str, default: int, low: int = 1, high: int = 65535) -> int | None:
    while True:
        raw = ask(prompt, str(default))
        if raw is None:
            return None
        try:
            value = int(raw)
        except ValueError:
            warn("Enter a number.")
            continue
        if not low <= value <= high:
            warn(f"Enter a number from {low} to {high}.")
            continue
        return value


def ask_date(prompt: str = "Expiry", default_days: int = 30) -> tuple[date, int] | None:
    """Ask for an expiry date. Accepts YYYY-MM-DD, +30 or 30 (days)."""
    while True:
        raw = ask(prompt + " (YYYY-MM-DD, +days, 0=never)", f"+{default_days}")
        if raw is None:
            return None
        raw = raw.strip()
        if raw in ("0", "never", "none"):
            return date(1970, 1, 1), 0
        if re.fullmatch(r"\+?\d{1,4}", raw):
            days = int(raw.lstrip("+"))
            day = date.today() + timedelta(days=days)
            return day, int(datetime(day.year, day.month, day.day, 23, 59, 59).timestamp())
        try:
            day = datetime.strptime(raw, "%Y-%m-%d").date()
        except ValueError:
            warn("Use YYYY-MM-DD, or a number of days.")
            continue
        if day < date.today():
            warn("That date is in the past.")
            continue
        return day, int(datetime(day.year, day.month, day.day, 23, 59, 59).timestamp())


def confirm(prompt: str, default: bool = False) -> bool:
    hint = "Y/n" if default else "y/N"
    raw = _read(f"{paint('?', 'warn')} {prompt} [{hint}]: ").strip().lower()
    if raw == "":
        return default
    return raw in ("y", "yes")


def choose(title: str, options: list[str], allow_zero: bool = True) -> int | None:
    """Show a numbered menu. Returns the 1-based index, or None to go back."""
    header(title)
    for index, option in enumerate(options, start=1):
        safe_print(f"  {paint(f'{index:>2}.', 'primary')} {option}")
    if allow_zero:
        safe_print(f"  {paint(' 0.', 'muted')} Back")
    safe_print()
    while True:
        raw = _read(f"{paint('>', 'accent')} Select: ").strip()
        if raw == "":
            continue
        if raw.lower() in ("q", "b", "back"):
            return None
        if not raw.isdigit():
            warn("Enter a menu number.")
            continue
        value = int(raw)
        if value == 0 and allow_zero:
            return None
        if 1 <= value <= len(options):
            return value
        warn("No such option.")


def pause(text: str = "Press Enter to continue") -> None:
    _read(f"{paint('·', 'faint')} {text}...")


def progress(done: int, total: int, label: str = "") -> None:
    total = max(1, total)
    percent = done / total * 100
    safe_print(paint(f"\r{label} {done}/{total} ({percent:5.1f}%)", "muted"), end="")


def human_bytes(value: float, suffix: str = "") -> str:
    units = ["B", "KB", "MB", "GB", "TB", "PB"]
    index = 0
    value = float(value)
    while value >= 1024 and index < len(units) - 1:
        value /= 1024
        index += 1
    text = f"{value:.0f} {units[index]}" if index == 0 else f"{value:.1f} {units[index]}"
    return text + suffix


def human_duration(seconds: float) -> str:
    seconds = int(max(0, seconds))
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    if days:
        return f"{days}d {hours}h {minutes}m"
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def stamp() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def display_width(text: str) -> int:
    return sum(2 if unicodedata.east_asian_width(ch) in "WF" else 1 for ch in text)
