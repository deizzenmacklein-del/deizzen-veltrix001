"""Version information and updates from the source checkout."""

from pathlib import Path

from core import paths
from core.log import audit
from core.run import run, which

ROOT = Path(__file__).resolve().parent.parent


def version() -> str:
    return paths.APP_VERSION


def is_git_checkout() -> bool:
    return (ROOT / ".git").exists() and bool(which("git"))


def check() -> dict:
    info = {"version": version(), "git": is_git_checkout(), "update": False, "detail": ""}
    if not info["git"]:
        info["detail"] = "This copy is not a git checkout. Reinstall to update."
        return info
    fetch = run(["git", "-C", str(ROOT), "fetch", "--quiet"], timeout=120)
    if not fetch.ok:
        info["detail"] = ("The remote could not be reached: "
                          + (fetch.err or fetch.out).strip()[:200])
        return info
    behind = run(["git", "-C", str(ROOT), "rev-list", "--count", "HEAD..@{u}"], timeout=60)
    count = behind.out.strip() if behind.ok else "0"
    info["update"] = count.isdigit() and int(count) > 0
    info["detail"] = (f"{count} new commit(s) are available." if info["update"]
                      else "This copy is up to date.")
    return info


def apply() -> tuple[bool, str]:
    if not is_git_checkout():
        return False, "This copy is not a git checkout. Update it by hand."
    pull = run(["git", "-C", str(ROOT), "pull", "--ff-only"], timeout=300)
    if not pull.ok:
        return False, f"The update failed: {(pull.err or pull.out).strip()[:300]}"
    from maintenance import checks

    ok, message = checks.repair()
    audit("update", "apply", "ok")
    return ok, "Files updated.\n" + message


def restart_services() -> tuple[bool, str]:
    from core import service

    lines = []
    for unit in ("veltrix-ws", "xray", "veltrix-expiry.timer", "veltrix-health.timer"):
        if service.unit_exists(unit):
            result = service.control(unit, "restart")
            lines.append(f"{unit}: {'restarted' if result.ok else 'failed'}")
    return True, "\n".join(lines) or "No managed unit was found."
