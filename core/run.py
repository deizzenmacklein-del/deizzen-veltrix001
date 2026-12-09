"""Run external commands safely and log the result."""

import shutil
import subprocess
import time
from dataclasses import dataclass

from .log import get

log = get("run")


@dataclass
class Result:
    argv: list
    rc: int
    out: str
    err: str

    @property
    def ok(self) -> bool:
        return self.rc == 0

    def text(self) -> str:
        return (self.out or self.err).strip()


def which(name: str) -> str | None:
    return shutil.which(name)


def run(
    argv: list[str],
    timeout: int = 180,
    input_text: str | None = None,
    env: dict | None = None,
    quiet: bool = False,
) -> Result:
    """Run a command without a shell. Never raises for a non-zero exit."""
    if not argv:
        return Result([], 127, "", "empty command")
    try:
        proc = subprocess.run(
            argv,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
    except FileNotFoundError:
        log.error("command not found: %s", argv[0])
        return Result(argv, 127, "", f"{argv[0]}: not found")
    except subprocess.TimeoutExpired:
        log.error("command timed out after %ss: %s", timeout, argv)
        return Result(argv, 124, "", "timeout")
    except PermissionError:
        log.error("permission denied: %s", argv)
        return Result(argv, 126, "", "permission denied")

    if not quiet:
        log.debug("run %s -> %s", " ".join(argv), proc.returncode)
    if proc.returncode != 0:
        log.debug("stderr of %s: %s", argv, (proc.stderr or "").strip()[:2000])
    return Result(argv, proc.returncode, proc.stdout or "", proc.stderr or "")


def run_shell(script: str, timeout: int = 180) -> Result:
    """Run a trusted, hard-coded shell snippet (pipes and redirection only)."""
    log.debug("shell %s", script)
    try:
        proc = subprocess.run(
            ["/bin/bash", "-c", script],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return Result([script], 124, "", "timeout")
    return Result([script], proc.returncode, proc.stdout or "", proc.stderr or "")


def wait_until(check, seconds: float = 10.0, interval: float = 0.3) -> bool:
    """Call check() until it returns true or the timeout expires."""
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            if check():
                return True
        except Exception:
            pass
        time.sleep(interval)
    try:
        return bool(check())
    except Exception:
        return False
