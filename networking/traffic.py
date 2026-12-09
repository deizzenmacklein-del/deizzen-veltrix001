"""Traffic accounting from real counters.

System totals come from the kernel interface counters. Per-user protocol
traffic comes from the Xray statistics API. Per-user SSH traffic cannot be
measured without extra kernel work, and the code says so instead of guessing.
"""

import json
import time

from core import paths
from core.db import get_db
from core.log import get
from monitoring import metrics

log = get("traffic")

HOUR = "%Y%m%d%H"
DAY = "%Y%m%d"
MONTH = "%Y%m"


def buckets(when: float | None = None) -> dict:
    when = when or time.time()
    lt = time.localtime(when)
    return {
        "hour": time.strftime(HOUR, lt),
        "day": time.strftime(DAY, lt),
        "month": time.strftime(MONTH, lt),
    }


def _load_state(name, default):
    path = paths.STATE_DIR / name
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return default


def _save_state(name, data):
    try:
        paths.STATE_DIR.mkdir(parents=True, exist_ok=True)
        tmp = paths.STATE_DIR / (name + ".tmp")
        tmp.write_text(json.dumps(data))
        tmp.replace(paths.STATE_DIR / name)
    except OSError as exc:
        log.warning("cannot save %s: %s", name, exc)


def sample() -> dict:
    """Read every counter, store the deltas, return what was stored."""
    db = get_db()
    when = time.time()
    mark = buckets(when)
    result = {"ts": int(when), "system": {"rx": 0, "tx": 0}, "xray": {}, "errors": []}

    # -- system ------------------------------------------------------------
    iface = metrics.default_interface()
    rx, tx = metrics.net_counters(iface)
    previous = _load_state("net.json", {})
    last_rx = int(previous.get("rx", 0))
    last_tx = int(previous.get("tx", 0))
    same_iface = previous.get("iface") == iface
    delta_rx = rx - last_rx if same_iface else rx
    delta_tx = tx - last_tx if same_iface else tx
    # A reboot or a counter reset gives a negative delta; treat it as a reset.
    delta_rx = max(0, delta_rx)
    delta_tx = max(0, delta_tx)
    for bucket in (mark["hour"], mark["day"], mark["month"]):
        db.add_traffic(bucket, "system", "total", delta_rx, delta_tx)
        if iface:
            db.add_traffic(bucket, "system", iface, delta_rx, delta_tx)
    _save_state("net.json", {"ts": when, "iface": iface, "rx": rx, "tx": tx})
    result["system"] = {"rx": delta_rx, "tx": delta_tx, "iface": iface}

    # -- xray users --------------------------------------------------------
    try:
        from protocols import xray

        stats = xray.user_traffic()
    except Exception as exc:  # a broken core must not stop the system counter
        stats = {}
        result["errors"].append(f"xray stats: {exc}")
    previous_users = _load_state("xray_stats.json", {})
    current_users = {}
    for key, entry in stats.items():
        up = int(entry.get("up", 0))
        down = int(entry.get("down", 0))
        old = previous_users.get(key, {})
        d_up = up - int(old.get("up", 0))
        d_down = down - int(old.get("down", 0))
        if d_up < 0 or d_down < 0:
            d_up = up
            d_down = down
        current_users[key] = {"up": up, "down": down}
        if d_up == 0 and d_down == 0:
            continue
        username = entry.get("username") or key
        protocol = entry.get("protocol") or ""
        for bucket in (mark["hour"], mark["day"], mark["month"]):
            db.add_traffic(bucket, "xray", username, d_down, d_up)
            if protocol:
                db.add_traffic(bucket, "protocol", protocol, d_down, d_up)
        result["xray"][username] = {"up": d_up, "down": d_down, "protocol": protocol}
    _save_state("xray_stats.json", current_users)
    return result


# -- reports ----------------------------------------------------------------

def total_between(start: str, end: str, scope: str | None = None) -> int:
    return get_db().traffic_total(start, end, scope)


def today() -> int:
    mark = buckets()["day"]
    return total_between(mark, mark)


def this_hour() -> int:
    mark = buckets()["hour"]
    return total_between(mark, mark)


def this_month() -> int:
    mark = buckets()["month"]
    return total_between(mark, mark)


def lifetime() -> int:
    return get_db().traffic_total("00000000", "99999999")


def per_user(period: str = "month") -> list[dict]:
    mark = buckets()[period] if period in ("hour", "day", "month") else buckets()["month"]
    rows = get_db().traffic_between(mark, mark, "xray")
    out = []
    for row in rows:
        out.append({"username": row["name"], "rx": int(row["rx"]), "tx": int(row["tx"]),
                    "total": int(row["rx"]) + int(row["tx"])})
    out.sort(key=lambda item: -item["total"])
    return out


def per_protocol(period: str = "month") -> list[dict]:
    mark = buckets()[period] if period in ("hour", "day", "month") else buckets()["month"]
    rows = get_db().traffic_between(mark, mark, "protocol")
    out = [{"protocol": row["name"], "total": int(row["rx"]) + int(row["tx"])} for row in rows]
    out.sort(key=lambda item: -item["total"])
    return out


def user_lifetime(username: str) -> int:
    rows = get_db().query(
        "SELECT COALESCE(SUM(rx),0) rx, COALESCE(SUM(tx),0) tx FROM traffic "
        "WHERE scope='xray' AND name=?", (username,))
    if not rows:
        return 0
    return int(rows[0]["rx"]) + int(rows[0]["tx"])


def quota_report(store=None) -> list[dict]:
    """Compare each protocol account with its lifetime quota."""
    from accounts.store import AccountStore

    store = store or AccountStore()
    rows = []
    for account in store.all():
        if account.protocol == "ssh":
            used = 0
            measured = False
        else:
            used = user_lifetime(account.username)
            measured = True
        quota = int(account.quota or 0) * 1024 ** 3
        percent = (used / quota * 100) if quota else 0.0
        rows.append({
            "protocol": account.protocol,
            "username": account.username,
            "used": used,
            "quota": quota,
            "percent": min(100.0, percent),
            "measured": measured,
            "over": bool(quota and measured and used >= quota),
        })
    return rows


def ssh_note() -> str:
    return ("Per-account SSH traffic is not measurable with the kernel counters "
            "used here. Only the server total is shown for SSH.")


def reset_counters() -> int:
    """Delete stored traffic rows. Returns the number of rows removed."""
    db = get_db()
    before = db.one("SELECT COUNT(*) c FROM traffic")
    db.execute("DELETE FROM traffic")
    for name in ("net.json", "xray_stats.json"):
        try:
            (paths.STATE_DIR / name).unlink()
        except OSError:
            pass
    return int(before["c"]) if before else 0
