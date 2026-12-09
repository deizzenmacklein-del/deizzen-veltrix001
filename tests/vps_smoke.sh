#!/usr/bin/env bash
# DEIZZEN VELTRIX smoke test for a real VPS.
# Run as root:   sudo bash tests/vps_smoke.sh
# It creates one SSH account and one VLESS account, tests them, and deletes them.
set -uo pipefail

OPT=${VELTRIX_OPT:-/opt/deizzen-veltrix}
[[ -d $OPT ]] || OPT=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
PY=/usr/bin/python3
PASS=0
FAIL=0
RESULTS=()

record() { # status name detail
  local status=$1 name=$2 detail=${3:-}
  printf '%-5s %-42s %s\n' "$status" "$name" "$detail"
  if [[ $status == PASS ]]; then PASS=$((PASS + 1)); else FAIL=$((FAIL + 1)); fi
  RESULTS+=("$status|$name|$detail")
}

py() { "$PY" - "$@"; }

echo "=================================================="
echo "  DEIZZEN VELTRIX smoke test"
echo "  code: $OPT"
echo "  time: $(date '+%F %T')"
echo "=================================================="

# 1 ---------------------------------------------------------------- platform
if [[ ${EUID} -eq 0 ]]; then record PASS "root access"; else record FAIL "root access" "run with sudo"; fi
# shellcheck disable=SC1091
. /etc/os-release 2>/dev/null || true
case "${ID:-}:${VERSION_ID:-}" in
  ubuntu:22.04|ubuntu:24.04) record PASS "operating system" "$PRETTY_NAME" ;;
  *) record FAIL "operating system" "${PRETTY_NAME:-unknown}" ;;
esac
[[ -d /run/systemd/system ]] && record PASS "systemd" || record FAIL "systemd" "not running"
[[ -x $PY ]] && record PASS "python3" "$($PY -V 2>&1)" || record FAIL "python3" "missing"

# 2 ------------------------------------------------------------------- files
missing=0
for item in veltrix.py core accounts protocols ssh dashboard domains menus; do
  [[ -e $OPT/$item ]] || { missing=$((missing + 1)); record FAIL "file $item" "missing"; }
done
((missing == 0)) && record PASS "source tree" "complete"
if $PY -m compileall -q "$OPT" >/dev/null 2>&1; then
  record PASS "python compile" "no syntax error"
else
  record FAIL "python compile" "see the traceback"
fi

# 3 -------------------------------------------------------------- config
CONF_OUT=$(py <<'PY'
import sys
sys.path.insert(0, "/opt/deizzen-veltrix")
from core import config
try:
    cfg = config.load(force=True)
    config.validate(cfg.data)
    print(f"domain={cfg.get('domain') or 'none'} ssh_port={cfg.get('ssh.port')}")
except Exception as exc:
    print("ERROR " + str(exc))
PY
)
if [[ $CONF_OUT == ERROR* ]]; then
  record FAIL "configuration" "${CONF_OUT#ERROR }"
else
  record PASS "configuration" "$CONF_OUT"
fi
SSH_PORT=$(py <<'PY'
import sys
sys.path.insert(0, "/opt/deizzen-veltrix")
from core import config
print(config.load(force=True).get("ssh.port", 22))
PY
)

# 4 ------------------------------------------------------------------- sshd
if sshd -t >/dev/null 2>&1; then record PASS "sshd config test"; else record FAIL "sshd config test"; fi
BANNER=$(py <<'PY'
import sys
sys.path.insert(0, "/opt/deizzen-veltrix")
from reports import diagnostics
r = diagnostics.ssh_banner_test()
print(("PASS|" if r["ok"] else "FAIL|") + r["detail"])
PY
)
IFS='|' read -r st detail <<<"$BANNER"
record "$st" "ssh banner on port $SSH_PORT" "$detail"

# 5 -------------------------------------------------------- create accounts
CREATE=$(py <<'PY'
import sys
sys.path.insert(0, "/opt/deizzen-veltrix")
from accounts.manager import Manager
from accounts.store import AccountError
m = Manager()
try:
    m.create_ssh("DeizzenSmoke", "Sm0ke test!", 3, 0)
    print("PASS|ssh account DeizzenSmoke")
except AccountError as exc:
    print(("PASS|already present: " if "already exists" in str(exc) else "FAIL|") + str(exc))
except Exception as exc:
    print("FAIL|" + str(exc))
PY
)
IFS='|' read -r st detail <<<"$CREATE"
record "$st" "create mixed-case SSH account" "$detail"

# 6 ------------------------------------------------------------ real login
if command -v sshpass >/dev/null 2>&1; then
  if timeout 20 sshpass -p 'Sm0ke test!' ssh -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password \
      -o PubkeyAuthentication=no -o ConnectTimeout=8 -p "$SSH_PORT" \
      DeizzenSmoke@127.0.0.1 'echo login-ok' 2>/dev/null | grep -q login-ok; then
    record PASS "real ssh login as DeizzenSmoke"
  else
    record FAIL "real ssh login as DeizzenSmoke"
  fi
else
  ASKPASS=/tmp/veltrix-askpass.$$
  printf '#!/bin/sh\necho "Sm0ke test!"\n' >"$ASKPASS"
  chmod 700 "$ASKPASS"
  LOGIN=$(SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force DISPLAY=:0 \
    setsid -w timeout 20 ssh -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password \
      -o PubkeyAuthentication=no -o ConnectTimeout=8 -p "$SSH_PORT" \
      DeizzenSmoke@127.0.0.1 'echo login-ok' 2>&1)
  rm -f "$ASKPASS"
  if grep -q login-ok <<<"$LOGIN"; then
    record PASS "real ssh login as DeizzenSmoke"
  else
    record FAIL "real ssh login as DeizzenSmoke" "$(tail -1 <<<"$LOGIN" | cut -c1-60)"
  fi
fi

# 7 ------------------------------------------------------------ session limit
if grep -q '^DeizzenSmoke hard maxlogins 1' /etc/security/limits.d/90-veltrix.conf 2>/dev/null; then
  record PASS "one-session limit file"
else
  record FAIL "one-session limit file" "see SSH Configuration"
fi

# 8 --------------------------------------------------------------- websocket
WS=$(py <<'PY'
import sys
sys.path.insert(0, "/opt/deizzen-veltrix")
from reports import diagnostics
r = diagnostics.ws_handshake_test()
print(("PASS|" if r["ok"] else "FAIL|") + r["detail"][:70])
PY
)
IFS='|' read -r st detail <<<"$WS"
record "$st" "websocket handshake and ssh banner" "$detail"

# 9 -------------------------------------------------------------------- xray
XRAY=$(py <<'PY'
import sys
sys.path.insert(0, "/opt/deizzen-veltrix")
from protocols import xray
if not xray.installed():
    print("FAIL|xray is not installed")
else:
    r = xray.validate()
    text = (r.out or r.err).strip().splitlines()
    print(("PASS|" if r.ok else "FAIL|") + (text[-1][:70] if text else "no output"))
PY
)
IFS='|' read -r st detail <<<"$XRAY"
record "$st" "xray config validation" "$detail"

# 10 ------------------------------------------------------- protocol traffic
TRAFFIC=$(py <<'PY'
import sys
sys.path.insert(0, "/opt/deizzen-veltrix")
from accounts.manager import Manager
from accounts.store import AccountError
from reports import diagnostics
from protocols import xray
if not xray.installed():
    print("FAIL|xray is not installed")
    raise SystemExit(0)
try:
    Manager().create_protocol("vless", "VlessSmoke", 3, 0)
except AccountError as exc:
    if "already exists" not in str(exc):
        print("FAIL|" + str(exc))
        raise SystemExit(0)
r = diagnostics.protocol_loopback_test("vless", "VlessSmoke")
print(("PASS|" if r["ok"] else "FAIL|") + r["detail"][:70])
PY
)
IFS='|' read -r st detail <<<"$TRAFFIC"
record "$st" "real traffic through VLESS" "$detail"

# 11 ------------------------------------------------------------- clean up
CLEAN=$(py <<'PY'
import sys
sys.path.insert(0, "/opt/deizzen-veltrix")
from accounts.manager import Manager
from accounts.store import AccountStore
m = Manager()
out = []
for protocol, name in (("ssh", "DeizzenSmoke"), ("vless", "VlessSmoke")):
    if AccountStore().get(protocol, name):
        try:
            m.delete(protocol, name)
            out.append(f"removed {protocol}:{name}")
        except Exception as exc:
            out.append(f"FAIL {protocol}:{name} {exc}")
print("PASS|" + "; ".join(out or ["nothing to remove"]))
PY
)
IFS='|' read -r st detail <<<"$CLEAN"
record "$st" "clean up" "$detail"

# ------------------------------------------------------------------- summary
echo
echo "=================================================="
printf '  %d passed, %d failed\n' "$PASS" "$FAIL"
echo "=================================================="
for line in "${RESULTS[@]}"; do
  IFS='|' read -r status name detail <<<"$line"
  printf '%-5s %-42s %s\n' "$status" "$name" "$detail"
done
echo
echo "Send this whole output back for review."
[[ $FAIL -eq 0 ]] && exit 0 || exit 1
