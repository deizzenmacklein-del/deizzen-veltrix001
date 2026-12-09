#!/usr/bin/env bash
# DEIZZEN VELTRIX updater.
#
#   cd DEIZZEN-VELTRIX && sudo bash update.sh
#
# It backs up the configuration and the database first, then copies the files
# from this directory to /opt/deizzen-veltrix and repairs the units.
set -Eeuo pipefail

ROOT=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
OPT=/opt/deizzen-veltrix
PYTHON=/usr/bin/python3

[[ ${EUID} -eq 0 ]] || { echo "Run with sudo or as root." >&2; exit 1; }
[[ -d $OPT ]] || { echo "No installation in $OPT. Run install.sh first." >&2; exit 1; }

echo ":: Backup before the update"
"$PYTHON" - <<'PY' || true
import sys
sys.path.insert(0, "/opt/deizzen-veltrix")
from backups import manager
ok, info = manager.create("config", note="pre-update")
print(info.get("path") or info.get("error"))
PY

echo ":: Copy the files"
for item in core dashboard accounts protocols services networking domains security \
            backups monitoring notifications maintenance reports menus ssh templates \
            systemd docs tests payloads administration api applications automation \
            database system veltrix.py install.sh uninstall.sh update.sh README.md \
            CHANGELOG.md requirements.txt VERSION; do
  [[ -e $ROOT/$item ]] || continue
  rm -rf "${OPT:?}/$item"
  cp -a "$ROOT/$item" "$OPT/$item"
done
chmod -R go-w "$OPT"
find "$OPT" -name '__pycache__' -type d -prune -exec rm -rf {} + 2>/dev/null || true

echo ":: Repair the services"
"$PYTHON" - <<'PY'
import sys
sys.path.insert(0, "/opt/deizzen-veltrix")
from maintenance import checks
ok, message = checks.repair()
print(message)
PY

echo ":: Done. Version:"
"$PYTHON" "$OPT/veltrix.py" version
