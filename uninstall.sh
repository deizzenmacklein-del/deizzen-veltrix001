#!/usr/bin/env bash
# DEIZZEN VELTRIX uninstaller.
#
#   sudo bash uninstall.sh
#
# Environment:
#   VELTRIX_UNINSTALL_YES=1     no questions (careful)
#   VELTRIX_KEEP_STATE=1        keep /etc/deizzen-veltrix
#   VELTRIX_REMOVE_XRAY=1       also remove the xray binary and unit
set -Eeuo pipefail

OPT=/opt/deizzen-veltrix
PYTHON=/usr/bin/python3

[[ ${EUID} -eq 0 ]] || { echo "Run with sudo or as root." >&2; exit 1; }

cat <<'EOF'
DEIZZEN VELTRIX uninstaller

  This stops and removes the VELTRIX units.
  The Xray core, Nginx, Apache, Dropbear and Stunnel stay installed unless
  you ask for the Xray removal.
EOF
echo

if [[ ${VELTRIX_UNINSTALL_YES:-0} != 1 ]]; then
  read -rp "Type YES to continue: " answer || true
  [[ $answer == YES ]] || { echo "Cancelled."; exit 0; }
fi

remove_state=0
remove_xray=0
if [[ ${VELTRIX_UNINSTALL_YES:-0} == 1 ]]; then
  [[ ${VELTRIX_KEEP_STATE:-0} == 1 ]] || remove_state=1
  [[ ${VELTRIX_REMOVE_XRAY:-0} == 1 ]] && remove_xray=1
else
  read -rp "Delete the account database and settings too? [y/N] " a || true
  [[ ${a:-n} =~ ^[Yy]$ ]] && remove_state=1
  read -rp "Remove the Xray binary as well? [y/N] " b || true
  [[ ${b:-n} =~ ^[Yy]$ ]] && remove_xray=1
fi

if [[ -d $OPT ]]; then
  "$PYTHON" - "$remove_state" "$remove_xray" <<'PY'
import sys
sys.path.insert(0, "/opt/deizzen-veltrix")
from maintenance import uninstall
ok, message = uninstall.run_uninstall(
    remove_state=sys.argv[1] == "1", remove_xray=sys.argv[2] == "1")
print(message)
sys.exit(0 if ok else 1)
PY
else
  echo "No installation was found in $OPT."
  rm -f /usr/local/bin/veltrix
fi

echo
echo "Removed. The Xray configuration files and the web server sites were kept,"
echo "so you can put them back or delete them by hand."
