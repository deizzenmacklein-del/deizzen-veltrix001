#!/usr/bin/env bash
# DEIZZEN VELTRIX installer.
#
#   cd DEIZZEN-VELTRIX && sudo bash install.sh
#
# Optional environment values:
#   VELTRIX_DOMAIN=vpn.example.com
#   VELTRIX_EMAIL=me@example.com
#   VELTRIX_WEB=nginx|apache|caddy|none
#   VELTRIX_INSTALL_XRAY=yes|no
#   VELTRIX_WS=yes|no
#   VELTRIX_YES=1          (accept every prompt)
set -Eeuo pipefail

ROOT=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
OPT=/opt/deizzen-veltrix
LAUNCHER=/usr/local/bin/veltrix
PYTHON=/usr/bin/python3
LOG_DIR=/var/log/deizzen-veltrix
LOG_FILE="$LOG_DIR/install.log"

red()   { printf '\033[31m%s\033[0m\n' "$*"; }
green() { printf '\033[32m%s\033[0m\n' "$*"; }
blue()  { printf '\033[36m%s\033[0m\n' "$*"; }
warn()  { printf '\033[33m[!] %s\033[0m\n' "$*"; }
step()  { printf '\033[34m:: %s\033[0m\n' "$*"; }
die()   { red "[x] $*"; exit 1; }

log() {
  mkdir -p "$LOG_DIR" 2>/dev/null || true
  printf '%s %s\n' "$(date '+%F %T')" "$*" >>"$LOG_FILE" 2>/dev/null || true
}

ask() { # prompt default
  local prompt=$1 default=${2:-} answer
  if [[ ${VELTRIX_YES:-0} == 1 ]]; then printf '%s' "$default"; return 0; fi
  if [[ -n $default ]]; then
    read -rp "$prompt [$default]: " answer || true
    printf '%s' "${answer:-$default}"
  else
    read -rp "$prompt: " answer || true
    printf '%s' "$answer"
  fi
}

confirm() { # prompt default(y/n)
  local prompt=$1 default=${2:-n} answer
  if [[ ${VELTRIX_YES:-0} == 1 ]]; then [[ $default == y ]]; return $?; fi
  read -rp "$prompt [${default}] " answer || true
  answer=${answer:-$default}
  [[ $answer =~ ^[Yy]$ ]]
}

preflight() {
  [[ ${EUID} -eq 0 ]] || die "Run with sudo or as root."
  [[ -r /etc/os-release ]] || die "/etc/os-release is missing."
  # shellcheck disable=SC1091
  . /etc/os-release
  case "${ID:-}:${VERSION_ID:-}" in
    ubuntu:22.04|ubuntu:24.04) green "[+] Ubuntu ${VERSION_ID}" ;;
    debian:12) warn "Debian 12 is not tested. Ubuntu LTS is supported." ;;
    *) die "Unsupported OS: ${PRETTY_NAME:-unknown}. Use Ubuntu 22.04 or 24.04." ;;
  esac
  local arch; arch=$(uname -m)
  case "$arch" in
    x86_64|aarch64) green "[+] Architecture $arch" ;;
    *) warn "Architecture $arch is not tested." ;;
  esac
  [[ -d /run/systemd/system ]] || die "systemd is not running. This installer needs systemd."
  command -v systemctl >/dev/null || die "systemctl is missing."
  command -v apt-get >/dev/null || die "apt-get is missing."
}

install_packages() {
  step "Base packages"
  export DEBIAN_FRONTEND=noninteractive
  local packages=(python3 curl jq openssl ca-certificates tar unzip iproute2)
  local missing=() package
  for package in "${packages[@]}"; do
    dpkg -s "$package" >/dev/null 2>&1 || missing+=("$package")
  done
  if ((${#missing[@]})); then
    log "installing ${missing[*]}"
    apt-get update -qq || warn "apt-get update reported a problem."
    apt-get install -y -qq "${missing[@]}" || die "Cannot install: ${missing[*]}"
  fi
  "$PYTHON" -c 'import sys; print("[+] Python", sys.version.split()[0])'
}

copy_files() {
  step "Application files"
  if [[ -e $OPT && ! -d $OPT ]]; then die "$OPT exists and is not a directory."; fi
  mkdir -p "$OPT"
  local item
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

  cat >"$LAUNCHER" <<EOF
#!/bin/sh
exec $PYTHON $OPT/veltrix.py "\$@"
EOF
  chmod 755 "$LAUNCHER"
  green "[+] Files in $OPT, launcher at $LAUNCHER"
}

configure() {
  step "Configuration"
  local domain email web install_xray use_ws
  domain=${VELTRIX_DOMAIN:-$(ask "Primary domain (empty = none, TLS stays off)" "")}
  if [[ -n $domain ]]; then
    "$PYTHON" - "$domain" <<'PY' || die "The domain is not valid."
import sys
sys.path.insert(0, "/opt/deizzen-veltrix")
from domains.manager import validate
print("    domain:", validate(sys.argv[1]))
PY
  fi
  email=${VELTRIX_EMAIL:-$(ask "Email for Let's Encrypt (empty = none)" "")}
  web=${VELTRIX_WEB:-$(ask "Web server: nginx, apache, caddy or none" "nginx")}
  install_xray=${VELTRIX_INSTALL_XRAY:-$(ask "Install the Xray core now? yes/no" "yes")}
  use_ws=${VELTRIX_WS:-$(ask "Install the SSH WebSocket bridge? yes/no" "yes")}

  VELTRIX_DOMAIN="$domain" VELTRIX_EMAIL="$email" VELTRIX_WEB="$web" \
  VELTRIX_XRAY="$install_xray" VELTRIX_WSVAL="$use_ws" \
  "$PYTHON" - <<'PY'
import os, sys, time
sys.path.insert(0, "/opt/deizzen-veltrix")
from core import config, paths
paths.ensure_layout()
cfg = config.load(force=True)
cfg.set("domain", os.environ.get("VELTRIX_DOMAIN", ""))
cfg.set("email", os.environ.get("VELTRIX_EMAIL", ""))
cfg.set("web_server", os.environ.get("VELTRIX_WEB", "nginx") or "nginx")
cfg.set("ssh_ws.enabled", os.environ.get("VELTRIX_WSVAL", "yes").lower().startswith("y"))
cfg.set("installed_at", time.strftime("%Y-%m-%d %H:%M:%S"))
cfg.save()
print("    configuration written to", paths.CONFIG_FILE)
PY
  XRAY_CHOICE=$install_xray
}

setup_dropbear() {
  step "Dropbear backup SSH"
  "$PYTHON" - <<'PY'
import sys
sys.path.insert(0, "/opt/deizzen-veltrix")
from ssh import dropbear
ok, message = dropbear.install()
print(("  ok   " if ok else "  FAIL ") + message)
if ok:
    ok, message = dropbear.configure(143)
    print(("  ok   " if ok else "  FAIL ") + message)
PY
}

setup_services() {
  step "Services and timers"
  "$PYTHON" - <<'PY'
import sys
sys.path.insert(0, "/opt/deizzen-veltrix")
from core import config, service
from maintenance import expiry
from monitoring import health
from protocols import wsbridge
from networking import traffic

cfg = config.load(force=True)
module_dir = "/opt/deizzen-veltrix"
if cfg.get("ssh_ws.enabled", True):
    ok, message = wsbridge.install_service(cfg, module_dir)
    print(("  ok   " if ok else "  FAIL ") + message)
for name, ok, message in (("expiry", *expiry.install_timer()),
                          ("health", *health.install_timer())):
    print(("  ok   " if ok else "  FAIL ") + f"{name} timer: {message}")
# Traffic sample timer, every five minutes.
service.write_timer("veltrix-traffic", "*-*-* *:00/5:00",
                    "DEIZZEN VELTRIX traffic sample",
                    "/usr/local/bin/veltrix traffic --quiet")
print("  ok   traffic timer installed")
PY
}

install_xray() {
  if [[ ${XRAY_CHOICE:-yes} =~ ^[Nn] ]]; then
    warn "Xray skipped. Install it later from Protocol Management."
    return 0
  fi
  step "Xray core"
  if ! "$PYTHON" - <<'PY'
import sys
sys.path.insert(0, "/opt/deizzen-veltrix")
from protocols import xray
ok, message = xray.install()
print(("  ok   " if ok else "  FAIL ") + message)
sys.exit(0 if ok else 1)
PY
  then
    warn "Xray was not installed. Use Protocol Management > Install Protocol."
    return 0
  fi
  "$PYTHON" - <<'PY'
import sys
sys.path.insert(0, "/opt/deizzen-veltrix")
from protocols import xray
ok, message = xray.rebuild()
print(("  ok   " if ok else "  FAIL ") + message)
PY
}

setup_web() {
  step "Web server"
  "$PYTHON" - <<'PY'
import sys
sys.path.insert(0, "/opt/deizzen-veltrix")
from core import config
from domains import manager, webserver
cfg = config.load(force=True)
domain = cfg.get("domain") or ""
server = cfg.get("web_server", "nginx")
if server == "none":
    print("  ..   no web server was requested")
    raise SystemExit(0)
from core.run import run, which
if server == "nginx" and not which("nginx"):
    run(["apt-get", "install", "-y", "-qq", "nginx"], timeout=600)
elif server == "apache" and not which("apache2ctl"):
    run(["apt-get", "install", "-y", "-qq", "apache2"], timeout=600)
elif server == "caddy" and not which("caddy"):
    print("  ..   caddy is not in the Ubuntu repository by default. Install it by hand.")
    raise SystemExit(0)
if not domain:
    print("  ..   no domain yet, so no vhost was written")
    raise SystemExit(0)
ok, message = manager.apply_web(domain)
print(("  ok   " if ok else "  FAIL ") + message)
PY
}

tls_step() {
  local domain; domain=$("$PYTHON" - <<'PY'
import sys
sys.path.insert(0, "/opt/deizzen-veltrix")
from core import config
print(config.load(force=True).get("domain") or "")
PY
)
  [[ -n $domain ]] || return 0
  if [[ ${VELTRIX_YES:-0} == 1 ]] || confirm "Ask Let's Encrypt for a certificate now?" n; then
    step "TLS certificate"
    "$PYTHON" - <<'PY'
import sys
sys.path.insert(0, "/opt/deizzen-veltrix")
from core import config
from domains import manager
cfg = config.load(force=True)
ok, message = manager.issue_certificate()
print(("  ok   " if ok else "  FAIL ") + message)
PY
  fi
}

summary() {
  echo
  green "=============================================="
  green "   DEIZZEN VELTRIX is installed"
  green "=============================================="
  "$PYTHON" - <<'PY'
import sys
sys.path.insert(0, "/opt/deizzen-veltrix")
from core import config
from protocols import wsbridge, xray
cfg = config.load(force=True)
info = xray.status()
print(f"  Domain        : {cfg.get('domain') or 'not configured'}")
print(f"  Web server    : {cfg.get('web_server')}")
print(f"  Xray          : {info['state']} {info['version']}")
print(f"  SSH-WS bridge : {wsbridge.service_status(cfg)['state']}")
print(f"  SSH port      : {cfg.get('ssh.port')}")
PY
  echo
  echo "  Start the menu :  sudo veltrix"
  echo "  Status only    :  sudo veltrix status"
  echo "  Logs           :  $LOG_FILE"
  echo
}

main() {
  preflight
  log "install start"
  install_packages
  copy_files
  configure
  setup_services
  setup_dropbear
  install_xray
  setup_web
  tls_step
  summary
  log "install done"
}

main "$@"
