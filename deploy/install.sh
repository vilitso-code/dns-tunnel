#!/usr/bin/env bash
# Install dns-tunnel as a systemd service on a Debian/Ubuntu LXC or VM.
# Run as root from the repository root or from anywhere:
#
#     sudo deploy/install.sh
#
set -euo pipefail

APP=dns-tunnel
APP_DIR="/opt/$APP"
ENV_FILE="/etc/$APP.env"
SERVICE="$APP.service"
SVC_USER=dnstunnel

# Repository root = parent of this script's directory (deploy/).
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

echo "[*] Installing dependencies"
apt-get update -qq
apt-get install -y --no-install-recommends python3 python3-venv >/dev/null

echo "[*] Creating service user ($SVC_USER)"
id -u "$SVC_USER" >/dev/null 2>&1 \
    || useradd --system --no-create-home --shell /usr/sbin/nologin "$SVC_USER"

echo "[*] Deploying application to $APP_DIR"
mkdir -p "$APP_DIR"
install -m 0644 "$ROOT/server/dns_server.py" "$APP_DIR/dns_server.py"

echo "[*] Creating virtualenv + installing dependencies"
python3 -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install --quiet --upgrade pip
"$APP_DIR/venv/bin/pip" install --quiet -r "$ROOT/requirements.txt"
chown -R "$SVC_USER:$SVC_USER" "$APP_DIR"

echo "[*] Installing config (kept if it already exists)"
if [ ! -f "$ENV_FILE" ]; then
    install -m 0640 -o root -g "$SVC_USER" "$ROOT/deploy/$APP.env.example" "$ENV_FILE"
    echo "    -> edit $ENV_FILE: set TUNNEL_DOMAIN and UPSTREAM_DNS"
fi

echo "[*] Installing systemd service"
install -m 0644 "$ROOT/deploy/$SERVICE" "/etc/systemd/system/$SERVICE"
systemctl daemon-reload
systemctl enable --now "$SERVICE"

echo
echo "[+] Done."
systemctl --no-pager --full status "$SERVICE" || true
echo
echo "    Logs:     journalctl -u $APP -f"
echo "    Config:   $ENV_FILE  (restart after editing)"
echo "    Captures: /var/lib/$APP/captures"
