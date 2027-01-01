#!/usr/bin/env bash
# Safe, idempotent installer for Traprat (Pure Nomancry honeypot).
# Usage:
#   ./scripts/install.sh --domain trap.yourdomain.com [--prefix /usr/local/bin] [--data-dir /var/lib/traprat] [--dry-run]
set -euo pipefail

DOMAIN="${TRAPRAT_DOMAIN:-trap.example.local}"
PREFIX="/usr/local/bin"
DATA_DIR="/var/lib/traprat"
ETC_DIR="/etc/traprat"
PORT="8088"
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --prefix) PREFIX="$2"; shift 2 ;;
    --data-dir) DATA_DIR="$2"; shift 2 ;;
    --etc-dir) ETC_DIR="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help)
      echo "Usage: $0 [--domain DOMAIN] [--port PORT] [--prefix DIR] [--data-dir DIR] [--etc-dir DIR] [--dry-run]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

run() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] $*"
  else
    "$@"
  fi
}

# 1. Ensure binary exists (build with nc if available)
if [[ ! -x "./traprat" ]]; then
  if command -v nc >/dev/null 2>&1; then
    echo "Building ./traprat via nc..."
    run nc check
    run nc build -o traprat
  else
    echo "Error: ./traprat binary not found and 'nc' compiler is not installed." >&2
    exit 1
  fi
fi

# 2. Install binary and create locked-down directories (0700)
run install -d -m 0755 "$PREFIX"
run install -m 0755 ./traprat "$PREFIX/traprat"
run install -d -m 0700 "$DATA_DIR"
run install -d -m 0700 "$ETC_DIR"

# 3. Generate traprat.secret and env file with strict 0600 permissions (umask 077)
if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dry-run] umask 077 && generate $DATA_DIR/traprat.secret and $ETC_DIR/traprat.env"
else
  umask 077
  if [[ ! -s "$DATA_DIR/traprat.secret" ]]; then
    openssl rand -hex 32 > "$DATA_DIR/traprat.secret"
    chmod 0600 "$DATA_DIR/traprat.secret"
  fi
  if [[ ! -s "$ETC_DIR/traprat.env" ]]; then
    ADMIN_TOKEN="$(openssl rand -hex 24)"
    cat > "$ETC_DIR/traprat.env" <<EOF
TRAPRAT_HOST=127.0.0.1
TRAPRAT_PORT=${PORT}
TRAPRAT_DOMAIN=${DOMAIN}
TRAPRAT_SECRET_FILE=${DATA_DIR}/traprat.secret
TRAPRAT_EVENTS_FILE=${DATA_DIR}/events.jsonl
TRAPRAT_MAX_EVENTS_BYTES=52428800
TRAPRAT_HEALTH_ENABLED=1
TRAPRAT_ADMIN_TOKEN=${ADMIN_TOKEN}
EOF
    chmod 0600 "$ETC_DIR/traprat.env"
  fi
fi

# 4. Install hardened systemd unit if systemd directory is writable
if [[ -d /etc/systemd/system && -w /etc/systemd/system ]]; then
  run install -m 0644 deploy/traprat.service /etc/systemd/system/traprat.service
  run systemctl daemon-reload
  echo "Installed systemd unit: /etc/systemd/system/traprat.service"
  echo "Start with: systemctl enable --now traprat"
fi

echo "Installed traprat to $PREFIX/traprat"
echo "Data dir (0700): $DATA_DIR"
echo "Env file (0600): $ETC_DIR/traprat.env"
echo "Next: reverse-proxy $DOMAIN -> 127.0.0.1:$PORT (preserve Host & overwrite X-Forwarded-For)."
echo "Uninstall cleanly anytime with: ./scripts/uninstall.sh [--purge]"
