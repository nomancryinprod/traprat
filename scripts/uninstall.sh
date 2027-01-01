#!/usr/bin/env bash
# Clean uninstaller for Traprat. Keeps logs/secret by default unless --purge is passed.
# Usage:
#   ./scripts/uninstall.sh [--prefix /usr/local/bin] [--data-dir /var/lib/traprat] [--etc-dir /etc/traprat] [--purge] [--dry-run]
set -euo pipefail

PREFIX="/usr/local/bin"
DATA_DIR="/var/lib/traprat"
ETC_DIR="/etc/traprat"
PURGE=0
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2 ;;
    --data-dir) DATA_DIR="$2"; shift 2 ;;
    --etc-dir) ETC_DIR="$2"; shift 2 ;;
    --purge) PURGE=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help)
      echo "Usage: $0 [--prefix DIR] [--data-dir DIR] [--etc-dir DIR] [--purge] [--dry-run]"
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

# 1. Stop and remove systemd unit if present
if command -v systemctl >/dev/null 2>&1 && [[ -f /etc/systemd/system/traprat.service ]]; then
  run systemctl disable --now traprat || true
  run rm -f /etc/systemd/system/traprat.service
  run systemctl daemon-reload || true
  echo "Removed systemd unit: /etc/systemd/system/traprat.service"
fi

# 2. Remove binary
if [[ -f "$PREFIX/traprat" ]]; then
  run rm -f "$PREFIX/traprat"
  echo "Removed binary: $PREFIX/traprat"
fi

# 3. Optionally purge secret, env, and event logs
if [[ "$PURGE" -eq 1 ]]; then
  [[ -d "$DATA_DIR" ]] && run rm -rf "$DATA_DIR" && echo "Purged data dir: $DATA_DIR"
  [[ -d "$ETC_DIR" ]] && run rm -rf "$ETC_DIR" && echo "Purged config dir: $ETC_DIR"
else
  echo "Kept $DATA_DIR and $ETC_DIR (pass --purge to delete all logs and secrets)."
fi

echo "Done. Also remove the Traprat location/subdomain block from your Nginx/Caddy config and reload."
