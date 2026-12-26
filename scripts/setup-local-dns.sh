#!/usr/bin/env bash
# QuickAD v3.2 — Hardened, Reversible LaunchDaemon Controller for macOS
# Audit-hardened:
#  - Uses proper root-owned LaunchDaemon (/Library/LaunchDaemons/dev.quickad.localdns.plist)
#    with RunAtLoad + KeepAlive + --max-old-space-size=64 (survives reboots & crashes cleanly).
#  - Zero files in world-writable /tmp (state in /var/db/quickad-local-dns, log in /var/log).
#  - Daemon drops root privileges to `nobody` immediately after binding port 53.
#  - Dual-stack 127.0.0.1 + ::1 configured on Wi-Fi to close Telmex IPv6 RDNSS leaks.
#  - Saves exact pre-activation DNS configuration and restores it faithfully on `off`.
#  - Auto-detects DHCP router gateway for LAN (.lan/.home.arpa) and captive-portal forwarding.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PLIST_LABEL="dev.quickad.localdns"
PLIST_PATH="/Library/LaunchDaemons/${PLIST_LABEL}.plist"
STATE_DIR="/var/db/quickad-local-dns"
BACKUP_FILE="${STATE_DIR}/dns-backup.txt"
LOG_FILE="/var/log/quickad-local-dns.log"
WIFI_SVC="${QUICKAD_WIFI_SERVICE:-Wi-Fi}"

detect_lan_router() {
  route -n get default 2>/dev/null | awk '/gateway:/ {print $2; exit}' || true
}

cmd_status() {
  if launchctl print "system/${PLIST_LABEL}" >/dev/null 2>&1; then
    echo "QuickAD LaunchDaemon: ACTIVO (${PLIST_LABEL}, dual-stack 127.0.0.1 + ::1)"
  else
    echo "QuickAD LaunchDaemon: INACTIVO"
  fi
  echo "DNS actual (${WIFI_SVC}):"
  networksetup -getdnsservers "$WIFI_SVC" 2>/dev/null || true
  if [[ -f "$BACKUP_FILE" ]]; then
    echo "Respaldo DNS previo guardado en: ${BACKUP_FILE}"
  fi
}

cmd_on() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "Usa: sudo bash scripts/setup-local-dns.sh on" >&2
    exit 1
  fi

  local node_bin lan_router
  node_bin="$(command -v node)"
  lan_router="$(detect_lan_router)"

  mkdir -p "$STATE_DIR"
  chmod 700 "$STATE_DIR"

  # Save exact pre-activation DNS servers once (never overwrite an existing backup while active)
  if [[ ! -f "$BACKUP_FILE" ]]; then
    local current_dns
    current_dns="$(networksetup -getdnsservers "$WIFI_SVC" 2>/dev/null || true)"
    if echo "$current_dns" | grep -q "There aren't any DNS Servers"; then
      echo "EMPTY" > "$BACKUP_FILE"
    else
      echo "$current_dns" > "$BACKUP_FILE"
    fi
    chmod 600 "$BACKUP_FILE"
  fi

  touch "$LOG_FILE"
  chown root:wheel "$LOG_FILE"
  chmod 644 "$LOG_FILE"

  cat > "$PLIST_PATH" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${PLIST_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${node_bin}</string>
    <string>--max-old-space-size=64</string>
    <string>${ROOT_DIR}/scripts/local-dns.mjs</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>DNS_HOST</key>
    <string>127.0.0.1</string>
    <key>DNS_HOST6</key>
    <string>::1</string>
    <key>DNS_PORT</key>
    <string>53</string>
    <key>LOCAL_LAN_DNS</key>
    <string>${lan_router}</string>
    <key>DROP_PRIVS</key>
    <string>1</string>
  </dict>
  <key>WorkingDirectory</key>
  <string>${ROOT_DIR}</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${LOG_FILE}</string>
  <key>StandardErrorPath</key>
  <string>${LOG_FILE}</string>
</dict>
</plist>
EOF
  chown root:wheel "$PLIST_PATH"
  chmod 644 "$PLIST_PATH"

  launchctl bootout "system/${PLIST_LABEL}" 2>/dev/null || true
  launchctl bootstrap system "$PLIST_PATH"
  sleep 1

  # Verify BOTH IPv4 (127.0.0.1) and IPv6 (::1) answer cleanly BEFORE touching macOS DNS
  if ! dig +time=2 +tries=1 @127.0.0.1 apple.com A +short | grep -qE '^[0-9]+\.'; then
    echo "Falla en verificación IPv4 @127.0.0.1; revirtiendo LaunchDaemon sin tocar DNS." >&2
    launchctl bootout "system/${PLIST_LABEL}" 2>/dev/null || true
    rm -f "$PLIST_PATH"
    exit 1
  fi
  if ! dig -6 +time=2 +tries=1 @::1 apple.com A +short | grep -qE '^[0-9]+\.'; then
    echo "Falla en verificación IPv6 @::1; revirtiendo LaunchDaemon sin tocar DNS." >&2
    launchctl bootout "system/${PLIST_LABEL}" 2>/dev/null || true
    rm -f "$PLIST_PATH"
    exit 1
  fi

  networksetup -setdnsservers "$WIFI_SVC" 127.0.0.1 ::1
  dscacheutil -flushcache 2>/dev/null || true
  killall -HUP mDNSResponder 2>/dev/null || true
  echo "✅ QuickAD v3.2 LaunchDaemon activado en ${WIFI_SVC} -> 127.0.0.1 y ::1 (LAN router: ${lan_router:-ninguno})."
  echo "   Sobrevive reinicios, suelta privilegios a nobody, y se revierte exacto con 'off'."
}

cmd_off() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "Usa: sudo bash scripts/setup-local-dns.sh off" >&2
    exit 1
  fi

  if [[ -f "$BACKUP_FILE" ]]; then
    local saved
    saved="$(cat "$BACKUP_FILE")"
    if [[ "$saved" == "EMPTY" || -z "$saved" ]]; then
      networksetup -setdnsservers "$WIFI_SVC" Empty
    else
      # shellcheck disable=SC2086
      networksetup -setdnsservers "$WIFI_SVC" $saved
    fi
    rm -f "$BACKUP_FILE"
  else
    networksetup -setdnsservers "$WIFI_SVC" Empty
  fi

  launchctl bootout "system/${PLIST_LABEL}" 2>/dev/null || true
  rm -f "$PLIST_PATH"
  dscacheutil -flushcache 2>/dev/null || true
  killall -HUP mDNSResponder 2>/dev/null || true
  echo "✅ Configuración DNS original restaurada y LaunchDaemon QuickAD eliminado."
}

case "${1:-status}" in
  on) cmd_on ;;
  off) cmd_off ;;
  status) cmd_status ;;
  *)
    echo "Uso: $0 {on|off|status}" >&2
    exit 2
    ;;
esac
