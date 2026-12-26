#!/usr/bin/env bash
# QuickAD v2.0 — One-Command MacBook Setup & Edge Latency Benchmark
# Usage: bash scripts/setup-mac.sh https://quickad.quickadmilitar.workers.dev

set -euo pipefail

WORKER_URL="${1:-https://quickad.quickadmilitar.workers.dev}"
WORKER_URL="${WORKER_URL%/}"
PROFILE_FILE="/tmp/QuickAD.mobileconfig"

echo "⚡ QuickAD v2.0 MacBook Installer (Rust WASM + BinaryFuse16 + Edge Cache)"
echo "   Endpoint: ${WORKER_URL}/dns-query"
echo ""

echo "1) Verificando certificado TLSv1.3 y velocidad de tu nodo Edge más cercano..."
for attempt in 1 2 3 4 5; do
  if curl -fsS --tlsv1.2 -w "   Latencia HTTP total: %{time_total}s (TTFB: %{time_starttransfer}s)\n" \
    "${WORKER_URL}/health" -o /tmp/quickad-health.json; then
    break
  fi
  echo "   ⏳ Esperando propagación SSL del subdominio Edge (intento ${attempt}/5)..."
  sleep 4
done

cat /tmp/quickad-health.json
echo ""

echo "2) Verificando motor Rust WASM O(1) (bloqueo de ads.doubleclick.net)..."
curl -fsS "${WORKER_URL}/api/check?domain=ads.doubleclick.net&live=false"
echo ""
echo ""

echo "3) Descargando perfil DNS cifrado nativo de macOS (.mobileconfig)..."
curl -fsSL "${WORKER_URL}/apple.mobileconfig" -o "${PROFILE_FILE}"
echo "   Guardado en ${PROFILE_FILE}"

if [[ "$(uname -s)" == "Darwin" ]]; then
  echo "4) Abriendo perfil en macOS..."
  open "${PROFILE_FILE}"
  open "x-apple.systempreferences:com.apple.Profiles-Settings.extension" 2>/dev/null || true
  echo ""
  echo "✅ Se abrió Configuración del Sistema → Perfiles (Gestión de dispositivos)."
  echo "   Haz doble clic en 'QuickAD — Edge Ad-Blocker' y presiona 'Instalar'."
  echo "💡 Panel en vivo: ${WORKER_URL}"
else
  echo "ℹ️  Ejecuta este script en tu MacBook para abrir e instalar ${PROFILE_FILE} automáticamente."
fi
