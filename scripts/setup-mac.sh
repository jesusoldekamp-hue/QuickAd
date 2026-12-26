#!/usr/bin/env bash
# QuickAD — One-Command MacBook Setup & Latency Benchmark
# Usage: bash scripts/setup-mac.sh https://quickad.<your-subdomain>.workers.dev

set -euo pipefail

WORKER_URL="${1:-}"
if [ -z "$WORKER_URL" ]; then
  echo "Uso: bash scripts/setup-mac.sh https://quickad.<tu-usuario>.workers.dev"
  exit 1
fi

WORKER_URL="${WORKER_URL%/}"
PROFILE_FILE="/tmp/QuickAD.mobileconfig"

echo "⚡ QuickAD MacBook Installer"
echo "   Endpoint: ${WORKER_URL}/dns-query"
echo ""

echo "1) Probando velocidad de tu nodo Edge más cercano..."
curl -sS -w "   Latencia HTTP total: %{time_total}s (TTFB: %{time_starttransfer}s)\n" \
  "${WORKER_URL}/health" -o /tmp/quickad-health.json
cat /tmp/quickad-health.json
echo ""

echo "2) Verificando bloqueo real (doubleclick.net)..."
curl -sS "${WORKER_URL}/api/check?domain=ads.doubleclick.net&live=false"
echo ""
echo ""

echo "3) Descargando perfil cifrado nativo de macOS (.mobileconfig)..."
curl -fsSL "${WORKER_URL}/apple.mobileconfig" -o "${PROFILE_FILE}"
echo "   Guardado en ${PROFILE_FILE}"

if [[ "$(uname -s)" == "Darwin" ]]; then
  echo "4) Abriendo Configuración de Perfiles en macOS..."
  open "${PROFILE_FILE}"
  echo ""
  echo "✅ Abre Configuración del Sistema → Privacidad y seguridad → Perfiles y haz clic en 'Instalar'."
  echo "💡 Extra para YouTube sin anuncios: instala uBlock Origin en Firefox o usa Brave."
else
  echo "ℹ️  Ejecuta este script en tu MacBook para abrir e instalar ${PROFILE_FILE} automáticamente."
fi
