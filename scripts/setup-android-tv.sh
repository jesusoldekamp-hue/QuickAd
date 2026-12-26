#!/data/data/com.termux/files/usr/bin/bash
# QuickAD Smart TV Companion — Corre en tu celular Android viejo SIN ROOT (Termux)
# Salta anuncios y segmentos patrocinados de YouTube en cualquier Smart TV de tu Wi-Fi.

set -euo pipefail

echo "⚡ QuickAD Smart TV Companion (iSponsorBlockTV en Termux)"
pkg update -y
pkg install -y python termux-api
pip install --upgrade pip isponsorblocktv

echo ""
echo "✅ Instalado. Ahora vincula tu Smart TV (YouTube → Configuración → Vincular con código de TV):"
iSponsorBlockTV --setup

echo ""
echo "🚀 Iniciando QuickAD TV Guard (evitando que Android lo duerma con wake-lock)..."
termux-wake-lock || true
exec iSponsorBlockTV
