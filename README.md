# ⚡ QuickAD

**Bloqueador de anuncios DNS-over-HTTPS (RFC 8484) nivel Edge — Zero-Copy, gratis y sin hacer lento tu internet.**

QuickAD compila **~239,000 dominios** de [HaGeZi Multi PRO Mini + Threat Intelligence Feeds Mini](https://github.com/hagezi/dns-blocklists) en un **índice binario ordenado de hashes FNV-1a de 64 bits (~1.8 MB)** que corre directo en los nodos Edge de **Cloudflare Workers** (incluyendo CDMX, Querétaro, Monterrey y Guadalajara en 5–15 ms).

## Por qué es ultrarrápido (y 100% gratis)
- **Cero VPN:** Tu tráfico (Netflix, juegos, descargas) sigue yendo directo a tu velocidad máxima de fibra.
- **Zero-Copy O(log N):** Cero parseo de texto en arranque frío; búsqueda binaria en **≤ 18 comparaciones (< 5 microsegundos)**, holgadamente dentro del límite gratuito de 10 ms CPU de Cloudflare Workers.
- **Deep CNAME Cloaking Inspection:** Intercepta respuestas del DNS upstream (`1.1.1.1`) para cazar rastreadores disfrazados detrás de subdominios propios.
- **3,000,000 consultas/mes GRATIS:** Cloudflare Workers Free Tier incluye 100,000 peticiones/día (10× más que NextDNS gratis).
- **Instalación en 1 clic para MacBook / iPhone:** Genera dinámicamente `/apple.mobileconfig` con DNS cifrado nativo (Wi-Fi + 4G/5G, cero apps, cero gasto de batería).
- **Auto-actualización diaria:** Incluye GitHub Action (`.github/workflows/update-blocklists.yml`) para recompilar HaGeZi y redesplegar cada noche.

---

## Despliegue en 3 pasos (desde tu MacBook)

```bash
# 1. Instala dependencias y compila las listas frescas de HaGeZi
npm install
npm run build:lists

# 2. Inicia sesión en tu cuenta gratuita de Cloudflare y despliega QuickAD al Edge
npx wrangler login
npm run deploy
```

Wrangler te dará tu URL personal, por ejemplo:
`https://quickad.<tu-usuario>.workers.dev`

```bash
# 3. Actívalo en tu MacBook en 1 comando (instala perfil nativo + mide latencia)
bash scripts/setup-mac.sh https://quickad.<tu-usuario>.workers.dev
```

---

## Extras incluidos
- **Panel de control y probador en vivo:** Abre `https://quickad.<tu-usuario>.workers.dev/` en tu navegador.
- **Smart TV sin anuncios en YouTube (celular Android viejo sin Root):** Corre `scripts/setup-android-tv.sh` en Termux para ejecutar `iSponsorBlockTV` 24/7.
- **Pruebas locales sin desplegar:**
  ```bash
  npm test
  npm run bench
  npm run local   # Abre http://127.0.0.1:8787
  ```
