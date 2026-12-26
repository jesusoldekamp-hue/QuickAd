# QuickAD v3.0

Bloqueador DNS-over-HTTPS (RFC 8484) en Cloudflare Workers con **privacidad real**, **verificación exacta sin falsos positivos**, **panel administrativo separado** y **respaldo multi-upstream**.

## Arquitectura v3.0

1. **Privacidad y separación Resolver vs Admin:**
   - **Cero historial público:** no se almacenan ni exponen dominios consultados (`recentQueries` eliminado por completo). Además `[observability] redact_query_string = true` redacta `?dns=...` en logs y trazas de Cloudflare.
   - **Resolver público (`quickad`):** atiende únicamente `/dns-query`, `/health`, `/apple.mobileconfig` y una página de estado de solo lectura en `/`. No expone `/api/control`, `/api/stats` ni `/api/check`, y no añade autenticación por consulta DNS.
   - **Panel administrativo separado (`quickad-admin`):** protegido del lado del servidor con `ADMIN_TOKEN` (fail-closed si falta), verificación en tiempo constante (`SHA-256` + `timingSafeEqual`), cookie firmada `HttpOnly; Secure; SameSite=Strict` + protección CSRF y comunicación privada con `quickad` vía Cloudflare Service Binding RPC + KV (`QUICKAD_CONTROL`).

2. **Verificación exacta en dos etapas (0.000% falsos positivos):**
   - **Etapa 1:** `#![no_std]` Rust → WASM `BinaryFuse16` (`1.14 MiB`, ~0.08 µs en dominios limpios). El 99.998% del tráfico limpio sale aquí sin tocar la Etapa 2.
   - **Etapa 2:** índice exacto zero-copy `QADX` (`9.59 MiB`) sobre las ~519k reglas mínimas. Solo se consulta cuando la Etapa 1 reporta coincidencia; rechaza el 100% de colisiones $2^{-16}$ y continúa evaluando sufijos padre para mantener 0% falsos negativos.
   - Aprovecha el límite de **64 MiB sin comprimir** en Cloudflare Workers (desde el 4 de septiembre de 2026) usando solo ~10.8 MiB (~16.9%).

3. **Prefetch, caché y respaldo upstream:**
   - Caché L1 LRU real (4,096 entradas) + Cloudflare L2 Edge Cache API + caché negativa RFC 2308 (`NXDOMAIN` / `NODATA`, 30–120 s).
   - **Prefetch proactivo** antes de expirar TTL para dominios frecuentes y **prefetch dual-stack acotado** (`A` → `HTTPS` y `AAAA`) con validación CNAME completa.
   - **Respaldo multi-upstream** (`cloudflare-dns.com` → `dns.google` → `dns.quad9.net`) con `AbortController` timeouts, hedging de cola (`300 ms`), circuit breaker por isolate y `serve-stale-on-error` (RFC 8767).

## Comandos principales

```bash
npm ci
npm run build:lists      # Compila blocklist.bfuse + blocklist.exact (QADX)
npm test                 # Suite de verificación v3.0
npm run audit            # Auditoría completa (falsos positivos, hedging, memoria)
npm run bench            # Benchmark Etapa 1 vs Etapa 1 + Etapa 2

npm run deploy           # Despliega resolver público (quickad)
npm run deploy:admin     # Despliega panel privado (quickad-admin)
npm run deploy:all       # Despliega ambos Workers

# Configurar token de administrador en el Worker admin (fail-closed)
npx wrangler secret put ADMIN_TOKEN --config wrangler.admin.toml

# Instalar perfil DoH nativo en macOS
bash scripts/setup-mac.sh https://quickad.quickadmilitar.workers.dev
```
