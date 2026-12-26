# ⚡ QuickAD v2.0 (Rust + WebAssembly Edition)

**Bloqueador DNS-over-HTTPS (RFC 8484 + HTTP/3 QUIC) nivel Staff/Principal Engineer — `#![no_std]` Rust → WebAssembly, `O(1)` Binary Fuse 16 Filter (1.07M+ dominios) y Edge DNS Cache (< 1 ms).**

## Qué hace único a QuickAD v2.0
- **Motor `#![no_std]` Rust → WebAssembly (`1.9 KB` `.wasm`):** Ejecuta normalización, recorrido de subdominios y hashing de 64 bits directo en registros nativos `i64` de WebAssembly (cero asignaciones `BigInt` en JavaScript).
- **Filtro Binary Fuse de 16 bits (*Graf & Lemire, ACM JEA 2022*):** Comprime **1,071,228 dominios** (`HaGeZi Multi PRO Full` + `HaGeZi Threat Intelligence Feeds Full` — una combinación que requiere 2 GB de RAM en AdGuard Home) en solo **2.30 MB** (**18.0 bits/regla**), con complejidad **`O(1)` tiempo constante (solo 3 lecturas en caché L1)** y verificación automática de **0 colisiones** sobre bancos, streaming y sitios clave de México (`bbva.mx`, `mercadolibre.com.mx`, `sat.gob.mx`, `netflix.com`, `youtube.com`, etc.).
- **Acelera tu navegación (Edge DNS Cache L1 + L2 + Coalescing):** Cachea respuestas DNS ya validadas en memoria RAM del nodo Edge y en la Cache API del datacenter de Cloudflare → consultas repetidas responden en **< 1 ms**, más rápido que consultar un DNS normal.
- **Deep CNAME Cloaking + RFC 7871 ECS Privacy Shield:** Destapa rastreadores disfrazados de subdominios propios y elimina automáticamente tu subred IP (`EDNS Client-Subnet`) antes de consultar upstream.
- **Telemetría en vivo + Pausa 5 min desde el Dashboard:** Sin guardar IPs de clientes.

---

## Actualizar y desplegar desde tu MacBook

*(No necesitas instalar Rust en tu MacBook: el binario `src/wasm/quickad_engine.wasm` ya viene pre-compilado y verificado).*

```bash
cd ~/QuickAd
git pull
npm install
npm run deploy
bash scripts/setup-mac.sh https://quickad.quickadmilitar.workers.dev
```

*(Si algún día editas el motor en Rust `rust-engine/src/lib.rs`, recompilas el `.wasm` con `npm run build:wasm`).*
