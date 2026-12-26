// QuickAD v3.0 — Editorial UI Templates (Resolver Status + Separated Authenticated Admin Panel)
// Clean typography, generous white space, zero pill badges, zero card-grid clutter, zero public history.

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

const BASE_STYLES = `
  :root {
    --paper: #ffffff;
    --ink: #111827;
    --ink-soft: #374151;
    --rule: #d1d5db;
    --rule-strong: #111827;
    --surface: #f9fafb;
    --accent: #0f4c81;
    --danger: #991b1b;
    --ok: #065f46;
    --warn: #92400e;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  }

  * { box-sizing: border-box; }

  body {
    margin: 0;
    background: var(--paper);
    color: var(--ink);
    font-size: 16px;
    line-height: 1.6;
  }

  main {
    max-width: 820px;
    margin: 0 auto;
    padding: 40px 24px 72px;
  }

  header {
    padding-bottom: 24px;
    border-bottom: 2px solid var(--rule-strong);
    margin-bottom: 32px;
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: baseline;
    gap: 16px;
  }

  h1 {
    margin: 0;
    font-size: 28px;
    font-weight: 700;
    letter-spacing: -0.02em;
  }

  h2 {
    margin: 0 0 12px;
    font-size: 20px;
    font-weight: 700;
    letter-spacing: -0.01em;
  }

  p {
    margin: 0 0 16px;
    color: var(--ink-soft);
    font-size: 16px;
  }

  section {
    padding: 24px 0;
    border-bottom: 1px solid var(--rule);
  }

  section:last-of-type {
    border-bottom: none;
  }

  code, pre {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 15px;
  }

  .endpoint {
    display: block;
    background: var(--surface);
    border: 1px solid var(--rule);
    padding: 12px 16px;
    margin: 12px 0 16px;
    overflow-x: auto;
    white-space: nowrap;
  }

  .row {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    align-items: center;
  }

  .btn {
    cursor: pointer;
    font-size: 15px;
    font-weight: 600;
    padding: 10px 18px;
    border: 1px solid var(--rule-strong);
    background: var(--paper);
    color: var(--ink);
    text-decoration: none;
    display: inline-block;
    border-radius: 2px;
  }

  .btn-primary {
    background: var(--ink);
    color: var(--paper);
    border-color: var(--ink);
  }

  .btn-warn {
    border-color: var(--warn);
    color: var(--warn);
  }

  .btn-danger {
    border-color: var(--danger);
    color: var(--danger);
  }

  .btn:focus-visible, input:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }

  input[type="text"], input[type="password"] {
    flex: 1 1 280px;
    font-size: 16px;
    padding: 10px 14px;
    border: 1px solid var(--rule-strong);
    background: var(--paper);
    color: var(--ink);
    border-radius: 2px;
  }

  table {
    width: 100%;
    border-collapse: collapse;
    margin-top: 8px;
    font-size: 15px;
  }

  th, td {
    text-align: left;
    padding: 10px 8px;
    border-bottom: 1px solid var(--rule);
  }

  th {
    font-weight: 600;
    color: var(--ink-soft);
    width: 44%;
  }

  td {
    font-variant-numeric: tabular-nums;
  }

  .notice {
    margin-top: 16px;
    padding: 14px 16px;
    border-left: 4px solid var(--rule-strong);
    background: var(--surface);
    font-size: 15px;
  }

  .notice-ok { border-left-color: var(--ok); }
  .notice-danger { border-left-color: var(--danger); }
  .notice-warn { border-left-color: var(--warn); }

  ol {
    margin: 8px 0 0;
    padding-left: 22px;
    font-size: 15px;
  }

  li {
    margin-bottom: 8px;
  }

  .allow-list {
    list-style: none;
    padding: 0;
    margin: 12px 0 0;
  }

  .allow-list li {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 8px 0;
    border-bottom: 1px solid var(--rule);
  }

  footer {
    margin-top: 40px;
    padding-top: 16px;
    border-top: 1px solid var(--rule);
    font-size: 14px;
    color: var(--ink-soft);
  }
`;

/**
 * Minimal read-only public status page for the DNS Resolver Worker (`quickad`).
 * Contains ZERO query history and ZERO administrative controls.
 */
export function renderResolverStatusHtml({ origin, adminUrl, colo, meta }) {
  const cleanOrigin = origin.replace(/\/+$/, "");
  const dohUrl = `${cleanOrigin}/dns-query`;
  const mobileConfigUrl = `${cleanOrigin}/apple.mobileconfig`;
  const domainsFormatted = (meta.domainCount || 0).toLocaleString("es-MX");
  const effectiveFormatted = (meta.effectiveRuleCount || meta.domainCount || 0).toLocaleString("es-MX");
  const builtDate = meta.builtAt ? meta.builtAt.slice(0, 10) : "reciente";

  return `<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>QuickAD — Resolver DNS-over-HTTPS</title>
  <style>${BASE_STYLES}</style>
</head>
<body>
  <main>
    <header>
      <div>
        <h1>QuickAD v3.0 — Resolver DNS</h1>
        <p style="margin:4px 0 0">DNS-over-HTTPS cifrado (RFC 8484) · Nodo activo: <strong>${esc(colo)}</strong></p>
      </div>
      ${adminUrl ? `<a class="btn" href="${esc(adminUrl)}">Panel administrativo</a>` : ""}
    </header>

    <section>
      <h2>Endpoint DNS-over-HTTPS</h2>
      <p>Este servidor atiende únicamente resolución DNS cifrada sin historial público ni controles administrativos expuestos.</p>
      <code class="endpoint" id="doh-endpoint">${esc(dohUrl)}</code>
      <div class="row">
        <a class="btn btn-primary" href="${esc(mobileConfigUrl)}">Descargar perfil para Mac y iPhone</a>
        <button class="btn" type="button" id="copy-btn">Copiar URL DoH</button>
      </div>
    </section>

    <section>
      <h2>Arquitectura activa</h2>
      <table>
        <tbody>
          <tr><th>Reglas protegidas</th><td>${esc(domainsFormatted)} dominios (${esc(effectiveFormatted)} reglas mínimas)</td></tr>
          <tr><th>Motor de filtrado</th><td>Etapa 1: Rust WASM BinaryFuse16 · Etapa 2: verificación exacta QADX (0% falsos positivos)</td></tr>
          <tr><th>Privacidad</th><td>Sin historial de dominios consultados · EDNS Client-Subnet (RFC 7871) eliminado</td></tr>
          <tr><th>Respaldo y caché</th><td>LRU en memoria + Edge Cache + prefetch proactivo + respaldo multi-upstream con failover</td></tr>
          <tr><th>Panel de control</th><td>Separado en otro servicio con autenticación del lado del servidor</td></tr>
        </tbody>
      </table>
    </section>

    <section>
      <h2>Instalación rápida en Apple y navegadores</h2>
      <ol>
        <li><strong>MacBook:</strong> descarga el perfil arriba, abre <em>Configuración del Sistema → Privacidad y seguridad → Perfiles</em> e instala <code>QuickAD — Edge Ad-Blocker</code>.</li>
        <li><strong>iPhone / iPad:</strong> descarga el perfil con Safari y abre <em>Ajustes → Perfil descargado → Instalar</em>.</li>
        <li><strong>Chrome / Brave / Firefox:</strong> activa DNS seguro personalizado con la URL <code>${esc(dohUrl)}</code>.</li>
      </ol>
    </section>

    <footer>
      QuickAD v3.0 · Compilado ${esc(builtDate)} · SHA ${esc(meta.sha256Prefix || "local")}
    </footer>
  </main>

  <script>
    const copyBtn = document.getElementById("copy-btn");
    const endpoint = document.getElementById("doh-endpoint").textContent;
    copyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(endpoint);
        copyBtn.textContent = "URL copiada";
        setTimeout(() => { copyBtn.textContent = "Copiar URL DoH"; }, 1800);
      } catch {}
    });
  </script>
</body>
</html>`;
}

/**
 * Server-side login page for the separated Admin Worker (`quickad-admin`).
 */
export function renderAdminLoginHtml({ error = "", configured = true }) {
  return `<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>QuickAD Admin — Acceso privado</title>
  <style>${BASE_STYLES}</style>
</head>
<body>
  <main style="max-width:560px">
    <header>
      <div>
        <h1>QuickAD Admin</h1>
        <p style="margin:4px 0 0">Panel privado separado del resolver DNS</p>
      </div>
    </header>

    <section>
      <h2>Iniciar sesión</h2>
      <p>Ingresa tu token de administrador para controlar la pausa, la lista blanca y probar dominios. Las consultas DNS no requieren esta sesión.</p>

      ${error ? `<div class="notice notice-danger">${esc(error)}</div>` : ""}

      ${
        configured
          ? `<form method="POST" action="/auth/login" style="margin-top:20px">
              <div class="row">
                <input type="password" name="token" placeholder="Token de administrador" autocomplete="current-password" required autofocus />
                <button class="btn btn-primary" type="submit">Entrar</button>
              </div>
            </form>`
          : `<div class="notice notice-warn">Configura el secreto con <code>npx wrangler secret put ADMIN_TOKEN --config wrangler.admin.toml</code>.</div>`
      }
    </section>

    <footer>
      Sesión firmada en servidor (HttpOnly, Secure, SameSite=Strict) · Sin historial público de consultas.
    </footer>
  </main>
</body>
</html>`;
}

/**
 * Authenticated Admin Panel UI (`quickad-admin`).
 * Zero query history; aggregate counters, server-protected Pause, Allowlist & Domain Tester.
 */
export function renderAdminDashboardHtml({ resolverOrigin, colo, meta }) {
  const domainsFormatted = (meta.domainCount || 0).toLocaleString("es-MX");

  return `<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>QuickAD Admin — Control privado</title>
  <style>${BASE_STYLES}</style>
</head>
<body>
  <main>
    <header>
      <div>
        <h1>QuickAD Admin v3.0</h1>
        <p style="margin:4px 0 0" id="status-line">Nodo: <strong>${esc(colo)}</strong> · Verificando estado...</p>
      </div>
      <div class="row">
        <a class="btn" href="${esc(resolverOrigin)}">Ver resolver</a>
        <form method="POST" action="/auth/logout" style="margin:0">
          <button class="btn" type="submit">Cerrar sesión</button>
        </form>
      </div>
    </header>

    <section>
      <h2>Control del bloqueo</h2>
      <p>Los cambios se guardan en Cloudflare KV y se sincronizan al instante con el resolver DNS por Service Binding interno, sin añadir autenticación a las consultas DNS.</p>
      <div class="row">
        <button class="btn btn-warn" type="button" id="pause-btn">Pausar 5 minutos</button>
        <button class="btn" type="button" id="flush-btn">Vaciar caché L1</button>
        <button class="btn" type="button" id="refresh-btn">Actualizar métricas</button>
      </div>
      <div id="control-msg" class="notice" style="display:none"></div>
    </section>

    <section>
      <h2>Lista blanca dinámica</h2>
      <p>Permite dominios específicos sin desactivar el bloqueo global.</p>
      <form class="row" id="allow-form">
        <input type="text" id="allow-input" placeholder="ejemplo: mi-banco.com.mx" aria-label="Dominio para lista blanca" required />
        <button class="btn btn-primary" type="submit">Agregar a lista blanca</button>
      </form>
      <ul class="allow-list" id="allow-list">
        <li style="color:var(--ink-soft)">Sin dominios dinámicos agregados.</li>
      </ul>
    </section>

    <section>
      <h2>Probador exacto de dominios (BinaryFuse16 + QADX + CNAME)</h2>
      <p>Verifica si un dominio está bloqueado por las ${esc(domainsFormatted)} reglas con verificación exacta byte a byte.</p>
      <form class="row" id="check-form">
        <input type="text" id="domain-input" placeholder="ejemplo: ads.doubleclick.net o bbva.mx" aria-label="Dominio a verificar" required />
        <label style="font-size:15px;display:inline-flex;align-items:center;gap:6px">
          <input type="checkbox" id="live-cname" checked /> CNAME en vivo
        </label>
        <button class="btn btn-primary" type="submit">Verificar</button>
      </form>
      <div id="check-result" class="notice" style="display:none"></div>
    </section>

    <section>
      <h2>Métricas agregadas del nodo (sin historial de dominios)</h2>
      <p>Por privacidad, QuickAD no registra ni muestra qué dominios visitas. Solo conserva contadores anónimos del motor.</p>
      <table>
        <tbody id="metrics-body">
          <tr><th>Consultas totales (este nodo)</th><td id="m-total">0</td></tr>
          <tr><th>Bloqueadas (directo / CNAME)</th><td id="m-blocked">0 / 0</td></tr>
          <tr><th>Falsos positivos de BinaryFuse16 rechazados por índice exacto</th><td id="m-fp">0</td></tr>
          <tr><th>Aciertos de caché (L1 / SWR / L2 Edge / Negativa)</th><td id="m-cache">0 / 0 / 0 / 0</td></tr>
          <tr><th>Prefetch proactivo y dual-stack (disparados / aciertos)</th><td id="m-prefetch">0 / 0</td></tr>
          <tr><th>Respaldo upstream (failover / hedged / stale-on-error)</th><td id="m-fallback">0 / 0 / 0</td></tr>
          <tr><th>Tiempo medio de filtrado en motor</th><td id="m-us">0 µs</td></tr>
          <tr><th>Entradas activas en caché L1</th><td id="m-l1">0</td></tr>
        </tbody>
      </table>
    </section>

    <footer>
      QuickAD Admin v3.0 · Autenticación en servidor · Cero historial público.
    </footer>
  </main>

  <script>
    let pausedState = false;

    function escHtml(s) {
      return String(s || "").replace(/[&<>"']/g, (c) => (
        { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
      ));
    }

    function showNotice(el, text, cls = "") {
      el.className = "notice " + cls;
      el.textContent = text;
      el.style.display = "block";
    }

    async function apiPostControl(payload) {
      const res = await fetch("/api/control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (res.status === 401) {
        location.reload();
        return null;
      }
      return res.json();
    }

    function renderAllowlist(items) {
      const listEl = document.getElementById("allow-list");
      if (!items || items.length === 0) {
        listEl.innerHTML = '<li style="color:var(--ink-soft)">Sin dominios dinámicos agregados.</li>';
        return;
      }
      listEl.innerHTML = items.map((d) =>
        '<li><code>' + escHtml(d) + '</code>' +
        '<button type="button" class="btn btn-danger" data-remove="' + escHtml(d) + '">Quitar</button></li>'
      ).join("");
      listEl.querySelectorAll("[data-remove]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          await apiPostControl({ action: "unallow", domain: btn.dataset.remove });
          refreshStats();
        });
      });
    }

    async function refreshStats() {
      const res = await fetch("/api/stats");
      if (res.status === 401) {
        location.reload();
        return;
      }
      const data = await res.json();
      pausedState = Boolean(data.paused);
      const statusLine = document.getElementById("status-line");
      statusLine.innerHTML = pausedState
        ? "Estado: <strong>Pausado (" + escHtml(data.pauseRemainingSec) + " s restantes)</strong> · Nodo " + escHtml(data.edgeColo)
        : "Estado: <strong>Protección activa</strong> · Nodo " + escHtml(data.edgeColo);

      const pauseBtn = document.getElementById("pause-btn");
      pauseBtn.textContent = pausedState ? "Reanudar bloqueo" : "Pausar 5 minutos";

      renderAllowlist(data.dynamicAllowlist || []);

      const rt = data.runtime || {};
      document.getElementById("m-total").textContent = String(rt.totalQueries || 0);
      document.getElementById("m-blocked").textContent =
        (rt.blockedDirect || 0) + " / " + (rt.blockedCname || 0) + " (" + (rt.blockRatePct || 0) + "%)";
      document.getElementById("m-fp").textContent = String(rt.falsePositivesRejected || 0);
      document.getElementById("m-cache").textContent =
        (rt.cacheHitsL1 || 0) + " / " + (rt.cacheHitsSwr || 0) + " / " + (rt.cacheHitsL2 || 0) + " / " + (rt.negativeCacheHits || 0);
      document.getElementById("m-prefetch").textContent =
        ((rt.prefetchTriggered || 0) + (rt.companionPrefetched || 0)) + " / " + (rt.prefetchHits || 0);
      document.getElementById("m-fallback").textContent =
        (rt.upstreamFallbackHits || 0) + " / " + (rt.upstreamHedgedHits || 0) + " / " + (rt.staleOnErrorHits || 0);
      document.getElementById("m-us").textContent = (rt.avgLookupUs || 0) + " µs";
      document.getElementById("m-l1").textContent = (data.l1CacheEntries || 0) + " / " + (data.l1CacheMax || 4096);
    }

    document.getElementById("pause-btn").addEventListener("click", async () => {
      const msg = document.getElementById("control-msg");
      const out = await apiPostControl({ action: pausedState ? "resume" : "pause", minutes: 5 });
      if (out?.ok) {
        showNotice(msg, out.paused ? "Bloqueo pausado por 5 minutos." : "Bloqueo reanudado.", "notice-ok");
        refreshStats();
      }
    });

    document.getElementById("flush-btn").addEventListener("click", async () => {
      const msg = document.getElementById("control-msg");
      const out = await apiPostControl({ action: "flush_cache" });
      if (out?.ok) {
        showNotice(msg, "Caché L1 vaciada (" + (out.clearedEntries || 0) + " entradas).", "notice-ok");
        refreshStats();
      }
    });

    document.getElementById("refresh-btn").addEventListener("click", refreshStats);

    document.getElementById("allow-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = document.getElementById("allow-input");
      const msg = document.getElementById("control-msg");
      const d = input.value.trim();
      if (!d) return;
      const out = await apiPostControl({ action: "allow", domain: d });
      if (out?.ok) {
        input.value = "";
        showNotice(msg, "Dominio agregado a la lista blanca: " + d, "notice-ok");
        refreshStats();
      } else if (out?.error) {
        showNotice(msg, "Error: " + out.error, "notice-danger");
      }
    });

    document.getElementById("check-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const domain = document.getElementById("domain-input").value.trim();
      const live = document.getElementById("live-cname").checked;
      const box = document.getElementById("check-result");
      if (!domain) return;
      showNotice(box, "Consultando motor exacto...");
      const res = await fetch("/api/check?domain=" + encodeURIComponent(domain) + "&live=" + (live ? "true" : "false"));
      if (res.status === 401) {
        location.reload();
        return;
      }
      const d = await res.json();
      if (d.error) {
        showNotice(box, "Error: " + d.error, "notice-danger");
        return;
      }
      const verdict = d.blocked ? "BLOQUEADO" : "PERMITIDO";
      const rule = d.matchedRule ? " · Regla: " + d.matchedRule : "";
      const cname = d.cnameChain && d.cnameChain.length ? " · CNAME: " + d.cnameChain.join(" -> ") : "";
      const exact = d.exactVerified ? "verificación exacta QADX" : "solo BinaryFuse16";
      showNotice(
        box,
        verdict + " (" + d.status + ") — " + d.domain + rule + cname + " · " + d.lookupUs + " µs (" + exact + ")",
        d.blocked ? "notice-danger" : "notice-ok"
      );
      refreshStats();
    });

    refreshStats();
  </script>
</body>
</html>`;
}
