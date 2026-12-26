// QuickAD v2.0 Edge Control Panel UI (Rust WASM + Binary Fuse 16 + Live Telemetry)

function esc(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function renderDashboardHtml({ origin, colo, meta }) {
  const dohUrl = `${origin.replace(/\/+$/, "")}/dns-query`;
  const mobileConfigUrl = `${origin.replace(/\/+$/, "")}/apple.mobileconfig`;
  const domainsFormatted = (meta.domainCount || 0).toLocaleString("en-US");
  const builtDate = meta.builtAt ? meta.builtAt.slice(0, 10) : "now";

  return `<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="dark light" />
  <title>QuickAD v2.0 — Rust WASM Edge DNS Blocker</title>
  <style>
    :root {
      color-scheme: dark light;
      --bg-dark: #060a11;
      --bg-light: #f6f8fb;
      --surface-dark: #0d1421;
      --surface-light: #ffffff;
      --surface-2-dark: #131d30;
      --surface-2-light: #eef2f7;
      --border-dark: #21304b;
      --border-light: #d6dfeb;
      --text-dark: #edf2ff;
      --text-light: #0f172a;
      --muted-dark: #8ea0bd;
      --muted-light: #475569;
      --accent-dark: #22d3ee;
      --accent-light: #0284c7;
      --ok-dark: #34d399;
      --ok-light: #059669;
      --warn-dark: #fbbf24;
      --warn-light: #d97706;
      --danger-dark: #fb7185;
      --danger-light: #e11d48;

      --bg: var(--bg-dark);
      --surface: var(--surface-dark);
      --surface-2: var(--surface-2-dark);
      --border: var(--border-dark);
      --text: var(--text-dark);
      --muted: var(--muted-dark);
      --accent: var(--accent-dark);
      --ok: var(--ok-dark);
      --warn: var(--warn-dark);
      --danger: var(--danger-dark);

      @media (prefers-color-scheme: light) {
        --bg: var(--bg-light);
        --surface: var(--surface-light);
        --surface-2: var(--surface-2-light);
        --border: var(--border-light);
        --text: var(--text-light);
        --muted: var(--muted-light);
        --accent: var(--accent-light);
        --ok: var(--ok-light);
        --warn: var(--warn-light);
        --danger: var(--danger-light);
      }

      @supports (color: light-dark(white, black)) {
        --bg: light-dark(var(--bg-light), var(--bg-dark));
        --surface: light-dark(var(--surface-light), var(--surface-dark));
        --surface-2: light-dark(var(--surface-2-light), var(--surface-2-dark));
        --border: light-dark(var(--border-light), var(--border-dark));
        --text: light-dark(var(--text-light), var(--text-dark));
        --muted: light-dark(var(--muted-light), var(--muted-dark));
        --accent: light-dark(var(--accent-light), var(--accent-dark));
        --ok: light-dark(var(--ok-light), var(--ok-dark));
        --warn: light-dark(var(--warn-light), var(--warn-dark));
        --danger: light-dark(var(--danger-light), var(--danger-dark));
      }

      accent-color: var(--accent);
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }

    * { box-sizing: border-box; }

    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      line-height: 1.55;
      min-height: 100dvh;
    }

    .wrap {
      max-width: 1020px;
      margin: 0 auto;
      padding: 2rem 1.25rem 4rem;
    }

    header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
      margin-bottom: 1.6rem;
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 0.8rem;
    }

    .logo {
      width: 44px;
      height: 44px;
      border-radius: 12px;
      background: linear-gradient(135deg, var(--accent), #6366f1);
      display: grid;
      place-items: center;
      font-weight: 800;
      color: #03121a;
      font-size: 1.1rem;
      letter-spacing: -0.04em;
    }

    h1 {
      margin: 0;
      font-size: 1.45rem;
      letter-spacing: -0.02em;
      display: flex;
      align-items: center;
      gap: 0.5rem;
    }

    .v-tag {
      font-size: 0.72rem;
      padding: 0.15rem 0.5rem;
      border-radius: 6px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      color: var(--accent);
      font-weight: 700;
    }

    .subtitle {
      margin: 0;
      font-size: 0.86rem;
      color: var(--muted);
    }

    .header-actions {
      display: flex;
      align-items: center;
      gap: 0.55rem;
      flex-wrap: wrap;
    }

    .badge {
      display: inline-flex;
      align-items: center;
      gap: 0.45rem;
      font-size: 0.8rem;
      font-weight: 600;
      padding: 0.38rem 0.75rem;
      border-radius: 999px;
      background: var(--surface);
      border: 1px solid var(--border);
    }

    .dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--ok);
    }

    .dot.paused { background: var(--warn); }

    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
      gap: 0.85rem;
      margin-bottom: 1.35rem;
    }

    .stat {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 0.95rem 1.1rem;
    }

    .stat-label {
      font-size: 0.73rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
    }

    .stat-val {
      font-size: 1.35rem;
      font-weight: 700;
      margin-top: 0.2rem;
      font-variant-numeric: tabular-nums;
    }

    .stat-sub {
      font-size: 0.77rem;
      color: var(--muted);
      margin-top: 0.15rem;
    }

    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 1.3rem;
      margin-bottom: 1.15rem;
    }

    .card-head {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      margin-bottom: 0.75rem;
    }

    .card h2 {
      margin: 0 0 0.25rem;
      font-size: 1.06rem;
    }

    .card p {
      margin: 0 0 0.95rem;
      color: var(--muted);
      font-size: 0.88rem;
    }

    .doh-bar, .tester-form {
      display: flex;
      gap: 0.5rem;
      flex-wrap: wrap;
    }

    code, pre {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }

    .endpoint {
      flex: 1 1 280px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 0.65rem 0.9rem;
      font-size: 0.88rem;
      overflow-x: auto;
      white-space: nowrap;
    }

    .btn {
      cursor: pointer;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      font-weight: 600;
      font-size: 0.85rem;
      padding: 0.6rem 0.95rem;
      border-radius: 10px;
      text-decoration: none;
      display: inline-flex;
      align-items: center;
      gap: 0.4rem;
    }

    .btn-primary {
      background: var(--accent);
      color: #04131c;
      border-color: transparent;
    }

    .btn-warn {
      border-color: var(--warn);
      color: var(--warn);
    }

    .btn:focus-visible, input:focus-visible, [role="tab"]:focus-visible {
      outline: 2px solid var(--accent);
      outline-offset: 2px;
    }

    input[type="text"] {
      flex: 1 1 230px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      color: var(--text);
      border-radius: 10px;
      padding: 0.62rem 0.9rem;
      font-size: 0.9rem;
    }

    .quick-pills {
      display: flex;
      flex-wrap: wrap;
      gap: 0.45rem;
      margin-top: 0.7rem;
    }

    .pill {
      font-size: 0.77rem;
      padding: 0.24rem 0.65rem;
      border-radius: 999px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      color: var(--muted);
      cursor: pointer;
    }

    .pill:hover {
      color: var(--text);
      border-color: var(--accent);
    }

    .result-box {
      margin-top: 0.85rem;
      padding: 0.85rem 1rem;
      border-radius: 10px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      font-size: 0.87rem;
      display: none;
    }

    .result-box.visible { display: block; }
    .result-blocked { border-color: var(--danger); }
    .result-allowed { border-color: var(--ok); }

    .log-table-wrap {
      overflow-x: auto;
    }

    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.83rem;
    }

    th, td {
      text-align: left;
      padding: 0.5rem 0.6rem;
      border-bottom: 1px solid var(--border);
      white-space: nowrap;
    }

    th {
      color: var(--muted);
      font-weight: 600;
      font-size: 0.75rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }

    .tag-blocked { color: var(--danger); font-weight: 700; }
    .tag-cached { color: var(--accent); font-weight: 700; }
    .tag-allowed { color: var(--ok); font-weight: 600; }

    .tablist {
      display: flex;
      overflow-x: auto;
      gap: 0.25rem;
      border-bottom: 1px solid var(--border);
      margin-bottom: 0.25rem;
    }

    .tablist [role="tab"] {
      position: relative;
      flex: none;
      background: transparent;
      border: 0;
      color: var(--muted);
      font-weight: 600;
      font-size: 0.9rem;
      padding: 0.65rem 1rem;
      cursor: pointer;
    }

    .tablist [role="tab"][aria-selected="true"] {
      color: var(--accent);
    }

    .tablist [role="tab"][aria-selected="true"]::after {
      content: "";
      position: absolute;
      inset: auto 0 0;
      border-block-end: 3px solid var(--accent);
    }

    .panel-inner { padding-top: 0.9rem; }

    pre {
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 0.85rem 1rem;
      overflow-x: auto;
      font-size: 0.82rem;
      margin: 0.65rem 0 0;
    }

    ol {
      padding-left: 1.25rem;
      margin: 0.5rem 0 0;
      font-size: 0.91rem;
    }

    li { margin-bottom: 0.45rem; }

    footer {
      text-align: center;
      color: var(--muted);
      font-size: 0.8rem;
      margin-top: 2rem;
    }
  </style>
</head>
<body>
  <main class="wrap">
    <header>
      <div class="brand">
        <div class="logo" aria-hidden="true">QA</div>
        <div>
          <h1>QuickAD <span class="v-tag">v2.0 Rust + WASM</span></h1>
          <p class="subtitle">O(1) Binary Fuse 16 · Edge DNS Cache (&lt;1 ms) · CNAME &amp; ECS Privacy Shield</p>
        </div>
      </div>
      <div class="header-actions">
        <button class="btn btn-warn" type="button" id="pause-btn">Pausar 5 min</button>
        <div class="badge" aria-live="polite">
          <span class="dot" id="status-dot" aria-hidden="true"></span>
          <span id="status-text">Edge: <strong>${esc(colo)}</strong> · Activo</span>
        </div>
      </div>
    </header>

    <section class="grid" aria-label="Métricas de ingeniería">
      <div class="stat">
        <div class="stat-label">Dominios Protegidos</div>
        <div class="stat-val">${esc(domainsFormatted)}</div>
        <div class="stat-sub">HaGeZi PRO + TIF Full</div>
      </div>
      <div class="stat">
        <div class="stat-label">Motor Rust → WASM</div>
        <div class="stat-val">${esc(meta.binaryMB || 2.3)} MB</div>
        <div class="stat-sub">BinaryFuse16 · ${esc(meta.bitsPerRule || 18)} bits/regla</div>
      </div>
      <div class="stat">
        <div class="stat-label">Complejidad O(1)</div>
        <div class="stat-val" id="stat-latency">~0.3 µs</div>
        <div class="stat-sub">3 lecturas L1 · Cero lag</div>
      </div>
      <div class="stat">
        <div class="stat-label">Consultas / Cache</div>
        <div class="stat-val" id="stat-queries">0 / 0</div>
        <div class="stat-sub" id="stat-blocked">0 bloqueadas · Edge Cache ON</div>
      </div>
    </section>

    <section class="card">
      <h2>Tu Endpoint DNS-over-HTTPS (RFC 8484 + HTTP/3 QUIC)</h2>
      <p>Cero VPN: tus videos, juegos y descargas van al 100% de tu fibra, y las consultas repetidas responden en &lt;1 ms desde Edge Cache.</p>
      <div class="doh-bar">
        <code class="endpoint" id="doh-endpoint">${esc(dohUrl)}</code>
        <button class="btn" type="button" id="copy-btn">Copiar URL</button>
        <a class="btn btn-primary" href="${esc(mobileConfigUrl)}">Instalar en MacBook / iPhone</a>
      </div>
    </section>

    <section class="card">
      <h2>Probador en Vivo (Rust WASM O(1) + Deep CNAME Cloaking)</h2>
      <p>Verifica cualquier dominio contra el millón de reglas en microsegundos o agrégalo a la lista blanca al instante.</p>
      <form class="tester-form" id="check-form">
        <input type="text" id="domain-input" placeholder="ej. ads.doubleclick.net o mercadolibre.com.mx" aria-label="Dominio a probar" required />
        <label style="display:inline-flex;align-items:center;gap:0.4rem;font-size:0.84rem;color:var(--muted);">
          <input type="checkbox" id="live-cname" checked /> Inspección CNAME
        </label>
        <button class="btn btn-primary" type="submit">Probar</button>
        <button class="btn" type="button" id="allow-btn" title="Permitir dominio temporalmente en este nodo">Permitir</button>
      </form>
      <div class="quick-pills" aria-label="Dominios de ejemplo">
        <button class="pill" type="button" data-domain="pagead2.googlesyndication.com">googlesyndication.com</button>
        <button class="pill" type="button" data-domain="ads.tiktok.com">ads.tiktok.com</button>
        <button class="pill" type="button" data-domain="telemetry.microsoft.com">telemetry.microsoft.com</button>
        <button class="pill" type="button" data-domain="pixel.facebook.com">pixel.facebook.com</button>
        <button class="pill" type="button" data-domain="mercadolibre.com.mx">mercadolibre.com.mx (seguro)</button>
        <button class="pill" type="button" data-domain="bbva.mx">bbva.mx (seguro)</button>
      </div>
      <div class="result-box" id="result-box" aria-live="polite"></div>
    </section>

    <section class="card">
      <div class="card-head">
        <div>
          <h2>Telemetría DNS en Tiempo Real (Privada, 0 IPs guardadas)</h2>
          <p style="margin:0">Muestra las últimas consultas procesadas por este nodo Edge (WASM + L1/L2 Cache).</p>
        </div>
        <button class="btn" type="button" id="refresh-log-btn">Actualizar</button>
      </div>
      <div class="log-table-wrap">
        <table>
          <thead>
            <tr>
              <th>Hora</th>
              <th>Dominio</th>
              <th>Tipo</th>
              <th>Estado</th>
              <th>WASM</th>
              <th>Total</th>
              <th>Regla / Nodo</th>
            </tr>
          </thead>
          <tbody id="query-log-body">
            <tr><td colspan="7" style="color:var(--muted)">Esperando consultas DNS en este nodo...</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="card">
      <h2>Activar QuickAD en tus Dispositivos</h2>
      <div class="tablist" role="tablist" aria-label="Guías de configuración por dispositivo">
        <button type="button" role="tab" id="tab-apple" aria-selected="true" tabindex="0">MacBook / iPhone</button>
        <button type="button" role="tab" id="tab-browser" aria-selected="false" tabindex="-1">Navegadores</button>
        <button type="button" role="tab" id="tab-android" aria-selected="false" tabindex="-1">Android</button>
        <button type="button" role="tab" id="tab-tv" aria-selected="false" tabindex="-1">Smart TV</button>
      </div>

      <div role="tabpanel" aria-labelledby="tab-apple">
        <div class="panel-inner">
          <ol>
            <li>Haz clic en <strong>Instalar en MacBook / iPhone</strong> arriba (descarga <code>QuickAD.mobileconfig</code>).</li>
            <li>En <strong>MacBook</strong>: abre <em>Configuración del Sistema → Privacidad y seguridad → Perfiles</em> y dale a <strong>Instalar</strong>.</li>
            <li>En <strong>iPhone / iPad</strong>: abre <em>Ajustes → Perfil descargado → Instalar</em>.</li>
            <li>Activa DNS cifrado nativo en Wi-Fi y 4G/5G sin VPN y sin consumir batería.</li>
          </ol>
        </div>
      </div>

      <div role="tabpanel" aria-labelledby="tab-browser" hidden="until-found">
        <div class="panel-inner">
          <ol>
            <li><strong>Chrome / Brave / Edge:</strong> <em>Configuración → Privacidad y seguridad → Seguridad → Usar DNS seguro → Personalizado</em> y pega: <code>${esc(dohUrl)}</code></li>
            <li><strong>Firefox:</strong> <em>Ajustes → Privacidad y seguridad → DNS sobre HTTPS → Protección máxima → Personalizado</em> y pega la misma URL.</li>
            <li><strong>Para YouTube sin anuncios en navegador:</strong> instala <strong>uBlock Origin</strong> (Firefox) o usa <strong>Brave</strong>.</li>
          </ol>
        </div>
      </div>

      <div role="tabpanel" aria-labelledby="tab-android" hidden="until-found">
        <div class="panel-inner">
          <ol>
            <li>Instala la app open-source <strong>RethinkDNS</strong> o <strong>Intra</strong> en Android y configura tu servidor DoH personalizado con <code>${esc(dohUrl)}</code>.</li>
          </ol>
        </div>
      </div>

      <div role="tabpanel" aria-labelledby="tab-tv" hidden="until-found">
        <div class="panel-inner">
          <p>En tu celular Android viejo (sin Root), corre esto en <strong>Termux</strong> para saltar anuncios y patrocinios de YouTube en tu Smart TV:</p>
          <pre>pkg update -y && pkg install -y python
pip install isponsorblocktv
iSponsorBlockTV --setup
iSponsorBlockTV</pre>
        </div>
      </div>
    </section>

    <footer>
      QuickAD v2.0 · #![no_std] Rust → WASM BinaryFuse16 · Compilado ${esc(builtDate)} · SHA ${esc(meta.sha256Prefix || "dev")}
    </footer>
  </main>

  <script>
    const copyBtn = document.getElementById("copy-btn");
    const endpoint = document.getElementById("doh-endpoint").textContent;
    copyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(endpoint);
        copyBtn.textContent = "¡Copiado!";
        setTimeout(() => (copyBtn.textContent = "Copiar URL"), 1800);
      } catch {}
    });

    // Accessible Tabs (selection follows focus + beforematch sync)
    const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
    const panels = Array.from(document.querySelectorAll('[role="tabpanel"]'));

    function selectTab(targetTab, focus = false) {
      tabs.forEach((tab, idx) => {
        const active = tab === targetTab;
        tab.setAttribute("aria-selected", String(active));
        tab.tabIndex = active ? 0 : -1;
        if (active) panels[idx].removeAttribute("hidden");
        else panels[idx].setAttribute("hidden", "until-found");
      });
      if (focus) targetTab.focus();
    }

    tabs.forEach((tab, idx) => {
      tab.addEventListener("click", () => selectTab(tab, false));
      tab.addEventListener("keydown", (e) => {
        let next = idx;
        if (e.key === "ArrowRight") next = (idx + 1) % tabs.length;
        else if (e.key === "ArrowLeft") next = (idx - 1 + tabs.length) % tabs.length;
        else if (e.key === "Home") next = 0;
        else if (e.key === "End") next = tabs.length - 1;
        else return;
        e.preventDefault();
        selectTab(tabs[next], true);
      });
    });

    panels.forEach((panel, idx) => {
      panel.addEventListener("beforematch", () => selectTab(tabs[idx], false));
    });

    // Live Telemetry Polling + Pause Control
    const pauseBtn = document.getElementById("pause-btn");
    const statusDot = document.getElementById("status-dot");
    const statusText = document.getElementById("status-text");
    const statLatency = document.getElementById("stat-latency");
    const statQueries = document.getElementById("stat-queries");
    const statBlocked = document.getElementById("stat-blocked");
    const logBody = document.getElementById("query-log-body");
    let isPausedState = false;

    function escHtml(s) {
      return String(s || "").replace(/[&<>"']/g, (c) => (
        { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
      ));
    }

    async function refreshStats() {
      try {
        const res = await fetch("/api/stats");
        const data = await res.json();
        isPausedState = Boolean(data.paused);
        statusDot.className = isPausedState ? "dot paused" : "dot";
        statusText.innerHTML = isPausedState
          ? "Pausado (" + data.pauseRemainingSec + "s)"
          : "Edge: <strong>" + escHtml(data.edgeColo) + "</strong> · Activo";
        pauseBtn.textContent = isPausedState ? "Reanudar bloqueo" : "Pausar 5 min";

        const rt = data.runtime || {};
        if (rt.totalQueries > 0) {
          statLatency.textContent = rt.avgLookupUs + " µs";
        }
        statQueries.textContent = (rt.totalQueries || 0) + " / " + (rt.totalCacheHits || 0) + " cache";
        statBlocked.textContent = (rt.totalBlocked || 0) + " bloqueadas (" + (rt.blockRatePct || 0) + "%)";

        const logs = data.recentQueries || [];
        if (logs.length > 0) {
          logBody.innerHTML = logs.slice(0, 15).map((q) => {
            const cls = q.status.startsWith("BLOCKED")
              ? "tag-blocked"
              : q.status.startsWith("CACHED")
              ? "tag-cached"
              : "tag-allowed";
            const time = (q.ts || "").slice(11, 19);
            const detail = q.rule ? escHtml(q.rule) : escHtml(q.colo);
            return "<tr>" +
              "<td><code>" + escHtml(time) + "</code></td>" +
              "<td><code>" + escHtml(q.domain) + "</code></td>" +
              "<td>" + escHtml(q.qtype) + "</td>" +
              "<td class='" + cls + "'>" + escHtml(q.status) + "</td>" +
              "<td>" + escHtml(q.lookupUs) + " µs</td>" +
              "<td>" + escHtml(q.totalMs) + " ms</td>" +
              "<td><code>" + detail + "</code></td>" +
              "</tr>";
          }).join("");
        }
      } catch {}
    }

    pauseBtn.addEventListener("click", async () => {
      await fetch("/api/control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: isPausedState ? "resume" : "pause", minutes: 5 }),
      });
      refreshStats();
    });

    document.getElementById("refresh-log-btn").addEventListener("click", refreshStats);

    // Live domain tester & instant allowlist
    const form = document.getElementById("check-form");
    const input = document.getElementById("domain-input");
    const liveCname = document.getElementById("live-cname");
    const resultBox = document.getElementById("result-box");
    const allowBtn = document.getElementById("allow-btn");

    async function testDomain(domain) {
      input.value = domain;
      resultBox.className = "result-box visible";
      resultBox.textContent = "Consultando Rust WASM BinaryFuse16...";
      try {
        const res = await fetch(
          "/api/check?domain=" + encodeURIComponent(domain) + "&live=" + (liveCname.checked ? "true" : "false")
        );
        const data = await res.json();
        resultBox.className = "result-box visible " + (data.blocked ? "result-blocked" : "result-allowed");
        const badge = data.blocked ? "BLOQUEADO" : "PERMITIDO";
        const cnameInfo = data.cnameChain && data.cnameChain.length
          ? " · CNAME: " + escHtml(data.cnameChain.join(" → "))
          : "";
        const ruleInfo = data.matchedRule ? " · Regla: <code>" + escHtml(data.matchedRule) + "</code>" : "";
        const upInfo = data.upstreamMs != null ? " · Upstream: " + escHtml(data.upstreamMs) + " ms" : "";
        resultBox.innerHTML =
          "<strong>" + badge + " (" + escHtml(data.status) + ")</strong> — " +
          "<code>" + escHtml(data.domain) + "</code>" +
          ruleInfo + cnameInfo +
          "<br><span style='color:var(--muted)'>Rust WASM O(1): <strong>" +
          escHtml(data.lookupUs) + " µs</strong>" + upInfo + " · Nodo: " + escHtml(data.edgeColo) + "</span>";
        refreshStats();
      } catch (err) {
        resultBox.textContent = "Error al consultar: " + err.message;
      }
    }

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      if (input.value.trim()) testDomain(input.value.trim());
    });

    allowBtn.addEventListener("click", async () => {
      const d = input.value.trim();
      if (!d) return;
      await fetch("/api/control", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "allow", domain: d }),
      });
      testDomain(d);
    });

    document.querySelectorAll(".pill").forEach((btn) => {
      btn.addEventListener("click", () => testDomain(btn.dataset.domain));
    });

    refreshStats();
    setInterval(refreshStats, 5000);
  </script>
</body>
</html>`;
}
