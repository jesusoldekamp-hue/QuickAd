// QuickAD Edge Control Panel UI (served directly from Cloudflare Workers / Node)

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
  <title>QuickAD — Edge DNS Ad-Blocker</title>
  <style>
    :root {
      color-scheme: dark light;
      --bg-dark: #070b12;
      --bg-light: #f6f8fb;
      --surface-dark: #0f1623;
      --surface-light: #ffffff;
      --surface-2-dark: #151f31;
      --surface-2-light: #eef2f7;
      --border-dark: #22304a;
      --border-light: #d6dfeb;
      --text-dark: #edf2ff;
      --text-light: #0f172a;
      --muted-dark: #8ea0bd;
      --muted-light: #475569;
      --accent-dark: #22d3ee;
      --accent-light: #0284c7;
      --ok-dark: #34d399;
      --ok-light: #059669;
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
      max-width: 960px;
      margin: 0 auto;
      padding: 2rem 1.25rem 4rem;
    }

    header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
      margin-bottom: 1.75rem;
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 0.75rem;
    }

    .logo {
      width: 42px;
      height: 42px;
      border-radius: 11px;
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
    }

    .subtitle {
      margin: 0;
      font-size: 0.88rem;
      color: var(--muted);
    }

    .badge {
      display: inline-flex;
      align-items: center;
      gap: 0.45rem;
      font-size: 0.8rem;
      font-weight: 600;
      padding: 0.35rem 0.75rem;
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

    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
      gap: 0.9rem;
      margin-bottom: 1.5rem;
    }

    .stat {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 1rem 1.15rem;
    }

    .stat-label {
      font-size: 0.75rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
    }

    .stat-val {
      font-size: 1.4rem;
      font-weight: 700;
      margin-top: 0.25rem;
      font-variant-numeric: tabular-nums;
    }

    .stat-sub {
      font-size: 0.78rem;
      color: var(--muted);
      margin-top: 0.15rem;
    }

    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 1.35rem;
      margin-bottom: 1.25rem;
    }

    .card h2 {
      margin: 0 0 0.35rem;
      font-size: 1.08rem;
    }

    .card p {
      margin: 0 0 1rem;
      color: var(--muted);
      font-size: 0.9rem;
    }

    .doh-bar {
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
      font-size: 0.88rem;
      padding: 0.65rem 1rem;
      border-radius: 10px;
      text-decoration: none;
      display: inline-flex;
      align-items: center;
      gap: 0.45rem;
    }

    .btn-primary {
      background: var(--accent);
      color: #04131c;
      border-color: transparent;
    }

    .btn:focus-visible, input:focus-visible, [role="tab"]:focus-visible {
      outline: 2px solid var(--accent);
      outline-offset: 2px;
    }

    .tester-form {
      display: flex;
      gap: 0.5rem;
      flex-wrap: wrap;
    }

    .tester-form input[type="text"] {
      flex: 1 1 240px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      color: var(--text);
      border-radius: 10px;
      padding: 0.65rem 0.9rem;
      font-size: 0.92rem;
    }

    .quick-pills {
      display: flex;
      flex-wrap: wrap;
      gap: 0.45rem;
      margin-top: 0.75rem;
    }

    .pill {
      font-size: 0.78rem;
      padding: 0.25rem 0.65rem;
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
      margin-top: 0.9rem;
      padding: 0.85rem 1rem;
      border-radius: 10px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      font-size: 0.88rem;
      display: none;
    }

    .result-box.visible { display: block; }
    .result-blocked { border-color: var(--danger); }
    .result-allowed { border-color: var(--ok); }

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

    .panel-inner {
      padding-top: 0.9rem;
    }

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
      font-size: 0.92rem;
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
          <h1>QuickAD</h1>
          <p class="subtitle">Zero-Copy Edge DNS-over-HTTPS Blocker + Deep CNAME Inspection</p>
        </div>
      </div>
      <div class="badge" aria-live="polite">
        <span class="dot" aria-hidden="true"></span>
        <span>Edge Node: <strong>${esc(colo)}</strong> · Active</span>
      </div>
    </header>

    <section class="grid" aria-label="Engine metrics">
      <div class="stat">
        <div class="stat-label">Dominios Bloqueados</div>
        <div class="stat-val">${esc(domainsFormatted)}</div>
        <div class="stat-sub">${esc(meta.profile || "HaGeZi PRO + TIF")}</div>
      </div>
      <div class="stat">
        <div class="stat-label">Índice Binario</div>
        <div class="stat-val">${esc(meta.binaryMB || 0)} MB</div>
        <div class="stat-sub">Zero-copy · ${esc(meta.hashAlgorithm || "FNV-1a-64")}</div>
      </div>
      <div class="stat">
        <div class="stat-label">Complejidad</div>
        <div class="stat-val">≤ ${esc(meta.maxBinarySearchSteps || 18)} ops</div>
        <div class="stat-sub">O(log N) · &lt;0.05 ms CPU</div>
      </div>
      <div class="stat">
        <div class="stat-label">Última Compilación</div>
        <div class="stat-val">${esc(builtDate)}</div>
        <div class="stat-sub">CNAME Cloaking: ON</div>
      </div>
    </section>

    <section class="card">
      <h2>Tu Endpoint DNS-over-HTTPS (RFC 8484)</h2>
      <p>Cero VPN, cero pérdida de velocidad. Solo resuelve DNS en el Edge más cercano (5–15 ms en México).</p>
      <div class="doh-bar">
        <code class="endpoint" id="doh-endpoint">${esc(dohUrl)}</code>
        <button class="btn" type="button" id="copy-btn">Copiar URL</button>
        <a class="btn btn-primary" href="${esc(mobileConfigUrl)}">Instalar en MacBook / iPhone</a>
      </div>
    </section>

    <section class="card">
      <h2>Probador en Vivo (Índice Binario + CNAME Cloaking)</h2>
      <p>Escribe cualquier dominio para verificar si QuickAD lo bloquea y medir la latencia exacta en microsegundos.</p>
      <form class="tester-form" id="check-form">
        <input type="text" id="domain-input" placeholder="ej. ads.doubleclick.net o google.com" aria-label="Dominio a probar" required />
        <label style="display:inline-flex;align-items:center;gap:0.4rem;font-size:0.85rem;color:var(--muted);">
          <input type="checkbox" id="live-cname" checked /> Inspección CNAME en vivo
        </label>
        <button class="btn btn-primary" type="submit">Probar</button>
      </form>
      <div class="quick-pills" aria-label="Dominios de ejemplo">
        <button class="pill" type="button" data-domain="pagead2.googlesyndication.com">googlesyndication.com</button>
        <button class="pill" type="button" data-domain="ads.tiktok.com">ads.tiktok.com</button>
        <button class="pill" type="button" data-domain="telemetry.microsoft.com">telemetry.microsoft.com</button>
        <button class="pill" type="button" data-domain="pixel.facebook.com">pixel.facebook.com</button>
        <button class="pill" type="button" data-domain="github.com">github.com (seguro)</button>
      </div>
      <div class="result-box" id="result-box" aria-live="polite"></div>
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
            <li>Funciona en Wi-Fi y 4G/5G con cero apps y cero impacto en batería.</li>
          </ol>
        </div>
      </div>

      <div role="tabpanel" aria-labelledby="tab-browser" hidden="until-found">
        <div class="panel-inner">
          <ol>
            <li><strong>Chrome / Brave / Edge:</strong> <em>Configuración → Privacidad y seguridad → Seguridad → Usar DNS seguro → Personalizado</em> y pega: <code>${esc(dohUrl)}</code></li>
            <li><strong>Firefox:</strong> <em>Ajustes → Privacidad y seguridad → DNS sobre HTTPS → Protección máxima → Personalizado</em> y pega la misma URL.</li>
            <li><strong>Extra para YouTube:</strong> añade <strong>uBlock Origin</strong> (Firefox) o usa <strong>Brave</strong>.</li>
          </ol>
        </div>
      </div>

      <div role="tabpanel" aria-labelledby="tab-android" hidden="until-found">
        <div class="panel-inner">
          <ol>
            <li>Para usar DoH directo en Android instala la app open-source <strong>RethinkDNS</strong> o <strong>Intra</strong> y pega <code>${esc(dohUrl)}</code>.</li>
            <li>En tu celular Android viejo puedes correr <strong>iSponsorBlockTV</strong> (pestaña Smart TV) sin necesidad de Root.</li>
          </ol>
        </div>
      </div>

      <div role="tabpanel" aria-labelledby="tab-tv" hidden="until-found">
        <div class="panel-inner">
          <p>Para saltar anuncios y patrocinadores de YouTube en tu Smart TV usando tu celular Android viejo (sin Root), corre esto en <strong>Termux</strong>:</p>
          <pre>pkg update -y && pkg install -y python
pip install isponsorblocktv
iSponsorBlockTV --setup
iSponsorBlockTV</pre>
        </div>
      </div>
    </section>

    <footer>
      QuickAD · Open-Source Edge DNS Blocker · SHA ${esc(meta.sha256Prefix || "dev")}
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
        if (active) {
          panels[idx].removeAttribute("hidden");
        } else {
          panels[idx].setAttribute("hidden", "until-found");
        }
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

    // Live domain tester
    const form = document.getElementById("check-form");
    const input = document.getElementById("domain-input");
    const liveCname = document.getElementById("live-cname");
    const resultBox = document.getElementById("result-box");

    async function testDomain(domain) {
      input.value = domain;
      resultBox.className = "result-box visible";
      resultBox.textContent = "Consultando índice binario...";
      try {
        const res = await fetch(
          "/api/check?domain=" + encodeURIComponent(domain) + "&live=" + (liveCname.checked ? "true" : "false")
        );
        const data = await res.json();
        resultBox.className = "result-box visible " + (data.blocked ? "result-blocked" : "result-allowed");
        const badge = data.blocked ? "BLOQUEADO" : "PERMITIDO";
        const cnameInfo = data.cnameChain && data.cnameChain.length
          ? " · CNAME: " + data.cnameChain.join(" → ")
          : "";
        const ruleInfo = data.matchedRule ? " · Regla: " + data.matchedRule : "";
        const upInfo = data.upstreamMs != null ? " · Upstream: " + data.upstreamMs + " ms" : "";
        resultBox.innerHTML =
          "<strong>" + badge + " (" + data.status + ")</strong> — " +
          "<code>" + data.domain + "</code>" +
          ruleInfo + cnameInfo +
          "<br><span style='color:var(--muted)'>Búsqueda en índice: <strong>" +
          data.lookupUs + " µs</strong>" + upInfo + " · Nodo: " + data.edgeColo + "</span>";
      } catch (err) {
        resultBox.textContent = "Error al consultar: " + err.message;
      }
    }

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      if (input.value.trim()) testDomain(input.value.trim());
    });

    document.querySelectorAll(".pill").forEach((btn) => {
      btn.addEventListener("click", () => testDomain(btn.dataset.domain));
    });
  </script>
</body>
</html>`;
}
