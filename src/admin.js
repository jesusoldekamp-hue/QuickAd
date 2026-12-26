// QuickAD v3.0 — Dedicated Admin Panel Handler (Separated from Public DNS Resolver)
//
// Security properties:
// - Fail-closed server-side authentication: if `env.ADMIN_TOKEN` is missing (<16 chars),
//   ALL admin routes return HTTP 503 and refuse to operate.
// - Constant-time token verification (`SHA-256` + `crypto.subtle.timingSafeEqual`).
// - Signed `HttpOnly; Secure; SameSite=Strict` session cookies for browser access,
//   plus `Authorization: Bearer <token>` for scripts/CLI.
// - Same-origin CSRF check on all cookie-authenticated state-changing POST requests.
// - ZERO query domain history (aggregate counters only).
// - Persists pause/allowlist mutations into KV (`QUICKAD_CONTROL`) AND pushes immediately
//   to the DNS Resolver via Cloudflare Service Binding RPC (`env.RESOLVER`).

import {
  authenticateAdminRequest,
  buildClearSessionCookieHeader,
  buildSessionCookieHeader,
  createSignedSessionToken,
  isAdminAuthConfigured,
  verifySecretToken,
} from "./auth.js";
import {
  createDefaultControlState,
  mutateControlState,
  readControlStateFromKv,
  writeControlStateToKv,
} from "./control-state.js";
import { renderAdminDashboardHtml, renderAdminLoginHtml } from "./ui.js";

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store",
};

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return Response.json(payload, {
    status,
    headers: { ...SECURITY_HEADERS, ...extraHeaders },
  });
}

function htmlResponse(html, status = 200, extraHeaders = {}) {
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      ...SECURITY_HEADERS,
      ...extraHeaders,
    },
  });
}

/**
 * Create the separated QuickAD Admin handler.
 * Works both on Cloudflare Workers (via `env.RESOLVER` Service Binding RPC + `env.QUICKAD_CONTROL` KV)
 * and locally/in tests (by passing a local `resolverBridge` object).
 *
 * @param {{ meta: object, resolverBridge?: object | null }} opts
 */
export function createQuickADAdminHandler({ meta, resolverBridge = null }) {
  // Local fallback control state only used when KV is not bound (unit tests / local dev)
  let fallbackState = createDefaultControlState();

  function getResolver(env) {
    return env?.RESOLVER || resolverBridge || null;
  }

  async function loadControlState(env) {
    if (env?.QUICKAD_CONTROL) {
      const fromKv = await readControlStateFromKv(env.QUICKAD_CONTROL);
      if (fromKv) return fromKv;
    }
    return fallbackState;
  }

  async function saveControlState(env, nextState) {
    fallbackState = nextState;
    if (env?.QUICKAD_CONTROL) {
      await writeControlStateToKv(env.QUICKAD_CONTROL, nextState);
    }
    const resolver = getResolver(env);
    if (resolver && typeof resolver.syncControl === "function") {
      await resolver.syncControl(nextState);
    } else if (resolver && typeof resolver.applyControlState === "function") {
      resolver.applyControlState(nextState);
    }
  }

  async function handleLogin(request, env, isHttps) {
    if (request.method !== "POST") {
      return jsonResponse({ error: "Method Not Allowed" }, 405);
    }
    if (!isAdminAuthConfigured(env)) {
      return jsonResponse({ error: "ADMIN_TOKEN is not configured on this Admin Worker" }, 503);
    }

    let providedToken = "";
    const ct = request.headers.get("Content-Type") || "";
    if (ct.includes("application/json")) {
      try {
        const body = await request.json();
        providedToken = String(body?.token || "").trim();
      } catch {
        return jsonResponse({ error: "Invalid JSON" }, 400);
      }
    } else {
      try {
        const form = await request.formData();
        providedToken = String(form.get("token") || "").trim();
      } catch {
        return jsonResponse({ error: "Invalid form payload" }, 400);
      }
    }

    const valid = await verifySecretToken(providedToken, env.ADMIN_TOKEN.trim());
    if (!valid) {
      if (ct.includes("application/json")) {
        return jsonResponse({ error: "Token inválido" }, 401);
      }
      return htmlResponse(
        renderAdminLoginHtml({ error: "Token inválido. Verifica tu clave de administrador.", configured: true }),
        401
      );
    }

    const signedCookie = await createSignedSessionToken(env.ADMIN_TOKEN.trim());
    const cookieHeader = buildSessionCookieHeader(signedCookie, isHttps);

    if (ct.includes("application/json")) {
      return jsonResponse({ ok: true }, 200, { "Set-Cookie": cookieHeader });
    }
    return new Response(null, {
      status: 303,
      headers: {
        Location: "/",
        "Set-Cookie": cookieHeader,
        ...SECURITY_HEADERS,
      },
    });
  }

  async function handleLogout(request, env, isHttps) {
    if (request.method !== "POST") {
      return jsonResponse({ error: "Method Not Allowed" }, 405);
    }
    const auth = await authenticateAdminRequest(request, env, { requireCsrfCheck: true });
    if (!auth.ok && auth.status === 403) {
      return jsonResponse({ error: auth.reason }, 403);
    }
    return new Response(null, {
      status: 303,
      headers: {
        Location: "/",
        "Set-Cookie": buildClearSessionCookieHeader(isHttps),
        ...SECURITY_HEADERS,
      },
    });
  }

  async function handleApiStats(request, env) {
    const auth = await authenticateAdminRequest(request, env);
    if (!auth.ok) {
      return jsonResponse({ error: auth.reason }, auth.status);
    }

    const resolver = getResolver(env);
    let resolverStats = null;
    if (resolver && typeof resolver.getStats === "function") {
      resolverStats = await resolver.getStats();
    } else if (resolver && typeof resolver.getStatsSnapshot === "function") {
      resolverStats = await resolver.getStatsSnapshot(env);
    }

    const control = await loadControlState(env);
    const pauseRemainingSec = Math.max(0, Math.ceil((control.pausedUntilMs - Date.now()) / 1000));

    return jsonResponse({
      ...(resolverStats || { service: "QuickAD", version: "3.0.0", meta }),
      edgeColo: request.cf?.colo || "LOCAL",
      historyLogging: false,
      adminSeparated: true,
      paused: pauseRemainingSec > 0,
      pauseRemainingSec,
      controlVersion: control.version,
      dynamicAllowlist: [...control.dynamicAllowlist],
    });
  }

  async function handleApiCheck(request, url, env) {
    const auth = await authenticateAdminRequest(request, env);
    if (!auth.ok) {
      return jsonResponse({ error: auth.reason }, auth.status);
    }

    const domain = url.searchParams.get("domain") || "";
    const liveCname = url.searchParams.get("live") === "true";
    const resolver = getResolver(env);
    if (!resolver) {
      return jsonResponse({ error: "RESOLVER service binding not configured" }, 503);
    }

    const result =
      typeof resolver.checkDomain === "function"
        ? await resolver.checkDomain(domain, liveCname)
        : await resolver.checkDomainLive(domain, liveCname, env);

    if (result?.error) {
      return jsonResponse({ error: result.error }, result.status || 400);
    }

    return jsonResponse({
      ...result,
      edgeColo: request.cf?.colo || "LOCAL",
    });
  }

  async function handleApiControl(request, env) {
    if (request.method !== "POST") {
      return jsonResponse({ error: "Method Not Allowed" }, 405);
    }

    const auth = await authenticateAdminRequest(request, env, { requireCsrfCheck: true });
    if (!auth.ok) {
      return jsonResponse({ error: auth.reason }, auth.status);
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return jsonResponse({ error: "Invalid JSON" }, 400);
    }

    const current = await loadControlState(env);
    const result = mutateControlState(current, body);
    if (!result.ok) {
      return jsonResponse({ error: result.error }, 400);
    }

    if (result.flushCache) {
      const resolver = getResolver(env);
      let flushInfo = { clearedEntries: 0 };
      if (resolver && typeof resolver.flushCache === "function") {
        flushInfo = await resolver.flushCache();
      }
      return jsonResponse({
        ok: true,
        flushed: true,
        ...flushInfo,
        paused: Date.now() < current.pausedUntilMs,
        pauseRemainingSec: Math.max(0, Math.ceil((current.pausedUntilMs - Date.now()) / 1000)),
        dynamicAllowlist: [...current.dynamicAllowlist],
      });
    }

    await saveControlState(env, result.state);
    const pauseRemainingSec = Math.max(
      0,
      Math.ceil((result.state.pausedUntilMs - Date.now()) / 1000)
    );

    return jsonResponse({
      ok: true,
      version: result.state.version,
      paused: pauseRemainingSec > 0,
      pauseRemainingSec,
      dynamicAllowlist: [...result.state.dynamicAllowlist],
    });
  }

  return async function handleAdminRequest(request, env = {}) {
    const url = new URL(request.url);
    const { pathname } = url;
    const isHttps = url.protocol === "https:";

    if (pathname === "/health") {
      return jsonResponse({
        ok: true,
        service: "QuickAD-Admin",
        version: "3.0.0",
        authConfigured: isAdminAuthConfigured(env),
        historyLogging: false,
        colo: request.cf?.colo || "LOCAL",
      });
    }

    if (pathname === "/auth/login") {
      return handleLogin(request, env, isHttps);
    }

    if (pathname === "/auth/logout") {
      return handleLogout(request, env, isHttps);
    }

    if (pathname === "/api/stats") {
      return handleApiStats(request, env);
    }

    if (pathname === "/api/check") {
      return handleApiCheck(request, url, env);
    }

    if (pathname === "/api/control") {
      return handleApiControl(request, env);
    }

    if (pathname === "/" || pathname === "/index.html") {
      if (!isAdminAuthConfigured(env)) {
        return htmlResponse(
          renderAdminLoginHtml({
            error: "Falta configurar el secreto ADMIN_TOKEN en Cloudflare (modo fail-closed activo).",
            configured: false,
          }),
          503
        );
      }

      const auth = await authenticateAdminRequest(request, env);
      if (!auth.ok) {
        return htmlResponse(renderAdminLoginHtml({ error: "", configured: true }), 200);
      }

      const html = renderAdminDashboardHtml({
        resolverOrigin: (env.RESOLVER_URL || "https://quickad.quickadmilitar.workers.dev").replace(/\/+$/, ""),
        colo: request.cf?.colo || "LOCAL",
        meta,
      });
      return htmlResponse(html, 200);
    }

    return new Response("Not Found", { status: 404, headers: SECURITY_HEADERS });
  };
}
