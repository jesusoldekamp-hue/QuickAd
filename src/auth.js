// QuickAD v3.0 — Server-Side Admin Authentication (Fail-Closed, Constant-Time Web Crypto)
// Used EXCLUSIVELY by the separated Admin Panel Worker (quickad-admin).
// The DNS Resolver hot path (/dns-query) NEVER runs this code.

const encoder = new TextEncoder();
const SESSION_COOKIE_NAME = "quickad_admin_session";
const SESSION_TTL_SEC = 12 * 60 * 60; // 12 hours
const MIN_TOKEN_LENGTH = 16;

function toBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str) {
  const norm = str.replace(/-/g, "+").replace(/_/g, "/");
  const pad = norm.length % 4 === 0 ? "" : "=".repeat(4 - (norm.length % 4));
  const bin = atob(norm + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

/**
 * Constant-time equality over equal-length byte buffers.
 * Uses Cloudflare/WebCrypto `crypto.subtle.timingSafeEqual` when available,
 * with a pure constant-time XOR fallback for runtimes without it.
 */
function timingSafeEqualBytes(a, b) {
  if (a.byteLength !== b.byteLength) return false;
  if (typeof crypto?.subtle?.timingSafeEqual === "function") {
    return crypto.subtle.timingSafeEqual(a, b);
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Check whether ADMIN_TOKEN is configured securely (fail-closed policy).
 */
export function isAdminAuthConfigured(env) {
  return typeof env?.ADMIN_TOKEN === "string" && env.ADMIN_TOKEN.trim().length >= MIN_TOKEN_LENGTH;
}

/**
 * Constant-time token comparison (hashes both inputs with SHA-256 first to prevent length leaks).
 * @param {string} provided
 * @param {string} expected
 * @returns {Promise<boolean>}
 */
export async function verifySecretToken(provided, expected) {
  if (typeof provided !== "string" || typeof expected !== "string") return false;
  if (provided.length === 0 || expected.length < MIN_TOKEN_LENGTH) return false;

  const [a, b] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(provided)),
    crypto.subtle.digest("SHA-256", encoder.encode(expected)),
  ]);
  return timingSafeEqualBytes(new Uint8Array(a), new Uint8Array(b));
}

async function importSessionHmacKey(adminToken) {
  const keyMaterial = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(`quickad-admin-session-v3:${adminToken}`)
  );
  return crypto.subtle.importKey(
    "raw",
    keyMaterial,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

/**
 * Issue a signed session cookie value: `v3.<expUnixSec>.<nonce>.<hmacBase64Url>`
 */
export async function createSignedSessionToken(adminToken, nowSec = Math.floor(Date.now() / 1000)) {
  const exp = nowSec + SESSION_TTL_SEC;
  const nonceBytes = new Uint8Array(16);
  crypto.getRandomValues(nonceBytes);
  const payload = `v3.${exp}.${toBase64Url(nonceBytes)}`;
  const key = await importSessionHmacKey(adminToken);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(payload)));
  return `${payload}.${toBase64Url(sig)}`;
}

/**
 * Verify a signed session cookie value in constant time and check expiry.
 */
export async function verifySignedSessionToken(cookieVal, adminToken, nowSec = Math.floor(Date.now() / 1000)) {
  if (typeof cookieVal !== "string" || !adminToken) return false;
  const parts = cookieVal.split(".");
  if (parts.length !== 4 || parts[0] !== "v3") return false;

  const exp = Number(parts[1]);
  if (!Number.isFinite(exp) || exp <= nowSec) return false;

  const payload = `${parts[0]}.${parts[1]}.${parts[2]}`;
  let providedSig;
  try {
    providedSig = fromBase64Url(parts[3]);
  } catch {
    return false;
  }
  if (providedSig.byteLength !== 32) return false;

  const key = await importSessionHmacKey(adminToken);
  const expectedSig = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(payload)));
  return timingSafeEqualBytes(providedSig, expectedSig);
}

export function parseCookie(cookieHeader, name) {
  if (!cookieHeader) return null;
  const pairs = cookieHeader.split(";");
  for (let i = 0; i < pairs.length; i++) {
    const idx = pairs[i].indexOf("=");
    if (idx === -1) continue;
    const k = pairs[i].slice(0, idx).trim();
    if (k === name) {
      return pairs[i].slice(idx + 1).trim();
    }
  }
  return null;
}

export function buildSessionCookieHeader(tokenValue, isHttps = true) {
  const attrs = [
    `${SESSION_COOKIE_NAME}=${tokenValue}`,
    "HttpOnly",
    "SameSite=Strict",
    "Path=/",
    `Max-Age=${SESSION_TTL_SEC}`,
  ];
  if (isHttps) attrs.push("Secure");
  return attrs.join("; ");
}

export function buildClearSessionCookieHeader(isHttps = true) {
  const attrs = [
    `${SESSION_COOKIE_NAME}=`,
    "HttpOnly",
    "SameSite=Strict",
    "Path=/",
    "Max-Age=0",
  ];
  if (isHttps) attrs.push("Secure");
  return attrs.join("; ");
}

/**
 * Authenticate an Admin request via EITHER:
 *   1. `Authorization: Bearer <ADMIN_TOKEN>` (API / CLI)
 *   2. Signed HttpOnly session cookie `quickad_admin_session` (Browser UI)
 *
 * For cookie-authenticated state-changing methods (POST/PUT/DELETE), enforces same-origin CSRF protection.
 * Fails closed (`configured: false`) if `env.ADMIN_TOKEN` is missing or too short.
 */
export async function authenticateAdminRequest(request, env, { requireCsrfCheck = false } = {}) {
  if (!isAdminAuthConfigured(env)) {
    return { ok: false, status: 503, reason: "ADMIN_TOKEN not configured (fail-closed)" };
  }

  const expected = env.ADMIN_TOKEN.trim();
  const authHeader = request.headers.get("Authorization") || "";

  if (authHeader.startsWith("Bearer ")) {
    const provided = authHeader.slice(7).trim();
    const valid = await verifySecretToken(provided, expected);
    return valid
      ? { ok: true, method: "bearer" }
      : { ok: false, status: 401, reason: "Invalid bearer token" };
  }

  const cookieVal = parseCookie(request.headers.get("Cookie") || "", SESSION_COOKIE_NAME);
  if (cookieVal) {
    const valid = await verifySignedSessionToken(cookieVal, expected);
    if (!valid) {
      return { ok: false, status: 401, reason: "Invalid or expired session" };
    }

    if (requireCsrfCheck) {
      const url = new URL(request.url);
      const origin = request.headers.get("Origin");
      const secFetchSite = request.headers.get("Sec-Fetch-Site");
      // Fail-closed: cookie-authenticated mutations MUST present an exact same-origin Origin header
      // and must NEVER come from sibling *.workers.dev subdomains (`same-site`) or cross-site origins.
      const sameOriginHeader = Boolean(origin) && origin === url.origin;
      const sameSiteFetch = !secFetchSite || secFetchSite === "same-origin";
      if (!sameOriginHeader || !sameSiteFetch) {
        return { ok: false, status: 403, reason: "Cross-origin mutation rejected (CSRF fail-closed)" };
      }
    }

    return { ok: true, method: "cookie" };
  }

  return { ok: false, status: 401, reason: "Authentication required" };
}

export { SESSION_COOKIE_NAME };
