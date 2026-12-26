// QuickAD v3.1 — Shared Control State (Pause, Dynamic Allowlist & Global Cache Epoch)
// Persisted in Cloudflare KV (`QUICKAD_CONTROL`) by `quickad-admin` and
// synced asynchronously (0ms hot-path overhead, 60s cadence matching KV propagation)
// + via Service Binding RPC to `quickad`.
// Incrementing `cacheEpoch` invalidates BOTH L1 RAM and L2 Cache API globally across all isolates.

import { normalizeDomain } from "./hash.js";

export const CONTROL_KV_KEY = "quickad:control:v3";
export const MAX_DYNAMIC_ALLOWLIST = 500;

export function createDefaultControlState() {
  return {
    version: 0,
    cacheEpoch: 0,
    pausedUntilMs: 0,
    dynamicAllowlist: [],
    updatedAt: null,
  };
}

/**
 * Validate and sanitize a persisted or RPC-delivered control state object.
 */
export function sanitizeControlState(raw) {
  if (!raw || typeof raw !== "object") {
    return createDefaultControlState();
  }
  const version = Number.isFinite(Number(raw.version)) ? Math.max(0, Math.floor(Number(raw.version))) : 0;
  const cacheEpoch = Number.isFinite(Number(raw.cacheEpoch))
    ? Math.max(0, Math.floor(Number(raw.cacheEpoch)))
    : 0;
  const pausedUntilMs = Number.isFinite(Number(raw.pausedUntilMs))
    ? Math.max(0, Math.floor(Number(raw.pausedUntilMs)))
    : 0;

  const cleanAllow = [];
  const seen = new Set();
  if (Array.isArray(raw.dynamicAllowlist)) {
    for (let i = 0; i < raw.dynamicAllowlist.length && cleanAllow.length < MAX_DYNAMIC_ALLOWLIST; i++) {
      const d = normalizeDomain(raw.dynamicAllowlist[i]);
      if (d && d.includes(".") && d.length <= 253 && !seen.has(d)) {
        seen.add(d);
        cleanAllow.push(d);
      }
    }
  }

  return {
    version,
    cacheEpoch,
    pausedUntilMs,
    dynamicAllowlist: cleanAllow,
    updatedAt: typeof raw.updatedAt === "string" ? raw.updatedAt : null,
  };
}

export async function readControlStateFromKv(kv) {
  if (!kv || typeof kv.get !== "function") return null;
  try {
    const raw = await kv.get(CONTROL_KV_KEY, "json");
    if (!raw) return createDefaultControlState();
    return sanitizeControlState(raw);
  } catch {
    return null;
  }
}

export async function writeControlStateToKv(kv, state) {
  if (!kv || typeof kv.put !== "function") return false;
  const clean = sanitizeControlState(state);
  await kv.put(CONTROL_KV_KEY, JSON.stringify(clean));
  return true;
}

/**
 * Apply an authenticated admin mutation onto the current control state.
 */
export function mutateControlState(current, actionBody, nowMs = Date.now()) {
  const next = sanitizeControlState(current);
  const action = actionBody?.action;

  if (action === "pause") {
    const mins = Math.max(1, Math.min(60, Number(actionBody.minutes || 5)));
    next.pausedUntilMs = nowMs + mins * 60 * 1000;
  } else if (action === "resume") {
    next.pausedUntilMs = 0;
  } else if (action === "allow") {
    const d = normalizeDomain(actionBody.domain);
    if (!d || !d.includes(".") || d.length > 253) {
      return { ok: false, error: "Invalid domain for allowlist" };
    }
    if (!next.dynamicAllowlist.includes(d)) {
      if (next.dynamicAllowlist.length >= MAX_DYNAMIC_ALLOWLIST) {
        return { ok: false, error: `Dynamic allowlist limit (${MAX_DYNAMIC_ALLOWLIST}) reached` };
      }
      next.dynamicAllowlist.push(d);
      next.cacheEpoch += 1;
    }
  } else if (action === "unallow") {
    const d = normalizeDomain(actionBody.domain);
    if (!d) {
      return { ok: false, error: "Missing domain to remove" };
    }
    const before = next.dynamicAllowlist.length;
    next.dynamicAllowlist = next.dynamicAllowlist.filter((item) => item !== d);
    if (next.dynamicAllowlist.length !== before) {
      next.cacheEpoch += 1;
    }
  } else if (action === "flush_cache") {
    next.cacheEpoch += 1;
    next.version += 1;
    next.updatedAt = new Date(nowMs).toISOString();
    return { ok: true, state: next, mutated: true, flushCache: true };
  } else {
    return { ok: false, error: "Unknown action" };
  }

  next.version += 1;
  next.updatedAt = new Date(nowMs).toISOString();
  return { ok: true, state: next, mutated: true, flushCache: false };
}
