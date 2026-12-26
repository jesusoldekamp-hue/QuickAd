// QuickAD Zero-Copy 64-bit FNV-1a Hash & Binary Search Engine
// Designed for Cloudflare Workers (10ms CPU free-tier budget):
// - Cold start: O(1) zero-copy BigUint64Array view over imported .bin ArrayBuffer
// - Lookup: O(L * log N) where L = domain labels (<= 5) and N = blocklist size (~200k => <= 18 comparisons)

const FNV_OFFSET_BASIS = 0xcbf29ce484222325n;
const FNV_PRIME = 0x100000001b3n;
const MASK_64 = 0xffffffffffffffffn;

/**
 * Normalize a domain name: lowercase, trim whitespace and trailing dots.
 * @param {string} domain
 * @returns {string}
 */
export function normalizeDomain(domain) {
  let d = domain.trim().toLowerCase();
  while (d.endsWith(".")) {
    d = d.slice(0, -1);
  }
  return d;
}

/**
 * Compute 64-bit FNV-1a hash of a normalized ASCII domain string.
 * Collision probability across 250k entries is < 10^-14.
 * @param {string} str
 * @returns {bigint}
 */
export function fnv1a64(str) {
  let hash = FNV_OFFSET_BASIS;
  for (let i = 0; i < str.length; i++) {
    hash ^= BigInt(str.charCodeAt(i) & 0xff);
    hash = (hash * FNV_PRIME) & MASK_64;
  }
  return hash;
}

/**
 * Binary search in a sorted BigUint64Array.
 * @param {BigUint64Array} sortedHashes
 * @param {bigint} target
 * @returns {boolean}
 */
export function hasHash(sortedHashes, target) {
  let lo = 0;
  let hi = sortedHashes.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const val = sortedHashes[mid];
    if (val === target) return true;
    if (val < target) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return false;
}

/**
 * Check a domain (and all its parent suffixes up to eTLD+1) against a sorted 64-bit hash index,
 * plus optional runtime allowlist and custom blocklist sets.
 *
 * @param {string} rawDomain
 * @param {BigUint64Array} blockIndex
 * @param {Set<string>} [allowSet]
 * @param {Set<string>} [customBlockSet]
 * @returns {{ blocked: boolean, matchedRule: string | null, reason: string }}
 */
export function checkDomain(rawDomain, blockIndex, allowSet = null, customBlockSet = null) {
  const domain = normalizeDomain(rawDomain);
  if (!domain || !domain.includes(".")) {
    return { blocked: false, matchedRule: null, reason: "local-or-invalid" };
  }

  // Generate candidate suffixes from most specific to parent domain (stop before bare TLD)
  const candidates = [];
  let current = domain;
  while (true) {
    candidates.push(current);
    const dot = current.indexOf(".");
    if (dot === -1) break;
    const next = current.slice(dot + 1);
    if (!next.includes(".")) break; // Stop before bare TLD (e.g. "com", "net")
    current = next;
  }

  // 1. Allowlist takes highest precedence
  if (allowSet && allowSet.size > 0) {
    for (const cand of candidates) {
      if (allowSet.has(cand)) {
        return { blocked: false, matchedRule: cand, reason: "allowlist" };
      }
    }
  }

  // 2. Runtime custom blocklist
  if (customBlockSet && customBlockSet.size > 0) {
    for (const cand of candidates) {
      if (customBlockSet.has(cand)) {
        return { blocked: true, matchedRule: cand, reason: "custom-blocklist" };
      }
    }
  }

  // 3. Compiled zero-copy binary index (HaGeZi PRO Mini + TIF Mini)
  if (blockIndex && blockIndex.length > 0) {
    for (const cand of candidates) {
      if (hasHash(blockIndex, fnv1a64(cand))) {
        return { blocked: true, matchedRule: cand, reason: "hagezi-binary-index" };
      }
    }
  }

  return { blocked: false, matchedRule: null, reason: "clean" };
}
