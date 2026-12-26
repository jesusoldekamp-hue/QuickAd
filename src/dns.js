// QuickAD v3.2 — Zero-Dependency RFC 1035 / RFC 2308 / RFC 6891 / RFC 7871 / RFC 8484 Binary DNS Wire Engine
// Audit-hardened:
// - Strict query parsing (QR=0, OPCODE=0, QDCOUNT>=1, <=4096 B) + client EDNS0 payload size & DO-bit detection
// - Binary wire RR TTL decrement + exact `forceTtlSec` (15s) for SWR / STALE-ON-ERROR (fixes 1s bug)
// - Strips cached EDNS0 OPT records when replying to non-EDNS0 clients (RFC 6891 §6.1.1)
// - Strips EDNS Client-Subnet (Option 8) across ANY ARCOUNT >= 1 (fixes multi-AR bypass)
// - Generates RFC 2308 Authority SOA on blocked HTTPS (Type 65) & NXDOMAIN (TTL 300s)
// - Builds RFC 1035 SERVFAIL/FORMERR replies and UDP TC=1 truncated replies when > client UDP payload size.

export const QTYPE = {
  A: 1,
  NS: 2,
  CNAME: 5,
  SOA: 6,
  PTR: 12,
  HINFO: 13,
  MX: 15,
  TXT: 16,
  AAAA: 28,
  SRV: 33,
  OPT: 41,
  SVCB: 64,
  HTTPS: 65,
  ANY: 255,
};

export const MAX_DNS_QUERY_BYTES = 4096;
export const DEFAULT_BLOCKED_TTL_SEC = 300;
export const DEFAULT_UDP_PAYLOAD_BYTES = 512;

const QTYPE_NAMES = {
  1: "A",
  2: "NS",
  5: "CNAME",
  6: "SOA",
  12: "PTR",
  13: "HINFO",
  15: "MX",
  16: "TXT",
  28: "AAAA",
  33: "SRV",
  41: "OPT",
  64: "SVCB",
  65: "HTTPS",
  255: "ANY",
};

export function qtypeToName(qtype) {
  return QTYPE_NAMES[qtype] || `TYPE${qtype}`;
}

const PRIVATE_ARPA_RE =
  /(?:^|\.)(?:10|127|254\.169|168\.192|(?:1[6-9]|2[0-9]|3[01])\.172)\.in-addr\.arpa$/;

export function isLocalOrPrivateZone(qname) {
  if (!qname || !qname.includes(".")) return true;
  if (
    qname.endsWith(".local") ||
    qname.endsWith(".lan") ||
    qname.endsWith(".home.arpa") ||
    qname.endsWith(".internal") ||
    qname.endsWith(".localhost") ||
    qname.endsWith(".d.f.ip6.arpa") ||
    qname.endsWith(".8.e.f.ip6.arpa") ||
    qname.endsWith(".9.e.f.ip6.arpa") ||
    qname.endsWith(".a.e.f.ip6.arpa") ||
    qname.endsWith(".b.e.f.ip6.arpa")
  ) {
    return true;
  }
  if (qname.endsWith(".in-addr.arpa") && PRIVATE_ARPA_RE.test(qname)) {
    return true;
  }
  return false;
}

export function base64UrlDecode(str) {
  if (typeof str !== "string" || str.length === 0 || str.length > 6000) {
    throw new Error("Invalid base64url DNS parameter length");
  }
  const normalized = str.replace(/-/g, "+").replace(/_/g, "/");
  const pad = normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
  const binary = atob(normalized + pad);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function base64UrlEncode(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function decodeName(buf, startOffset) {
  const labels = [];
  let offset = startOffset;
  let nextOffset = -1;
  let jumps = 0;
  const MAX_JUMPS = 16;

  while (offset < buf.length) {
    const len = buf[offset];
    if (len === 0) {
      if (nextOffset === -1) nextOffset = offset + 1;
      break;
    }

    if ((len & 0xc0) === 0xc0) {
      if (offset + 1 >= buf.length) {
        throw new Error("Truncated DNS compression pointer");
      }
      if (nextOffset === -1) nextOffset = offset + 2;
      const ptr = ((len & 0x3f) << 8) | buf[offset + 1];
      if (ptr >= buf.length) {
        throw new Error("Out-of-bounds DNS compression pointer");
      }
      offset = ptr;
      jumps++;
      if (jumps > MAX_JUMPS) {
        throw new Error("DNS compression pointer loop detected");
      }
      continue;
    }

    if ((len & 0xc0) !== 0) {
      throw new Error(`Unsupported DNS label type: 0x${len.toString(16)}`);
    }

    offset++;
    if (offset + len > buf.length) {
      throw new Error("Truncated DNS label");
    }

    let label = "";
    for (let i = 0; i < len; i++) {
      label += String.fromCharCode(buf[offset + i]);
    }
    labels.push(label);
    offset += len;
  }

  if (nextOffset === -1) nextOffset = offset;
  return { name: labels.join(".").toLowerCase(), nextOffset };
}

function skipName(buf, startOffset) {
  let offset = startOffset;
  let jumps = 0;
  while (offset < buf.length) {
    const len = buf[offset];
    if (len === 0) return offset + 1;
    if ((len & 0xc0) === 0xc0) {
      if (offset + 1 >= buf.length) return -1;
      return offset + 2;
    }
    if ((len & 0xc0) !== 0) return -1;
    offset += 1 + len;
    jumps++;
    if (jumps > 128 || offset > buf.length) return -1;
  }
  return -1;
}

/**
 * Rewrite Transaction ID, preserve client 0x20 Question casing, decrement binary RR TTLs
 * (or apply `forceTtlSec` for SWR / Serve-Stale-on-Error per RFC 8767), and strip cached
 * EDNS0 OPT records if `stripOptForNonEdns` is true (RFC 6891 §6.1.1).
 */
export function rewriteCachedDnsPacket(
  packetBytes,
  txId,
  elapsedSec = 0,
  { forceTtlSec = 0, clampTtlSec = 0, originalQuestion = null, stripOptForNonEdns = false } = {}
) {
  const copy = new Uint8Array(packetBytes.length);
  copy.set(packetBytes);
  if (copy.length < 12) return copy;

  copy[0] = (txId >>> 8) & 0xff;
  copy[1] = txId & 0xff;

  const view = new DataView(copy.buffer, copy.byteOffset, copy.byteLength);
  const qdcount = view.getUint16(4, false);
  const ancount = view.getUint16(6, false);
  const nscount = view.getUint16(8, false);
  const arcount = view.getUint16(10, false);

  let offset = 12;
  for (let i = 0; i < qdcount; i++) {
    const nextOff = skipName(copy, offset);
    if (nextOff < 0 || nextOff + 4 > copy.length) return copy;
    const qEnd = nextOff + 4;
    if (
      i === 0 &&
      qdcount === 1 &&
      originalQuestion &&
      qEnd - 12 === originalQuestion.length
    ) {
      copy.set(originalQuestion, 12);
    }
    offset = qEnd;
  }

  const delta = Math.max(0, Math.floor(elapsedSec || 0));
  const forced = Math.max(0, Math.floor(forceTtlSec || 0));
  const cap = Math.max(0, Math.floor(clampTtlSec || 0));

  const nonAdditionalRrs = ancount + nscount;
  for (let i = 0; i < nonAdditionalRrs; i++) {
    if (offset >= copy.length) break;
    const nextOff = skipName(copy, offset);
    if (nextOff < 0 || nextOff + 10 > copy.length) break;

    const rtype = view.getUint16(nextOff, false);
    const rdlength = view.getUint16(nextOff + 8, false);
    const rdataEnd = nextOff + 10 + rdlength;
    if (rdataEnd > copy.length) break;

    if (rtype !== QTYPE.OPT && (forced > 0 || delta > 0 || cap > 0)) {
      const origTtl = view.getUint32(nextOff + 4, false);
      let nextTtl = forced > 0 ? forced : Math.max(1, origTtl - delta);
      if (cap > 0 && nextTtl > cap) nextTtl = cap;
      view.setUint32(nextOff + 4, nextTtl, false);
    }
    offset = rdataEnd;
  }

  if (arcount === 0) return copy;

  // Walk Additional section: update non-OPT TTLs and optionally remove OPT for non-EDNS0 clients
  const additionalStart = offset;
  const keptAdditionalSlices = [];
  let removedOptCount = 0;

  for (let i = 0; i < arcount; i++) {
    if (offset >= copy.length) break;
    const rrStart = offset;
    const nextOff = skipName(copy, offset);
    if (nextOff < 0 || nextOff + 10 > copy.length) break;

    const rtype = view.getUint16(nextOff, false);
    const rdlength = view.getUint16(nextOff + 8, false);
    const rdataEnd = nextOff + 10 + rdlength;
    if (rdataEnd > copy.length) break;

    if (rtype === QTYPE.OPT) {
      if (stripOptForNonEdns) {
        removedOptCount++;
      } else {
        keptAdditionalSlices.push(copy.subarray(rrStart, rdataEnd));
      }
    } else {
      if (forced > 0 || delta > 0 || cap > 0) {
        const origTtl = view.getUint32(nextOff + 4, false);
        let nextTtl = forced > 0 ? forced : Math.max(1, origTtl - delta);
        if (cap > 0 && nextTtl > cap) nextTtl = cap;
        view.setUint32(nextOff + 4, nextTtl, false);
      }
      keptAdditionalSlices.push(copy.subarray(rrStart, rdataEnd));
    }
    offset = rdataEnd;
  }

  if (removedOptCount === 0) return copy;

  // Rebuild packet without stripped OPT records
  let keptBytes = 0;
  for (const s of keptAdditionalSlices) keptBytes += s.length;
  const trimmed = new Uint8Array(additionalStart + keptBytes);
  trimmed.set(copy.subarray(0, additionalStart), 0);
  const tView = new DataView(trimmed.buffer);
  tView.setUint16(10, Math.max(0, arcount - removedOptCount), false);
  let wOff = additionalStart;
  for (const s of keptAdditionalSlices) {
    trimmed.set(s, wOff);
    wOff += s.length;
  }
  return trimmed;
}

export function rewriteDnsTransactionId(packetBytes, txId) {
  return rewriteCachedDnsPacket(packetBytes, txId, 0);
}

/**
 * Strictly parse header, first question, EDNS0 presence, client UDP payload size, and DO bit.
 */
export function parseDnsQuestion(buf) {
  if (!(buf instanceof Uint8Array) || buf.length < 12) {
    throw new Error("DNS packet too short (< 12 bytes)");
  }
  if (buf.length > MAX_DNS_QUERY_BYTES) {
    throw new Error(`DNS query exceeds maximum allowed size (${MAX_DNS_QUERY_BYTES} bytes)`);
  }

  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const id = view.getUint16(0, false);
  const flags = view.getUint16(2, false);
  const qr = (flags >>> 15) & 1;
  const opcode = (flags >>> 11) & 0x0f;
  const qdcount = view.getUint16(4, false);
  const ancount = view.getUint16(6, false);
  const nscount = view.getUint16(8, false);
  const arcount = view.getUint16(10, false);

  if (qr !== 0) {
    throw new Error("DNS packet has QR=1 (response packet rejected on query endpoint)");
  }
  if (opcode !== 0) {
    throw new Error(`Unsupported DNS opcode: ${opcode}`);
  }
  if (qdcount < 1) {
    throw new Error("DNS query missing question (QDCOUNT=0)");
  }

  const { name: qname, nextOffset } = decodeName(buf, 12);
  if (nextOffset + 4 > buf.length) {
    throw new Error("Truncated DNS question section");
  }

  const qtype = view.getUint16(nextOffset, false);
  const qclass = view.getUint16(nextOffset + 2, false);
  const questionEndOffset = nextOffset + 4;

  // Walk past remaining Questions + Answers + Authorities to inspect Additional OPT pseudo-RR
  let doBit = 0;
  let hasEdns = false;
  let udpPayloadSize = DEFAULT_UDP_PAYLOAD_BYTES;

  if (arcount > 0) {
    let off = questionEndOffset;
    let valid = true;
    for (let i = 1; i < qdcount && valid; i++) {
      const next = skipName(buf, off);
      if (next < 0 || next + 4 > buf.length) valid = false;
      else off = next + 4;
    }
    for (let i = 0; i < ancount + nscount && valid; i++) {
      const next = skipName(buf, off);
      if (next < 0 || next + 10 > buf.length) valid = false;
      else {
        const rdlen = view.getUint16(next + 8, false);
        if (next + 10 + rdlen > buf.length) valid = false;
        else off = next + 10 + rdlen;
      }
    }
    for (let i = 0; i < arcount && valid; i++) {
      if (off >= buf.length) break;
      const rrNameEnd = skipName(buf, off);
      if (rrNameEnd < 0 || rrNameEnd + 10 > buf.length) break;
      const rtype = view.getUint16(rrNameEnd, false);
      const rclass = view.getUint16(rrNameEnd + 2, false);
      const rdlen = view.getUint16(rrNameEnd + 8, false);
      const rrEnd = rrNameEnd + 10 + rdlen;
      if (rrEnd > buf.length) break;
      if (rtype === QTYPE.OPT) {
        hasEdns = true;
        udpPayloadSize = Math.max(DEFAULT_UDP_PAYLOAD_BYTES, Math.min(4096, rclass));
        const optTtl = view.getUint32(rrNameEnd + 4, false);
        doBit = (optTtl & 0x8000) !== 0 ? 1 : 0;
        break;
      }
      off = rrEnd;
    }
  }

  return {
    id,
    flags,
    qdcount,
    ancount,
    nscount,
    arcount,
    qname,
    qtype,
    qclass,
    doBit,
    hasEdns,
    udpPayloadSize,
    questionEndOffset,
    rawQuestion: buf.subarray(12, questionEndOffset),
  };
}

/**
 * RFC 7871 EDNS Client-Subnet (Option Code 8) Privacy Stripper.
 * Scans ALL Additional records (`ARCOUNT >= 1`) so multi-AR packets cannot bypass ECS stripping.
 */
export function stripEdnsClientSubnet(queryBytes, question) {
  if (!question || question.arcount < 1 || question.qdcount < 1) {
    return queryBytes;
  }

  const view = new DataView(queryBytes.buffer, queryBytes.byteOffset, queryBytes.byteLength);
  let off = question.questionEndOffset;

  for (let i = 1; i < question.qdcount; i++) {
    const next = skipName(queryBytes, off);
    if (next < 0 || next + 4 > queryBytes.length) return queryBytes;
    off = next + 4;
  }
  for (let i = 0; i < question.ancount + question.nscount; i++) {
    const next = skipName(queryBytes, off);
    if (next < 0 || next + 10 > queryBytes.length) return queryBytes;
    const rdlen = view.getUint16(next + 8, false);
    if (next + 10 + rdlen > queryBytes.length) return queryBytes;
    off = next + 10 + rdlen;
  }

  const additionalStart = off;
  let foundAnyEcs = false;
  const rebuiltRrs = [];

  for (let i = 0; i < question.arcount; i++) {
    if (off >= queryBytes.length) return queryBytes;
    const rrStart = off;
    const rrNameEnd = skipName(queryBytes, off);
    if (rrNameEnd < 0 || rrNameEnd + 10 > queryBytes.length) return queryBytes;

    const rtype = view.getUint16(rrNameEnd, false);
    const rdlen = view.getUint16(rrNameEnd + 8, false);
    const rdataStart = rrNameEnd + 10;
    const rdataEnd = rdataStart + rdlen;
    if (rdataEnd > queryBytes.length) return queryBytes;

    if (rtype === QTYPE.OPT && rdlen > 0) {
      let pos = rdataStart;
      let hasEcs = false;
      while (pos + 4 <= rdataEnd) {
        const optCode = view.getUint16(pos, false);
        const optLen = view.getUint16(pos + 2, false);
        if (pos + 4 + optLen > rdataEnd) return queryBytes;
        if (optCode === 8) hasEcs = true;
        pos += 4 + optLen;
      }

      if (hasEcs) {
        foundAnyEcs = true;
        const keptOpts = [];
        let newRdlen = 0;
        pos = rdataStart;
        while (pos + 4 <= rdataEnd) {
          const optCode = view.getUint16(pos, false);
          const optLen = view.getUint16(pos + 2, false);
          if (pos + 4 + optLen > rdataEnd) break;
          if (optCode !== 8) {
            const slice = queryBytes.subarray(pos, pos + 4 + optLen);
            keptOpts.push(slice);
            newRdlen += slice.length;
          }
          pos += 4 + optLen;
        }
        const rrHeaderLen = rdataStart - rrStart;
        const newRr = new Uint8Array(rrHeaderLen + newRdlen);
        newRr.set(queryBytes.subarray(rrStart, rdataStart), 0);
        new DataView(newRr.buffer).setUint16(rrHeaderLen - 2, newRdlen, false);
        let w = rrHeaderLen;
        for (const s of keptOpts) {
          newRr.set(s, w);
          w += s.length;
        }
        rebuiltRrs.push(newRr);
      } else {
        rebuiltRrs.push(queryBytes.subarray(rrStart, rdataEnd));
      }
    } else {
      rebuiltRrs.push(queryBytes.subarray(rrStart, rdataEnd));
    }

    off = rdataEnd;
  }

  if (!foundAnyEcs) return queryBytes; // Zero-allocation fast path

  const trailing = queryBytes.subarray(off);
  let rrTotal = 0;
  for (const r of rebuiltRrs) rrTotal += r.length;

  const out = new Uint8Array(additionalStart + rrTotal + trailing.length);
  out.set(queryBytes.subarray(0, additionalStart), 0);
  let writeOff = additionalStart;
  for (const r of rebuiltRrs) {
    out.set(r, writeOff);
    writeOff += r.length;
  }
  if (trailing.length > 0) out.set(trailing, writeOff);
  return out;
}

/**
 * Build a minimal RFC 1035 error reply (FORMERR=1 or SERVFAIL=2) so UDP/TCP clients
 * fail fast instead of hanging for 5+ seconds on silent drops.
 */
export function buildDnsErrorResponse(queryBytes, rcode = 2) {
  if (!(queryBytes instanceof Uint8Array) || queryBytes.length < 12) {
    const fallback = new Uint8Array(12);
    const v = new DataView(fallback.buffer);
    v.setUint16(2, 0x8080 | (rcode & 0x0f), false);
    return fallback;
  }
  const viewIn = new DataView(queryBytes.buffer, queryBytes.byteOffset, queryBytes.byteLength);
  const id = viewIn.getUint16(0, false);
  const rdBit = viewIn.getUint16(2, false) & 0x0100;
  const qdcount = viewIn.getUint16(4, false);

  let qSection = new Uint8Array(0);
  if (qdcount >= 1) {
    const nextOff = skipName(queryBytes, 12);
    if (nextOff > 12 && nextOff + 4 <= queryBytes.length) {
      qSection = queryBytes.subarray(12, nextOff + 4);
    }
  }

  const out = new Uint8Array(12 + qSection.length);
  const view = new DataView(out.buffer);
  view.setUint16(0, id, false);
  view.setUint16(2, 0x8080 | rdBit | (rcode & 0x0f), false);
  view.setUint16(4, qSection.length > 0 ? 1 : 0, false);
  if (qSection.length > 0) out.set(qSection, 12);
  return out;
}

/**
 * Truncate an oversized UDP DNS response per RFC 1035 §4.2.1 / RFC 6891:
 * preserves Header + Question and sets TC=1 (0x0200) so the client retries cleanly over TCP.
 */
export function truncateUdpResponse(responseBytes, maxUdpBytes = DEFAULT_UDP_PAYLOAD_BYTES) {
  if (responseBytes.byteLength <= maxUdpBytes || responseBytes.byteLength < 12) {
    return responseBytes;
  }
  const viewIn = new DataView(responseBytes.buffer, responseBytes.byteOffset, responseBytes.byteLength);
  const qdcount = viewIn.getUint16(4, false);
  let qEnd = 12;
  if (qdcount >= 1) {
    const nextOff = skipName(responseBytes, 12);
    if (nextOff > 12 && nextOff + 4 <= responseBytes.byteLength) {
      qEnd = nextOff + 4;
    }
  }
  const out = new Uint8Array(qEnd);
  out.set(responseBytes.subarray(0, qEnd), 0);
  const view = new DataView(out.buffer);
  const flags = view.getUint16(2, false) | 0x0200; // Set TC=1
  view.setUint16(2, flags, false);
  view.setUint16(4, qEnd > 12 ? 1 : 0, false);
  view.setUint16(6, 0, false); // ANCOUNT=0
  view.setUint16(8, 0, false); // NSCOUNT=0
  view.setUint16(10, 0, false); // ARCOUNT=0
  return out;
}

function writeSyntheticSoa(out, view, off, qclass, ttlSec) {
  view.setUint16(off, 0xc00c, false);
  view.setUint16(off + 2, QTYPE.SOA, false);
  view.setUint16(off + 4, qclass || 1, false);
  view.setUint32(off + 6, ttlSec, false);
  view.setUint16(off + 10, 22, false);
  out[off + 12] = 0x00;
  out[off + 13] = 0x00;
  view.setUint32(off + 14, 1, false);
  view.setUint32(off + 18, ttlSec, false);
  view.setUint32(off + 22, 60, false);
  view.setUint32(off + 26, Math.max(600, ttlSec * 2), false);
  view.setUint32(off + 30, ttlSec, false);
}

export function buildBlockedResponse(
  queryBytes,
  question,
  mode = "zero_ip",
  ttlSec = DEFAULT_BLOCKED_TTL_SEC
) {
  const qSection = queryBytes.subarray(12, question.questionEndOffset);
  const rdBit = question.flags & 0x0100;
  const safeTtl = Math.max(30, Math.min(3600, Math.floor(ttlSec || DEFAULT_BLOCKED_TTL_SEC)));
  const SOA_RR_BYTES = 34;

  if (mode === "nxdomain") {
    const out = new Uint8Array(12 + qSection.length + SOA_RR_BYTES);
    const view = new DataView(out.buffer);
    view.setUint16(0, question.id, false);
    view.setUint16(2, 0x8083 | rdBit, false);
    view.setUint16(4, 1, false);
    view.setUint16(6, 0, false);
    view.setUint16(8, 1, false);
    out.set(qSection, 12);
    writeSyntheticSoa(out, view, 12 + qSection.length, question.qclass, safeTtl);
    return out;
  }

  const isA = question.qtype === QTYPE.A;
  const isAAAA = question.qtype === QTYPE.AAAA;
  const rdataLen = isA ? 4 : isAAAA ? 16 : 0;

  if (rdataLen > 0) {
    const answerLen = 12 + rdataLen;
    const out = new Uint8Array(12 + qSection.length + answerLen);
    const view = new DataView(out.buffer);
    view.setUint16(0, question.id, false);
    view.setUint16(2, 0x8080 | rdBit, false);
    view.setUint16(4, 1, false);
    view.setUint16(6, 1, false);
    out.set(qSection, 12);

    const ansOff = 12 + qSection.length;
    view.setUint16(ansOff, 0xc00c, false);
    view.setUint16(ansOff + 2, question.qtype, false);
    view.setUint16(ansOff + 4, question.qclass || 1, false);
    view.setUint32(ansOff + 6, safeTtl, false);
    view.setUint16(ansOff + 10, rdataLen, false);
    return out;
  }

  const out = new Uint8Array(12 + qSection.length + SOA_RR_BYTES);
  const view = new DataView(out.buffer);
  view.setUint16(0, question.id, false);
  view.setUint16(2, 0x8080 | rdBit, false);
  view.setUint16(4, 1, false);
  view.setUint16(6, 0, false);
  view.setUint16(8, 1, false);
  out.set(qSection, 12);
  writeSyntheticSoa(out, view, 12 + qSection.length, question.qclass, safeTtl);
  return out;
}

export function inspectDnsResponse(buf) {
  if (!(buf instanceof Uint8Array) || buf.length < 12) {
    return { cnames: [], minTtl: 60, negativeTtl: 60, rcode: 0, answerCount: 0, authorityCount: 0 };
  }

  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const flags = view.getUint16(2, false);
  const rcode = flags & 0x000f;
  const qdcount = view.getUint16(4, false);
  const ancount = view.getUint16(6, false);
  const nscount = view.getUint16(8, false);

  let offset = 12;

  for (let i = 0; i < qdcount; i++) {
    const { nextOffset } = decodeName(buf, offset);
    offset = nextOffset + 4;
    if (offset > buf.length) {
      return { cnames: [], minTtl: 60, negativeTtl: 60, rcode, answerCount: ancount, authorityCount: nscount };
    }
  }

  const cnames = [];
  let minTtl = 300;
  let sawTtl = false;

  for (let i = 0; i < ancount; i++) {
    if (offset >= buf.length) break;
    const { nextOffset } = decodeName(buf, offset);
    if (nextOffset + 10 > buf.length) break;

    const rtype = view.getUint16(nextOffset, false);
    const ttl = view.getUint32(nextOffset + 4, false);
    const rdlength = view.getUint16(nextOffset + 8, false);
    const rdataStart = nextOffset + 10;

    if (rdataStart + rdlength > buf.length) break;

    if (!sawTtl || ttl < minTtl) {
      minTtl = ttl;
      sawTtl = true;
    }

    if (rtype === QTYPE.CNAME) {
      try {
        const { name: target } = decodeName(buf, rdataStart);
        if (target) cnames.push(target);
      } catch {
        // Ignore malformed CNAME RDATA
      }
    }

    offset = rdataStart + rdlength;
  }

  let negativeTtl = 60;
  let sawSoa = false;
  for (let i = 0; i < nscount; i++) {
    if (offset >= buf.length) break;
    let nextOffset;
    try {
      ({ nextOffset } = decodeName(buf, offset));
    } catch {
      break;
    }
    if (nextOffset + 10 > buf.length) break;

    const rtype = view.getUint16(nextOffset, false);
    const rrTtl = view.getUint32(nextOffset + 4, false);
    const rdlength = view.getUint16(nextOffset + 8, false);
    const rdataStart = nextOffset + 10;
    const rdataEnd = rdataStart + rdlength;
    if (rdataEnd > buf.length) break;

    if (rtype === QTYPE.SOA && !sawSoa) {
      try {
        const mname = decodeName(buf, rdataStart);
        const rname = decodeName(buf, mname.nextOffset);
        if (rname.nextOffset + 20 <= rdataEnd) {
          const soaMinimum = view.getUint32(rname.nextOffset + 16, false);
          negativeTtl = Math.min(rrTtl, soaMinimum);
          sawSoa = true;
        }
      } catch {
        // Ignore malformed SOA RDATA
      }
    }

    offset = rdataEnd;
  }

  return {
    cnames,
    minTtl: Math.max(30, Math.min(3600, minTtl)),
    negativeTtl: Math.max(30, Math.min(120, negativeTtl)),
    rcode,
    answerCount: ancount,
    authorityCount: nscount,
  };
}

export function buildDnsQuery(domain, qtype = QTYPE.A, id = 0x1337) {
  const clean = domain.trim().toLowerCase().replace(/\.+$/, "");
  const labels = clean ? clean.split(".") : [];
  let qnameLen = 1;
  for (const label of labels) {
    qnameLen += 1 + label.length;
  }

  const buf = new Uint8Array(12 + qnameLen + 4);
  const view = new DataView(buf.buffer);
  view.setUint16(0, id, false);
  view.setUint16(2, 0x0100, false);
  view.setUint16(4, 1, false);

  let off = 12;
  for (const label of labels) {
    buf[off++] = label.length;
    for (let i = 0; i < label.length; i++) {
      buf[off++] = label.charCodeAt(i);
    }
  }
  buf[off++] = 0;
  view.setUint16(off, qtype, false);
  view.setUint16(off + 2, 1, false);
  return buf;
}
