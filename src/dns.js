// QuickAD v2.0 — Zero-Dependency RFC 1035 / RFC 8484 / RFC 7871 Binary DNS Wire Engine
// Supports: A, AAAA, CNAME, HTTPS/SVCB, compression pointers, zero-IP blocking,
// Deep CNAME Cloaking extraction, Transaction ID rewriting for Edge Caching,
// and EDNS Client-Subnet (ECS) privacy stripping.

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
  64: "SVCB",
  65: "HTTPS",
  255: "ANY",
};

export function qtypeToName(qtype) {
  return QTYPE_NAMES[qtype] || `TYPE${qtype}`;
}

const PRIVATE_ARPA_RE =
  /(?:^|\.)(?:10|127|254\.169|168\.192|(?:1[6-9]|2[0-9]|3[01])\.172)\.in-addr\.arpa$/;

/**
 * Detect RFC 6761 Special-Use & RFC 6303 Locally-Served DNS Zones
 * (.local, .lan, .home.arpa, .internal, .localhost, and RFC 1918 reverse PTR)
 * so QuickAD answers instantly with NXDOMAIN in <0.01ms without upstream latency.
 * @param {string} qname Normalized lowercase qname
 * @returns {boolean}
 */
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

/**
 * Rewrite the 16-bit DNS Transaction ID on a cached DNS wire response packet.
 * @param {Uint8Array} packetBytes
 * @param {number} txId
 * @returns {Uint8Array}
 */
export function rewriteDnsTransactionId(packetBytes, txId) {
  const copy = new Uint8Array(packetBytes.length);
  copy.set(packetBytes);
  copy[0] = (txId >>> 8) & 0xff;
  copy[1] = txId & 0xff;
  return copy;
}

/**
 * Decode an RFC 1035 DNS name at `offset`, safely following compression pointers.
 * @param {Uint8Array} buf
 * @param {number} startOffset
 * @returns {{ name: string, nextOffset: number }}
 */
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

/**
 * Parse the header and first question from a DNS wire-format query.
 * @param {Uint8Array} buf
 */
export function parseDnsQuestion(buf) {
  if (!(buf instanceof Uint8Array) || buf.length < 12) {
    throw new Error("DNS packet too short (< 12 bytes)");
  }

  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const id = view.getUint16(0, false);
  const flags = view.getUint16(2, false);
  const qdcount = view.getUint16(4, false);
  const ancount = view.getUint16(6, false);
  const nscount = view.getUint16(8, false);
  const arcount = view.getUint16(10, false);

  if (qdcount < 1) {
    return {
      id,
      flags,
      qdcount,
      ancount,
      nscount,
      arcount,
      qname: "",
      qtype: 0,
      qclass: 0,
      questionEndOffset: 12,
    };
  }

  const { name: qname, nextOffset } = decodeName(buf, 12);
  if (nextOffset + 4 > buf.length) {
    throw new Error("Truncated DNS question section");
  }

  const qtype = view.getUint16(nextOffset, false);
  const qclass = view.getUint16(nextOffset + 2, false);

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
    questionEndOffset: nextOffset + 4,
  };
}

/**
 * RFC 7871 EDNS Client-Subnet (Option Code 8) Privacy Stripper.
 * Removes ECS options from EDNS0 OPT records before forwarding upstream so
 * upstream resolvers never receive the client's IP prefix. Zero-copy if no ECS is present.
 *
 * @param {Uint8Array} queryBytes
 * @param {{ qdcount: number, ancount: number, nscount: number, arcount: number, questionEndOffset: number }} question
 * @returns {Uint8Array}
 */
export function stripEdnsClientSubnet(queryBytes, question) {
  if (
    question.qdcount !== 1 ||
    question.ancount !== 0 ||
    question.nscount !== 0 ||
    question.arcount !== 1
  ) {
    return queryBytes;
  }

  const optOff = question.questionEndOffset;
  // Minimal OPT record: 1 byte root (0x00) + 2 type (41) + 2 class + 4 ttl + 2 rdlen = 11 bytes
  if (optOff + 11 > queryBytes.length || queryBytes[optOff] !== 0) {
    return queryBytes;
  }

  const view = new DataView(queryBytes.buffer, queryBytes.byteOffset, queryBytes.byteLength);
  const rtype = view.getUint16(optOff + 1, false);
  if (rtype !== QTYPE.OPT) return queryBytes;

  const rdlen = view.getUint16(optOff + 9, false);
  const rdataStart = optOff + 11;
  const rdataEnd = rdataStart + rdlen;
  if (rdlen === 0 || rdataEnd > queryBytes.length) {
    return queryBytes;
  }

  // Scan EDNS0 options for Option Code 8 (ECS)
  let pos = rdataStart;
  let foundEcs = false;
  while (pos + 4 <= rdataEnd) {
    const optCode = view.getUint16(pos, false);
    const optLen = view.getUint16(pos + 2, false);
    if (pos + 4 + optLen > rdataEnd) return queryBytes;
    if (optCode === 8) {
      foundEcs = true;
      break;
    }
    pos += 4 + optLen;
  }

  if (!foundEcs) return queryBytes; // Zero allocation fast-path

  // Rebuild packet keeping all non-ECS EDNS options
  const keptChunks = [];
  let newRdlen = 0;
  pos = rdataStart;
  while (pos + 4 <= rdataEnd) {
    const optCode = view.getUint16(pos, false);
    const optLen = view.getUint16(pos + 2, false);
    if (pos + 4 + optLen > rdataEnd) break;
    if (optCode !== 8) {
      const slice = queryBytes.subarray(pos, pos + 4 + optLen);
      keptChunks.push(slice);
      newRdlen += slice.length;
    }
    pos += 4 + optLen;
  }

  const trailing = queryBytes.subarray(rdataEnd);
  const out = new Uint8Array(rdataStart + newRdlen + trailing.length);
  out.set(queryBytes.subarray(0, rdataStart), 0);
  const outView = new DataView(out.buffer);
  outView.setUint16(optOff + 9, newRdlen, false);

  let writeOff = rdataStart;
  for (const chunk of keptChunks) {
    out.set(chunk, writeOff);
    writeOff += chunk.length;
  }
  if (trailing.length > 0) {
    out.set(trailing, writeOff);
  }
  return out;
}

/**
 * Construct a fast blocked DNS wire-format response.
 * - "zero_ip": returns 0.0.0.0 for A, :: for AAAA, NODATA for other types.
 * - "nxdomain": returns RCODE=3 (NXDOMAIN).
 */
export function buildBlockedResponse(queryBytes, question, mode = "zero_ip") {
  const qSection = queryBytes.subarray(12, question.questionEndOffset);
  const rdBit = question.flags & 0x0100;

  if (mode === "nxdomain") {
    const out = new Uint8Array(12 + qSection.length);
    const view = new DataView(out.buffer);
    view.setUint16(0, question.id, false);
    view.setUint16(2, 0x8083 | rdBit, false);
    view.setUint16(4, 1, false);
    out.set(qSection, 12);
    return out;
  }

  const isA = question.qtype === QTYPE.A;
  const isAAAA = question.qtype === QTYPE.AAAA;
  const rdataLen = isA ? 4 : isAAAA ? 16 : 0;
  const answerLen = rdataLen > 0 ? 12 + rdataLen : 0;

  const out = new Uint8Array(12 + qSection.length + answerLen);
  const view = new DataView(out.buffer);

  view.setUint16(0, question.id, false);
  view.setUint16(2, 0x8080 | rdBit, false);
  view.setUint16(4, 1, false);
  view.setUint16(6, answerLen > 0 ? 1 : 0, false);
  out.set(qSection, 12);

  if (answerLen > 0) {
    const ansOff = 12 + qSection.length;
    view.setUint16(ansOff, 0xc00c, false);
    view.setUint16(ansOff + 2, question.qtype, false);
    view.setUint16(ansOff + 4, question.qclass || 1, false);
    view.setUint32(ansOff + 6, 60, false);
    view.setUint16(ansOff + 10, rdataLen, false);
  }

  return out;
}

/**
 * Inspect an upstream DNS wire-format response to extract:
 * - all CNAME targets (for Deep CNAME Cloaking protection)
 * - minimum answer TTL (clamped 30–3600s)
 * - RFC 2308 Authority SOA negative cache TTL (clamped 30–120s) for NXDOMAIN / NODATA
 */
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

  // RFC 2308 §5: extract SOA minimum TTL from Authority section for safe negative caching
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

/**
 * Build a minimal RFC 1035 DNS wire-format query.
 */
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
