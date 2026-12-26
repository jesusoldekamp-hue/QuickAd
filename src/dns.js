// QuickAD Zero-Dependency RFC 1035 / RFC 8484 Binary DNS Wire Engine
// Supports: A, AAAA, CNAME, HTTPS/SVCB, compression pointers, zero-IP blocking,
// and Deep CNAME Cloaking extraction from upstream DNS wire responses.

export const QTYPE = {
  A: 1,
  NS: 2,
  CNAME: 5,
  SOA: 6,
  PTR: 12,
  MX: 15,
  TXT: 16,
  AAAA: 28,
  SRV: 33,
  SVCB: 64,
  HTTPS: 65,
};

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

    // Compression pointer (top 2 bits = 11)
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

    // Standard label (top 2 bits = 00)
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

  if (qdcount < 1) {
    return { id, flags, qdcount, qname: "", qtype: 0, qclass: 0, questionEndOffset: 12 };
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
    qname,
    qtype,
    qclass,
    questionEndOffset: nextOffset + 4,
  };
}

/**
 * Construct a fast blocked DNS wire-format response.
 * - "zero_ip": returns 0.0.0.0 for A, :: for AAAA, NODATA for other types (fastest client abort).
 * - "nxdomain": returns RCODE=3 (NXDOMAIN).
 *
 * @param {Uint8Array} queryBytes
 * @param {{ id: number, flags: number, qtype: number, qclass: number, questionEndOffset: number }} question
 * @param {"zero_ip" | "nxdomain"} [mode="zero_ip"]
 * @returns {Uint8Array}
 */
export function buildBlockedResponse(queryBytes, question, mode = "zero_ip") {
  const qSection = queryBytes.subarray(12, question.questionEndOffset);
  const rdBit = question.flags & 0x0100; // Preserve RD

  if (mode === "nxdomain") {
    const out = new Uint8Array(12 + qSection.length);
    const view = new DataView(out.buffer);
    view.setUint16(0, question.id, false);
    // QR=1 (0x8000), RA=1 (0x0080), RCODE=3 (NXDOMAIN)
    view.setUint16(2, 0x8083 | rdBit, false);
    view.setUint16(4, 1, false); // QDCOUNT
    view.setUint16(6, 0, false); // ANCOUNT
    view.setUint16(8, 0, false); // NSCOUNT
    view.setUint16(10, 0, false); // ARCOUNT
    out.set(qSection, 12);
    return out;
  }

  // Zero-IP mode: A -> 0.0.0.0 (4 bytes), AAAA -> :: (16 bytes), others -> NODATA (0 answers)
  const isA = question.qtype === QTYPE.A;
  const isAAAA = question.qtype === QTYPE.AAAA;
  const rdataLen = isA ? 4 : isAAAA ? 16 : 0;
  const answerLen = rdataLen > 0 ? 12 + rdataLen : 0; // 2 (ptr) + 2 (type) + 2 (class) + 4 (ttl) + 2 (rdlen) + rdata

  const out = new Uint8Array(12 + qSection.length + answerLen);
  const view = new DataView(out.buffer);

  view.setUint16(0, question.id, false);
  // QR=1 (0x8000), RA=1 (0x0080), RCODE=0 (NOERROR)
  view.setUint16(2, 0x8080 | rdBit, false);
  view.setUint16(4, 1, false); // QDCOUNT
  view.setUint16(6, answerLen > 0 ? 1 : 0, false); // ANCOUNT
  view.setUint16(8, 0, false); // NSCOUNT
  view.setUint16(10, 0, false); // ARCOUNT
  out.set(qSection, 12);

  if (answerLen > 0) {
    const ansOff = 12 + qSection.length;
    view.setUint16(ansOff, 0xc00c, false); // Pointer to qname at offset 12
    view.setUint16(ansOff + 2, question.qtype, false);
    view.setUint16(ansOff + 4, question.qclass || 1, false);
    view.setUint32(ansOff + 6, 60, false); // 60s TTL
    view.setUint16(ansOff + 10, rdataLen, false);
    // Remaining rdata bytes are already 0 (0.0.0.0 or ::)
  }

  return out;
}

/**
 * Inspect an upstream DNS wire-format response to extract all CNAME targets
 * (for Deep CNAME Cloaking protection) and minimum answer TTL.
 * @param {Uint8Array} buf
 * @returns {{ cnames: string[], minTtl: number, rcode: number, answerCount: number }}
 */
export function inspectDnsResponse(buf) {
  if (!(buf instanceof Uint8Array) || buf.length < 12) {
    return { cnames: [], minTtl: 60, rcode: 0, answerCount: 0 };
  }

  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const flags = view.getUint16(2, false);
  const rcode = flags & 0x000f;
  const qdcount = view.getUint16(4, false);
  const ancount = view.getUint16(6, false);

  let offset = 12;

  // Skip questions
  for (let i = 0; i < qdcount; i++) {
    const { nextOffset } = decodeName(buf, offset);
    offset = nextOffset + 4;
    if (offset > buf.length) return { cnames: [], minTtl: 60, rcode, answerCount: ancount };
  }

  const cnames = [];
  let minTtl = 300;
  let sawTtl = false;

  // Walk answer resource records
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

  return {
    cnames,
    minTtl: Math.max(30, Math.min(3600, minTtl)),
    rcode,
    answerCount: ancount,
  };
}

/**
 * Build a minimal RFC 1035 DNS wire-format query for testing / live API checks.
 * @param {string} domain
 * @param {number} [qtype=1]
 * @param {number} [id=0x1337]
 * @returns {Uint8Array}
 */
export function buildDnsQuery(domain, qtype = QTYPE.A, id = 0x1337) {
  const clean = domain.trim().toLowerCase().replace(/\.+$/, "");
  const labels = clean ? clean.split(".") : [];
  let qnameLen = 1; // null terminator
  for (const label of labels) {
    qnameLen += 1 + label.length;
  }

  const buf = new Uint8Array(12 + qnameLen + 4);
  const view = new DataView(buf.buffer);
  view.setUint16(0, id, false);
  view.setUint16(2, 0x0100, false); // RD=1
  view.setUint16(4, 1, false); // QDCOUNT=1

  let off = 12;
  for (const label of labels) {
    buf[off++] = label.length;
    for (let i = 0; i < label.length; i++) {
      buf[off++] = label.charCodeAt(i);
    }
  }
  buf[off++] = 0; // root label
  view.setUint16(off, qtype, false);
  view.setUint16(off + 2, 1, false); // IN
  return buf;
}
