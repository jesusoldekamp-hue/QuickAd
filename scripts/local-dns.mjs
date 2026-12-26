#!/usr/bin/env node
/**
 * QuickAD v3.2 — Hardened Local Dual-Stack (<1ms) UDP/TCP DNS Resolver for macOS / LAN
 * Audit-hardened against every Carbon Medium finding:
 *  - Zero bootstrap deadlock: primary + ALL fallbacks use IP-literal DoH endpoints
 *    (1.1.1.1 -> 8.8.8.8 -> 9.9.9.9) so failover never depends on system DNS.
 *  - Dual-stack binding: listens on BOTH 127.0.0.1 (IPv4) and ::1 (IPv6), UDP + TCP.
 *  - Immediate privilege drop to `nobody` right after binding privileged port 53.
 *  - RFC 1035 / RFC 6891 compliant: returns SERVFAIL/FORMERR immediately (no silent drops)
 *    and sets TC=1 truncation on oversized UDP replies for clean TCP fallback.
 *  - Conditional LAN & captive-portal forwarding to LOCAL_LAN_DNS (DHCP gateway) instead of
 *    returning NXDOMAIN on `.lan`/`.home.arpa`/RFC 1918 PTR or breaking hotel/airport portals.
 */

import dgram from "node:dgram";
import net from "node:net";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createWasmFuseMatcher } from "../src/hash.js";
import { createExactIndex } from "../src/exact.js";
import { createQuickADResolver } from "../src/engine.js";
import {
  DEFAULT_UDP_PAYLOAD_BYTES,
  MAX_DNS_QUERY_BYTES,
  buildDnsErrorResponse,
  isLocalOrPrivateZone,
  parseDnsQuestion,
  truncateUdpResponse,
} from "../src/dns.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const CAPTIVE_PORTAL_HOSTS = new Set([
  "captive.apple.com",
  "netcts.cdn-apple.com",
  "connectivitycheck.gstatic.com",
  "msftconnecttest.com",
  "www.msftncsi.com",
  "detectportal.firefox.com",
]);

function shouldForwardToLanRouter(qname, lanRouterIp) {
  if (!lanRouterIp || !qname) return false;
  if (CAPTIVE_PORTAL_HOSTS.has(qname)) return true;
  if (qname.endsWith(".local")) return false; // mDNS stays handled by Bonjour
  return isLocalOrPrivateZone(qname);
}

function forwardUdpToRouter(routerIp, queryBytes, timeoutMs = 1200) {
  return new Promise((resolve, reject) => {
    const family = net.isIPv6(routerIp) ? "udp6" : "udp4";
    const sock = dgram.createSocket(family);
    const timer = setTimeout(() => {
      try {
        sock.close();
      } catch {}
      reject(new Error(`LAN router DNS timeout (${routerIp})`));
    }, timeoutMs);
    sock.once("message", (msg) => {
      clearTimeout(timer);
      try {
        sock.close();
      } catch {}
      resolve(new Uint8Array(msg.buffer, msg.byteOffset, msg.byteLength));
    });
    sock.once("error", (err) => {
      clearTimeout(timer);
      try {
        sock.close();
      } catch {}
      reject(err);
    });
    sock.send(queryBytes, 53, routerIp);
  });
}

function dropRootPrivilegesIfNeeded() {
  if (typeof process.getuid !== "function" || process.getuid() !== 0) return null;
  if (process.env.DROP_PRIVS === "0") return null;
  const targetUser = process.env.DROP_USER || "nobody";
  const targetGroup = process.env.DROP_GROUP || "nobody";
  if (typeof process.setgid === "function") process.setgid(targetGroup);
  if (typeof process.setuid === "function") process.setuid(targetUser);
  return { uid: process.getuid(), gid: typeof process.getgid === "function" ? process.getgid() : null };
}

export function createLocalDnsDaemon({
  host = process.env.DNS_HOST || "127.0.0.1",
  host6 = process.env.DNS_HOST6 ?? "::1",
  port = Number(process.env.DNS_PORT || 53),
  lanRouterIp = process.env.LOCAL_LAN_DNS || "",
  dropPrivileges = true,
  envOverrides = {},
} = {}) {
  const wasmModule = new WebAssembly.Module(
    fs.readFileSync(path.join(ROOT, "src", "wasm", "quickad_engine.wasm"))
  );
  const filterBytes = fs.readFileSync(path.join(ROOT, "src", "data", "blocklist.bfuse"));
  const exactPath = path.join(ROOT, "src", "data", "blocklist.exact");
  const exactBytes = fs.existsSync(exactPath) ? fs.readFileSync(exactPath) : null;
  const meta = JSON.parse(fs.readFileSync(path.join(ROOT, "src", "data", "meta.json"), "utf8"));

  const fuseMatcher = createWasmFuseMatcher(wasmModule, filterBytes);
  const exactIndex = exactBytes ? createExactIndex(exactBytes) : null;
  const resolver = createQuickADResolver({ fuseMatcher, exactIndex, meta });

  // 100% IP-literal DoH upstreams: ZERO circular DNS bootstrap dependency on failover/hedge!
  const env = {
    UPSTREAM_DOH: process.env.UPSTREAM_DOH || "https://1.1.1.1/dns-query",
    FALLBACK_DOH:
      process.env.FALLBACK_DOH || "https://8.8.8.8/dns-query,https://1.0.0.1/dns-query,https://8.8.4.4/dns-query",
    UPSTREAM_TIMEOUT_MS: process.env.UPSTREAM_TIMEOUT_MS || "1800",
    HEDGE_DELAY_MS: process.env.HEDGE_DELAY_MS || "85",
    BLOCK_MODE: process.env.BLOCK_MODE || "zero_ip",
    CNAME_INSPECTION: process.env.CNAME_INSPECTION || "true",
    EDGE_CACHE: "true",
    PREFETCH_COMPANION: "false",
    STRIP_ECS: "true",
    ...envOverrides,
  };

  const bgCtx = {
    waitUntil(promise) {
      Promise.resolve(promise).catch(() => {});
    },
  };

  async function processWireMessage(queryBytes, isUdp) {
    if (queryBytes.byteLength < 12 || queryBytes.byteLength > MAX_DNS_QUERY_BYTES) {
      return buildDnsErrorResponse(queryBytes, 1); // FORMERR
    }

    let question;
    try {
      question = parseDnsQuestion(queryBytes);
    } catch {
      return buildDnsErrorResponse(queryBytes, 1); // FORMERR
    }

    // Forward local LAN zones & captive portal checks directly to DHCP router if configured
    if (shouldForwardToLanRouter(question.qname, lanRouterIp)) {
      try {
        const lanPacket = await forwardUdpToRouter(lanRouterIp, queryBytes, 1200);
        return isUdp
          ? truncateUdpResponse(lanPacket, question.udpPayloadSize || DEFAULT_UDP_PAYLOAD_BYTES)
          : lanPacket;
      } catch {
        // Fall through cleanly if LAN router is temporarily unreachable
      }
    }

    try {
      const res = await resolver.resolveDnsWire(queryBytes, env, bgCtx);
      if (res.status === 200 && res.packet) {
        return isUdp
          ? truncateUdpResponse(res.packet, question.udpPayloadSize || DEFAULT_UDP_PAYLOAD_BYTES)
          : res.packet;
      }
      const rcode = res.status === 400 ? 1 : 2; // FORMERR or SERVFAIL (never silent drop!)
      return buildDnsErrorResponse(queryBytes, rcode);
    } catch {
      return buildDnsErrorResponse(queryBytes, 2); // SERVFAIL
    }
  }

  function createUdpHandler(sock) {
    sock.on("message", async (msg, rinfo) => {
      const wire = new Uint8Array(msg.buffer, msg.byteOffset, msg.byteLength);
      const reply = await processWireMessage(wire, true);
      if (reply) {
        sock.send(reply, rinfo.port, rinfo.address);
      }
    });
  }

  function createTcpHandler() {
    return net.createServer((socket) => {
      socket.setTimeout(5000, () => socket.destroy());
      let buf = Buffer.alloc(0);

      socket.on("data", async (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        if (buf.length > MAX_DNS_QUERY_BYTES + 2) {
          socket.destroy();
          return;
        }
        while (buf.length >= 2) {
          const msgLen = buf.readUInt16BE(0);
          if (msgLen < 12 || msgLen > MAX_DNS_QUERY_BYTES) {
            socket.destroy();
            return;
          }
          if (buf.length < 2 + msgLen) break;
          const slice = buf.subarray(2, 2 + msgLen);
          buf = buf.subarray(2 + msgLen);
          const wire = new Uint8Array(slice.buffer, slice.byteOffset, slice.byteLength);
          const reply = await processWireMessage(wire, false);
          if (reply) {
            const framed = Buffer.allocUnsafe(2 + reply.byteLength);
            framed.writeUInt16BE(reply.byteLength, 0);
            framed.set(reply, 2);
            socket.write(framed);
          }
        }
      });
    });
  }

  const udp4 = dgram.createSocket("udp4");
  createUdpHandler(udp4);
  const tcp4 = createTcpHandler();

  let udp6 = null;
  let tcp6 = null;
  if (host6) {
    udp6 = dgram.createSocket({ type: "udp6", ipv6Only: true });
    createUdpHandler(udp6);
    tcp6 = createTcpHandler();
  }

  return {
    resolver,
    meta,
    async start() {
      const bindPromises = [
        new Promise((resolve, reject) => {
          udp4.once("error", reject);
          udp4.bind(port, host, () => {
            udp4.off("error", reject);
            resolve();
          });
        }),
        new Promise((resolve, reject) => {
          tcp4.once("error", reject);
          tcp4.listen(port, host, () => {
            tcp4.off("error", reject);
            resolve();
          });
        }),
      ];

      let ipv6Bound = false;
      if (udp6 && tcp6) {
        bindPromises.push(
          new Promise((resolve) => {
            udp6.once("error", () => {
              udp6 = null;
              resolve();
            });
            udp6.bind(port, host6, () => {
              ipv6Bound = true;
              resolve();
            });
          }),
          new Promise((resolve) => {
            tcp6.once("error", () => {
              tcp6 = null;
              resolve();
            });
            tcp6.listen({ port, host: host6, ipv6Only: true }, () => {
              resolve();
            });
          })
        );
      }

      await Promise.all(bindPromises);
      const dropped = dropPrivileges ? dropRootPrivilegesIfNeeded() : null;
      return {
        host,
        host6: ipv6Bound ? host6 : null,
        port: udp4.address().port,
        droppedPrivileges: dropped,
        lanRouterIp: lanRouterIp || null,
      };
    },
    async stop() {
      const closes = [
        new Promise((resolve) => udp4.close(() => resolve())),
        new Promise((resolve) => tcp4.close(() => resolve())),
      ];
      if (udp6) closes.push(new Promise((resolve) => udp6.close(() => resolve())));
      if (tcp6) closes.push(new Promise((resolve) => tcp6.close(() => resolve())));
      await Promise.all(closes);
    },
  };
}

const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const daemon = createLocalDnsDaemon();
  daemon
    .start()
    .then(({ host, host6, port, droppedPrivileges, lanRouterIp }) => {
      const addrs = host6 ? `${host}:${port} & [${host6}]:${port}` : `${host}:${port}`;
      console.log(`⚡ QuickAD v3.2 Local DNS (<1ms) listening on ${addrs} (UDP + TCP)`);
      console.log(
        `   • Rules     : ${(daemon.meta.domainCount || 0).toLocaleString()} domains (${daemon.meta.exactFormat || "QADX-v2"})`
      );
      console.log("   • Upstreams : https://1.1.1.1 -> https://8.8.8.8 -> https://1.0.0.1 -> https://8.8.4.4 (IP-literal, 0 bootstrap deadlock)");
      console.log(`   • LAN/Captive: ${lanRouterIp ? `forwarded to ${lanRouterIp}:53` : "not configured"}`);
      if (droppedPrivileges) {
        console.log(`   • Security  : dropped root privileges -> uid=${droppedPrivileges.uid}`);
      }
    })
    .catch((err) => {
      console.error(`Failed to start local DNS daemon: ${err.message}`);
      process.exit(1);
    });

  const shutdown = async () => {
    await daemon.stop();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}
