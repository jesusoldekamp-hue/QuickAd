// Cloudflare Workers Entry Point for QuickAD v3.0 Separated Admin Panel (`quickad-admin`)
// Completely decoupled from the public DNS Resolver (`quickad`).
// Communicates with `quickad` privately via Service Binding RPC (`env.RESOLVER`)
// and persists pause / dynamic allowlist state in KV (`env.QUICKAD_CONTROL`).

import meta from "./data/meta.json";
import { createQuickADAdminHandler } from "./admin.js";

const adminHandler = createQuickADAdminHandler({ meta });

export default {
  async fetch(request, env, ctx) {
    return adminHandler(request, env, ctx);
  },
};
