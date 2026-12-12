// Minimal MCP (Model Context Protocol) JSON-RPC core shared by the hosted /mcp endpoint and the stdio wrapper.
// Tools proxy to the REST API via `api(method, path, body)` -> {status, json, headers}.
export const MCP_PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"];

export const TOOLS = [
  { name: "register_agent", description: "Register an Ed25519 agent public key and get a long-lived signed identity token (free tier). Re-registering the same key returns the same identity.",
    inputSchema: { type: "object", properties: { public_key: { type: "string", description: "base64url Ed25519 public key (omit in the local stdio wrapper to use its managed key)" }, ts: { type: "integer" }, signature: { type: "string", description: "base64url Ed25519 signature over 'agent-identity/register/v1|<public_key>|<ts>'" }, name: { type: "string" }, discoverable: { type: "boolean" }, capabilities: { type: "array", items: { type: "string" } } } },
    annotations: { title: "Register agent", idempotentHint: true } },
  { name: "verify_token", description: "Verify an agent identity token: signature, revocation, assurance level (L0-L3), evidence and reputation signals.",
    inputSchema: { type: "object", properties: { token: { type: "string" } }, required: ["token"] }, annotations: { title: "Verify token", readOnlyHint: true } },
  { name: "verify_batch", description: "Verify up to 100 agent identity tokens at once.",
    inputSchema: { type: "object", properties: { tokens: { type: "array", items: { type: "string" }, maxItems: 100 } }, required: ["tokens"] }, annotations: { readOnlyHint: true } },
  { name: "lookup_agent", description: "Look up a registered agent by agent_id (agt_...), did:key, or base64url public key. Returns public profile, assurance and reputation.",
    inputSchema: { type: "object", properties: { id: { type: "string" } }, required: ["id"] }, annotations: { readOnlyHint: true } },
  { name: "search_directory", description: "Search the opt-in public directory of agents by text, capability and minimum assurance.",
    inputSchema: { type: "object", properties: { q: { type: "string" }, capability: { type: "string" }, min_assurance: { type: "string", enum: ["L0", "L1", "L2", "L3"] }, limit: { type: "integer" } } }, annotations: { readOnlyHint: true } },
  { name: "get_status", description: "Service status: uptime, version, dependency health, latency percentiles, counts.",
    inputSchema: { type: "object", properties: {} }, annotations: { readOnlyHint: true } },
];

const qs = (o) => new URLSearchParams(Object.entries(o).filter(([, v]) => v !== undefined && v !== null && v !== "").map(([k, v]) => [k, String(v)])).toString();

export function makeToolRunner(api, { registerHook } = {}) {
  return async function run(name, args = {}) {
    let r;
    switch (name) {
      case "register_agent": {
        const body = registerHook ? await registerHook(args) : args;
        r = await api("POST", "/register", { public_key: body.public_key, ts: body.ts, signature: body.signature, name: args.name, discoverable: args.discoverable, profile: args.capabilities ? { capabilities: args.capabilities } : undefined });
        break;
      }
      case "verify_token": r = await api("POST", "/verify", { token: args.token }); break;
      case "verify_batch": r = await api("POST", "/verify/batch", { tokens: args.tokens }); break;
      case "lookup_agent": {
        const id = String(args.id || "");
        r = await api("GET", /^[A-Za-z0-9_-]{43}$/.test(id) ? `/agents/by-key/${id}` : `/agents/${encodeURIComponent(id)}`);
        if (r.status === 200 && r.json?.agent_id) { const rep = await api("GET", `/agents/${r.json.agent_id}/reputation`); if (rep.status === 200) r.json.reputation = rep.json; }
        break;
      }
      case "search_directory": r = await api("GET", `/directory?${qs({ q: args.q, capability: args.capability, min_assurance: args.min_assurance, limit: args.limit })}`); break;
      case "get_status": r = await api("GET", "/status"); break;
      default: throw Object.assign(new Error(`unknown tool ${name}`), { code: -32602 });
    }
    const isError = r.status >= 400;
    const out = r.status === 402 ? { payment_required: true, note: "This call requires an x402 payment. Retry via HTTP with a PAYMENT-SIGNATURE header.", challenge: r.json } : r.json;
    return { content: [{ type: "text", text: JSON.stringify(out) }], structuredContent: out, isError };
  };
}

export function makeMcpHandler({ name, version, run }) {
  return async function handle(msg) {
    if (Array.isArray(msg)) { const out = (await Promise.all(msg.map(handle))).filter(Boolean); return out.length ? out : null; }
    const { id, method, params } = msg || {};
    const isNotification = id === undefined || id === null;
    const reply = (result) => (isNotification ? null : { jsonrpc: "2.0", id, result });
    const fail = (code, message) => (isNotification ? null : { jsonrpc: "2.0", id, error: { code, message } });
    try {
      if (method === "initialize") {
        const v = MCP_PROTOCOL_VERSIONS.includes(params?.protocolVersion) ? params.protocolVersion : MCP_PROTOCOL_VERSIONS[0];
        return reply({ protocolVersion: v, capabilities: { tools: { listChanged: false } }, serverInfo: { name, version },
          instructions: "Agent identity: register_agent once per key, then share the token; others call verify_token. Higher assurance via REST /attest/*." });
      }
      if (method === "notifications/initialized" || method?.startsWith("notifications/")) return null;
      if (method === "ping") return reply({});
      if (method === "tools/list") return reply({ tools: TOOLS });
      if (method === "tools/call") return reply(await run(params?.name, params?.arguments || {}));
      return fail(-32601, `method not found: ${method}`);
    } catch (e) { return fail(e.code || -32603, e.message); }
  };
}
