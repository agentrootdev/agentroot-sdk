// AgentRoot Identity JS SDK (zero dependencies, Node >= 18 / Deno / Bun). Single file; copy or vendor it.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
export { verifyIdentityToken, verifyWithIssuer, verifyPresence } from "./verify-offline.mjs";

export const MSG = {
  register: (x, ts) => `agent-identity/register/v1|${x}|${ts}`,
  revoke: (id, ts) => `agent-identity/revoke/v1|${id}|${ts}`,
  action: (action, id, ts, extra = "") => `agent-identity/${action}/v1|${id}|${ts}|${extra}`,
  presence: (nonce) => `agent-identity/presence/v1|${nonce}`,
  reputation: (c) => `agent-identity/reputation/v1|${c.attester}|${c.subject}|${c.outcome}|${c.context}|${c.ts}`,
};
const now = () => Math.floor(Date.now() / 1000);

export class AgentKey {
  constructor(privateKey) { this.privateKey = privateKey; this.x = crypto.createPublicKey(privateKey).export({ format: "jwk" }).x; }
  static generate() { return new AgentKey(crypto.generateKeyPairSync("ed25519").privateKey); }
  // Persist with 0600 permissions. Never commit this file.
  static loadOrCreate(file) {
    if (fs.existsSync(file)) return new AgentKey(crypto.createPrivateKey(fs.readFileSync(file, "utf8")));
    const k = AgentKey.generate(); fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    fs.writeFileSync(file, k.privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 }); return k;
  }
  sign(msg) { return crypto.sign(null, Buffer.from(msg), this.privateKey).toString("base64url"); }
  get publicJwk() { return { kty: "OKP", crv: "Ed25519", x: this.x }; }
}

export class AgentIdentityClient {
  /** @param {{baseUrl:string, verifierId?:string, pay?:(challenge:object)=>Promise<string>}} o  pay() returns a PAYMENT-SIGNATURE header (x402 v2) */
  constructor({ baseUrl, verifierId, pay } = {}) { this.base = baseUrl.replace(/\/$/, ""); this.verifierId = verifierId; this.pay = pay; }
  async #req(method, p, body) {
    const headers = { "content-type": "application/json", ...(this.verifierId ? { "x-verifier-id": this.verifierId } : {}) };
    let r = await fetch(this.base + p, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    if (r.status === 402 && this.pay) {
      const challenge = JSON.parse(Buffer.from(r.headers.get("payment-required"), "base64").toString("utf8"));
      r = await fetch(this.base + p, { method, headers: { ...headers, "payment-signature": await this.pay(challenge) }, body: body === undefined ? undefined : JSON.stringify(body) });
    }
    const json = await r.json().catch(() => ({}));
    if (!r.ok) throw Object.assign(new Error(json.error || `HTTP ${r.status}`), { status: r.status, body: json, paymentRequired: r.status === 402 });
    return json;
  }
  register(key, { name, profile, discoverable } = {}) { const ts = now(); return this.#req("POST", "/register", { public_key: key.publicJwk, ts, signature: key.sign(MSG.register(key.x, ts)), name, profile, discoverable }); }
  verify(token) { return this.#req("POST", "/verify", { token }); }
  verifyBatch(tokens) { return this.#req("POST", "/verify/batch", { tokens }); }
  verifyPresenceOnline(token, nonce, signature) { return this.#req("POST", "/verify/presence", { token, nonce, signature }); }
  lookup(id) { return this.#req("GET", /^[A-Za-z0-9_-]{43}$/.test(id) ? `/agents/by-key/${id}` : `/agents/${encodeURIComponent(id)}`); }
  reputation(id) { return this.#req("GET", `/agents/${encodeURIComponent(id)}/reputation`); }
  directory(q = {}) { return this.#req("GET", `/directory?${new URLSearchParams(q)}`); }
  status() { return this.#req("GET", "/status"); }
  revoke(key, agentId) { const ts = now(); return this.#req("POST", "/revoke", { agent_id: agentId, ts, signature: key.sign(MSG.revoke(agentId, ts)) }); }
  #action(key, agentId, action, extra, fields) { const ts = now(); return { agent_id: agentId, ts, signature: key.sign(MSG.action(action, agentId, ts, extra)), ...fields }; }
  domainChallenge(key, agentId, domain) { domain = domain.trim().toLowerCase().replace(/\.$/, ""); return this.#req("POST", "/attest/domain/challenge", this.#action(key, agentId, "domain-challenge", domain, { domain })); }
  domainVerify(key, agentId, domain, method = "dns") { domain = domain.trim().toLowerCase().replace(/\.$/, ""); return this.#req("POST", "/attest/domain/verify", this.#action(key, agentId, "domain-verify", `${domain}|${method}`, { domain, method })); }
  humanStart(key, agentId) { return this.#req("POST", "/attest/human/start", this.#action(key, agentId, "human-start", "", {})); }
  humanFinalize(key, agentId, sessionId) { return this.#req("POST", "/attest/human/finalize", this.#action(key, agentId, "human-finalize", sessionId, { session_id: sessionId })); }
  operatorRequest(key, agentId, evidenceUrl) { return this.#req("POST", "/attest/operator/request", this.#action(key, agentId, "operator-request", evidenceUrl, { evidence_url: evidenceUrl })); }
  attestReputation(key, attester, subject, outcome, context = "") { const c = { attester, subject, outcome, context, ts: now() }; return this.#req("POST", "/reputation/attest", { ...c, signature: key.sign(MSG.reputation(c)) }); }
  /** Agent side of proof-of-presence: sign the verifier's nonce. */
  static presence(key, nonce) { return key.sign(MSG.presence(nonce)); }
}
