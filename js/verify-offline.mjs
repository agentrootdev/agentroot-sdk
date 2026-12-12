#!/usr/bin/env node
// Standalone, zero-dependency OFFLINE verifier for AgentRoot Identity tokens (Node >= 18). Copy this single file anywhere.
// Implements the algorithm in VERIFY.md: JOSE header -> JWKS key by kid -> Ed25519 signature -> claims -> status list bit -> assurance.
// Network is only needed to refresh the JWKS / status list (cacheable); verification itself is pure computation.
import crypto from "node:crypto";
import zlib from "node:zlib";
import fs from "node:fs";

const b64uJson = (s) => JSON.parse(Buffer.from(s, "base64url").toString("utf8"));
const LEVELS = ["L0", "L1", "L2", "L3"];
export const PRESENCE_MSG = (nonce) => `agent-identity/presence/v1|${nonce}`;

function verifyJws(jws, jwks, expectTyp) {
  const parts = String(jws || "").split(".");
  if (parts.length !== 3) return { ok: false, reason: "malformed" };
  let header, payload;
  try { header = b64uJson(parts[0]); payload = b64uJson(parts[1]); } catch { return { ok: false, reason: "malformed" }; }
  if (header.alg !== "EdDSA") return { ok: false, reason: "alg_not_EdDSA" };
  if (expectTyp && header.typ !== expectTyp) return { ok: false, reason: `typ_not_${expectTyp}` };
  const jwk = (jwks?.keys || []).find((k) => k.kid === header.kid && k.kty === "OKP" && k.crv === "Ed25519");
  if (!jwk) return { ok: false, reason: "unknown_kid" };
  const key = crypto.createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: jwk.x }, format: "jwk" });
  if (!crypto.verify(null, Buffer.from(`${parts[0]}.${parts[1]}`), key, Buffer.from(parts[2], "base64url"))) return { ok: false, reason: "bad_signature" };
  return { ok: true, header, payload };
}

// Returns 0/1 for index idx in an IETF Token Status List JWT (bits=1).
export function statusBit(statusListJwt, jwks, idx) {
  const v = verifyJws(statusListJwt, jwks, "statuslist+jwt");
  if (!v.ok) throw new Error(`status list: ${v.reason}`);
  const { bits, lst } = v.payload.status_list;
  if (bits !== 1) throw new Error("only bits=1 supported");
  const bytes = zlib.inflateSync(Buffer.from(lst, "base64url"));
  if ((idx >> 3) >= bytes.length) return 0;
  return (bytes[idx >> 3] >> (idx & 7)) & 1;
}

/**
 * verifyIdentityToken(token, { jwks, statusList?, issuer?, minAssurance?, now? })
 * -> { valid, reason?, agent_id, did, assurance, evidence, claims, revocation_checked }
 */
export function verifyIdentityToken(token, { jwks, statusList, issuer, minAssurance, now = Math.floor(Date.now() / 1000) } = {}) {
  const v = verifyJws(token, jwks, "JWT");
  if (!v.ok) return { valid: false, reason: v.reason };
  const c = v.payload;
  if (issuer && c.iss !== issuer) return { valid: false, reason: "wrong_issuer" };
  if (!c.sub || c.sub !== c.agent_id || !c.cnf?.jwk?.x || c.cnf.jwk.x !== c.pubkey) return { valid: false, reason: "inconsistent_claims" };
  if (typeof c.nbf === "number" && c.nbf > now + 60) return { valid: false, reason: "not_yet_valid" };
  if (typeof c.exp === "number" && c.exp < now - 60) return { valid: false, reason: "expired" };
  let revocation_checked = false;
  if (statusList && c.status?.status_list) {
    if (statusBit(statusList, jwks, c.status.status_list.idx) === 1) return { valid: false, reason: "revoked", agent_id: c.agent_id };
    revocation_checked = true;
  }
  if (minAssurance && LEVELS.indexOf(c.assurance || "L0") < LEVELS.indexOf(minAssurance)) return { valid: false, reason: "insufficient_assurance", assurance: c.assurance };
  return { valid: true, agent_id: c.agent_id, did: c.did, assurance: c.assurance || "L0", evidence: c.evidence || [], claims: c, revocation_checked };
}

// Proof of presence: the verifier picks a fresh nonce; the agent signs PRESENCE_MSG(nonce) with the key bound in cnf.jwk.
export function verifyPresence(claims, nonce, signature) {
  const key = crypto.createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: claims.cnf.jwk.x }, format: "jwk" });
  try { return crypto.verify(null, Buffer.from(PRESENCE_MSG(nonce)), key, Buffer.from(String(signature), "base64url")); } catch { return false; }
}

// Convenience: fetch + cache JWKS (5 min) and status list (60 s), then verify offline.
const cache = new Map();
async function cached(url, ttlMs, asText) {
  const hit = cache.get(url); if (hit && Date.now() - hit.t < ttlMs) return hit.v;
  const r = await fetch(url); if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  const v = asText ? await r.text() : await r.json(); cache.set(url, { t: Date.now(), v }); return v;
}
export async function verifyWithIssuer(token, baseUrl, opts = {}) {
  const base = baseUrl.replace(/\/$/, "");
  const jwks = await cached(`${base}/.well-known/jwks.json`, 300000);
  let statusList; try { statusList = await cached(`${base}/status-list`, 60000, true); } catch { /* offline: signature-only */ }
  return verifyIdentityToken(token, { ...opts, jwks, statusList });
}

// CLI: node verify-offline.mjs <token> (--base URL | --jwks file [--status-list file]) [--min L1]
if (process.argv[1] && import.meta.url === new URL(`file://${process.argv[1]}`).href) {
  const args = process.argv.slice(2); const opt = (n) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : undefined; };
  const token = args[0];
  if (!token) { console.error("usage: verify-offline.mjs <token> (--base URL | --jwks jwks.json [--status-list statuslist.jwt]) [--min L1]"); process.exit(2); }
  const run = opt("--base") ? verifyWithIssuer(token, opt("--base"), { minAssurance: opt("--min") })
    : Promise.resolve(verifyIdentityToken(token, { jwks: JSON.parse(fs.readFileSync(opt("--jwks"), "utf8")), statusList: opt("--status-list") ? fs.readFileSync(opt("--status-list"), "utf8").trim() : undefined, minAssurance: opt("--min") }));
  run.then((r) => { const { claims, ...rest } = r; console.log(JSON.stringify(rest, null, 2)); process.exit(r.valid ? 0 : 1); }).catch((e) => { console.error(e.message); process.exit(2); });
}
