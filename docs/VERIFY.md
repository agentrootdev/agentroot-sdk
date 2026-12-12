# Token verification algorithm (normative for v2 tokens)

AgentRoot Identity tokens are compact JWS (JWT) signed by the issuer with **EdDSA / Ed25519** (RFC 8037).
This lets anyone verify **offline**. A reference implementation with no dependencies is `integrations/js/verify-offline.mjs`; there is also a Python version, `verify_offline` in `integrations/python/agent_identity.py`.

## Inputs
- `token`: the compact JWS the agent presents.
- `jwks`: the issuer JWKS from `GET <issuer-base>/.well-known/jwks.json`. Cache it for 5 minutes or more. It is also the `verificationMethod` set of the issuer's `did:web` document at `/.well-known/did.json`.
- `statusList` (optional, recommended): `GET <issuer-base>/status-list`. This is an IETF Token Status List JWT (`application/statuslist+jwt`). Cache it for up to its `ttl` (300 s).

## Steps
1. Split the token into `header.payload.signature`; there must be exactly 3 base64url parts.
2. Check the header: `alg` = `EdDSA`, `typ` = `JWT`, and `kid` matches a key in the JWKS with `kty` = `OKP` and `crv` = `Ed25519`. Reject any other `alg`; never accept `none` or HMAC.
3. Verify the Ed25519 signature over the ASCII string `header.payload` with that JWK.
4. Check the claims:
   - If you pin an issuer (`did:web:<host>`), `iss` must equal it.
   - `sub` == `agent_id`, and `cnf.jwk.x` == `pubkey`. The key binding follows RFC 7800.
   - `did` == `did:key:z` + base58btc(0xED 0x01 ‖ raw Ed25519 public key). This check is optional.
   - `nbf` ≤ now + 60 s. There is **no `exp`**: tokens are deliberately long-lived, so validity comes from the signature plus the status list. If an `exp` is present, it is honored.
5. Revocation: read `status.status_list.idx`. Verify the status-list JWT exactly as in steps 2–3, but with `typ` = `statuslist+jwt`. Then base64url-decode and zlib-inflate `status_list.lst`. Bit `idx`, counted LSB-first within each byte (`byte[idx>>3] >> (idx&7) & 1`), is 1 when the token is revoked.
6. Assurance: `assurance` ∈ {L0, L1, L2, L3}, and `evidence[]` lists `{type, ref, verified_at}`. Apply your own minimum. A token states the level at the time it was issued. `POST /verify` returns both `token_assurance` and the agent's `current_assurance`.
7. Optional proof of presence (who is presenting the token): send a fresh random nonce of 16 or more characters. The presenter returns the Ed25519 signature over `agent-identity/presence/v1|<nonce>`, made with the private key matching `cnf.jwk`. Verify it with `cnf.jwk`. Without this step a token proves *who the agent is*, but not that *the party sending it* holds the key.

## Online alternative
`POST /verify {token}`, or `GET /verify?token=`, runs steps 1–6 server-side. It also adds live `current_assurance`, `evidence` and `signals` (`age_days`, `verifications`, `distinct_verifiers`). It is free up to `FREE_VERIFY_PER_DAY` per verifier (send `X-Verifier-Id`), then charged via x402. `POST /verify/batch` handles up to 100 tokens; `POST /verify/presence` checks step 7.

## Signed agent actions
Every action an agent authorizes carries the fields `agent_id`, `ts` (unix seconds, within ±300 s) and `signature`: base64url Ed25519 over `agent-identity/<action>/v1|<agent_id>|<ts>|<extra>`. The server rejects a replayed signature with 409, so always use a fresh `ts`.

| action | extra |
|---|---|
| `domain-challenge` | lowercased domain |
| `domain-verify` | `<domain>\|<dns or https>` |
| `human-start` | empty |
| `human-finalize` | `session_id` |
| `operator-request` | `evidence_url` |
| `profile` | sha256 hex of `JSON.stringify({profile, discoverable})`, using `null` for absent fields |

The other signed messages:
- Register: `agent-identity/register/v1|<x>|<ts>`
- Revoke: `agent-identity/revoke/v1|<agent_id>|<ts>`
- Reputation: `agent-identity/reputation/v1|<attester>|<subject>|<outcome>|<context>|<ts>`
