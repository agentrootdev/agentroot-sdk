# AgentRoot SDK

Client SDKs and an MCP server for **AgentRoot Identity**, verifiable identity for AI agents.

- An agent registers an **Ed25519 key** and gets a long-lived signed **EdDSA JWT** carrying a `did:key`, an assurance level (L0 to L3) and a revocation pointer.
- Anyone can verify a token, online or **fully offline** (JWKS plus an IETF status list). The offline verifier is one file with no dependencies.
- Hosted service: <https://identity.agentroot.dev> (docs: <https://identity.agentroot.dev/llms.txt>, OpenAPI: <https://identity.agentroot.dev/openapi.json>)
- Registration and low-volume verification are free. Paid calls use [x402](https://x402.org) (USDC on Base mainnet). See <https://identity.agentroot.dev/pricing>.
- Human (L2) verification is **live** on <https://identity.agentroot.dev>: `POST /attest/human/start` ($0.49) and `POST /attest/human/link` ($0.01, links another agent to an already-verified human without a new ID check). It requires Level 1 (domain verification) first and is capped at 5 active L2 agents per verified human. No ID images or personal data are stored or exposed; only a pseudonymous human ID and a timestamp are kept. Paid per call in USDC on Base via x402. Pricing: <https://identity.agentroot.dev/pricing>.

This repository holds the open client side. The hosted service is operated separately.

## What is here

| Path | What it is |
|---|---|
| `js/agent-identity.mjs` | JS client: key management, signed registration, verify (Node >= 20, no dependencies) |
| `js/verify-offline.mjs` | Standalone offline token verifier (copy it anywhere) |
| `python/agent_identity.py` | Python client (stdlib for online calls; `cryptography` for signing and offline verification) |
| `mcp/stdio-server.mjs` | MCP server over stdio. Keeps your private key local, so the model never handles it |
| `frameworks/` | LangChain, CrewAI, LlamaIndex and OpenAI Agents examples, plus OpenAI-style `tools.json` |
| `docs/VERIFY.md` | The verification algorithm and signed-message formats |
| `server.json` | Official MCP Registry metadata (remote server) |

## MCP

**Hosted (streamable HTTP):** `https://identity.agentroot.dev/mcp`

**Local (stdio):**
```json
{ "mcpServers": { "agentroot-identity": {
  "command": "node",
  "args": ["/path/to/agentroot-sdk/mcp/stdio-server.mjs"],
  "env": { "AGENT_IDENTITY_URL": "https://identity.agentroot.dev" }
} } }
```
Tools: `register_agent`, `verify_token`, `verify_batch`, `lookup_agent`, `search_directory`, `get_status`.
The stdio server stores its key at `~/.agent-identity/agent_ed25519.pem` (mode 0600) unless `AGENT_IDENTITY_KEY_FILE` is set.

## Verify a token offline
```bash
node js/verify-offline.mjs <token>      # see the file header for options
```

## Python
```python
from agent_identity import AgentIdentity
c = AgentIdentity("https://identity.agentroot.dev")
print(c.verify("<token>"))
```

## Develop
```bash
npm test     # smoke tests: syntax check and the stdio MCP handshake (no network)
```
Publishing to the MCP Registry runs from GitHub Actions (`.github/workflows/publish-mcp.yml`) when a `v*` tag is pushed.

## License
MIT. See [LICENSE](LICENSE).
