#!/usr/bin/env node
// AgentRoot Identity MCP server (stdio transport, newline-delimited JSON-RPC). Zero dependencies.
// Env: AGENT_IDENTITY_URL (default https://identity.agentroot.dev), AGENT_IDENTITY_KEY_FILE (default ~/.agent-identity/agent_ed25519.pem, created 0600).
// register_agent without public_key/signature registers the LOCAL managed key, so the model never handles private keys.
// Logs go to stderr only (stdout is the protocol channel).
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { makeMcpHandler, makeToolRunner } from "./mcp-core.js";
import { AgentKey, MSG } from "../js/agent-identity.mjs";

const BASE = (process.env.AGENT_IDENTITY_URL || "https://identity.agentroot.dev").replace(/\/$/, "");
const KEY_FILE = process.env.AGENT_IDENTITY_KEY_FILE || path.join(os.homedir(), ".agent-identity", "agent_ed25519.pem");
let key = null;
const api = async (method, p, body) => {
  const r = await fetch(BASE + p, { method, headers: { "content-type": "application/json", "x-verifier-id": "mcp-stdio" }, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await r.text(); let json; try { json = JSON.parse(text); } catch { json = { text }; } return { status: r.status, json };
};
const registerHook = async (args) => {
  if (args.public_key && args.signature) return args;
  key ??= AgentKey.loadOrCreate(KEY_FILE);
  const ts = Math.floor(Date.now() / 1000);
  return { public_key: key.publicJwk, ts, signature: key.sign(MSG.register(key.x, ts)) };
};
const handle = makeMcpHandler({ name: "agent-identity-stdio", version: "0.2.0", run: makeToolRunner(api, { registerHook }) });
const rl = readline.createInterface({ input: process.stdin });
rl.on("line", async (line) => {
  if (!line.trim()) return;
  let msg; try { msg = JSON.parse(line); } catch { process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }) + "\n"); return; }
  const out = await handle(msg);
  if (out) process.stdout.write(JSON.stringify(out) + "\n");
});
process.stderr.write(`[agent-identity-mcp] stdio ready; API ${BASE}\n`);
