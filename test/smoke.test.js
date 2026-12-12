import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");

test("server.json is a remote-only registry entry", () => {
  const s = JSON.parse(readFileSync(path.join(root, "server.json"), "utf8"));
  assert.match(s.name, /^io\.github\.agentrootdev\//);
  assert.equal(s.remotes[0].type, "streamable-http");
  assert.equal(s.repository.url, "https://github.com/agentrootdev/agentroot-sdk");
  assert.equal(s.packages, undefined);
  assert.equal(s._status, undefined);
});

test("stdio MCP server answers initialize and tools/list", async () => {
  const child = spawn("node", [path.join(root, "mcp/stdio-server.mjs")], { env: { ...process.env, AGENT_IDENTITY_URL: "http://127.0.0.1:9", AGENT_IDENTITY_KEY_FILE: path.join(root, ".test-key-unused.pem") } });
  const lines = []; let buf = "";
  child.stdout.on("data", (d) => { buf += d; let i; while ((i = buf.indexOf("\n")) >= 0) { lines.push(JSON.parse(buf.slice(0, i))); buf = buf.slice(i + 1); } });
  const send = (o) => child.stdin.write(JSON.stringify(o) + "\n");
  send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "0" } } });
  send({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  for (let i = 0; i < 50 && lines.length < 2; i++) await new Promise((r) => setTimeout(r, 100));
  child.kill();
  assert.equal(lines.length, 2);
  const names = lines[1].result.tools.map((t) => t.name);
  for (const n of ["register_agent", "verify_token", "verify_batch", "lookup_agent", "search_directory", "get_status"]) assert.ok(names.includes(n), n);
});

test("offline verifier module loads", async () => {
  const m = await import(path.join(root, "js/verify-offline.mjs"));
  assert.ok(m);
});
