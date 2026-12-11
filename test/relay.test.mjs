import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const dir = mkdtempSync(join(tmpdir(), "hushbox-relay-test-"));
process.env.HUSHBOX_CONFIG_DIR = join(dir, "config");

const { createRelay } = await import("../dist/agent.js");
const { ConfigSchema } = await import("../dist/config.js");
const { encryptForServer } = await import("../dist/crypto.js");

const SECRET = "sk_live_relay_SECRET_0123456789";
const cfg = ConfigSchema.parse({
  defaultDestination: "env",
  destinations: { env: { type: "dotenv", path: join(dir, "relay.env") } },
  remote: { url: "relay.example", agentToken: "x".repeat(32) },
});

// A fake relay: every frame goes through JSON, like the WebSocket, and is recorded.
function fakeRelay(relay) {
  const wire = [];
  const waiting = new Map();
  relay.attach((m) => {
    const frame = JSON.stringify(m);
    wire.push(frame);
    waiting.get(m.id)?.(JSON.parse(frame));
  });
  let n = 0;
  const rpc = async (method, params) => {
    const id = `req-${++n}`;
    const reply = new Promise((r) => waiting.set(id, r));
    const frame = JSON.stringify({
      type: "http",
      id,
      method: "POST",
      url: "https://relay.example/mcp",
      headers: { "content-type": "application/json" }, // no capabilities: stateless legacy
      body: JSON.stringify({ jsonrpc: "2.0", id: n, method, params }),
    });
    wire.push(frame);
    await relay.onMessage(JSON.parse(frame));
    const res = await reply;
    assert.equal(res.status, 200, res.body);
    const body = res.body.startsWith("event:") || res.body.includes("\ndata:") ? res.body.split("data: ")[1] : res.body;
    return JSON.parse(body).result;
  };
  return { wire, rpc, waiting };
}

test("relay: request_secret -> encrypted submit_secret -> stored; plaintext never on the wire", async () => {
  const relay = createRelay(cfg);
  const { wire, rpc } = fakeRelay(relay);

  const asked = await rpc("tools/call", { name: "request_secret", arguments: { name: "RELAY_KEY" } });
  assert.equal(asked.structuredContent.mode, "chat"); // unknown caps => chat, never url/browser
  const { requestId, publicKey, selectedDestination } = asked.structuredContent;
  const token = asked._meta["hushbox/uiToken"];

  const payload = await encryptForServer(publicKey, requestId, SECRET);
  const sub = await rpc("tools/call", {
    name: "submit_secret",
    arguments: { requestId, token, destinationId: selectedDestination, payload },
  });
  assert.equal(sub.structuredContent.outcome.status, "stored");

  const waited = await rpc("tools/call", { name: "wait_for_secret", arguments: { requestId } });
  assert.equal(waited.structuredContent.status, "stored");

  assert.match(readFileSync(join(dir, "relay.env"), "utf8"), /RELAY_KEY=sk_live_relay_SECRET_0123456789/);
  assert.ok(wire.length >= 6);
  for (const frame of wire) assert.ok(!frame.includes(SECRET), "plaintext leaked into a relayed frame");
});

test("relay: approval request shows a dialog and replies; CLI path approves too", async () => {
  const asked = [];
  let dialogSignal;
  const relay = createRelay(cfg, { ask: (name, code, signal) => (asked.push([name, code]), (dialogSignal = signal), new Promise(() => {})) });
  const { waiting } = fakeRelay(relay);
  const got = new Promise((r) => waiting.set("a1", r));
  await relay.onMessage({ type: "approve", id: "a1", code: "123456", clientName: "Claude" });
  assert.deepEqual(asked, [["Claude", "123456"]]);
  assert.equal(relay.approve("000000"), false);
  assert.equal(relay.approve("123456"), true);
  assert.deepEqual(await got, { type: "approval", id: "a1", approved: true });
  assert.equal(dialogSignal.aborted, true); // the dialog is closed once the CLI answered
});
