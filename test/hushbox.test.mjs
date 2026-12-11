import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { request } from "node:http";

const dir = mkdtempSync(join(tmpdir(), "hushbox-test-"));
process.env.HUSHBOX_CONFIG_DIR = join(dir, "config");

const { encryptForServer, decryptFromUi, generateKeyPair } = await import("../dist/crypto.js");
const { upsertEnv, quoteEnvValue } = await import("../dist/backends/dotenv.js");
const { storeSecret } = await import("../dist/backends/index.js");
const { ConfigSchema } = await import("../dist/config.js");
const { createHushboxServer } = await import("../dist/server.js");
const { RequestManager } = await import("../dist/requests.js");
const { LocalPage } = await import("../dist/input/localpage.js");
const { Client } = await import("@modelcontextprotocol/client");
const { InMemoryTransport } = await import("@modelcontextprotocol/server");

const SECRET = 'sk_test_51H"weird$value`with\\stuff\nline2';

const cfg = (extra = {}) =>
  ConfigSchema.parse({
    defaultDestination: "env",
    destinations: {
      env: { type: "dotenv", path: join(dir, "main.env") },
      other: { type: "dotenv", path: join(dir, "other.env"), label: "Other env" },
      cmd: {
        type: "command",
        command: "sh",
        args: ["-c", `cat > "${dir}/cmd-{name}.txt"`],
        reference: "file:{name}",
      },
    },
    ...extra,
  });

test("crypto: round trip, and tampering or a wrong request id fails", async () => {
  const { privateKey, publicKeyB64 } = await generateKeyPair();
  const p = await encryptForServer(publicKeyB64, "req-1", SECRET);
  assert.ok(!JSON.stringify(p).includes("sk_test"));
  assert.equal(await decryptFromUi(privateKey, "req-1", p), SECRET);
  await assert.rejects(decryptFromUi(privateKey, "req-2", p));
  const bad = { ...p, ct: p.ct.slice(0, -2) + (p.ct.endsWith("A") ? "BB" : "AA") };
  await assert.rejects(decryptFromUi(privateKey, "req-1", bad));
});

test("dotenv: quoting and upsert keep other lines", () => {
  assert.equal(quoteEnvValue("abc123"), "abc123");
  assert.equal(quoteEnvValue('a"b$c'), '"a\\"b\\$c"');
  let { text } = upsertEnv("# comment\nFOO=1\nexport BAR=old\n", "BAR", "new");
  assert.equal(text, "# comment\nFOO=1\nexport BAR=new\n");
  ({ text } = upsertEnv("FOO=1", "BAZ", "x"));
  assert.equal(text, "FOO=1\nBAZ=x\n");
});

test("backends: dotenv file is 0600, command gets the value on stdin only", async () => {
  const c = cfg();
  const r = await storeSecret("env", c.destinations.env, { name: "API_KEY", value: SECRET });
  assert.match(r.reference, /main\.env#API_KEY$/);
  assert.equal(statSync(join(dir, "main.env")).mode & 0o777, 0o600);
  assert.ok(readFileSync(join(dir, "main.env"), "utf8").startsWith('API_KEY="sk_test_51H\\"weird\\$value\\`with\\\\stuff\\nline2"'));

  const r2 = await storeSecret("cmd", c.destinations.cmd, { name: "TOKEN", value: SECRET });
  assert.equal(r2.reference, "file:TOKEN");
  assert.equal(readFileSync(join(dir, "cmd-TOKEN.txt"), "utf8"), SECRET);
});

async function connect(config, caps) {
  const { server, manager } = createHushboxServer(config);
  const [a, b] = InMemoryTransport.createLinkedPair();
  await server.connect(a);
  const client = new Client({ name: "test", version: "1" }, { capabilities: caps });
  await client.connect(b);
  return { client, manager };
}

const APPS_CAPS = { extensions: { "io.modelcontextprotocol/ui": { mimeTypes: ["text/html;profile=mcp-app"] } } };

test("MCP: in-chat card flow — model never sees the value", async () => {
  const { client } = await connect(cfg(), APPS_CAPS);
  const tools = await client.listTools();
  const names = tools.tools.map((t) => t.name);
  for (const n of ["request_secret", "wait_for_secret", "submit_secret", "list_secret_destinations", "list_stored_secrets"]) {
    assert.ok(names.includes(n), n);
  }
  const rs = tools.tools.find((t) => t.name === "request_secret");
  assert.equal(rs._meta.ui.resourceUri, "ui://hushbox/secret-input.html");
  assert.deepEqual(tools.tools.find((t) => t.name === "submit_secret")._meta.ui.visibility, ["app"]);

  const res = await client.readResource({ uri: "ui://hushbox/secret-input.html" });
  assert.equal(res.contents[0].mimeType, "text/html;profile=mcp-app");
  assert.ok(res.contents[0].text.includes("a2ui"));

  const r = await client.callTool({ name: "request_secret", arguments: { name: "STRIPE_KEY", description: "Stripe test key" } });
  const boot = r.structuredContent;
  assert.equal(boot.mode, "chat");
  assert.equal(boot.showDestinationPicker, true);
  const token = r._meta["hushbox/uiToken"];
  assert.ok(token && !JSON.stringify(r.content).includes(token), "token stays out of model-visible text");

  // What the card does on Save:
  const payload = await encryptForServer(boot.publicKey, boot.requestId, SECRET);
  const bad = await client.callTool({
    name: "submit_secret",
    arguments: { requestId: boot.requestId, token: "nope", destinationId: "other", payload },
  });
  assert.equal(bad.isError, true);
  const sub = await client.callTool({
    name: "submit_secret",
    arguments: { requestId: boot.requestId, token, destinationId: "other", payload },
  });
  assert.equal(sub.structuredContent.ok, true);

  const w = await client.callTool({ name: "wait_for_secret", arguments: { requestId: boot.requestId } });
  assert.equal(w.structuredContent.status, "stored");
  assert.equal(w.structuredContent.destination, "other");
  assert.ok(!JSON.stringify(w).includes("sk_test"));
  assert.match(readFileSync(join(dir, "other.env"), "utf8"), /^STRIPE_KEY=/);

  const list = await client.callTool({ name: "list_stored_secrets", arguments: {} });
  assert.ok(list.content[0].text.includes("STRIPE_KEY"));
  assert.ok(!JSON.stringify(list).includes("sk_test"));
});

test("MCP: destination is locked when picker is off", async () => {
  const { client } = await connect(cfg({ askDestination: "never" }), APPS_CAPS);
  const r = await client.callTool({ name: "request_secret", arguments: { name: "LOCKED" } });
  const boot = r.structuredContent;
  assert.equal(boot.showDestinationPicker, false);
  const payload = await encryptForServer(boot.publicKey, boot.requestId, "x");
  const sub = await client.callTool({
    name: "submit_secret",
    arguments: { requestId: boot.requestId, token: r._meta["hushbox/uiToken"], destinationId: "cmd", payload },
  });
  assert.equal(sub.isError, true);
});

test("MCP: bad names and unknown destinations are rejected", async () => {
  const { client } = await connect(cfg(), APPS_CAPS);
  const r1 = await client.callTool({ name: "request_secret", arguments: { name: "rm -rf /" } });
  assert.equal(r1.isError, true);
  const r2 = await client.callTool({ name: "request_secret", arguments: { name: "OK", destination: "nope" } });
  assert.equal(r2.isError, true);
});

function http(method, port, path, { host, origin, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = request(
      {
        host: "127.0.0.1",
        port,
        path,
        method,
        headers: {
          host: host ?? `127.0.0.1:${port}`,
          ...(origin ? { origin } : {}),
          ...(body ? { "content-type": "application/json" } : {}),
        },
      },
      (res) => {
        let d = "";
        res.on("data", (c) => (d += c));
        res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: d }));
      },
    );
    req.on("error", reject);
    if (body) req.write(JSON.stringify(body));
    req.end();
  });
}

test("local page: serves the card, guards host/token, stores encrypted submit", async () => {
  const manager = new RequestManager(cfg());
  const page = new LocalPage(manager);
  const { boot, uiToken } = await manager.create({ name: "GH_TOKEN", description: "GitHub PAT" });
  const url = new URL(await page.urlFor(boot.requestId, uiToken));
  const port = Number(url.port);
  assert.equal(url.hash, `#t=${uiToken}`);

  const get = await http("GET", port, url.pathname);
  assert.equal(get.status, 200);
  assert.ok(get.body.includes("__HUSHBOX_BOOT__"));
  assert.ok(!get.body.includes(uiToken), "token is only in the fragment");
  assert.match(get.headers["content-security-policy"], /connect-src 'self'/);

  assert.equal((await http("GET", port, url.pathname, { host: "evil.example:80" })).status, 421);

  const payload = await encryptForServer(boot.publicKey, boot.requestId, SECRET);
  const forged = await http("POST", port, url.pathname + "/submit", {
    origin: "http://evil.example",
    body: { token: uiToken, destinationId: "env", payload },
  });
  assert.equal(forged.status, 403);
  assert.equal(
    (await http("POST", port, url.pathname + "/submit", { body: { token: "x", destinationId: "env", payload } })).status,
    403,
  );
  const ok = await http("POST", port, url.pathname + "/submit", {
    origin: `http://127.0.0.1:${port}`,
    body: { token: uiToken, destinationId: "env", payload },
  });
  assert.equal(ok.status, 200);
  assert.equal(JSON.parse(ok.body).outcome.status, "stored");
  const again = await http("POST", port, url.pathname + "/submit", { body: { token: uiToken, destinationId: "env", payload } });
  assert.equal(again.status, 400, "single use");
  page.close();
});

test("RequestManager.status: pending, stored, cancelled, unknown, and outcomes survive the pending record", async () => {
  const m = new RequestManager(cfg());
  assert.deepEqual(m.status("00000000-0000-0000-0000-000000000000"), { state: "unknown" });

  const a = await m.create({ name: "A_KEY", destination: "env" });
  assert.deepEqual(m.status(a.boot.requestId), { state: "pending" });
  await m.submitPlain(a.boot.requestId, "env", "v1");
  const st = m.status(a.boot.requestId);
  assert.equal(st.state, "stored");
  assert.equal(st.outcome.name, "A_KEY");
  assert.ok(!JSON.stringify(st).includes("v1"));

  const b = await m.create({ name: "B_KEY" });
  m.cancel(b.boot.requestId);
  assert.equal(m.status(b.boot.requestId).state, "cancelled");

  // Drop the pending record (what the 10-minute cleanup does): status and wait still answer.
  m.pending.delete(a.boot.requestId);
  assert.equal(m.status(a.boot.requestId).state, "stored");
  assert.equal((await m.wait(a.boot.requestId, 10)).status, "stored");

  // Past expiry counts as expired even before the timer fires.
  const c = await m.create({ name: "C_KEY" });
  m.pending.get(c.boot.requestId).boot.expiresAt = new Date(Date.now() - 1000).toISOString();
  assert.equal(m.status(c.boot.requestId).state, "expired");
});
