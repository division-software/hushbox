import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { request } from "node:http";

const dir = mkdtempSync(join(tmpdir(), "hushbox-reveal-"));
process.env.HUSHBOX_CONFIG_DIR = join(dir, "config");

const { encryptForServer, decryptFromUi, generateKeyPair } = await import("../dist/crypto.js");
const { readEnvValue, upsertEnv } = await import("../dist/backends/dotenv.js");
const { storeSecret, readSecret } = await import("../dist/backends/index.js");
const { ConfigSchema } = await import("../dist/config.js");
const { hashPin, verifyPin, RevealManager, resetRevealLock, readAudit } = await import("../dist/reveal.js");
const { createHushboxServer } = await import("../dist/server.js");
const { RequestManager } = await import("../dist/requests.js");
const { LocalPage } = await import("../dist/input/localpage.js");
const { Client } = await import("@modelcontextprotocol/client");
const { InMemoryTransport } = await import("@modelcontextprotocol/server");

const SECRET = "sk_live_\"q'uo`te$ \\ back\nslash  ";
const PIN = "482916";
const pinHash = await hashPin(PIN);

const cfg = (reveal = {}) =>
  ConfigSchema.parse({
    defaultDestination: "env",
    destinations: {
      env: { type: "dotenv", path: join(dir, "main.env") },
      hidden: { type: "dotenv", path: join(dir, "hidden.env") },
      raw: { type: "command", command: "sh", args: ["-c", "cat > /dev/null"], readArgs: ["-c", "printf '%s\\n' 'export {name}=x #not-a-comment'"], readOutput: "export" },
      exp: {
        type: "command",
        command: "sh",
        args: ["-c", "cat > /dev/null"],
        readArgs: ["-c", `[ "{name}" = TOK ] && printf '%s\\n' "export {name}='a'\\''b c'"`],
        readOutput: "export",
      },
    },
    reveal: { enabled: true, destinations: ["env", "exp"], approval: "pin", pinHash, autoHideSeconds: 30, ...reveal },
  });

await storeSecret("env", cfg().destinations.env, { name: "API_KEY", value: SECRET });
await storeSecret("hidden", cfg().destinations.hidden, { name: "OTHER", value: "x" });

test("pin hashing", async () => {
  assert.ok(pinHash.startsWith("scrypt$"));
  assert.equal(await verifyPin(PIN, pinHash), true);
  assert.equal(await verifyPin("000000", pinHash), false);
});

test("dotenv and command read back exactly what was stored", async () => {
  assert.equal(await readSecret(cfg().destinations.env, "API_KEY"), SECRET);
  assert.equal(readEnvValue(upsertEnv("", "X", "plain").text, "X"), "plain");
  assert.equal(await readSecret(cfg().destinations.exp, "TOK"), "a'b c");
  assert.equal(await readSecret(cfg().destinations.raw, "TOK"), "x #not-a-comment");
});

async function connect(config) {
  const { server } = createHushboxServer(config);
  const [a, b] = InMemoryTransport.createLinkedPair();
  await server.connect(a);
  const client = new Client(
    { name: "t", version: "1" },
    { capabilities: { extensions: { "io.modelcontextprotocol/ui": { mimeTypes: ["text/html;profile=mcp-app"] } } } },
  );
  await client.connect(b);
  return client;
}

async function cardReveal(client, r, pin) {
  const boot = r.structuredContent;
  const kp = await generateKeyPair();
  const payload = pin === undefined ? undefined : await encryptForServer(boot.publicKey, boot.requestId, pin);
  const res = await client.callTool({
    name: "reveal_secret_value",
    arguments: { requestId: boot.requestId, token: r._meta["hushbox/uiToken"], uiPublicKey: kp.publicKeyB64, ...(payload ? { pin: payload } : {}) },
  });
  return { res, kp, boot };
}

test("MCP: show_secret → PIN → value only in the card, single use", async () => {
  resetRevealLock();
  const client = await connect(cfg());
  const r = await client.callTool({ name: "show_secret", arguments: { name: "API_KEY" } });
  assert.equal(r.structuredContent.kind, "reveal");
  assert.equal(r.structuredContent.destinationId, "env");
  assert.ok(!JSON.stringify(r).includes("sk_live"));

  const none = await cardReveal(client, r);
  assert.equal(none.res.isError, true);
  const wrong = await cardReveal(client, r, "111111");
  assert.match(wrong.res.content[0].text, /Wrong PIN \(4 tries left\)/);

  const ok = await cardReveal(client, r, PIN);
  assert.equal(ok.res.structuredContent.ok, true);
  assert.ok(!JSON.stringify(ok.res).includes("sk_live"), "only ciphertext on the wire");
  assert.equal(await decryptFromUi(ok.kp.privateKey, ok.boot.requestId, ok.res.structuredContent.sealed), SECRET);

  const again = await cardReveal(client, r, PIN);
  assert.match(again.res.content[0].text, /already used/);
  const st = await client.callTool({ name: "reveal_status", arguments: { requestId: r.structuredContent.requestId } });
  assert.equal(st.structuredContent.state, "revealed");

  const log = readAudit().join("\n");
  assert.match(log, /"event":"revealed","name":"API_KEY"/);
  assert.ok(!log.includes("sk_live"));
});

test("MCP: a client that skips the card still needs the PIN", async () => {
  resetRevealLock();
  const client = await connect(cfg());
  const r = await client.callTool({ name: "show_secret", arguments: { name: "API_KEY" } });
  // Attacker supplies its own key but no/incorrect PIN → nothing usable comes back.
  for (const pin of [undefined, "", "123456"]) {
    const { res } = await cardReveal(client, r, pin);
    assert.equal(res.structuredContent?.ok ?? false, false);
    assert.equal(res.structuredContent?.sealed, undefined);
  }
});

test("lockout after 5 wrong PINs, even for the right PIN", async () => {
  resetRevealLock();
  const client = await connect(cfg());
  for (let i = 0; i < 5; i++) {
    const r = await client.callTool({ name: "show_secret", arguments: { name: "API_KEY" } });
    await cardReveal(client, r, "999999");
  }
  const r = await client.callTool({ name: "show_secret", arguments: { name: "API_KEY" } });
  const { res } = await cardReveal(client, r, PIN);
  assert.match(res.content[0].text, /locked/i);
  resetRevealLock();
});

test("policy: off by default, per-destination opt-in, needs a PIN", async () => {
  const off = await connect(ConfigSchema.parse({ defaultDestination: "env", destinations: cfg().destinations }));
  const r1 = await off.callTool({ name: "show_secret", arguments: { name: "API_KEY" } });
  assert.equal(r1.isError, true);
  assert.match(r1.content[0].text, /turned off/);

  const c = await connect(cfg());
  const r2 = await c.callTool({ name: "show_secret", arguments: { name: "OTHER" } });
  assert.equal(r2.isError, true);
  assert.match(r2.content[0].text, /isn't allowed/);
  const r3 = await c.callTool({ name: "show_secret", arguments: { name: "NEVER_STORED" } });
  assert.equal(r3.isError, true);
  assert.match(r3.content[0].text, /wasn't found/);

  const nopin = await connect(cfg({ pinHash: undefined }));
  const r4 = await nopin.callTool({ name: "show_secret", arguments: { name: "API_KEY" } });
  assert.match(r4.content[0].text, /No hushbox PIN/);
});

test("finds a secret stored outside hushbox without being told where", async () => {
  const { appendFileSync } = await import("node:fs");
  appendFileSync(join(dir, "main.env"), "MANUAL_KEY=hand-written\n");
  const c = await connect(cfg());
  const r = await c.callTool({ name: "show_secret", arguments: { name: "MANUAL_KEY" } });
  assert.equal(r.isError, undefined);
  assert.equal(r.structuredContent.destinationId, "env");
});

test("device approval mode uses the on-device dialog", async () => {
  let asked = 0;
  for (const answer of [false, true]) {
    const m = new RevealManager(cfg({ approval: "device" }), async () => (asked++, answer));
    const { boot, uiToken } = await m.create({ name: "API_KEY" });
    const kp = await generateKeyPair();
    const p = m.reveal({ requestId: boot.requestId, token: uiToken, uiPublicKey: kp.publicKeyB64 });
    if (!answer) await assert.rejects(p, /Denied/);
    else assert.equal(await decryptFromUi(kp.privateKey, boot.requestId, await p), SECRET);
  }
  assert.equal(asked, 2);
});

function http(method, port, path, body, origin) {
  return new Promise((resolve, reject) => {
    const req = request(
      {
        host: "127.0.0.1",
        port,
        path,
        method,
        headers: { host: `127.0.0.1:${port}`, ...(origin ? { origin } : {}), ...(body ? { "content-type": "application/json" } : {}) },
      },
      (res) => {
        let d = "";
        res.on("data", (c) => (d += c));
        res.on("end", () => resolve({ status: res.statusCode, body: d }));
      },
    );
    req.on("error", reject);
    if (body) req.write(JSON.stringify(body));
    req.end();
  });
}

test("local page: reveal route with PIN", async () => {
  resetRevealLock();
  const manager = new RequestManager(cfg());
  const page = new LocalPage(manager);
  const { boot, uiToken } = await manager.reveals.create({ name: "API_KEY" });
  const url = new URL(await page.urlFor(boot.requestId, uiToken));
  const port = Number(url.port);
  const get = await http("GET", port, url.pathname);
  assert.equal(get.status, 200);
  assert.ok(get.body.includes('"kind":"reveal"'));
  assert.ok(!get.body.includes("sk_live"));
  assert.equal(JSON.parse((await http("GET", port, url.pathname + "/status")).body).state, "pending");

  const kp = await generateKeyPair();
  const pin = await encryptForServer(boot.publicKey, boot.requestId, PIN);
  const bad = await http("POST", port, url.pathname + "/reveal", { token: uiToken, uiPublicKey: kp.publicKeyB64, pin }, "http://evil.example");
  assert.equal(bad.status, 403);
  const ok = await http("POST", port, url.pathname + "/reveal", { token: uiToken, uiPublicKey: kp.publicKeyB64, pin });
  assert.equal(ok.status, 200);
  const sealed = JSON.parse(ok.body).sealed;
  assert.equal(await decryptFromUi(kp.privateKey, boot.requestId, sealed), SECRET);
  page.close();
});
