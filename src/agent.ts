import { createServer, connect } from "node:net";
import { chmodSync, rmSync } from "node:fs";
import { join } from "node:path";
import { createMcpHandler } from "@modelcontextprotocol/server";
import type { Config } from "./config.js";
import { RequestManager } from "./requests.js";
import { createHushboxServer } from "./server.js";
import { nativeAvailable, nativeChoose } from "./input/native.js";
import { CONFIG_DIR } from "./util.js";

/**
 * Wire protocol (JSON text frames over one WebSocket, agent dials out):
 *   worker -> agent  {type:"http", id, method, url, headers:{}, body:string|null}
 *   worker -> agent  {type:"approve", id, code, clientName}
 *   agent  -> worker {type:"http-response", id, status, headers:{}, body:string}
 *   agent  -> worker {type:"approval", id, approved:boolean}
 *   agent  -> worker "ping" (text); worker auto-answers "pong"
 * The relay only ever sees MCP JSON-RPC; the card's secret is already ciphertext in it.
 */
export type FromWorker =
  | { type: "http"; id: string; method: string; url: string; headers: Record<string, string>; body: string | null }
  | { type: "approve"; id: string; code: string; clientName: string };
export type ToWorker =
  | { type: "http-response"; id: string; status: number; headers: Record<string, string>; body: string }
  | { type: "approval"; id: string; approved: boolean };

export const SOCKET_PATH = join(CONFIG_DIR, "agent.sock");
const APPROVAL_TTL_MS = 5 * 60 * 1000;
const REQUEST_TIMEOUT_MS = 115_000; // the Worker gives up at 120 s
const DROP_RESPONSE_HEADERS = new Set(["content-length", "content-encoding", "transfer-encoding", "connection"]);

async function nativeAsk(clientName: string, code: string, signal?: AbortSignal): Promise<boolean> {
  if (!(await nativeAvailable())) return new Promise(() => undefined); // wait for `hushbox approve`
  const r = await nativeChoose("hushbox", `Allow ${clientName} to use hushbox? Code ${code}`, ["Allow", "Deny"], signal);
  return r === "Allow";
}

export function createRelay(
  cfg: Config,
  opts: { manager?: RequestManager; ask?: (clientName: string, code: string, signal?: AbortSignal) => Promise<boolean> } = {},
) {
  const manager = opts.manager ?? new RequestManager(cfg);
  const ask = opts.ask ?? nativeAsk;
  const handler = createMcpHandler(() => createHushboxServer(cfg, { manager, remote: true }).server, {
    responseMode: "json",
  });
  const approvals = new Map<string, { id: string; timer: NodeJS.Timeout; dialog: AbortController }>(); // by code
  let send: (m: ToWorker) => void = () => undefined;

  async function http(m: Extract<FromWorker, { type: "http" }>): Promise<ToWorker> {
    const headers = new Headers(m.headers);
    if (!headers.has("accept")) headers.set("accept", "application/json, text/event-stream");
    const hasBody = m.body !== null && m.method !== "GET" && m.method !== "HEAD";
    try {
      const res = await handler.fetch(
        new Request(m.url, {
          method: m.method,
          headers,
          body: hasBody ? m.body : undefined,
          signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        }),
      );
      const out: Record<string, string> = {};
      res.headers.forEach((v, k) => {
        if (!DROP_RESPONSE_HEADERS.has(k)) out[k] = v;
      });
      return { type: "http-response", id: m.id, status: res.status, headers: out, body: await res.text() };
    } catch (err) {
      return {
        type: "http-response",
        id: m.id,
        status: 502,
        headers: { "content-type": "text/plain" },
        body: `agent error: ${(err as Error).message}`,
      };
    }
  }

  function resolveApproval(code: string, approved: boolean): boolean {
    const a = approvals.get(code);
    if (!a) return false;
    clearTimeout(a.timer);
    a.dialog.abort(); // close the dialog when `hushbox approve` (or the timeout) answered first
    approvals.delete(code);
    send({ type: "approval", id: a.id, approved });
    return true;
  }

  return {
    manager,
    /** Set where replies go (the current WebSocket). */
    attach(fn: (m: ToWorker) => void) {
      send = fn;
    },
    /** Handle one frame from the Worker. */
    async onMessage(m: FromWorker) {
      if (m.type === "http") return send(await http(m));
      if (m.type === "approve" && /^\d{6}$/.test(m.code) && !approvals.has(m.code)) {
        const timer = setTimeout(() => resolveApproval(m.code, false), APPROVAL_TTL_MS);
        timer.unref();
        const dialog = new AbortController();
        approvals.set(m.code, { id: m.id, timer, dialog });
        ask(m.clientName.slice(0, 80), m.code, dialog.signal).then(
          (ok) => resolveApproval(m.code, ok),
          () => resolveApproval(m.code, false),
        );
      }
    },
    /** `hushbox approve <code>` and the dialog both end here. */
    approve: (code: string) => resolveApproval(code, true),
    pendingApprovals: () => [...approvals.keys()],
  };
}

/** Local control socket so `hushbox approve <code>` can approve without the dialog. */
function listenControl(relay: ReturnType<typeof createRelay>) {
  rmSync(SOCKET_PATH, { force: true });
  const srv = createServer((c) => {
    c.setEncoding("utf8");
    c.once("data", (d: string) => c.end(relay.approve(d.trim()) ? "approved\n" : "no pending request with that code\n"));
  });
  srv.listen(SOCKET_PATH, () => chmodSync(SOCKET_PATH, 0o600));
  return srv;
}

export function approveViaSocket(code: string): Promise<string> {
  return new Promise((res, rej) => {
    const c = connect(SOCKET_PATH);
    let out = "";
    c.setEncoding("utf8");
    c.on("connect", () => c.write(code));
    c.on("data", (d) => (out += d));
    c.on("end", () => res(out.trim()));
    c.on("error", () => rej(new Error("hushbox agent is not running on this machine.")));
  });
}

export function remoteSettings(cfg: Config) {
  const url = process.env.HUSHBOX_RELAY_URL ?? cfg.remote?.url;
  const token = process.env.HUSHBOX_AGENT_TOKEN ?? cfg.remote?.agentToken;
  if (!url || !token) throw new Error("Set remote.url and remote.agentToken in the config, or HUSHBOX_RELAY_URL and HUSHBOX_AGENT_TOKEN.");
  if (!/^[A-Za-z0-9._~-]+$/.test(token)) throw new Error("Agent token may only contain letters, digits and . _ ~ - (use `openssl rand -hex 32`).");
  const base = url.replace(/^https?:\/\//, "").replace(/\/+$/, "");
  return { wsUrl: `wss://${base}/agent`, token };
}

export async function runAgent(cfg: Config): Promise<never> {
  const { wsUrl, token } = remoteSettings(cfg);
  const relay = createRelay(cfg);
  listenControl(relay);
  const log = (s: string) => process.stderr.write(`hushbox agent: ${s}\n`);
  let delay = 1000;
  for (;;) {
    await new Promise<void>((done) => {
      // Node's WebSocket cannot set headers, so the token rides in the subprotocol (never logged here).
      const ws = new WebSocket(wsUrl, [`hushbox.${token}`]);
      let lastPong = Date.now();
      let beat: NodeJS.Timeout | undefined;
      ws.onopen = () => {
        delay = 1000;
        log("connected");
        relay.attach((m) => ws.readyState === WebSocket.OPEN && ws.send(JSON.stringify(m)));
        beat = setInterval(() => {
          if (Date.now() - lastPong > 70_000) return ws.close();
          ws.send("ping");
        }, 25_000);
      };
      ws.onmessage = (ev) => {
        if (ev.data === "pong") return void (lastPong = Date.now());
        try {
          relay.onMessage(JSON.parse(String(ev.data))).catch(() => undefined);
        } catch {
          /* ignore malformed frame */
        }
      };
      ws.onerror = () => undefined; // onclose follows
      ws.onclose = () => {
        clearInterval(beat);
        relay.attach(() => undefined);
        log("disconnected, retrying");
        done();
      };
    });
    await new Promise((r) => setTimeout(r, delay));
    delay = Math.min(delay * 2, 30_000);
  }
}
