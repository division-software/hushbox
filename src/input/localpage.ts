import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import type { RequestManager } from "../requests.js";
import { UI_HTML } from "../generated/ui-html.js";
import { run } from "../util.js";

/**
 * A one-page HTTP server on 127.0.0.1, used for URL-mode elicitation and the
 * browser fallback. It serves the same A2UI card as the chat, with the boot
 * info injected. Each request URL carries a single-use capability token.
 */
export class LocalPage {
  private server?: Server;
  private port = 0;
  private idle?: NodeJS.Timeout;

  constructor(private manager: RequestManager) {}

  async urlFor(requestId: string, token: string): Promise<string> {
    await this.ensure();
    return `http://127.0.0.1:${this.port}/r/${requestId}#t=${token}`;
  }

  async open(url: string) {
    const opener = process.platform === "darwin" ? "open" : process.platform === "win32" ? "explorer.exe" : "xdg-open";
    await run(opener, [url]).catch(() => undefined);
  }

  private async ensure() {
    this.bump();
    if (this.server) return;
    this.server = createServer((req, res) => this.handle(req, res).catch(() => this.send(res, 500, "error")));
    await new Promise<void>((r) => this.server!.listen(0, "127.0.0.1", r));
    this.port = (this.server.address() as AddressInfo).port;
  }

  private bump() {
    if (this.idle) clearTimeout(this.idle);
    this.idle = setTimeout(() => this.close(), 15 * 60 * 1000);
    this.idle.unref();
  }

  close() {
    this.server?.close();
    this.server = undefined;
  }

  private send(res: ServerResponse, code: number, body: string, type = "text/plain; charset=utf-8") {
    res.writeHead(code, {
      "Content-Type": type,
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy":
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    });
    res.end(body);
  }

  private async handle(req: IncomingMessage, res: ServerResponse) {
    this.bump();
    // DNS-rebinding guard: only accept our own host.
    const okHosts = [`127.0.0.1:${this.port}`, `localhost:${this.port}`];
    if (!okHosts.includes(req.headers.host ?? "")) return this.send(res, 421, "bad host");

    const url = new URL(req.url ?? "/", `http://127.0.0.1:${this.port}`);
    const m = url.pathname.match(/^\/r\/([0-9a-f-]{36})(\/submit|\/cancel|\/status|\/reveal)?$/);
    if (!m) return this.send(res, 404, "not found");
    const [, id, action] = m;
    const reveal = this.manager.reveals.get(id);
    if (reveal) return this.handleReveal(req, res, id, action, reveal.boot, okHosts);
    if (req.method === "GET" && action === "/status") {
      const wait = Math.min(Number(url.searchParams.get("waitMs")) || 0, 25_000);
      if (wait && this.manager.status(id).state === "pending") await this.manager.wait(id, wait).catch(() => null);
      return this.send(res, 200, JSON.stringify(this.manager.status(id)), "application/json");
    }
    const pending = this.manager.get(id);
    if (!pending) return this.send(res, 410, "This request has expired. Ask the agent again.");

    if (req.method === "GET" && !action) {
      // Token travels in the URL fragment (never sent to the server or logged); the page posts it back.
      const boot = JSON.stringify({ ...pending.boot, transport: "http" }).replace(/</g, "\\u003c");
      const html = UI_HTML.replace("<!--HUSHBOX_BOOT-->", `<script>window.__HUSHBOX_BOOT__=${boot}</script>`);
      return this.send(res, 200, html, "text/html; charset=utf-8");
    }

    if (req.method !== "POST") return this.send(res, 405, "method not allowed");
    const origin = req.headers.origin;
    if (origin && !okHosts.map((h) => `http://${h}`).includes(origin)) return this.send(res, 403, "bad origin");
    if (!(req.headers["content-type"] ?? "").startsWith("application/json")) return this.send(res, 415, "json only");

    const body = await readJson(req);
    if (!this.manager.checkToken(id, body?.token)) return this.send(res, 403, "bad token");

    if (action === "/cancel") {
      this.manager.cancel(id);
      return this.send(res, 200, JSON.stringify({ ok: true }), "application/json");
    }
    try {
      const outcome = await this.manager.submit(id, String(body.destinationId), body.payload);
      return this.send(res, 200, JSON.stringify({ ok: true, outcome }), "application/json");
    } catch (err) {
      return this.send(res, 400, JSON.stringify({ ok: false, error: (err as Error).message }), "application/json");
    }
  }
  private async handleReveal(
    req: IncomingMessage,
    res: ServerResponse,
    id: string,
    action: string | undefined,
    boot: unknown,
    okHosts: string[],
  ) {
    const json = (code: number, o: unknown) => this.send(res, code, JSON.stringify(o), "application/json");
    if (req.method === "GET" && action === "/status") return json(200, this.manager.reveals.status(id));
    if (req.method === "GET" && !action) {
      const b = JSON.stringify({ ...(boot as object), transport: "http" }).replace(/</g, "\\u003c");
      return this.send(res, 200, UI_HTML.replace("<!--HUSHBOX_BOOT-->", `<script>window.__HUSHBOX_BOOT__=${b}</script>`), "text/html; charset=utf-8");
    }
    if (req.method !== "POST" || action !== "/reveal") return this.send(res, 405, "method not allowed");
    const origin = req.headers.origin;
    if (origin && !okHosts.map((h) => `http://${h}`).includes(origin)) return this.send(res, 403, "bad origin");
    if (!(req.headers["content-type"] ?? "").startsWith("application/json")) return this.send(res, 415, "json only");
    const body = await readJson(req);
    try {
      const sealed = await this.manager.reveals.reveal({
        requestId: id,
        token: String(body?.token ?? ""),
        uiPublicKey: String(body?.uiPublicKey ?? ""),
        pin: body?.pin,
        client: "local-page",
      });
      return json(200, { ok: true, sealed });
    } catch (err) {
      return json(400, { ok: false, error: (err as Error).message });
    }
  }
}

function readJson(req: IncomingMessage): Promise<any> {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > 256 * 1024) {
        reject(new Error("too large"));
        req.destroy();
      } else chunks.push(c);
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch (e) {
        reject(e);
      }
    });
    req.on("error", reject);
  });
}
