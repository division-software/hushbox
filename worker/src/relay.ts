import { DurableObject } from "cloudflare:workers";
import type { Env } from "./index.ts";

// Single Durable Object ("owner"): holds the agent WebSocket, relays HTTP requests to it,
// and tracks sign-in approvals. It only ever handles MCP JSON-RPC (ciphertext for secrets).

const CALL_TIMEOUT_MS = 120_000;
const APPROVAL_TTL_MS = 5 * 60_000;
const MAX_APPROVALS_PER_10_MIN = 5;

export interface RelayedRequest { method: string; url: string; headers: Record<string, string>; body: string | null }
export interface RelayedResponse { status: number; headers: Record<string, string>; body: string }
type Approval = { status: "pending" | "approved" | "denied"; expires: number };

export class Relay extends DurableObject<Env> {
  private calls = new Map<string, (r: RelayedResponse) => void>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    // Heartbeat answered without waking the object.
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  // The Worker has already authenticated the agent token.
  async fetch(request: Request): Promise<Response> {
    if (request.headers.get("upgrade") !== "websocket") return new Response("expected websocket", { status: 426 });
    for (const old of this.ctx.getWebSockets()) old.close(1012, "replaced by a new agent connection");
    const pair = new WebSocketPair();
    this.ctx.acceptWebSocket(pair[1]);
    return new Response(null, {
      status: 101,
      webSocket: pair[0],
      headers: { "sec-websocket-protocol": request.headers.get("sec-websocket-protocol")!.split(",")[0].trim() },
    });
  }

  connected(): boolean {
    return this.ctx.getWebSockets().length > 0;
  }

  async relay(req: RelayedRequest): Promise<RelayedResponse> {
    const ws = this.ctx.getWebSockets()[0];
    if (!ws) return { status: 503, headers: { "content-type": "text/plain" }, body: "hushbox agent is not connected. Run `hushbox agent` on your computer." };
    const id = crypto.randomUUID();
    return new Promise<RelayedResponse>((resolve) => {
      const timer = setTimeout(() => {
        this.calls.delete(id);
        resolve({ status: 504, headers: { "content-type": "text/plain" }, body: "agent did not answer in time" });
      }, CALL_TIMEOUT_MS);
      this.calls.set(id, (r) => {
        clearTimeout(timer);
        this.calls.delete(id);
        resolve(r);
      });
      ws.send(JSON.stringify({ type: "http", id, ...req }));
    });
  }

  async requestApproval(id: string, code: string, clientName: string): Promise<"sent" | "no_agent" | "rate_limited"> {
    const ws = this.ctx.getWebSockets()[0];
    if (!ws) return "no_agent";
    const now = Date.now();
    const recent = ((await this.ctx.storage.get<number[]>("rl")) ?? []).filter((t) => now - t < 10 * 60_000);
    if (recent.length >= MAX_APPROVALS_PER_10_MIN) return "rate_limited";
    await this.ctx.storage.put("rl", [...recent, now]);
    await this.ctx.storage.put<Approval>(`appr:${id}`, { status: "pending", expires: now + APPROVAL_TTL_MS });
    ws.send(JSON.stringify({ type: "approve", id, code, clientName }));
    return "sent";
  }

  async approvalStatus(id: string): Promise<"pending" | "approved" | "denied" | "expired"> {
    const a = await this.ctx.storage.get<Approval>(`appr:${id}`);
    if (!a || Date.now() > a.expires) return "expired";
    return a.status;
  }

  async clearApproval(id: string) {
    await this.ctx.storage.delete(`appr:${id}`);
  }

  async webSocketMessage(_ws: WebSocket, data: string | ArrayBuffer) {
    if (typeof data !== "string") return;
    let m: any;
    try { m = JSON.parse(data); } catch { return; }
    if (m?.type === "http-response" && typeof m.id === "string") {
      this.calls.get(m.id)?.({ status: Number(m.status) || 502, headers: m.headers ?? {}, body: String(m.body ?? "") });
    } else if (m?.type === "approval" && typeof m.id === "string") {
      const a = await this.ctx.storage.get<Approval>(`appr:${m.id}`);
      if (a?.status === "pending" && Date.now() <= a.expires) {
        await this.ctx.storage.put<Approval>(`appr:${m.id}`, { ...a, status: m.approved === true ? "approved" : "denied" });
      }
    }
  }

  async webSocketClose(ws: WebSocket, code: number) {
    ws.close(code === 1005 ? 1000 : code);
    if (this.ctx.getWebSockets().length === 0) {
      for (const done of [...this.calls.values()]) done({ status: 502, headers: { "content-type": "text/plain" }, body: "agent disconnected" });
    }
  }
}
