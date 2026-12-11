// hushbox relay: public MCP endpoint (OAuth 2.1) that forwards requests to your own computer.
//  /mcp        OAuth-protected; relayed over the agent WebSocket. Sees only ciphertext for secrets.
//  /authorize  consent without an identity provider: approve on your computer with a 6-digit code.
//  /agent      WebSocket the local `hushbox agent` dials out to (token in the subprotocol).
import { AuthorizationError, CimdFetchError, OAuthProvider, authorizationErrorRedirect, type AuthRequest, type OAuthHelpers } from "@cloudflare/workers-oauth-provider";
import { Relay } from "./relay.ts";

export { Relay };

export interface Env {
  OAUTH_KV: KVNamespace;
  RELAY: DurableObjectNamespace<Relay>;
  OAUTH_PROVIDER: OAuthHelpers;
  AGENT_TOKEN_SHA256: string;
}

const SCOPE = "mcp";
const COOKIE = "hb_authz";
const PENDING_TTL = 300;
const relay = (env: Env) => env.RELAY.get(env.RELAY.idFromName("owner"));

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const sha256 = async (s: string) => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

function page(title: string, body: string, nonce = "", extraHeaders: HeadersInit = {}, status = 200) {
  const headers = new Headers(extraHeaders);
  headers.set("content-type", "text/html; charset=utf-8");
  headers.set("cache-control", "no-store");
  headers.set("content-security-policy", `default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}'; connect-src 'self'; frame-ancestors 'none'`);
  return new Response(
    `<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>${esc(title)}</title>` +
      `<style>body{font:16px system-ui;max-width:28rem;margin:12vh auto;padding:0 1rem;text-align:center}.code{font:700 2.6rem ui-monospace,monospace;letter-spacing:.3rem;margin:1.2rem 0}</style>${body}`,
    { status, headers },
  );
}

// ---------- /mcp (behind OAuth): relay to the agent ----------

const FORWARD = (h: string) => h === "content-type" || h === "accept" || h === "last-event-id" || h.startsWith("mcp-");

const mcpApi: ExportedHandler<Env> = {
  async fetch(request, env) {
    const headers: Record<string, string> = {};
    request.headers.forEach((v, k) => FORWARD(k) && (headers[k] = v)); // never the OAuth bearer token or cookies
    const body = request.method === "GET" || request.method === "HEAD" ? null : await request.text();
    const r = await relay(env).relay({ method: request.method, url: request.url, headers, body });
    return new Response(r.body === "" ? null : r.body, { status: r.status, headers: r.headers });
  },
};

// ---------- everything else ----------

async function handle(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);

  if (url.pathname === "/") return page("hushbox relay", "<h1>hushbox relay</h1><p>Add <code>" + esc(url.origin) + "/mcp</code> as a custom connector in Claude.</p>");

  if (url.pathname === "/agent") {
    const protocol = (request.headers.get("sec-websocket-protocol") ?? "").split(",")[0].trim();
    const token = protocol.startsWith("hushbox.") ? protocol.slice(8) : "";
    if (!token || !constantTimeEqual(await sha256(token), (env.AGENT_TOKEN_SHA256 ?? "").trim().toLowerCase())) {
      return new Response("invalid agent token", { status: 401 });
    }
    return relay(env).fetch(request);
  }

  if (url.pathname === "/authorize" && request.method === "GET") {
    const authReq = await env.OAUTH_PROVIDER.parseAuthRequest(request);
    const info = await env.OAUTH_PROVIDER.describeConsent(authReq);
    const clientName = info.clientName ?? "an app";
    const nonce = crypto.randomUUID();
    const id = crypto.randomUUID();
    const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1_000_000).padStart(6, "0");
    const sent = await relay(env).requestApproval(id, code, clientName);
    if (sent === "no_agent") {
      return page("hushbox", `<h1>Agent not running</h1><p>Start <code>hushbox agent</code> on your computer, then reload this page.</p>`, nonce, {}, 503);
    }
    if (sent === "rate_limited") return page("hushbox", "<h1>Too many attempts</h1><p>Wait a few minutes and try again.</p>", nonce, {}, 429);
    await env.OAUTH_KV.put(`pend:${id}`, JSON.stringify({ authReq, clientName }), { expirationTtl: PENDING_TTL });
    const cookie = `${COOKIE}=${id}; Path=/authorize; HttpOnly; Secure; SameSite=Strict; Max-Age=${PENDING_TTL}`;
    return page(
      "Approve hushbox",
      `<h1>Allow ${esc(clientName)}?</h1><div class=code>${code}</div><p><b>Approve on your computer.</b><br>Check that the code in the dialog matches.</p><p id=s>Waiting…</p>` +
        `<script nonce="${nonce}">(async()=>{const s=document.getElementById('s');for(let i=0;i<160;i++){` +
        `const r=await fetch('/authorize/status',{cache:'no-store'}).then(r=>r.json()).catch(()=>({status:'pending'}));` +
        `if(r.redirectTo){s.textContent=r.status==='approved'?'Approved. Returning to the app…':'Not approved.';location.assign(r.redirectTo);return}` +
        `await new Promise(r=>setTimeout(r,2000))}s.textContent='Timed out. Start again from the app.'})()</script>`,
      nonce,
      { "set-cookie": cookie },
    );
  }

  if (url.pathname === "/authorize/status" && request.method === "GET") {
    const id = /(?:^|;\s*)hb_authz=([0-9a-f-]{36})/.exec(request.headers.get("cookie") ?? "")?.[1];
    const json = (o: unknown, status = 200) => Response.json(o, { status, headers: { "cache-control": "no-store" } });
    const pend = id ? await env.OAUTH_KV.get<{ authReq: AuthRequest; clientName: string }>(`pend:${id}`, "json") : null;
    if (!id || !pend) return json({ status: "expired" }, 404);
    const status = await relay(env).approvalStatus(id);
    if (status === "pending") return json({ status });
    await env.OAUTH_KV.delete(`pend:${id}`); // single use
    await relay(env).clearApproval(id);
    if (status !== "approved") return json({ status: "denied", redirectTo: authorizationErrorRedirect(pend.authReq, "access_denied") });
    const { redirectTo } = await env.OAUTH_PROVIDER.completeAuthorization({
      request: pend.authReq,
      userId: "owner",
      metadata: { clientName: pend.clientName },
      scope: pend.authReq.scope.length ? pend.authReq.scope : [SCOPE],
      props: {},
    });
    return json({ status: "approved", redirectTo });
  }

  return new Response("not found", { status: 404 });
}

const defaultHandler: ExportedHandler<Env> = {
  async fetch(request, env) {
    try {
      return await handle(request, env);
    } catch (error) {
      if (error instanceof AuthorizationError || error instanceof CimdFetchError) {
        return page("hushbox", `<h1>Authorization failed</h1><p>${esc(error instanceof AuthorizationError ? error.description ?? "Invalid request." : "This app could not be verified.")}</p>`, "", {}, 400);
      }
      console.error(error instanceof Error ? error.message : "error");
      return page("hushbox", "<h1>Something went wrong</h1>", "", {}, 500);
    }
  },
};

// The resource URL depends on the host (workers.dev or a custom domain), so build the provider per origin.
const providers = new Map<string, OAuthProvider<Env>>();
export default {
  fetch(request: Request, env: Env, ctx: ExecutionContext) {
    const origin = new URL(request.url).origin;
    let p = providers.get(origin);
    if (!p) {
      p = new OAuthProvider<Env>({
        apiRoute: "/mcp",
        apiHandler: mcpApi as never,
        defaultHandler: defaultHandler as never,
        authorizeEndpoint: "/authorize",
        tokenEndpoint: "/token",
        clientRegistrationEndpoint: "/register",
        scopesSupported: [SCOPE],
        resourceMetadata: { resource: `${origin}/mcp`, authorization_servers: [origin] },
      } as never);
      providers.set(origin, p);
    }
    return p.fetch(request, env, ctx);
  },
} satisfies ExportedHandler<Env>;
