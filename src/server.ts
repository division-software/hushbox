import { createHmac, randomBytes } from "node:crypto";
import { McpServer, inputRequired } from "@modelcontextprotocol/server";
import {
  getUiCapability,
  registerAppResource,
  registerAppTool,
  RESOURCE_MIME_TYPE,
} from "@modelcontextprotocol/ext-apps/server";
import { z } from "zod";
import { type Config } from "./config.js";
import { readIndex } from "./backends/index.js";
import { RequestManager, describeOutcome, type Outcome } from "./requests.js";
import { LocalPage } from "./input/localpage.js";
import { nativeAvailable, nativeChoose, nativePrompt } from "./input/native.js";
import { UI_HTML } from "./generated/ui-html.js";

export const VERSION = "0.1.0";
const UI_URI = "ui://hushbox/secret-input.html";
const WAIT_SLICE_MS = 100_000; // stay under typical client tool timeouts

type Method = "chat" | "url" | "native" | "browser";

const text = (t: string) => ({ content: [{ type: "text" as const, text: t }] });

export interface ServerOptions {
  /** Share one manager across servers (stateless HTTP builds a new McpServer per request). */
  manager?: RequestManager;
  /** Reached through the relay: the 127.0.0.1 url/browser methods are unreachable, so only chat (or native) is used. */
  remote?: boolean;
}

export function createHushboxServer(cfg: Config, opts: ServerOptions = {}) {
  const server = new McpServer(
    { name: "hushbox", version: VERSION },
    {
      instructions:
        "hushbox collects secrets (API keys, tokens, passwords) from the user through a masked input and stores them in the user's chosen destination. " +
        "Whenever you need a secret, call request_secret instead of asking the user to paste it into the chat. You never receive the value: " +
        "use the returned reference (an env var name in a .env file, a keychain item, an op:// reference, a vault path) in code and config. " +
        "If the user asks to see a stored secret, call show_secret: it shows the value to the user in a card, gated by their PIN; you never receive it.",
    },
  );
  const manager = opts.manager ?? new RequestManager(cfg);
  const page = new LocalPage(manager);
  const stateKey = randomBytes(32);

  const signState = (requestId: string) =>
    `${requestId}.${createHmac("sha256", stateKey).update(requestId).digest("base64url")}`;
  const verifyState = (s: unknown): string | null => {
    if (typeof s !== "string") return null;
    const [id, mac] = s.split(".");
    return id && mac === createHmac("sha256", stateKey).update(id).digest("base64url") ? id : null;
  };

  function clientCaps(ctx: any): any {
    return ctx?.mcpReq?.envelope?.clientCapabilities ?? ctx?.clientCapabilities ?? server.server.getClientCapabilities() ?? {};
  }

  async function pickMethod(ctx: any): Promise<Method> {
    const caps = clientCaps(ctx);
    const want = cfg.inputMethod;
    const chatOk = Boolean(getUiCapability(caps)?.mimeTypes?.includes(RESOURCE_MIME_TYPE));
    const urlOk = Boolean(caps?.elicitation?.url);
    if (opts.remote) {
      // Stateless legacy requests may carry no capabilities: assume the card can render.
      const unknown = Object.keys(caps).length === 0;
      if (want === "native" && (await nativeAvailable())) return "native";
      if (chatOk || unknown) return "chat";
      return (await nativeAvailable()) ? "native" : "chat";
    }
    if (want === "chat") return chatOk ? "chat" : (await nativeAvailable()) ? "native" : "browser";
    if (want === "url") return urlOk ? "url" : (await nativeAvailable()) ? "native" : "browser";
    if (want === "native" || want === "browser") return want;
    if (chatOk) return "chat";
    if (urlOk) return "url";
    if (await nativeAvailable()) return "native";
    return "browser";
  }

  async function finishOrPending(requestId: string, name: string) {
    const o = await manager.wait(requestId, WAIT_SLICE_MS);
    if (o) return resultFor(o);
    return {
      ...text(
        `Still waiting for the user to enter ${name}. Call wait_for_secret with requestId "${requestId}" to keep waiting.`,
      ),
      structuredContent: { status: "pending", requestId, name },
    };
  }

  function resultFor(o: Outcome) {
    return { ...text(describeOutcome(o)), structuredContent: { ...o } };
  }

  /* -------------------------------------------------------------- resources */

  registerAppResource(
    server,
    "Masked secret input",
    UI_URI,
    { description: "A2UI card: masked input (encrypts the value before it leaves the card) and PIN-gated reveal of stored secrets." },
    async () => ({
      contents: [{ uri: UI_URI, mimeType: RESOURCE_MIME_TYPE, text: UI_HTML, _meta: { ui: { prefersBorder: false, permissions: { clipboardWrite: {} } } } }],
    }),
  );

  /* ------------------------------------------------------------------ tools */

  server.registerTool(
    "list_secret_destinations",
    {
      title: "List secret destinations",
      description: "List where secrets can be stored on this device (keychain, .env files, password managers, vaults) and the default.",
      annotations: { readOnlyHint: true },
    },
    async () => {
      const list = Object.entries(cfg.destinations).map(([id, d]) => ({ id, type: d.type, label: d.label ?? id }));
      return {
        ...text(
          list.map((d) => `- ${d.id}${d.id === cfg.defaultDestination ? " (default)" : ""}: ${d.label} [${d.type}]`).join("\n"),
        ),
        structuredContent: { default: cfg.defaultDestination, askDestination: cfg.askDestination, destinations: list },
      };
    },
  );

  registerAppTool(
    server,
    "request_secret",
    {
      title: "Ask the user for a secret",
      description:
        "Show the user a masked input (like a terminal password prompt) for one secret, and store what they type in a destination on their device. " +
        "Use this for API keys, tokens and passwords instead of asking for them in chat. You never see the value; you get back where it was stored. " +
        "Omit `destination` to let the user pick (or use their default). Call once per secret.",
      inputSchema: {
        name: z
          .string()
          .regex(/^[A-Za-z_][A-Za-z0-9_]{0,127}$/)
          .describe("Env-var style name, e.g. STRIPE_SECRET_KEY. Used as the .env key / item title."),
        description: z
          .string()
          .max(500)
          .optional()
          .describe("Shown to the user: what this is for and where to find it, e.g. 'Stripe test secret key (Dashboard → Developers → API keys)'."),
        destination: z.string().optional().describe("Destination id from list_secret_destinations. Omit to let the user choose."),
        envFile: z
          .string()
          .optional()
          .describe("dotenv destinations only: write to this project's .env instead (must be allowed by the user's config)."),
        keyboard: z
          .enum(["numeric", "text"])
          .optional()
          .describe("Use numeric for PINs and numeric codes: phones open the number pad. The field stays masked."),
      },
      annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
      _meta: { ui: { resourceUri: UI_URI, visibility: ["model"] } },
    },
    async (args: { name: string; description?: string; destination?: string; envFile?: string; keyboard?: "numeric" | "text" }, ctx: any) => {
      // Re-entry after a 2026-07-28 URL-mode elicitation round trip.
      const rs = typeof ctx?.mcpReq?.requestState === "function" ? ctx.mcpReq.requestState() : ctx?.mcpReq?.requestState;
      const resumed = verifyState(rs);
      if (resumed && manager.get(resumed)) return finishOrPending(resumed, args.name);

      const { boot, uiToken } = await manager.create(args);
      const method = await pickMethod(ctx);
      const where = boot.showDestinationPicker
        ? "they choose where it goes"
        : `it goes to "${boot.selectedDestination}"`;

      if (method === "chat") {
        return {
          ...text(
            `A masked input for ${boot.name} is shown in the chat; ${where}. ` +
              `Call wait_for_secret with requestId "${boot.requestId}" to learn when it is stored. Do not ask the user to paste it.`,
          ),
          structuredContent: { status: "awaiting_input", mode: "chat", ...boot },
          _meta: { "hushbox/uiToken": uiToken },
        };
      }

      if (method === "url") {
        const url = await page.urlFor(boot.requestId, uiToken);
        const message = `Enter ${boot.name} in a private local page${boot.description ? ` (${boot.description})` : ""}.`;
        try {
          // 2025-era clients: push-style URL elicitation.
          const r = await ctx.mcpReq.elicitInput({ mode: "url", message, url, elicitationId: boot.requestId });
          if (r?.action !== "accept") {
            manager.cancel(boot.requestId);
            return resultFor({ status: "cancelled", name: boot.name });
          }
          return finishOrPending(boot.requestId, boot.name);
        } catch {
          // 2026-07-28 clients: multi-round-trip input_required result.
          return inputRequired({
            inputRequests: { secret: inputRequired.elicitUrl({ message, url }) },
            requestState: signState(boot.requestId),
          });
        }
      }

      if (method === "native") {
        let destId = boot.selectedDestination;
        if (boot.showDestinationPicker) {
          const labels = boot.destinations.map((d) => d.label);
          const chosen = await nativeChoose("hushbox", `Where should ${boot.name} be saved?`, labels);
          if (!chosen) {
            manager.cancel(boot.requestId);
            return resultFor({ status: "cancelled", name: boot.name });
          }
          destId = boot.destinations.find((d) => d.label === chosen)?.id ?? destId;
        }
        for (let attempt = 0; attempt < 3; attempt++) {
          const msg = `${boot.name}${boot.description ? `\n${boot.description}` : ""}\n\nThe agent will not see this value.`;
          let value = await nativePrompt("hushbox", msg);
          if (value === null) {
            manager.cancel(boot.requestId);
            return resultFor({ status: "cancelled", name: boot.name });
          }
          if (boot.requireConfirmation) {
            const again = await nativePrompt("hushbox", `Type ${boot.name} again to confirm`);
            if (again !== value) continue;
          }
          try {
            const o = await manager.submitPlain(boot.requestId, destId, value);
            return resultFor(o);
          } catch (err) {
            return { ...text(`Could not store ${boot.name}: ${(err as Error).message}`), isError: true };
          } finally {
            value = "";
          }
        }
        manager.cancel(boot.requestId);
        return { ...text(`The two entries for ${boot.name} didn't match.`), isError: true };
      }

      // browser
      const url = await page.urlFor(boot.requestId, uiToken);
      await page.open(url);
      const o = await manager.wait(boot.requestId, WAIT_SLICE_MS);
      if (o) return resultFor(o);
      return {
        ...text(
          `Opened a private page in the user's browser to enter ${boot.name}. Call wait_for_secret with requestId "${boot.requestId}" to keep waiting.`,
        ),
        structuredContent: { status: "pending", requestId: boot.requestId, name: boot.name },
      };
    },
  );

  server.registerTool(
    "wait_for_secret",
    {
      title: "Wait for a secret to be stored",
      description: "Wait (up to ~100 s per call) until the user has entered and stored the secret from request_secret. Returns where it was stored, or that they cancelled.",
      inputSchema: { requestId: z.string().uuid() },
      annotations: { readOnlyHint: true },
    },
    async ({ requestId }: { requestId: string }) => {
      const name = manager.nameOf(requestId);
      if (!name) return { ...text("Unknown or expired requestId."), isError: true };
      return finishOrPending(requestId, name);
    },
  );

  registerAppTool(
    server,
    "submit_secret",
    {
      title: "Submit encrypted secret (UI only)",
      description: "Called by the masked input card. Not for the model.",
      inputSchema: {
        requestId: z.string().uuid(),
        token: z.string(),
        destinationId: z.string(),
        payload: z.object({ epk: z.string(), iv: z.string(), ct: z.string() }),
      },
      _meta: { ui: { resourceUri: UI_URI, visibility: ["app"] } },
    },
    async (a: { requestId: string; token: string; destinationId: string; payload: { epk: string; iv: string; ct: string } }) => {
      if (!manager.checkToken(a.requestId, a.token)) return { ...text("Invalid or expired request."), isError: true };
      try {
        const o = await manager.submit(a.requestId, a.destinationId, a.payload);
        return { ...text(describeOutcome(o)), structuredContent: { ok: true, outcome: o } };
      } catch (err) {
        return { ...text((err as Error).message), structuredContent: { ok: false, error: (err as Error).message }, isError: true };
      }
    },
  );

  registerAppTool(
    server,
    "secret_request_status",
    {
      title: "Secret request status (UI only)",
      description: "Called by the masked input card to show the current state. Not for the model.",
      inputSchema: { requestId: z.string().uuid(), waitMs: z.number().int().min(0).max(25_000).optional() },
      annotations: { readOnlyHint: true },
      _meta: { ui: { resourceUri: UI_URI, visibility: ["app"] } },
    },
    async (a: { requestId: string; waitMs?: number }) => {
      // No token: only non-secret metadata the model already sees is returned.
      if (a.waitMs && manager.status(a.requestId).state === "pending") await manager.wait(a.requestId, a.waitMs).catch(() => null);
      const st = manager.status(a.requestId);
      return { ...text(st.state), structuredContent: { ...st } };
    },
  );

  registerAppTool(
    server,
    "cancel_secret_request",
    {
      title: "Cancel secret request (UI only)",
      description: "Called by the masked input card when the user cancels.",
      inputSchema: { requestId: z.string().uuid(), token: z.string() },
      _meta: { ui: { resourceUri: UI_URI, visibility: ["app"] } },
    },
    async (a: { requestId: string; token: string }) => {
      if (manager.checkToken(a.requestId, a.token)) manager.cancel(a.requestId);
      return text("cancelled");
    },
  );

  /* ------------------------------------------------------------ reveal */

  const reveals = manager.reveals;

  registerAppTool(
    server,
    "show_secret",
    {
      title: "Show a stored secret to the user",
      description:
        "Show the user a card where they can reveal (and copy) a secret stored via hushbox, after entering their hushbox PIN. " +
        "Use it only when the user asks to see or copy a secret. You never receive the value. Fails if the user hasn't turned showing secrets on.",
      inputSchema: {
        name: z.string().regex(/^[A-Za-z_][A-Za-z0-9_]{0,127}$/).describe("The secret's name, e.g. STRIPE_SECRET_KEY."),
        destination: z.string().optional().describe("Destination id it is stored in. Usually omit: hushbox finds it (where it last stored it, else a lookup in the destinations allowed for showing)."),
        envFile: z.string().optional().describe("dotenv destinations only: the project .env it was written to."),
      },
      annotations: { readOnlyHint: true, openWorldHint: false },
      _meta: { ui: { resourceUri: UI_URI, visibility: ["model"] } },
    },
    async (args: { name: string; destination?: string; envFile?: string }, ctx: any) => {
      let created;
      try {
        created = await reveals.create(args);
      } catch (err) {
        return { ...text((err as Error).message), isError: true };
      }
      const { boot, uiToken } = created;
      const method = await pickMethod(ctx);
      const gate = boot.approval === "pin" ? "after they enter their hushbox PIN" : "after they approve it on their computer";
      if (method === "chat") {
        return {
          ...text(`Showing a card where the user can reveal ${boot.name} (${boot.destinationLabel}) ${gate}. The value is not shared with you; don't ask for it.`),
          structuredContent: { status: "awaiting_user", mode: "chat", ...boot },
          _meta: { "hushbox/uiToken": uiToken },
        };
      }
      if (opts.remote) return { ...text("This client can't render the hushbox card, so the secret can't be shown here."), isError: true };
      // No card in this client (e.g. a terminal): same card on a private local page.
      const url = await page.urlFor(boot.requestId, uiToken);
      await page.open(url);
      return {
        ...text(`Opened a private page in the user's browser where they can reveal ${boot.name} ${gate}. The value is not shared with you.`),
        structuredContent: { status: "awaiting_user", mode: "browser", ...boot },
      };
    },
  );

  registerAppTool(
    server,
    "reveal_secret_value",
    {
      title: "Reveal secret (UI only)",
      description: "Called by the card after the user enters their PIN. Returns the value sealed to the card's key. Not for the model.",
      inputSchema: {
        requestId: z.string().uuid(),
        token: z.string(),
        uiPublicKey: z.string().max(200),
        pin: z.object({ epk: z.string(), iv: z.string(), ct: z.string() }).optional(),
      },
      _meta: { ui: { resourceUri: UI_URI, visibility: ["app"] } },
    },
    async (a: { requestId: string; token: string; uiPublicKey: string; pin?: { epk: string; iv: string; ct: string } }) => {
      try {
        const sealed = await reveals.reveal({ ...a, client: opts.remote ? "remote" : "local" });
        return { ...text("revealed"), structuredContent: { ok: true, sealed } };
      } catch (err) {
        return { ...text((err as Error).message), structuredContent: { ok: false, error: (err as Error).message }, isError: true };
      }
    },
  );

  registerAppTool(
    server,
    "reveal_status",
    {
      title: "Reveal card status (UI only)",
      description: "Called by the reveal card to show whether it was already used. Not for the model.",
      inputSchema: { requestId: z.string().uuid() },
      annotations: { readOnlyHint: true },
      _meta: { ui: { resourceUri: UI_URI, visibility: ["app"] } },
    },
    async (a: { requestId: string }) => {
      const st = reveals.status(a.requestId);
      return { ...text(st.state), structuredContent: { ...st } };
    },
  );

  server.registerTool(
    "list_stored_secrets",
    {
      title: "List secrets stored via hushbox",
      description: "Names and locations of secrets the user stored through hushbox on this device. Never includes values.",
      annotations: { readOnlyHint: true },
    },
    async () => {
      const idx = readIndex();
      return {
        ...text(idx.length ? idx.map((e) => `- ${e.name} → ${e.reference} (${e.updatedAt})`).join("\n") : "Nothing stored yet."),
        structuredContent: { secrets: idx },
      };
    },
  );

  return { server, manager, page };
}
