/**
 * The masked input card, described in A2UI and rendered with the Lit renderer.
 *
 * Runs in two places:
 *  - inside the chat, as an MCP App (Claude Desktop, claude.ai and other MCP Apps hosts)
 *  - as a local page on 127.0.0.1 (URL elicitation / browser fallback)
 *
 * The value is read straight from the A2UI data model when the user presses
 * Save, encrypted with the server's per-request public key, and sent as
 * ciphertext. It is never put into an A2UI action payload, so nothing that
 * relays actions to an agent can see it.
 */
import { MessageProcessor } from "@a2ui/web_core";
import { basicCatalog } from "@a2ui/web_core/catalogs/basic/v1";
import { Context } from "@a2ui/lit";
import { renderMarkdown } from "@a2ui/markdown-it";
import { ContextProvider } from "@lit/context";
import { App, applyDocumentTheme, applyHostFonts, applyHostStyleVariables } from "@modelcontextprotocol/ext-apps";
import { decryptFromUi, encryptForServer, generateKeyPair, type EncryptedPayload } from "../crypto.js";
import type { BootInfo, RequestStatus } from "../requests.js";
import type { RevealBoot } from "../reveal.js";

type Boot = BootInfo & { mode?: string; transport?: "http" };

interface Transport {
  submit(destinationId: string, payload: EncryptedPayload): Promise<{ ok: boolean; error?: string; reference?: string }>;
  cancel(): Promise<void>;
  /** Current state; with waitMs > 0 it long-polls until the state changes or the time is up. */
  status(waitMs: number): Promise<RequestStatus>;
}

let stopped = false; // set on app teardown so the poll loop ends

const SURFACE = "hushbox";
const root = document.getElementById("app")!;
// Lets A2UI Text render "### heading" etc. (markdown-it + DOMPurify).
new ContextProvider(root, { context: Context.markdown as any, initialValue: renderMarkdown as any });

function status(msg: string) {
  root.replaceChildren(); root.insertAdjacentHTML("beforeend", `<div class="hb-status">${msg.replace(/[<&]/g, (c) => (c === "<" ? "&lt;" : "&amp;"))}</div>`);
}

function httpTransport(boot: Boot): Transport {
  const token = new URLSearchParams(location.hash.slice(1)).get("t") ?? "";
  history.replaceState(null, "", location.pathname); // drop the token from the address bar
  const post = (path: string, body: unknown) =>
    fetch(`/r/${boot.requestId}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }).then((r) => r.json());
  return {
    async submit(destinationId, payload) {
      const r = await post("/submit", { token, destinationId, payload });
      return r.ok ? { ok: true, reference: r.outcome?.reference } : { ok: false, error: r.error };
    },
    async cancel() {
      await post("/cancel", { token });
    },
    status: (waitMs) => fetch(`/r/${boot.requestId}/status?waitMs=${waitMs}`).then((r) => r.json()),
  };
}

function appTransport(app: App, boot: Boot, token: string): Transport {
  return {
    async submit(destinationId, payload) {
      const r: any = await app.callServerTool({
        name: "submit_secret",
        arguments: { requestId: boot.requestId, token, destinationId, payload },
      });
      const sc = r?.structuredContent ?? {};
      return sc.ok ? { ok: true, reference: sc.outcome?.reference } : { ok: false, error: sc.error ?? "Could not store it." };
    },
    async cancel() {
      await app.callServerTool({ name: "cancel_secret_request", arguments: { requestId: boot.requestId, token } });
    },
    async status(waitMs) {
      const r: any = await app.callServerTool({ name: "secret_request_status", arguments: { requestId: boot.requestId, waitMs } });
      return (r?.structuredContent ?? { state: "unknown" }) as RequestStatus;
    },
  };
}


/* ---------------------------------------------------------------- keyboard */

/**
 * A2UI's TextField has no keyboard hint, so set `inputmode` on the rendered
 * <input> (inside Lit shadow roots) ourselves. A masked field stays masked;
 * only the phone keyboard changes. Re-applied on a short timer because Lit can
 * re-create the element when components update.
 */
let keyboardMode: () => "numeric" | "text" | undefined = () => undefined;
function deepInputs(n: Node, out: HTMLInputElement[] = []): HTMLInputElement[] {
  if (n instanceof HTMLInputElement) out.push(n);
  if (n instanceof Element && n.shadowRoot) deepInputs(n.shadowRoot, out);
  n.childNodes.forEach((c) => deepInputs(c, out));
  return out;
}
setInterval(() => {
  const mode = keyboardMode();
  for (const el of deepInputs(root)) {
    if (mode === "numeric") {
      if (el.inputMode !== "numeric") {
        el.inputMode = "numeric";
        el.setAttribute("pattern", "[0-9]*");
        el.setAttribute("autocomplete", "off");
        el.dataset.hbKbd = "1";
      }
    } else if (el.dataset.hbKbd) {
      el.removeAttribute("inputmode");
      el.removeAttribute("pattern");
      delete el.dataset.hbKbd;
    }
  }
}, 250);

/* ------------------------------------------------------------ A2UI surface */

/** The value field; `visible` switches the A2UI variant between obscured and plain text. */
function secretField(visible: boolean) {
  return {
    id: "secret",
    component: "TextField",
    label: "Value",
    placeholder: visible ? "Paste or type" : "Paste or type — input is hidden",
    variant: visible ? "shortText" : "obscured",
    value: { "@path": "/secret" },
    weight: 1,
  };
}

function cardMessages(boot: Boot) {
  const destLabel = boot.destinations.find((d) => d.id === boot.selectedDestination)?.label ?? boot.selectedDestination;
  const children = ["title"];
  const components: any[] = [
    { id: "root", component: "Card", child: "col" },
    { id: "title", component: "Text", text: `**${boot.name}**`, variant: "body" },
  ];
  if (boot.description) {
    children.push("desc");
    components.push({ id: "desc", component: "Text", text: boot.description, variant: "body" });
  }
  children.push("secretrow");
  components.push(
    { id: "secretrow", component: "Row", children: ["secret", "eye"], align: "end" },
    secretField(false),
    { id: "eye_t", component: "Text", text: { "@path": "/eyeLabel" } },
    { id: "eye", component: "Button", child: "eye_t", variant: "borderless", action: { event: { name: "toggle-visible", context: {} } } },
  );
  if (boot.requireConfirmation) {
    children.push("confirm");
    components.push({
      id: "confirm",
      component: "TextField",
      label: "Confirm value",
      variant: "obscured", // stays masked even when the main field is shown
      value: { "@path": "/confirm" },
    });
  }
  if (boot.showDestinationPicker) {
    children.push("dest");
    components.push({
      id: "dest",
      component: "ChoicePicker",
      label: "Save to",
      variant: "mutuallyExclusive",
      displayStyle: "chips",
      options: boot.destinations.map((d) => ({ label: d.label, value: d.id })),
      value: { "@path": "/destination" },
    });
  } else {
    children.push("destfixed");
    components.push({ id: "destfixed", component: "Text", text: `Saves to: ${destLabel}`, variant: "caption" });
  }
  if (boot.envFile) {
    children.push("envfile");
    components.push({ id: "envfile", component: "Text", text: `File: ${boot.envFile}`, variant: "caption" });
  }
  children.push("note", "buttons", "status");
  components.push(
    {
      id: "note",
      component: "Text",
      text: "Encrypted on this card and stored on your device. The AI never sees this value.",
      variant: "caption",
    },
    { id: "buttons", component: "Row", children: ["cancel", "save"], justify: "end" },
    { id: "cancel_t", component: "Text", text: "Cancel" },
    { id: "cancel", component: "Button", child: "cancel_t", variant: "borderless", checks: [{ condition: { "@path": "/idle" } }], action: { event: { name: "cancel", context: {} } } },
    { id: "save_t", component: "Text", text: { "@path": "/saveLabel" } },
    {
      id: "save",
      component: "Button",
      child: "save_t",
      variant: "primary",
      // Disabled (and relabelled) while a save is in flight, so a tap gets instant feedback.
      checks: [{ condition: { "@path": "/idle" }, message: "Saving…" }],
      // Deliberately no data in the context: the value never travels in an action.
      action: { event: { name: "save", context: {} } },
    },
    { id: "status", component: "Text", text: { "@path": "/status" }, variant: "caption" },
  );
  components.splice(1, 0, { id: "col", component: "Column", children });

  return [
    { version: "1.0", createSurface: { surfaceId: SURFACE, catalogId: basicCatalog.id } },
    { version: "1.0", updateComponents: { surfaceId: SURFACE, components } },
    {
      version: "1.0",
      updateDataModel: {
        surfaceId: SURFACE,
        value: { secret: "", confirm: "", destination: [boot.selectedDestination], status: "", idle: true, saveLabel: "Save secret", eyeLabel: "Show" },
      },
    },
  ];
}

function doneMessages(title: string, detail: string, create = false) {
  return [
    ...(create ? [{ version: "1.0", createSurface: { surfaceId: SURFACE, catalogId: basicCatalog.id } }] : []),
    {
      version: "1.0",
      updateComponents: {
        surfaceId: SURFACE,
        components: [
          { id: "root", component: "Card", child: "col" },
          { id: "col", component: "Column", children: ["title", "detail"] },
          { id: "title", component: "Text", text: `**${title}**`, variant: "body" },
          { id: "detail", component: "Text", text: detail, variant: "caption" },
        ],
      },
    },
    // Wipe everything the user typed from the model.
    { version: "1.0", updateDataModel: { surfaceId: SURFACE, value: { secret: "", confirm: "", status: "" } } },
  ];
}

/** Title and detail for a finished request. */
function describeDone(boot: Boot, st: RequestStatus): [string, string] {
  if (st.state === "stored" && st.outcome.status === "stored") {
    const o = st.outcome;
    return [`✓ ${boot.name} saved`, `${boot.destinations.find((d) => d.id === o.destination)?.label ?? o.destination} · ${o.reference}`];
  }
  if (st.state === "cancelled") return ["Cancelled", `${boot.name} was not saved.`];
  if (st.state === "expired") return ["Expired", `The request for ${boot.name} timed out. Ask the agent again.`];
  return ["This request is no longer active.", ""];
}

function mount(boot: Boot, transport: Transport, opts: { done?: [string, string]; onDone?: (text: string) => void } = {}) {
  keyboardMode = () => (boot.keyboard === "numeric" ? "numeric" : undefined);
  let busy = false;
  let finished = false;
  const read = (path: string) => {
    const s: any = processor.getSurface(SURFACE)?.dataModel.getSignal(path);
    return s?.peek ? s.peek() : s?.value;
  };
  const set = (path: string, value: unknown) =>
    processor.processMessages([{ version: "1.0", updateDataModel: { surfaceId: SURFACE, path, value } } as any]);
  const setStatus = (t: string) => set("/status", t);
  const setBusy = (b: boolean) => {
    busy = b;
    set("/idle", !b);
    set("/saveLabel", b ? "Saving…" : "Save secret");
  };

  let visible = false;
  const processor = new MessageProcessor([basicCatalog], async (action) => {
    if (action.name === "toggle-visible") {
      visible = !visible;
      processor.processMessages([{ version: "1.0", updateComponents: { surfaceId: SURFACE, components: [secretField(visible)] } } as any]);
      set("/eyeLabel", visible ? "Hide" : "Show");
      return;
    }
    if (busy) return;
    if (action.name === "cancel") {
      busy = true;
      await transport.cancel().catch(() => undefined);
      finished = true;
      processor.processMessages(doneMessages("Cancelled", `${boot.name} was not saved.`) as any);
      opts.onDone?.(`The user cancelled entering ${boot.name}.`);
      return;
    }
    if (action.name !== "save") return;
    let value = String(read("/secret") ?? "");
    if (!value) return setStatus("Enter a value first.");
    if (boot.requireConfirmation && value !== String(read("/confirm") ?? "")) return setStatus("The two values don't match.");
    const sel = read("/destination");
    const destinationId = (Array.isArray(sel) ? sel[0] : sel) || boot.selectedDestination;
    setBusy(true);
    setStatus("Encrypting and saving… this can take up to a minute.");
    try {
      const payload = await encryptForServer(boot.publicKey, boot.requestId, value);
      value = "";
      const r = await transport.submit(destinationId, payload);
      if (r.ok) {
        const label = boot.destinations.find((d) => d.id === destinationId)?.label ?? destinationId;
        finished = true;
        processor.processMessages(doneMessages(`✓ ${boot.name} saved`, `${label} · ${r.reference ?? ""}`) as any);
        opts.onDone?.(`${boot.name} was stored in ${label} (${r.reference ?? "no reference"}). The value was not shared with you.`);
      } else {
        setBusy(false);
        setStatus(`Not saved: ${r.error}. You can fix it and try again.`);
      }
    } catch (e) {
      setBusy(false);
      setStatus(`Not saved: ${(e as Error).message}`);
    }
  });

  processor.onSurfaceCreated((surface) => {
    const el = document.createElement("a2ui-surface") as any;
    el.surface = surface;
    root.replaceChildren(el);
  });
  if (opts.done) {
    processor.processMessages(doneMessages(opts.done[0], opts.done[1], true) as any);
    return;
  }
  processor.processMessages(cardMessages(boot) as any);

  // Live: if the request finishes elsewhere (other device, expiry, the model), switch to the done state.
  (async () => {
    while (!finished && !stopped) {
      try {
        const st = await transport.status(25_000);
        if (finished || stopped) return;
        if (st.state !== "pending") {
          finished = true;
          processor.processMessages(doneMessages(...describeDone(boot, st)) as any);
          return;
        }
      } catch {
        await new Promise((r) => setTimeout(r, 5000)); // back off, don't spin
      }
    }
  })();
}

/** Decide what to show first: done state if the request already finished, else the input card. */
async function start(boot: Boot, transport: Transport, onDone?: (text: string) => void, canSubmit = true) {
  const expired = Date.parse(boot.expiresAt) < Date.now();
  if (expired) return mount(boot, transport, { done: describeDone(boot, { state: "expired", outcome: { status: "expired", name: boot.name } }) });
  status("Loading…");
  const st = await transport.status(0).catch((): RequestStatus => ({ state: "pending" }));
  if (st.state === "pending" && !canSubmit)
    // A reloaded card may come back without its one-time token, so it can show state but not take input.
    return mount(boot, transport, { done: [`Still waiting for ${boot.name}`, "Ask Claude to show a new card to enter it."] });
  if (st.state === "pending") return mount(boot, transport, { onDone });
  mount(boot, transport, { done: describeDone(boot, st) });
}


/* ------------------------------------------------------------- reveal card */

interface RevealTransport {
  reveal(uiPublicKey: string, pin?: EncryptedPayload): Promise<{ ok: boolean; sealed?: EncryptedPayload; error?: string }>;
  status(): Promise<{ state: string }>;
}

function revealHttpTransport(boot: RevealBoot): RevealTransport {
  const token = new URLSearchParams(location.hash.slice(1)).get("t") ?? "";
  history.replaceState(null, "", location.pathname);
  return {
    reveal: (uiPublicKey, pin) =>
      fetch(`/r/${boot.requestId}/reveal`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token, uiPublicKey, pin }),
      }).then((r) => r.json()),
    status: () => fetch(`/r/${boot.requestId}/status`).then((r) => r.json()),
  };
}

function revealAppTransport(app: App, boot: RevealBoot, token: string): RevealTransport {
  return {
    async reveal(uiPublicKey, pin) {
      const r: any = await app.callServerTool({
        name: "reveal_secret_value",
        arguments: { requestId: boot.requestId, token, uiPublicKey, ...(pin ? { pin } : {}) },
      });
      return r?.structuredContent ?? { ok: false, error: "No response." };
    },
    async status() {
      const r: any = await app.callServerTool({ name: "reveal_status", arguments: { requestId: boot.requestId } });
      return r?.structuredContent ?? { state: "unknown" };
    },
  };
}

function revealComponents(boot: RevealBoot, phase: "locked" | "shown", visible: boolean) {
  const sub = `${boot.destinationLabel}${boot.reference ? ` · ${boot.reference}` : ""}`;
  const col = ["title", "sub"];
  const comps: any[] = [
    { id: "root", component: "Card", child: "col" },
    { id: "title", component: "Text", text: `**${boot.name}**`, variant: "body" },
    { id: "sub", component: "Text", text: sub, variant: "caption" },
  ];
  if (phase === "locked") {
    if (boot.approval === "pin") {
      col.push("pinrow");
      comps.push(
        { id: "pinrow", component: "Row", children: ["pin", "kbd"], align: "end" },
        { id: "pin", component: "TextField", label: "hushbox PIN", variant: "obscured", value: { "@path": "/pin" }, weight: 1 },
        { id: "kbd_t", component: "Text", text: { "@path": "/kbdLabel" } },
        { id: "kbd", component: "Button", child: "kbd_t", variant: "borderless", action: { event: { name: "toggle-kbd", context: {} } } },
      );
    }
    col.push("buttons");
    comps.push(
      { id: "buttons", component: "Row", children: ["show"], justify: "end" },
      { id: "show_t", component: "Text", text: { "@path": "/showLabel" } },
      {
        id: "show",
        component: "Button",
        child: "show_t",
        variant: "primary",
        checks: [{ condition: { "@path": "/idle" }, message: "Checking…" }],
        action: { event: { name: "reveal", context: {} } },
      },
    );
  } else {
    col.push("value", "buttons");
    comps.push(
      { id: "value", component: "TextField", label: "Value", variant: visible ? "shortText" : "obscured", value: { "@path": "/value" } },
      { id: "buttons", component: "Row", children: ["copy", "toggle"], justify: "end" },
      { id: "copy_t", component: "Text", text: "Copy" },
      { id: "copy", component: "Button", child: "copy_t", variant: "borderless", action: { event: { name: "copy", context: {} } } },
      { id: "toggle_t", component: "Text", text: visible ? "Hide" : "Show" },
      { id: "toggle", component: "Button", child: "toggle_t", variant: "primary", action: { event: { name: "toggle", context: {} } } },
    );
  }
  col.push("note", "status");
  comps.push(
    {
      id: "note",
      component: "Text",
      text: "Decrypted only in this card. The AI never sees this value.",
      variant: "caption",
    },
    { id: "status", component: "Text", text: { "@path": "/status" }, variant: "caption" },
  );
  comps.splice(1, 0, { id: "col", component: "Column", children: col });
  return comps;
}

function mountReveal(boot: RevealBoot, transport: RevealTransport, opts: { done?: [string, string]; onViewed?: (t: string) => void } = {}) {
  let busy = false;
  let value = "";
  let visible = false;
  let pinMode: "numeric" | "text" = boot.pinKeyboard ?? "numeric";
  let phase: "locked" | "shown" = "locked";
  keyboardMode = () => (phase === "locked" && boot.approval === "pin" ? pinMode : undefined);
  let hideTimer: ReturnType<typeof setInterval> | undefined;
  const read = (path: string) => {
    const sig: any = processor.getSurface(SURFACE)?.dataModel.getSignal(path);
    return sig?.peek ? sig.peek() : sig?.value;
  };
  const set = (path: string, v: unknown) =>
    processor.processMessages([{ version: "1.0", updateDataModel: { surfaceId: SURFACE, path, value: v } } as any]);
  const render = (phase: "locked" | "shown") =>
    processor.processMessages([{ version: "1.0", updateComponents: { surfaceId: SURFACE, components: revealComponents(boot, phase, visible) } } as any]);
  const wipe = (title: string, detail: string) => {
    if (hideTimer) clearInterval(hideTimer);
    value = "";
    set("/value", "");
    processor.processMessages(doneMessages(title, detail) as any);
    processor.processMessages([{ version: "1.0", updateDataModel: { surfaceId: SURFACE, value: {} } } as any]);
  };

  const processor = new MessageProcessor([basicCatalog], async (action) => {
    if (action.name === "toggle-kbd") {
      pinMode = pinMode === "numeric" ? "text" : "numeric";
      set("/kbdLabel", pinMode === "numeric" ? "ABC" : "123");
      return;
    }
    if (action.name === "toggle" && value) {
      visible = !visible;
      render("shown");
      return;
    }
    if (action.name === "copy" && value) {
      try {
        await navigator.clipboard.writeText(value);
        set("/status", "Copied. Your clipboard isn't cleared automatically.");
      } catch {
        set("/status", "This app doesn't allow copying here. Show the value and select it instead.");
      }
      return;
    }
    if (action.name !== "reveal" || busy) return;
    let pin = String(read("/pin") ?? "");
    if (boot.approval === "pin" && !pin) return set("/status", "Enter your hushbox PIN.");
    busy = true;
    set("/idle", false);
    set("/showLabel", "Checking…");
    set("/status", boot.approval === "device" ? "Approve it on your computer…" : "");
    try {
      const kp = await generateKeyPair();
      const pinPayload = boot.approval === "pin" ? await encryptForServer(boot.publicKey, boot.requestId, pin) : undefined;
      pin = "";
      set("/pin", "");
      const r = await transport.reveal(kp.publicKeyB64, pinPayload);
      if (!r.ok || !r.sealed) {
        busy = false;
        set("/idle", true);
        set("/showLabel", "Show secret");
        set("/status", r.error ?? "Couldn't show it.");
        return;
      }
      value = await decryptFromUi(kp.privateKey, boot.requestId, r.sealed);
      phase = "shown";
      set("/value", value);
      visible = true;
      render("shown");
      opts.onViewed?.(`The user viewed ${boot.name} in the hushbox card. The value was not shared with you.`);
      let left = boot.autoHideSeconds;
      set("/status", `Hides in ${left} s`);
      hideTimer = setInterval(() => {
        left -= 1;
        if (left <= 0) wipe(`${boot.name} hidden`, "Cleared from this card. Ask Claude to show it again if you need it.");
        else set("/status", `Hides in ${left} s`);
      }, 1000);
    } catch (e) {
      busy = false;
      set("/idle", true);
      set("/showLabel", "Show secret");
      set("/status", (e as Error).message);
    }
  });

  processor.onSurfaceCreated((surface) => {
    const el = document.createElement("a2ui-surface") as any;
    el.surface = surface;
    root.replaceChildren(el);
  });
  if (opts.done) {
    processor.processMessages(doneMessages(opts.done[0], opts.done[1], true) as any);
    return;
  }
  processor.processMessages([
    { version: "1.0", createSurface: { surfaceId: SURFACE, catalogId: basicCatalog.id } },
    { version: "1.0", updateComponents: { surfaceId: SURFACE, components: revealComponents(boot, "locked", false) } },
    {
      version: "1.0",
      updateDataModel: {
        surfaceId: SURFACE,
        value: {
          pin: "",
          value: "",
          idle: true,
          showLabel: "Show secret",
          kbdLabel: (boot.pinKeyboard ?? "numeric") === "numeric" ? "ABC" : "123",
          status: boot.approval === "device" ? "You'll be asked to approve this on your computer." : "",
        },
      },
    },
  ] as any);
  // Wipe on teardown / tab hide.
  addEventListener("pagehide", () => {
    value = "";
  });
}

async function startReveal(boot: RevealBoot, transport: RevealTransport, onViewed?: (t: string) => void, canReveal = true) {
  if (Date.parse(boot.expiresAt) < Date.now()) return mountReveal(boot, transport, { done: ["Expired", `Ask Claude to show ${boot.name} again.`] });
  const st = await transport.status().catch(() => ({ state: "pending" }));
  if (st.state === "revealed") return mountReveal(boot, transport, { done: [`${boot.name} was shown`, "This card has been used. Ask Claude to show it again."] });
  if (st.state !== "pending" || !canReveal)
    return mountReveal(boot, transport, { done: ["This card is no longer active", `Ask Claude to show ${boot.name} again.`] });
  mountReveal(boot, transport, { onViewed });
}

/* --------------------------------------------------------------- bootstrap */

const httpBoot = (window as any).__HUSHBOX_BOOT__ as Boot | undefined;
if (httpBoot) {
  document.documentElement.classList.add("standalone");
  if ((httpBoot as any).kind === "reveal") {
    const rb = httpBoot as unknown as RevealBoot;
    startReveal(rb, revealHttpTransport(rb));
  } else start(httpBoot, httpTransport(httpBoot));
} else {
  status("Waiting for the request…");
  const app = new App({ name: "hushbox", version: "0.1.0" }, {}, { autoResize: true });
  app.ontoolresult = (params: any) => {
    const boot = params?.structuredContent as Boot | undefined;
    const token = params?._meta?.["hushbox/uiToken"] as string | undefined;
    if (!boot?.requestId) return;
    if ((boot as any).kind === "reveal") {
      if (boot.mode !== "chat") return status(`${boot.name} can be shown on a private page in your browser.`);
      const rb = boot as unknown as RevealBoot;
      startReveal(
        rb,
        revealAppTransport(app, rb, token ?? ""),
        (t) => app.updateModelContext({ content: [{ type: "text", text: t }] }).catch(() => undefined),
        !!token,
      );
      return;
    }
    if (boot.mode !== "chat") {
      status(`${boot.name ?? "The secret"} is being collected outside the chat (system dialog or browser).`);
      return;
    }
    start(
      boot,
      appTransport(app, boot, token ?? ""),
      (t) => app.updateModelContext({ content: [{ type: "text", text: t }] }).catch(() => undefined),
      !!token,
    );
  };
  app.onteardown = async () => {
    stopped = true;
    return {};
  };
  const applyHost = (ctx: any) => {
    if (ctx?.theme) {
      document.documentElement.dataset.theme = ctx.theme;
      applyDocumentTheme(ctx.theme);
    }
    if (ctx?.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
    if (ctx?.styles?.css?.fonts) applyHostFonts(ctx.styles.css.fonts);
  };
  app.onhostcontextchanged = applyHost;
  app.connect().then(() => applyHost(app.getHostContext()));
}
