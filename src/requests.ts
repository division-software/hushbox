import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { resolve } from "node:path";
import { destinationLabel, type Config } from "./config.js";
import { decryptFromUi, generateKeyPair, type EncryptedPayload } from "./crypto.js";
import { storeSecret } from "./backends/index.js";
import { assertSecretName, expandHome } from "./util.js";
import { RevealManager } from "./reveal.js";

export type Outcome =
  | { status: "stored"; name: string; destination: string; reference: string; note?: string }
  | { status: "cancelled"; name: string }
  | { status: "expired"; name: string };

export type RequestStatus =
  | { state: "pending" }
  | { state: "stored" | "cancelled" | "expired"; outcome: Outcome }
  | { state: "unknown" };

/** Everything the input UI needs. Contains nothing secret, so it is safe for the model to see. */
export interface BootInfo {
  requestId: string;
  name: string;
  description?: string;
  publicKey: string;
  destinations: { id: string; label: string; type: string }[];
  selectedDestination: string;
  showDestinationPicker: boolean;
  requireConfirmation: boolean;
  envFile?: string;
  /** "numeric": phones open the number pad (PINs, OTP codes). */
  keyboard?: "numeric";
  expiresAt: string;
}

interface Pending {
  boot: BootInfo;
  /** Capability token for whoever renders the input (UI iframe / local page). Never shown to the model. */
  uiToken: string;
  privateKey: CryptoKey;
  envFile?: string;
  outcome?: Outcome;
  lastError?: string;
  waiters: Array<(o: Outcome) => void>;
  timer: NodeJS.Timeout;
}

export class RequestManager {
  private pending = new Map<string, Pending>();
  // shortcut: finished outcomes (no key material) live in memory only, last 500; an agent restart makes them "unknown". Persist if that matters.
  private finished = new Map<string, Outcome>();
  /** show_secret requests live next to input requests so remote mode shares them across per-request servers. */
  readonly reveals: RevealManager;
  constructor(private cfg: Config) {
    this.reveals = new RevealManager(cfg);
  }

  get config() {
    return this.cfg;
  }

  async create(args: { name: string; description?: string; destination?: string; envFile?: string; keyboard?: "numeric" | "text" }) {
    assertSecretName(args.name);
    const cfg = this.cfg;
    if (args.destination && !cfg.destinations[args.destination]) {
      throw new Error(
        `Unknown destination "${args.destination}". Known: ${Object.keys(cfg.destinations).join(", ")}`,
      );
    }
    const selected = args.destination ?? cfg.defaultDestination;
    if (args.envFile && cfg.destinations[selected]?.type !== "dotenv") {
      throw new Error("envFile only applies to a dotenv destination.");
    }
    const destinations = Object.entries(cfg.destinations).map(([id, d]) => ({
      id,
      label: destinationLabel(id, d),
      type: d.type,
    }));
    const showDestinationPicker =
      destinations.length > 1 &&
      (cfg.askDestination === "always" || (cfg.askDestination === "when-unspecified" && !args.destination));

    const { privateKey, publicKeyB64 } = await generateKeyPair();
    const requestId = randomUUID();
    const ttl = cfg.timeoutSeconds * 1000;
    const boot: BootInfo = {
      requestId,
      name: args.name,
      description: args.description?.slice(0, 500),
      publicKey: publicKeyB64,
      destinations,
      selectedDestination: selected,
      showDestinationPicker,
      requireConfirmation: cfg.requireConfirmation,
      envFile: args.envFile ? resolve(expandHome(args.envFile)) : undefined,
      keyboard: args.keyboard === "numeric" ? "numeric" : undefined,
      expiresAt: new Date(Date.now() + ttl).toISOString(),
    };
    const p: Pending = {
      boot,
      uiToken: randomBytes(24).toString("base64url"),
      privateKey,
      envFile: args.envFile,
      waiters: [],
      timer: setTimeout(() => this.finish(requestId, { status: "expired", name: args.name }), ttl),
    };
    p.timer.unref();
    this.pending.set(requestId, p);
    return { boot, uiToken: p.uiToken };
  }

  get(requestId: string) {
    return this.pending.get(requestId);
  }

  checkToken(requestId: string, token: string | undefined): boolean {
    const p = this.pending.get(requestId);
    if (!p || !token) return false;
    const a = Buffer.from(p.uiToken);
    const b = Buffer.from(token);
    return a.length === b.length && timingSafeEqual(a, b);
  }

  /** Decrypt and store. Throws a user-facing error (without the value) if the backend fails, so the user can retry. */
  async submit(requestId: string, destinationId: string, payload: EncryptedPayload) {
    const p = this.pending.get(requestId);
    if (!p) throw new Error("This request no longer exists.");
    if (p.outcome) throw new Error(`This request is already ${p.outcome.status}.`);
    const allowed = p.boot.showDestinationPicker ? p.boot.destinations.map((d) => d.id) : [p.boot.selectedDestination];
    if (!allowed.includes(destinationId)) throw new Error("That destination isn't allowed for this request.");
    const dest = this.cfg.destinations[destinationId];

    let value = await decryptFromUi(p.privateKey, requestId, payload);
    try {
      if (value.length === 0) throw new Error("Empty value.");
      if (value.length > 64 * 1024) throw new Error("Value is larger than 64 KB.");
      const res = await storeSecret(destinationId, dest, {
        name: p.boot.name,
        value,
        description: p.boot.description,
        envFile: dest.type === "dotenv" ? p.envFile : undefined,
      });
      const outcome: Outcome = {
        status: "stored",
        name: p.boot.name,
        destination: destinationId,
        reference: res.reference,
        note: res.note,
      };
      this.finish(requestId, outcome);
      return outcome;
    } catch (err) {
      p.lastError = (err as Error).message;
      throw err;
    } finally {
      value = "";
    }
  }

  /** For input paths where the value is already in this process (native dialog). */
  async submitPlain(requestId: string, destinationId: string, value: string) {
    const { encryptForServer } = await import("./crypto.js");
    const p = this.pending.get(requestId);
    if (!p) throw new Error("This request no longer exists.");
    return this.submit(requestId, destinationId, await encryptForServer(p.boot.publicKey, requestId, value));
  }

  cancel(requestId: string) {
    const p = this.pending.get(requestId);
    if (p) this.finish(requestId, { status: "cancelled", name: p.boot.name });
  }

  /** Resolve with the outcome, or null if still pending after timeoutMs. */
  wait(requestId: string, timeoutMs: number): Promise<Outcome | null> {
    const done0 = this.finished.get(requestId);
    if (done0) return Promise.resolve(done0);
    const p = this.pending.get(requestId);
    if (!p) return Promise.reject(new Error("Unknown or expired requestId."));
    if (p.outcome) return Promise.resolve(p.outcome);
    return new Promise((res) => {
      const t = setTimeout(() => {
        p.waiters = p.waiters.filter((w) => w !== done);
        res(null);
      }, timeoutMs);
      const done = (o: Outcome) => {
        clearTimeout(t);
        res(o);
      };
      p.waiters.push(done);
    });
  }

  status(requestId: string): RequestStatus {
    const f = this.finished.get(requestId);
    if (f) return { state: f.status, outcome: f };
    const p = this.pending.get(requestId);
    if (!p) return { state: "unknown" };
    if (Date.now() > Date.parse(p.boot.expiresAt)) return { state: "expired", outcome: { status: "expired", name: p.boot.name } };
    return { state: "pending" };
  }

  /** Known to this manager, finished or not (for wait_for_secret). */
  has(requestId: string) {
    return this.pending.has(requestId) || this.finished.has(requestId);
  }

  nameOf(requestId: string) {
    return this.pending.get(requestId)?.boot.name ?? this.finished.get(requestId)?.name;
  }

  lastError(requestId: string) {
    return this.pending.get(requestId)?.lastError;
  }

  private finish(requestId: string, outcome: Outcome) {
    const p = this.pending.get(requestId);
    if (!p || p.outcome) return;
    p.outcome = outcome;
    this.finished.set(requestId, outcome);
    if (this.finished.size > 500) this.finished.delete(this.finished.keys().next().value!);
    clearTimeout(p.timer);
    for (const w of p.waiters) w(outcome);
    p.waiters = [];
    // Keep the finished record briefly so wait_for_secret can still read it, then drop the key material.
    setTimeout(() => this.pending.delete(requestId), 10 * 60 * 1000).unref();
  }
}

export function describeOutcome(o: Outcome): string {
  switch (o.status) {
    case "stored":
      return `Stored ${o.name} in "${o.destination}" → ${o.reference}${o.note ? ` (${o.note})` : ""}. The value was not shared with you.`;
    case "cancelled":
      return `The user cancelled entering ${o.name}.`;
    case "expired":
      return `The request for ${o.name} expired before the user entered it.`;
  }
}
