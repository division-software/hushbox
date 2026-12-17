/**
 * show_secret: reveal a stored value to the *user* in the card. The model only
 * ever learns that a card was shown.
 *
 * Threat model, in short: the card calls the app-only tool `reveal_secret_value`
 * with a fresh public key, and gets the value back sealed to that key. Hosts hide
 * app-only tools from the model, but the server can't verify that, and any
 * connected MCP client could call the tool with its own key. So every reveal is
 * gated by something only the person has:
 *   - pin:    the hushbox PIN, typed in the card, sent encrypted, checked here (scrypt)
 *   - device: an Allow/Deny dialog on the machine running hushbox
 * Plus: off by default, per-destination opt-in, one value per card, lockout after
 * repeated wrong PINs, and an audit log (names only).
 */
import { randomBytes, randomUUID, scrypt as scryptCb, timingSafeEqual } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { promisify } from "node:util";
import { destinationLabel, type Config } from "./config.js";
import { decryptFromUi, encryptForServer, generateKeyPair, type EncryptedPayload } from "./crypto.js";
import { canRead, readIndex, readSecret } from "./backends/index.js";
import { CONFIG_DIR, assertSecretName } from "./util.js";

const scrypt = promisify(scryptCb) as (pw: string, salt: Buffer, len: number, opts: object) => Promise<Buffer>;
const SCRYPT = { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const MAX_FAILS = 5;
const LOCK_MS = 15 * 60 * 1000;
const LOCK_PATH = join(CONFIG_DIR, "reveal-lock.json");
const AUDIT_PATH = join(CONFIG_DIR, "audit.log");

export async function hashPin(pin: string): Promise<string> {
  const salt = randomBytes(16);
  const h = await scrypt(pin.normalize("NFKC"), salt, 32, SCRYPT);
  return `scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt.toString("base64url")}$${h.toString("base64url")}`;
}

export async function verifyPin(pin: string, stored: string): Promise<boolean> {
  const [kind, N, r, p, salt, hash] = stored.split("$");
  if (kind !== "scrypt") return false;
  const expected = Buffer.from(hash, "base64url");
  const got = await scrypt(pin.normalize("NFKC"), Buffer.from(salt, "base64url"), expected.length, {
    N: Number(N),
    r: Number(r),
    p: Number(p),
    maxmem: SCRYPT.maxmem,
  });
  return got.length === expected.length && timingSafeEqual(got, expected);
}

interface LockState {
  fails: number;
  lockedUntil?: number;
}
function readLock(): LockState {
  try {
    return JSON.parse(readFileSync(LOCK_PATH, "utf8"));
  } catch {
    return { fails: 0 };
  }
}
function writeLock(s: LockState) {
  mkdirSync(CONFIG_DIR, { recursive: true, mode: 0o700 });
  writeFileSync(LOCK_PATH, JSON.stringify(s), { mode: 0o600 });
}
export function resetRevealLock() {
  writeLock({ fails: 0 });
}

function audit(entry: Record<string, unknown>) {
  try {
    mkdirSync(CONFIG_DIR, { recursive: true, mode: 0o700 });
    appendFileSync(AUDIT_PATH, JSON.stringify({ at: new Date().toISOString(), ...entry }) + "\n", { mode: 0o600 });
  } catch {
    /* audit is best effort */
  }
}

export interface RevealBoot {
  kind: "reveal";
  requestId: string;
  name: string;
  destinationId: string;
  destinationLabel: string;
  reference?: string;
  publicKey: string;
  approval: "pin" | "device";
  /** Keyboard for the PIN field on phones. */
  pinKeyboard: "numeric" | "text";
  autoHideSeconds: number;
  expiresAt: string;
}

interface PendingReveal {
  boot: RevealBoot;
  uiToken: string;
  privateKey: CryptoKey;
  envFile?: string;
  used: boolean;
  busy: boolean;
}

export type RevealStatus = { state: "pending" | "revealed" | "expired" | "unknown" };

export class RevealManager {
  private pending = new Map<string, PendingReveal>();
  constructor(
    private cfg: Config,
    /** Native Allow/Deny on this machine; injectable for tests. */
    private approveOnDevice: (prompt: string) => Promise<boolean> = defaultDeviceApproval,
  ) {}

  /**
   * Where a name can be revealed from, or a user-facing reason it can't.
   * Order: the destination the agent named → where hushbox last stored it →
   * a lookup in each destination allowed for reveal (default destination first),
   * so secrets saved outside hushbox are found too.
   */
  async resolve(name: string, destination?: string): Promise<{ destId: string; reference?: string }> {
    const r = this.cfg.reveal;
    if (!r.enabled) throw new Error("Showing secrets is turned off. The user can turn it on in a terminal with `hushbox reveal setup`.");
    if (r.approval === "pin" && !r.pinHash) throw new Error("No hushbox PIN is set. The user can set one with `hushbox reveal setup`.");
    assertSecretName(name);
    const entries = readIndex().filter((e) => e.name === name && (!destination || e.destination === destination));
    const latest = entries.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt))[0];
    let destId: string | undefined = destination ?? latest?.destination;
    if (!destId) destId = await this.find(name);
    if (!destId) {
      throw new Error(`${name} wasn't found in ${r.destinations.join(", ")} (the destinations allowed for showing).`);
    }
    const dest = this.cfg.destinations[destId];
    if (!dest) throw new Error(`Unknown destination "${destId}".`);
    if (!r.destinations.includes(destId)) throw new Error(`Showing secrets from "${destId}" isn't allowed in the user's hushbox settings.`);
    if (!canRead(dest)) throw new Error(`"${destId}" can't be read back by hushbox.`);
    return { destId, reference: latest?.reference };
  }

  /** Look the name up in the reveal-allowed destinations; the value read is discarded. */
  private async find(name: string): Promise<string | undefined> {
    const allowed = this.cfg.reveal.destinations;
    const order = [this.cfg.defaultDestination, ...allowed].filter((id, i, a) => allowed.includes(id) && a.indexOf(id) === i);
    for (const id of order) {
      const dest = this.cfg.destinations[id];
      if (!dest || !canRead(dest)) continue;
      try {
        let v = await readSecret(dest, name);
        const found = v.length > 0;
        v = "";
        if (found) return id;
      } catch {
        /* not there */
      }
    }
    return undefined;
  }

  async create(args: { name: string; destination?: string; envFile?: string }) {
    const { destId, reference } = await this.resolve(args.name, args.destination);
    const { privateKey, publicKeyB64 } = await generateKeyPair();
    const requestId = randomUUID();
    const boot: RevealBoot = {
      kind: "reveal",
      requestId,
      name: args.name,
      destinationId: destId,
      destinationLabel: destinationLabel(destId, this.cfg.destinations[destId]),
      reference,
      publicKey: publicKeyB64,
      approval: this.cfg.reveal.approval,
      pinKeyboard: this.cfg.reveal.pinNumeric === false ? "text" : "numeric",
      autoHideSeconds: this.cfg.reveal.autoHideSeconds,
      expiresAt: new Date(Date.now() + this.cfg.timeoutSeconds * 1000).toISOString(),
    };
    const p: PendingReveal = {
      boot,
      uiToken: randomBytes(24).toString("base64url"),
      privateKey,
      envFile: args.envFile,
      used: false,
      busy: false,
    };
    this.pending.set(requestId, p);
    setTimeout(() => this.pending.delete(requestId), this.cfg.timeoutSeconds * 1000 + 60_000).unref();
    audit({ event: "reveal_requested", name: args.name, destination: destId });
    return { boot, uiToken: p.uiToken };
  }

  get(requestId: string) {
    return this.pending.get(requestId);
  }

  status(requestId: string): RevealStatus {
    const p = this.pending.get(requestId);
    if (!p) return { state: "unknown" };
    if (p.used) return { state: "revealed" };
    if (Date.now() > Date.parse(p.boot.expiresAt)) return { state: "expired" };
    return { state: "pending" };
  }

  /**
   * Check approval, read the value and seal it to the card's public key.
   * Throws user-facing errors (never containing the value).
   */
  async reveal(args: { requestId: string; token: string; uiPublicKey: string; pin?: EncryptedPayload; client?: string }) {
    const p = this.pending.get(args.requestId);
    if (!p || !safeEq(p.uiToken, args.token)) throw new Error("Invalid or expired request.");
    if (p.used) throw new Error("This card was already used. Ask Claude to show it again.");
    if (Date.now() > Date.parse(p.boot.expiresAt)) throw new Error("This request expired. Ask Claude to show it again.");
    if (p.busy) throw new Error("Already working on it.");
    p.busy = true;
    const { name, destinationId } = p.boot;
    try {
      if (p.boot.approval === "pin") {
        const lock = readLock();
        if (lock.lockedUntil && lock.lockedUntil > Date.now()) {
          const mins = Math.ceil((lock.lockedUntil - Date.now()) / 60000);
          throw new Error(`Too many wrong PINs. Showing secrets is locked for ${mins} more minute(s).`);
        }
        if (!args.pin) throw new Error("Enter your hushbox PIN.");
        let pin = await decryptFromUi(p.privateKey, args.requestId, args.pin).catch(() => "");
        const ok = Boolean(pin) && (await verifyPin(pin, this.cfg.reveal.pinHash ?? ""));
        pin = "";
        if (!ok) {
          const fails = (lock.fails ?? 0) + 1;
          writeLock(fails >= MAX_FAILS ? { fails: 0, lockedUntil: Date.now() + LOCK_MS } : { fails });
          audit({ event: "reveal_denied", reason: "wrong_pin", name, destination: destinationId, client: args.client });
          throw new Error(fails >= MAX_FAILS ? "Wrong PIN. Locked for 15 minutes." : `Wrong PIN (${MAX_FAILS - fails} tries left).`);
        }
        writeLock({ fails: 0 });
      } else {
        const ok = await this.approveOnDevice(`Show ${name} (from ${p.boot.destinationLabel}) in the Claude card?`);
        if (!ok) {
          audit({ event: "reveal_denied", reason: "device_denied", name, destination: destinationId, client: args.client });
          throw new Error("Denied on the device.");
        }
      }
      let value = await readSecret(this.cfg.destinations[destinationId], name, { envFile: p.envFile });
      try {
        const sealed = await encryptForServer(args.uiPublicKey, args.requestId, value);
        p.used = true;
        audit({ event: "revealed", name, destination: destinationId, approval: p.boot.approval, client: args.client });
        return sealed;
      } finally {
        value = "";
      }
    } finally {
      p.busy = false;
    }
  }
}

function safeEq(a: string, b: string | undefined) {
  if (!b) return false;
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

async function defaultDeviceApproval(prompt: string): Promise<boolean> {
  const { nativeAvailable, nativeChoose } = await import("./input/native.js");
  if (!(await nativeAvailable())) return false;
  return (await nativeChoose("hushbox", prompt, ["Deny", "Show"])) === "Show";
}

export function readAudit(limit = 50): string[] {
  if (!existsSync(AUDIT_PATH)) return [];
  return readFileSync(AUDIT_PATH, "utf8").trim().split("\n").slice(-limit);
}
