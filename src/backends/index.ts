import { mkdirSync, readFileSync, writeFileSync, existsSync, renameSync } from "node:fs";
import { join } from "node:path";
import type { Destination } from "../config.js";
import { CONFIG_DIR } from "../util.js";
import { dotenvBackend } from "./dotenv.js";
import { libsecretBackend, macKeychainBackend } from "./keychain.js";
import { bitwardenBackend, commandBackend, hashicorpVaultBackend, onePasswordBackend } from "./managers.js";
import type { Backend, CheckResult, StoreRequest, StoreResult } from "./types.js";

export type { StoreRequest, StoreResult, CheckResult } from "./types.js";

const backends: Record<Destination["type"], Backend<any>> = {
  dotenv: dotenvBackend,
  "macos-keychain": macKeychainBackend,
  libsecret: libsecretBackend,
  "1password": onePasswordBackend,
  bitwarden: bitwardenBackend,
  "hashicorp-vault": hashicorpVaultBackend,
  command: commandBackend,
};

export async function storeSecret(destId: string, dest: Destination, req: StoreRequest): Promise<StoreResult> {
  const result = await backends[dest.type].store(dest, req);
  recordIndex({ name: req.name, destination: destId, reference: result.reference, updatedAt: new Date().toISOString() });
  return result;
}

export async function readSecret(dest: Destination, name: string, opts?: { envFile?: string }): Promise<string> {
  const b = backends[dest.type];
  if (!b.read) throw new Error(`${dest.type} destinations can't be read back.`);
  return b.read(dest, name, opts);
}

export function canRead(dest: Destination): boolean {
  return Boolean(backends[dest.type].read) && (dest.type !== "command" || Boolean(dest.readArgs));
}

export function checkDestination(dest: Destination): Promise<CheckResult> {
  return backends[dest.type].check(dest);
}

/* A local index of what was stored where. Names and references only, never values. */

export interface IndexEntry {
  name: string;
  destination: string;
  reference: string;
  updatedAt: string;
}

const INDEX_PATH = join(CONFIG_DIR, "index.json");

export function readIndex(): IndexEntry[] {
  if (!existsSync(INDEX_PATH)) return [];
  try {
    return JSON.parse(readFileSync(INDEX_PATH, "utf8"));
  } catch {
    return [];
  }
}

function recordIndex(entry: IndexEntry) {
  const all = readIndex().filter((e) => !(e.name === entry.name && e.destination === entry.destination));
  all.push(entry);
  mkdirSync(CONFIG_DIR, { recursive: true, mode: 0o700 });
  const tmp = INDEX_PATH + ".tmp";
  writeFileSync(tmp, JSON.stringify(all, null, 2), { mode: 0o600 });
  renameSync(tmp, INDEX_PATH);
}
