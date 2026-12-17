import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Destination } from "../config.js";
import { fill, redact, run, which } from "../util.js";
import type { Backend } from "./types.js";
import { readEnvValue } from "./dotenv.js";

type OP = Extract<Destination, { type: "1password" }>;
type BW = Extract<Destination, { type: "bitwarden" }>;
type HV = Extract<Destination, { type: "hashicorp-vault" }>;
type CMD = Extract<Destination, { type: "command" }>;

/* ------------------------------------------------------------------ 1Password */

function opArgs(dest: OP, ...a: string[]) {
  return dest.account ? [...a, "--account", dest.account] : a;
}

export const onePasswordBackend: Backend<OP> = {
  type: "1password",
  async store(dest, req) {
    const fieldId = dest.category === "Password" ? "password" : "credential";
    const existing = await run("op", opArgs(dest, "item", "get", req.name, "--vault", dest.vault, "--format", "json"));
    const field = {
      id: fieldId,
      label: fieldId,
      type: "CONCEALED",
      ...(fieldId === "password" ? { purpose: "PASSWORD" } : {}),
      value: req.value,
    };
    if (existing.code === 0) {
      // Update: op reads the edited item from a template file. It lives in a private
      // 0700 temp dir for the duration of the call and is removed right after.
      const item = JSON.parse(existing.stdout);
      const fields = (item.fields ?? []).filter((f: { id: string }) => f.id !== fieldId);
      item.fields = [...fields, field];
      const dir = mkdtempSync(join(tmpdir(), "hushbox-"));
      const file = join(dir, "item.json");
      try {
        writeFileSync(file, JSON.stringify(item), { mode: 0o600 });
        const r = await run("op", opArgs(dest, "item", "edit", item.id, "--vault", dest.vault, "--template", file, "--format", "json"));
        if (r.code !== 0) throw new Error(`1Password update failed: ${redact(r.stderr, req.value)}`);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
      return { reference: `op://${dest.vault}/${req.name}/${fieldId}`, note: "updated existing item" };
    }
    // Create: item JSON is piped on stdin.
    const template = {
      title: req.name,
      category: dest.category === "Password" ? "PASSWORD" : "API_CREDENTIAL",
      fields: [field],
      notesPlain: req.description ?? "Stored by hushbox",
    };
    const r = await run("op", opArgs(dest, "item", "create", "--vault", dest.vault, "--format", "json"), {
      stdin: JSON.stringify(template),
    });
    if (r.code !== 0) throw new Error(`1Password create failed: ${redact(r.stderr, req.value)}`);
    return { reference: `op://${dest.vault}/${req.name}/${fieldId}`, note: "created item" };
  },
  async read(dest, name) {
    const field = dest.category === "Password" ? "password" : "credential";
    const r = await run("op", opArgs(dest, "read", "--no-newline", `op://${dest.vault}/${name}/${field}`));
    if (r.code !== 0) throw new Error(`op read failed: ${r.stderr.trim().slice(0, 200)}`);
    return r.stdout;
  },
  async check(dest) {
    if (!(await which("op"))) return { ok: false, message: "1Password CLI (op) not found" };
    const r = await run("op", opArgs(dest, "vault", "get", dest.vault, "--format", "json"), { timeoutMs: 20_000 });
    return r.code === 0
      ? { ok: true, message: `vault "${dest.vault}" reachable` }
      : { ok: false, message: `op can't reach vault "${dest.vault}": ${r.stderr.trim().slice(0, 200)}` };
  },
};

/* ------------------------------------------------------------------ Bitwarden */

const b64 = (o: unknown) => Buffer.from(JSON.stringify(o), "utf8").toString("base64");

export const bitwardenBackend: Backend<BW> = {
  type: "bitwarden",
  async store(dest, req) {
    const list = await run("bw", ["list", "items", "--search", req.name]);
    if (list.code !== 0) throw new Error(`bw list failed (is the vault unlocked and BW_SESSION set?): ${list.stderr.slice(0, 200)}`);
    const match = (JSON.parse(list.stdout || "[]") as Array<{ id: string; name: string; login?: { password?: string } }>).find(
      (i) => i.name === req.name,
    );
    if (match) {
      const updated = { ...match, login: { ...(match.login ?? {}), password: req.value } };
      const r = await run("bw", ["edit", "item", match.id], { stdin: b64(updated) });
      if (r.code !== 0) throw new Error(`bw edit failed: ${redact(r.stderr, req.value)}`);
      await run("bw", ["sync"]);
      return { reference: `bitwarden:${req.name}`, note: "updated existing item" };
    }
    const item = {
      type: 1,
      name: req.name,
      notes: req.description ?? "Stored by hushbox",
      folderId: dest.folderId ?? null,
      organizationId: dest.organizationId ?? null,
      login: { username: null, password: req.value, uris: [] },
    };
    const r = await run("bw", ["create", "item"], { stdin: b64(item) });
    if (r.code !== 0) throw new Error(`bw create failed: ${redact(r.stderr, req.value)}`);
    await run("bw", ["sync"]);
    return { reference: `bitwarden:${req.name}`, note: "created item" };
  },
  async read(_dest, name) {
    const list = await run("bw", ["list", "items", "--search", name]);
    if (list.code !== 0) throw new Error("bw list failed (is the vault unlocked and BW_SESSION set?)");
    const item = (JSON.parse(list.stdout || "[]") as Array<{ name: string; login?: { password?: string } }>).find((i) => i.name === name);
    if (!item?.login?.password) throw new Error(`${name} not found in Bitwarden.`);
    return item.login.password;
  },
  async check() {
    if (!(await which("bw"))) return { ok: false, message: "Bitwarden CLI (bw) not found" };
    const r = await run("bw", ["status"], { timeoutMs: 20_000 });
    const status = (() => {
      try {
        return JSON.parse(r.stdout).status as string;
      } catch {
        return "unknown";
      }
    })();
    return status === "unlocked"
      ? { ok: true, message: "vault unlocked" }
      : { ok: false, message: `vault is ${status}; run \`bw unlock\` and export BW_SESSION for the MCP server` };
  },
};

/* ------------------------------------------------------------ HashiCorp Vault */

export const hashicorpVaultBackend: Backend<HV> = {
  type: "hashicorp-vault",
  async store(dest, req) {
    const path = fill(dest.path, { name: req.name });
    // `field=-` makes the vault CLI read the value from stdin.
    const r = await run("vault", ["kv", "put", `-mount=${dest.mount}`, path, `${dest.field}=-`], { stdin: req.value });
    if (r.code !== 0) throw new Error(`vault kv put failed: ${redact(r.stderr, req.value)}`);
    return { reference: `vault:${dest.mount}/${path}#${dest.field}` };
  },
  async read(dest, name) {
    const path = fill(dest.path, { name });
    const r = await run("vault", ["kv", "get", `-mount=${dest.mount}`, `-field=${dest.field}`, path]);
    if (r.code !== 0) throw new Error(`vault kv get failed: ${r.stderr.trim().slice(0, 200)}`);
    return r.stdout.replace(/\n$/, "");
  },
  async check() {
    if (!(await which("vault"))) return { ok: false, message: "vault CLI not found" };
    const r = await run("vault", ["token", "lookup", "-format=json"], { timeoutMs: 20_000 });
    return r.code === 0 ? { ok: true, message: "token valid" } : { ok: false, message: "not logged in (vault login)" };
  },
};

/* ------------------------------------------------------- Generic command */

/**
 * Anything with a CLI: your own vault (`platform vault set {name}`), Doppler,
 * Infisical, AWS/GCP secret managers, `gh secret set`, `wrangler secret put`...
 * The secret is passed on stdin (default) or in one env var, never in args.
 */
export const commandBackend: Backend<CMD> = {
  type: "command",
  async store(dest, req) {
    const vars = { name: req.name, description: req.description ?? "" };
    const args = dest.args.map((a) => fill(a, vars));
    const env = dest.secretVia === "env" ? { ...process.env, [dest.secretEnvVar]: req.value } : process.env;
    const r = await run(dest.command, args, {
      stdin: dest.secretVia === "stdin" ? req.value : undefined,
      env,
      timeoutMs: 120_000,
    });
    if (r.code !== 0) {
      throw new Error(`${dest.command} exited ${r.code}: ${redact(r.stderr || r.stdout, req.value)}`);
    }
    return { reference: fill(dest.reference ?? `${dest.command}:{name}`, vars) };
  },
  async read(dest, name) {
    if (!dest.readArgs) throw new Error(`Destination has no readArgs, so ${name} can't be shown from it.`);
    const r = await run(dest.command, dest.readArgs.map((a) => fill(a, { name, description: "" })), { timeoutMs: 60_000 });
    if (r.code !== 0) throw new Error(`${dest.command} exited ${r.code} while reading ${name}.`);
    if (dest.readOutput === "export") {
      // CLI output, not a file: an unquoted value may legitimately contain " #".
      const env = r.stdout.match(/^\s*(?:export\s+)?([A-Za-z_]\w*)=/m)?.[1] ?? "";
      const v = readEnvValue(r.stdout, name, false) ?? readEnvValue(r.stdout, env, false);
      if (v === undefined) throw new Error(`Couldn't parse ${dest.command} output for ${name}.`);
      return v;
    }
    return r.stdout.replace(/\n$/, "");
  },
  async check(dest) {
    return (await which(dest.command)) || dest.command.includes("/")
      ? { ok: true, message: `runs: ${dest.command} ${dest.args.join(" ")}` }
      : { ok: false, message: `${dest.command} not found on PATH` };
  },
};
