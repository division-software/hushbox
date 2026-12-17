import { readFileSync, writeFileSync, existsSync, mkdirSync, renameSync, chmodSync, realpathSync } from "node:fs";
import { dirname, resolve, sep } from "node:path";
import type { Destination } from "../config.js";
import { expandHome } from "../util.js";
import type { Backend } from "./types.js";

type D = Extract<Destination, { type: "dotenv" }>;

/** Quote a value so dotenv parsers (dotenv, direnv, docker --env-file style) read it back exactly. */
export function quoteEnvValue(v: string): string {
  if (/^[A-Za-z0-9_\-.:/@+=,]*$/.test(v)) return v;
  return (
    '"' +
    v
      .replace(/\\/g, "\\\\")
      .replace(/"/g, '\\"')
      .replace(/\$/g, "\\$")
      .replace(/`/g, "\\`")
      .replace(/\r/g, "\\r")
      .replace(/\n/g, "\\n") +
    '"'
  );
}

/** Insert or replace KEY=... in dotenv text, keeping everything else (comments, order) intact. */
export function upsertEnv(text: string, name: string, value: string): { text: string; replaced: boolean } {
  const line = `${name}=${quoteEnvValue(value)}`;
  const re = new RegExp(`^(\\s*(?:export\\s+)?)${name}\\s*=.*$`, "m");
  if (re.test(text)) {
    return { text: text.replace(re, (_m, prefix: string) => prefix + line), replaced: true };
  }
  const sepNl = text.length === 0 || text.endsWith("\n") ? "" : "\n";
  return { text: text + sepNl + line + "\n", replaced: false };
}

/** Inverse of quoteEnvValue, plus single-quoted values. */
export function unquoteEnvValue(raw: string, stripComment = true): string {
  const v = raw.trim();
  if (v.startsWith('"') && v.endsWith('"') && v.length >= 2) {
    return v.slice(1, -1).replace(/\\(.)/g, (_m, c: string) => (c === "n" ? "\n" : c === "r" ? "\r" : c));
  }
  if (v.startsWith("'") && v.endsWith("'") && v.length >= 2) return v.slice(1, -1).replace(/'\\''/g, "'");
  return stripComment ? v.replace(/\s+#.*$/, "") : v;
}

export function readEnvValue(text: string, name: string, stripComment = true): string | undefined {
  const re = new RegExp(`^\\s*(?:export\\s+)?${name}\\s*=(.*)$`, "m");
  const m = text.match(re);
  return m ? unquoteEnvValue(m[1], stripComment) : undefined;
}

function resolveTarget(dest: D, override?: string): string {
  const base = resolve(expandHome(dest.path));
  if (!override) return base;
  if (!dest.allowPathOverride) {
    throw new Error("This destination does not allow choosing a different .env file (allowPathOverride is off).");
  }
  const target = resolve(expandHome(override));
  if (!/(^|[\\/])\.env(\.[\w.-]+)?$/.test(target) && !target.endsWith(".env")) {
    throw new Error("envFile must be a .env file (e.g. /path/to/project/.env or .env.local).");
  }
  const roots = dest.allowedRoots.map((r) => resolve(expandHome(r)));
  const dir = existsSync(dirname(target)) ? realpathSync(dirname(target)) : dirname(target);
  if (!roots.some((r) => dir === r || dir.startsWith(r + sep))) {
    throw new Error(`envFile must be inside one of: ${roots.join(", ") || "(no allowedRoots configured)"}`);
  }
  return target;
}

export const dotenvBackend: Backend<D> = {
  type: "dotenv",
  async store(dest, req) {
    const file = resolveTarget(dest, req.envFile);
    mkdirSync(dirname(file), { recursive: true });
    const before = existsSync(file) ? readFileSync(file, "utf8") : "";
    const { text, replaced } = upsertEnv(before, req.name, req.value);
    const tmp = `${file}.hushbox-${process.pid}.tmp`;
    writeFileSync(tmp, text, { mode: 0o600 });
    renameSync(tmp, file);
    chmodSync(file, 0o600);
    return { reference: `env:${file}#${req.name}`, note: replaced ? "replaced existing value" : "added" };
  },
  async read(dest, name, opts) {
    const file = resolveTarget(dest, opts?.envFile);
    if (!existsSync(file)) throw new Error(`${file} does not exist.`);
    const v = readEnvValue(readFileSync(file, "utf8"), name);
    if (v === undefined) throw new Error(`${name} is not in ${file}.`);
    return v;
  },
  async check(dest) {
    const file = resolve(expandHome(dest.path));
    return { ok: true, message: existsSync(file) ? `writes to ${file}` : `will create ${file}` };
  },
};
