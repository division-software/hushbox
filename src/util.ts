import { spawn } from "node:child_process";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { existsSync } from "node:fs";

export const CONFIG_DIR = process.env.HUSHBOX_CONFIG_DIR
  ? resolve(expandHome(process.env.HUSHBOX_CONFIG_DIR))
  : join(process.env.XDG_CONFIG_HOME ?? join(homedir(), ".config"), "hushbox");

export function expandHome(p: string): string {
  if (p === "~") return homedir();
  if (p.startsWith("~/")) return join(homedir(), p.slice(2));
  return p;
}

/** Secret names follow env-var rules so they work in every backend. */
export const SECRET_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;

export function assertSecretName(name: string): void {
  if (!SECRET_NAME_RE.test(name)) {
    throw new Error(
      `Invalid secret name "${name}". Use letters, digits and underscores, starting with a letter or underscore (e.g. STRIPE_API_KEY).`,
    );
  }
}

export interface RunResult {
  code: number;
  stdout: string;
  stderr: string;
}

/**
 * Run a command WITHOUT a shell. The secret (if any) is written to stdin, never
 * placed in argv or the environment, so it does not show up in `ps` output.
 */
export function run(
  cmd: string,
  args: string[],
  opts: { stdin?: string | Buffer; env?: NodeJS.ProcessEnv; timeoutMs?: number; cwd?: string; signal?: AbortSignal } = {},
): Promise<RunResult> {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(cmd, args, {
      stdio: ["pipe", "pipe", "pipe"],
      env: opts.env ?? process.env,
      cwd: opts.cwd,
      shell: false,
    });
    opts.signal?.addEventListener("abort", () => child.kill("SIGTERM"), { once: true });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`${cmd} timed out`));
    }, opts.timeoutMs ?? 60_000);
    child.stdout.on("data", (d) => (stdout += d.toString()));
    child.stderr.on("data", (d) => (stderr += d.toString()));
    child.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolvePromise({ code: code ?? -1, stdout, stderr });
    });
    if (opts.stdin !== undefined) child.stdin.end(opts.stdin);
    else child.stdin.end();
  });
}

/** Strip anything that looks like the secret from tool error output before it can reach the model. */
export function redact(text: string, secret?: string): string {
  let out = text;
  if (secret && secret.length >= 4) out = out.split(secret).join("[REDACTED]");
  return out.slice(0, 800);
}

export async function which(cmd: string): Promise<string | null> {
  const paths = (process.env.PATH ?? "").split(process.platform === "win32" ? ";" : ":");
  const exts = process.platform === "win32" ? [".exe", ".cmd", ".bat", ""] : [""];
  for (const dir of paths) {
    for (const ext of exts) {
      const full = join(dir, cmd + ext);
      if (dir && existsSync(full)) return full;
    }
  }
  return null;
}

export function fill(template: string, vars: Record<string, string>): string {
  return template.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? vars[k] : m));
}
