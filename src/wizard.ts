import { checkbox, confirm, input, select } from "@inquirer/prompts";
import { existsSync, readFileSync, writeFileSync, mkdirSync, copyFileSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { ConfigSchema, CONFIG_PATH, loadConfig, saveConfig, type Config, type Destination } from "./config.js";
import { checkDestination } from "./backends/index.js";
import { run, which } from "./util.js";

type Choice = { id: string; name: string; available: boolean; build: () => Promise<Destination> };

export async function runWizard(): Promise<void> {
  console.log("\n  hushbox setup — where should secrets go when an agent asks for one?\n");
  if (existsSync(CONFIG_PATH)) {
    const again = await confirm({ message: `A config already exists at ${CONFIG_PATH}. Replace it?`, default: false });
    if (!again) return;
  }

  const has = async (c: string) => Boolean(await which(c));
  const isMac = process.platform === "darwin";
  const choices: Choice[] = [
    {
      id: "keychain",
      name: "macOS Keychain",
      available: isMac,
      build: async () => ({
        type: "macos-keychain",
        label: "macOS Keychain",
        service: await input({ message: "Keychain service name", default: "hushbox" }),
      }),
    },
    {
      id: "libsecret",
      name: "GNOME Keyring / KWallet (libsecret)",
      available: process.platform === "linux" && (await has("secret-tool")),
      build: async () => ({ type: "libsecret", label: "System keyring", service: "hushbox" }),
    },
    {
      id: "dotenv",
      name: ".env file",
      available: true,
      build: async () => {
        const path = await input({ message: "Default .env file", default: "~/.secrets.env" });
        const allowPathOverride = await confirm({
          message: "Let the agent target a project's .env (e.g. ~/code/app/.env) per secret?",
          default: true,
        });
        const allowedRoots = allowPathOverride
          ? (await input({ message: "Allowed project roots (comma separated)", default: "~" }))
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean)
          : [];
        return { type: "dotenv", label: path, path, allowPathOverride, allowedRoots };
      },
    },
    {
      id: "1password",
      name: "1Password (op CLI)",
      available: await has("op"),
      build: async () => {
        let vaults: string[] = [];
        const r = await run("op", ["vault", "list", "--format", "json"]).catch(() => null);
        if (r?.code === 0) vaults = JSON.parse(r.stdout).map((v: { name: string }) => v.name);
        const vault = vaults.length
          ? await select({ message: "1Password vault", choices: vaults.map((v) => ({ name: v, value: v })) })
          : await input({ message: "1Password vault name", default: "Private" });
        return { type: "1password", label: `1Password · ${vault}`, vault, category: "API Credential" };
      },
    },
    {
      id: "bitwarden",
      name: "Bitwarden (bw CLI)",
      available: await has("bw"),
      build: async () => ({ type: "bitwarden", label: "Bitwarden" }),
    },
    {
      id: "vault",
      name: "HashiCorp Vault (KV v2)",
      available: await has("vault"),
      build: async () => ({
        type: "hashicorp-vault",
        label: "HashiCorp Vault",
        mount: await input({ message: "KV mount", default: "secret" }),
        path: await input({ message: "Path template", default: "hushbox/{name}" }),
        field: "value",
      }),
    },
    {
      id: "custom",
      name: "Any CLI (your own vault, Doppler, Infisical, gh/wrangler secrets…)",
      available: true,
      build: async () => {
        const preset = await select({
          message: "Which CLI?",
          choices: [
            { name: "platform vault (division-software/platform → Vaultwarden)", value: "platform" },
            { name: "Doppler", value: "doppler" },
            { name: "Cloudflare Workers secret (wrangler)", value: "wrangler" },
            { name: "GitHub Actions secret (gh)", value: "gh" },
            { name: "Something else", value: "other" },
          ],
        });
        const defaults: Record<string, string> = {
          platform: "platform put apps/{item} {name}=-",
          doppler: "doppler secrets set {name}",
          wrangler: "wrangler secret put {name}",
          gh: "gh secret set {name}",
          other: "",
        };
        console.log("  The secret is piped to the command on stdin. {name} and {description} are substituted.");
        let item = "";
        if (preset === "platform") {
          item = await input({
            message: "Vault item path under apps/ (lowercase, e.g. hushbox or regieo/dev)",
            default: "hushbox",
            validate: (v) => (/^[a-z0-9._-]+(\/[a-z0-9._-]+)*$/.test(v) ? true : "lowercase a-z 0-9 . _ - and /"),
          });
          defaults.platform = `platform put apps/${item} {name}=-`;
        }
        const line = await input({
          message: "Command",
          default: defaults[preset],
          validate: (v) => (v.trim() ? true : "Required"),
        });
        const [command, ...args] = line.trim().split(/\s+/);
        return {
          type: "command",
          label: await input({ message: "Label shown in the card", default: preset === "other" ? command : `${preset}` }),
          command,
          args,
          secretVia: "stdin",
          secretEnvVar: "HUSHBOX_SECRET",
          reference: preset === "platform" ? `platform:apps/${item}#{name}` : `${command}:{name}`,
          // `platform export <path> <field> <ENV>` prints an export line; lets show_secret read it back.
          ...(preset === "platform"
            ? { readArgs: ["export", `apps/${item}`, "{name}", "{name}"], readOutput: "export" as const }
            : { readOutput: "raw" as const }),
        };
      },
    },
  ];

  const picked = await checkbox({
    message: "Which destinations do you want available? (space to toggle)",
    choices: choices.map((c) => ({
      name: c.available ? c.name : `${c.name} (not detected)`,
      value: c.id,
      checked: c.available && ["keychain", "libsecret", "dotenv", "1password"].includes(c.id),
    })),
    validate: (v) => (v.length ? true : "Pick at least one"),
  });

  const destinations: Record<string, Destination> = {};
  for (const id of picked) {
    const c = choices.find((x) => x.id === id)!;
    console.log(`\n  ${c.name}`);
    let key = id;
    if (id === "custom") key = (await input({ message: "Id for this destination", default: "platform" })).replace(/\W/g, "-");
    destinations[key] = await c.build();
    const chk = await checkDestination(destinations[key]);
    console.log(`  ${chk.ok ? "✓" : "!"} ${chk.message}`);
  }

  const ids = Object.keys(destinations);
  const defaultDestination =
    ids.length === 1 ? ids[0] : await select({ message: "Default destination", choices: ids.map((i) => ({ name: i, value: i })) });

  const askDestination = (await select({
    message: "When should the input card let you choose where a secret goes?",
    choices: [
      { name: "Only when the agent didn't pick one (recommended)", value: "when-unspecified" },
      { name: "Always — I decide every time", value: "always" },
      { name: "Never — use the agent's choice or my default", value: "never" },
    ],
  })) as Config["askDestination"];

  const inputMethod = (await select({
    message: "How should the masked input appear?",
    choices: [
      { name: "Auto: card in the chat when supported, else system dialog / browser (recommended)", value: "auto" },
      { name: "Always a system password dialog on this machine", value: "native" },
      { name: "Always a private page in my browser", value: "browser" },
    ],
  })) as Config["inputMethod"];

  const requireConfirmation = await confirm({ message: "Ask me to type each secret twice?", default: false });

  const cfg = ConfigSchema.parse({ defaultDestination, askDestination, inputMethod, requireConfirmation, destinations });
  saveConfig(cfg);
  if (await confirm({ message: "Also allow Claude to show you stored secrets in a card (PIN-protected)?", default: false })) {
    await setupReveal();
  }
  console.log(`\n  Saved ${CONFIG_PATH}\n`);

  await offerClientInstall();
}

const DESKTOP_CONFIG =
  process.platform === "darwin"
    ? join(homedir(), "Library/Application Support/Claude/claude_desktop_config.json")
    : process.platform === "win32"
      ? join(process.env.APPDATA ?? homedir(), "Claude/claude_desktop_config.json")
      : join(homedir(), ".config/Claude/claude_desktop_config.json");

export async function offerClientInstall(): Promise<void> {
  const targets = await checkbox({
    message: "Add hushbox to:",
    choices: [
      { name: "Claude Desktop", value: "desktop", checked: existsSync(DESKTOP_CONFIG) },
      { name: "Claude Code (user scope)", value: "code", checked: Boolean(await which("claude")) },
    ],
  });
  if (targets.includes("desktop")) installDesktop();
  if (targets.includes("code")) await installClaudeCode();
  if (!targets.length) printManual();
}

function serverEntry() {
  const cli = realpathSync(process.argv[1]);
  // Run via npx: keep it on npx. Run from a clone or global install: point at this copy.
  if (cli.includes("/_npx/")) return { command: "npx", args: ["-y", "hushbox@latest", "serve"] };
  return { command: process.execPath, args: [cli, "serve"] };
}

export function installDesktop() {
  mkdirSync(dirname(DESKTOP_CONFIG), { recursive: true });
  const cur = existsSync(DESKTOP_CONFIG) ? JSON.parse(readFileSync(DESKTOP_CONFIG, "utf8")) : {};
  if (existsSync(DESKTOP_CONFIG)) copyFileSync(DESKTOP_CONFIG, DESKTOP_CONFIG + ".bak");
  cur.mcpServers = { ...(cur.mcpServers ?? {}), hushbox: serverEntry() };
  writeFileSync(DESKTOP_CONFIG, JSON.stringify(cur, null, 2) + "\n");
  console.log(`  ✓ Claude Desktop: added to ${DESKTOP_CONFIG} (backup .bak). Restart Claude Desktop.`);
}

export async function installClaudeCode() {
  const e = serverEntry();
  const r = await run("claude", ["mcp", "add", "--scope", "user", "hushbox", "--", e.command, ...e.args]).catch(() => null);
  if (r?.code === 0) console.log("  ✓ Claude Code: added (user scope).");
  else console.log(`  ! Couldn't run 'claude mcp add'. Run it yourself:\n    claude mcp add --scope user hushbox -- ${[e.command, ...e.args].join(" ")}`);
}

function printManual() {
  console.log(`  Add this MCP server to your client:\n${JSON.stringify({ mcpServers: { hushbox: serverEntry() } }, null, 2)}`);
}

export async function doctor(): Promise<void> {
  const cfg = loadConfig();
  console.log(`config: ${existsSync(CONFIG_PATH) ? CONFIG_PATH : "(none — using defaults, run `hushbox init`)"}`);
  console.log(`default: ${cfg.defaultDestination} · ask: ${cfg.askDestination} · input: ${cfg.inputMethod}`);
  for (const [id, d] of Object.entries(cfg.destinations)) {
    const r = await checkDestination(d);
    console.log(`${r.ok ? "✓" : "✗"} ${id} [${d.type}] ${r.message}`);
  }
}

/** `hushbox reveal setup`: opt in to show_secret, pick destinations, set the PIN. */
export async function setupReveal(): Promise<void> {
  const { password } = await import("@inquirer/prompts");
  const { hashPin, resetRevealLock } = await import("./reveal.js");
  const { canRead } = await import("./backends/index.js");
  const cfg = loadConfig();
  const readable = Object.entries(cfg.destinations).filter(([, d]) => canRead(d));
  if (!readable.length) {
    console.log("  None of your destinations can be read back, so there is nothing to show.");
    return;
  }
  console.log("\n  show_secret lets Claude open a card where YOU can see or copy a stored secret.");
  console.log("  The model never receives the value. Each reveal needs your PIN or an approval on this computer.\n");
  const destinations = await checkbox({
    message: "Which destinations may be shown?",
    choices: readable.map(([id, d]) => ({ name: d.label ?? id, value: id, checked: false })),
    validate: (v) => (v.length ? true : "Pick at least one, or press Ctrl+C to leave it off"),
  });
  const approval = (await select({
    message: "How should each reveal be approved?",
    choices: [
      { name: "hushbox PIN typed in the card (works from your phone) — recommended", value: "pin" },
      { name: "Allow/Deny dialog on this computer", value: "device" },
    ],
  })) as "pin" | "device";
  let pinHash = cfg.reveal.pinHash;
  let pinNumeric = cfg.reveal.pinNumeric;
  if (approval === "pin") {
    const pin = await password({
      message: "New hushbox PIN (6+ characters, not used anywhere else)",
      mask: "*",
      validate: (v) => (v.length >= 6 ? true : "At least 6 characters"),
    });
    const again = await password({ message: "Repeat PIN", mask: "*" });
    if (pin !== again) throw new Error("PINs don't match.");
    pinHash = await hashPin(pin);
    pinNumeric = /^\d+$/.test(pin);
  }
  const autoHideSeconds = Number(
    await input({ message: "Hide the value again after how many seconds?", default: String(cfg.reveal.autoHideSeconds) }),
  );
  saveConfig({ ...cfg, reveal: { enabled: true, destinations, approval, pinHash, pinNumeric, autoHideSeconds } });
  resetRevealLock();
  console.log("  ✓ Showing secrets is on. Restart the hushbox server/agent to apply. Turn it off with `hushbox reveal off`.");
}
