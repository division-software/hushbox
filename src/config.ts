import { readFileSync, writeFileSync, mkdirSync, existsSync, chmodSync, renameSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { CONFIG_DIR } from "./util.js";

export const DestinationSchema = z.discriminatedUnion("type", [
  z.object({
    type: z.literal("dotenv"),
    label: z.string().optional(),
    /** File to write KEY=value into. `~` is expanded. */
    path: z.string(),
    /** Let the agent pass a different .env path per request (must be inside one of allowedRoots). */
    allowPathOverride: z.boolean().default(false),
    allowedRoots: z.array(z.string()).default([]),
  }),
  z.object({
    type: z.literal("macos-keychain"),
    label: z.string().optional(),
    service: z.string().default("hushbox"),
  }),
  z.object({
    type: z.literal("libsecret"),
    label: z.string().optional(),
    service: z.string().default("hushbox"),
  }),
  z.object({
    type: z.literal("1password"),
    label: z.string().optional(),
    vault: z.string(),
    category: z.enum(["API Credential", "Password"]).default("API Credential"),
    account: z.string().optional(),
  }),
  z.object({
    type: z.literal("bitwarden"),
    label: z.string().optional(),
    folderId: z.string().optional(),
    organizationId: z.string().optional(),
  }),
  z.object({
    type: z.literal("hashicorp-vault"),
    label: z.string().optional(),
    mount: z.string().default("secret"),
    /** Path inside the mount; `{name}` is replaced by the secret name. */
    path: z.string().default("hushbox/{name}"),
    field: z.string().default("value"),
  }),
  z.object({
    type: z.literal("command"),
    label: z.string().optional(),
    /** Executable, run without a shell. */
    command: z.string(),
    /** Arguments; `{name}`, `{description}`, `{project}` are substituted. The secret is NEVER put in args. */
    args: z.array(z.string()).default([]),
    /** How the secret reaches the command. stdin is the safe default. */
    secretVia: z.enum(["stdin", "env"]).default("stdin"),
    /** Env var name used when secretVia = env. */
    secretEnvVar: z.string().default("HUSHBOX_SECRET"),
    /** How to describe where it went, e.g. "platform-vault:{name}". */
    reference: z.string().optional(),
    /** Optional: args that print the stored value (for show_secret). `{name}` is substituted. */
    readArgs: z.array(z.string()).optional(),
    /** raw: stdout is the value. export: stdout is a shell line like `export NAME='value'`. */
    readOutput: z.enum(["raw", "export"]).default("raw"),
  }),
]);

export type Destination = z.infer<typeof DestinationSchema>;

export const ConfigSchema = z.object({
  version: z.literal(1).default(1),
  defaultDestination: z.string(),
  /**
   * always: the input card always shows a destination picker.
   * when-unspecified: picker only when the agent didn't name a destination.
   * never: use the agent's choice or the default, no picker.
   */
  askDestination: z.enum(["always", "when-unspecified", "never"]).default("when-unspecified"),
  /**
   * chat: masked A2UI card inside the chat (MCP Apps hosts like Claude Desktop / claude.ai).
   * url: MCP URL-mode elicitation (client shows a link to a local page).
   * native: OS password dialog on this machine.
   * browser: open a local page in the default browser.
   * auto: chat → url → native → browser, depending on what the client supports.
   */
  inputMethod: z.enum(["auto", "chat", "url", "native", "browser"]).default("auto"),
  requireConfirmation: z.boolean().default(false),
  timeoutSeconds: z.number().int().min(30).max(3600).default(300),
  destinations: z.record(z.string(), DestinationSchema),
  /**
   * show_secret: reveal a stored value to the user in the card (never to the model).
   * Off by default. Every reveal needs the hushbox PIN (checked on this device) or a
   * native approval dialog here, because a connected client could call the card's
   * tool directly — host-side "app only" visibility isn't enforced by the server.
   */
  reveal: z
    .object({
      enabled: z.boolean().default(false),
      /** Destination ids that may be revealed. */
      destinations: z.array(z.string()).default([]),
      approval: z.enum(["pin", "device"]).default("pin"),
      /** scrypt hash set by `hushbox reveal setup`. */
      pinHash: z.string().optional(),
      /** Digits-only PIN: the card opens the number pad. Unset = assume digits (the card has an ABC toggle). */
      pinNumeric: z.boolean().optional(),
      autoHideSeconds: z.number().int().min(5).max(300).default(30),
    })
    .default({ enabled: false, destinations: [], approval: "pin", autoHideSeconds: 30 }),
  /** Remote mode (`hushbox agent`): the relay Worker this machine connects out to. */
  remote: z
    .object({
      url: z.string().min(1),
      agentToken: z.string().min(16),
    })
    .optional(),
});

export type Config = z.infer<typeof ConfigSchema>;

export const CONFIG_PATH = join(CONFIG_DIR, "config.json");

export function defaultConfig(): Config {
  const isMac = process.platform === "darwin";
  return ConfigSchema.parse({
    defaultDestination: isMac ? "keychain" : "dotenv",
    destinations: {
      ...(isMac
        ? { keychain: { type: "macos-keychain", label: "macOS Keychain" } }
        : {}),
      dotenv: { type: "dotenv", label: "~/.secrets.env", path: "~/.secrets.env" },
    },
  });
}

export function loadConfig(): Config {
  if (!existsSync(CONFIG_PATH)) return defaultConfig();
  const raw = JSON.parse(readFileSync(CONFIG_PATH, "utf8"));
  const cfg = ConfigSchema.parse(raw);
  if (!cfg.destinations[cfg.defaultDestination]) {
    throw new Error(`defaultDestination "${cfg.defaultDestination}" is not defined in destinations`);
  }
  return cfg;
}

export function saveConfig(cfg: Config): void {
  mkdirSync(CONFIG_DIR, { recursive: true, mode: 0o700 });
  const tmp = CONFIG_PATH + ".tmp";
  writeFileSync(tmp, JSON.stringify(cfg, null, 2) + "\n", { mode: 0o600 });
  renameSync(tmp, CONFIG_PATH);
  chmodSync(CONFIG_PATH, 0o600);
}

export function destinationLabel(id: string, d: Destination): string {
  return d.label ?? `${id} (${d.type})`;
}
