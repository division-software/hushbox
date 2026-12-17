# hushbox

**A masked secret input for AI agents.** When Claude (or any MCP client) needs an API key, token or password, it calls `request_secret`. You get a password-style box (in the chat when the client supports it), choose where the value should go, and it is written to your **Keychain, `.env` file, 1Password, Bitwarden, HashiCorp Vault, or any CLI-based vault**. The model only learns *where* the value went, never the value itself.

<p align="center"><img src="docs/card.png" width="520" alt="hushbox card: masked input with destination chips"></p>

```
Claude: I need your Stripe test key to wire up checkout.
        → request_secret({ name: "STRIPE_SECRET_KEY", description: "Dashboard → Developers → API keys" })
You:    (type into the masked box, pick "1Password · Dev", Save)
Claude: ← Stored STRIPE_SECRET_KEY in "op" → op://Dev/STRIPE_SECRET_KEY/credential
        I'll reference it as op://Dev/STRIPE_SECRET_KEY/credential in your .env.tpl.
```

## Why

Pasting secrets into chat puts them in the transcript, in the model's context and in whatever logs the client keeps. hushbox moves secret entry out of the conversation.

The card is built with [A2UI](https://a2ui.org). Its declarative format has an `obscured` text field, so any A2UI renderer can draw the box. The value is never put into an A2UI action, so it is never sent to an agent. The card encrypts it, and only ciphertext leaves the card.

## How it gets the value from you

| Mode | Where the box appears | When used (`inputMethod: auto`) |
|---|---|---|
| **chat** | A2UI card inside the conversation ([MCP Apps](https://github.com/modelcontextprotocol/ext-apps)) | Client supports MCP Apps (Claude Desktop, claude.ai, other MCP Apps hosts) |
| **url** | Client shows a link to a one-time page on `127.0.0.1` ([URL-mode elicitation](https://modelcontextprotocol.io/specification/latest/client/elicitation)) | Client supports URL elicitation |
| **native** | OS password dialog (macOS dialog, zenity/kdialog on Linux) | Desktop session available, e.g. Claude Code in a terminal |
| **browser** | Same card, opened in your default browser on `127.0.0.1` | Last resort |

Every request can go to a different place. If the agent doesn't name a destination, the card shows chips so you can pick one (configurable).

The card keeps up with the request. Save disables itself and shows progress while the value is encrypted and stored. The card updates live if you save or cancel somewhere else, and when you come back to an old chat it shows what happened (saved, cancelled, expired) instead of an empty box. It uses the host's fonts and colours, so it looks like part of the app.

## Install

hushbox isn't on npm yet. Install it from source (Node 20+):

```bash
git clone https://github.com/division-software/hushbox && cd hushbox
npm install && npm run build
npm link            # puts `hushbox` on your PATH
hushbox init
```

The wizard detects what you have (`op`, `bw`, `vault`, `security`, `secret-tool`, your own CLIs), asks which destinations to enable and which is the default, when to show the picker and how the box should appear, then adds itself to **Claude Desktop** and/or **Claude Code**.

Manual setup (use the full path to your clone):

```bash
claude mcp add --scope user hushbox -- node /path/to/hushbox/dist/cli.js serve
```

```json
// claude_desktop_config.json
{ "mcpServers": { "hushbox": { "command": "node", "args": ["/path/to/hushbox/dist/cli.js", "serve"] } } }
```

## Use from claude.ai and your phone

claude.ai and the Claude app can only reach public URLs, so a small Cloudflare Worker (`worker/`) is the public MCP endpoint and relays to `hushbox agent`, which runs on your computer and connects *out* to it. The Worker never sees a secret: the card encrypts the value to a key that only your agent holds, and the Worker relays ciphertext. It stores no destinations.

<p align="center"><img src="docs/chat-card.png" width="420" alt="hushbox card in the Claude iPhone app: masked MONID_API_KEY input saving to the platform vault"></p>

### Deploy your own relay

The repo ships the Worker code only, no deployment config: you deploy it to your own Cloudflare account. You need a Cloudflare account and Node 20+.

1. Install the Worker's dependencies and sign in to Cloudflare:

   ```sh
   cd worker && npm install
   npx wrangler login
   ```

2. Create a KV namespace for OAuth grants and note the `id` it prints:

   ```sh
   npx wrangler kv namespace create hushbox-oauth
   ```

3. Create `worker/wrangler.jsonc` (it is gitignored) and paste that id:

   ```jsonc
   {
     "name": "hushbox-relay",
     "main": "src/index.ts",
     "compatibility_date": "2026-10-01",
     "compatibility_flags": ["nodejs_compat"],
     "workers_dev": true,
     "kv_namespaces": [{ "binding": "OAUTH_KV", "id": "<your KV namespace id>" }],
     "durable_objects": { "bindings": [{ "name": "RELAY", "class_name": "Relay" }] },
     "migrations": [{ "tag": "v1", "new_sqlite_classes": ["Relay"] }]
   }
   ```

4. Make an agent token, keep it, and give the Worker only its SHA-256:

   ```sh
   TOKEN=$(openssl rand -hex 32)
   printf %s "$TOKEN" | shasum -a 256 | cut -d' ' -f1 | npx wrangler secret put AGENT_TOKEN_SHA256
   ```

5. Deploy. Wrangler prints your URL, `https://hushbox-relay.<you>.workers.dev`:

   ```sh
   npx wrangler deploy
   ```

### Connect

```sh
# Run the agent on your computer
export HUSHBOX_RELAY_URL=hushbox-relay.<you>.workers.dev HUSHBOX_AGENT_TOKEN=$TOKEN
hushbox agent
# or put {"remote": {"url": "...", "agentToken": "..."}} in ~/.config/hushbox/config.json
# To keep it running: deploy/com.hushbox.agent.plist (launchd, logs to ~/Library/Logs/hushbox-agent.log)

# In claude.ai: Settings > Connectors > Add custom connector > https://<worker>/mcp
```

When you connect, the authorize page shows a 6-digit code and "Approve on your computer". Your computer shows a dialog (`Allow <client> to use hushbox? Code 123456`); check the code matches and choose Allow, or run `hushbox approve 123456`. Without a running agent the page tells you to start it. The secret card then appears in the chat on claude.ai and on your phone.

## Show a stored secret (opt-in)

Ask Claude *"show me my Stripe key"* and it calls `show_secret`. You get a card where **you** can see the value, toggle it hidden or shown, and copy it. Claude never gets it.

It also finds secrets that hushbox didn't store. If a name isn't in hushbox's index, it looks in the destinations you allowed for showing, starting with the default.

<p align="center"><img src="docs/reveal-card.png" width="460" alt="hushbox reveal card showing a value with Copy and Hide, auto-hiding in 29 s"></p>

```bash
hushbox reveal setup     # pick which destinations may be shown, set your hushbox PIN
                         # (or non-interactive: --destinations a,b --approval pin|device --pin-stdin --auto-hide 30)
hushbox reveal log       # who asked for what (names only)
hushbox reveal unlock    # clear a wrong-PIN lockout
hushbox reveal off
```

- **Off by default**, and each destination has to be allowed separately.
- **Every reveal needs your hushbox PIN**, typed in the card (it works from your phone), or an Allow/Deny dialog on your computer (`approval: "device"`). This matters because MCP hosts hide the card's tool from the model, but the server can't check that, so any connected client could call it directly. Without your PIN it gets nothing.
- The PIN is checked on your device (scrypt hash) and travels encrypted. 5 wrong PINs lock reveals for 15 minutes.
- The value is sealed to a key generated inside the card, so the relay and host logs only see ciphertext. It is decrypted only in the card, shown once per card, and wiped after `autoHideSeconds` (default 30).
- Every request, denial and reveal is written to `~/.config/hushbox/audit.log` (names only).
- Supported by `.env`, macOS Keychain, libsecret, 1Password (`op read`), Bitwarden, HashiCorp Vault, and command destinations that set `readArgs`. For `platform`: `"readArgs": ["export", "apps/hushbox", "{name}", "{name}"], "readOutput": "export"`.

The input card also has a **Show/Hide** toggle, so you can check what you pasted before saving. On phones the PIN field opens the **number pad** but stays masked. **ABC** switches to the full keyboard for PINs with letters. `request_secret` takes `keyboard: "numeric"` for codes and PINs, too.

## Destinations

Config lives in `~/.config/hushbox/config.json` (mode 0600):

```jsonc
{
  "version": 1,
  "defaultDestination": "keychain",
  "askDestination": "when-unspecified",   // always | when-unspecified | never
  "inputMethod": "auto",                  // auto | chat | url | native | browser
  "requireConfirmation": false,           // type it twice
  "timeoutSeconds": 300,
  "destinations": {
    "keychain": { "type": "macos-keychain", "label": "macOS Keychain", "service": "hushbox" },
    "env":      { "type": "dotenv", "path": "~/.secrets.env", "allowPathOverride": true, "allowedRoots": ["~/code"] },
    "op":       { "type": "1password", "label": "1Password · Dev", "vault": "Dev" },
    "bw":       { "type": "bitwarden" },
    "vault":    { "type": "hashicorp-vault", "mount": "secret", "path": "hushbox/{name}" },
    "platform": { "type": "command", "label": "platform vault", "command": "platform", "args": ["put", "apps/hushbox", "{name}=-"], "reference": "platform:apps/hushbox#{name}" },
    "doppler":  { "type": "command", "command": "doppler", "args": ["secrets", "set", "{name}"] },
    "worker":   { "type": "command", "command": "wrangler", "args": ["secret", "put", "{name}"] }
  }
}
```

| type | How the value is written | Reference returned to the model |
|---|---|---|
| `dotenv` | Upserts `NAME=value` (quoted), atomic write, file `chmod 600` | `env:/abs/path/.env#NAME` |
| `macos-keychain` | `security -i` over stdin, value hex-encoded (`-X`) | `keychain:service/NAME` |
| `libsecret` | `secret-tool store` reads stdin | `libsecret:service/NAME` |
| `1password` | `op item create` with item JSON on stdin; updates via `op item edit --template` (temp file in a 0700 dir, deleted right after) | `op://Vault/NAME/credential` |
| `bitwarden` | `bw create/edit item` with encoded JSON on stdin (needs `BW_SESSION`) | `bitwarden:NAME` |
| `hashicorp-vault` | `vault kv put … field=-` reads stdin | `vault:mount/path#field` |
| `command` | Any CLI, run without a shell. Secret on **stdin** (or one env var if the tool needs it). `{name}` / `{description}` substituted in args | your `reference` template |

Secrets are never passed as command-line arguments, so they don't show up in `ps`.

## Tools exposed to the model

| Tool | Purpose |
|---|---|
| `request_secret(name, description?, destination?, envFile?, keyboard?)` | Ask the user for one secret. Returns where it was stored, or a `requestId` to wait on |
| `wait_for_secret(requestId)` | Wait (≤100 s per call) for the chat card to be submitted |
| `list_secret_destinations()` | What's configured and the default |
| `list_stored_secrets()` | Names → references stored via hushbox (from a local index; no values) |
| `show_secret(name, destination?, envFile?)` | Open a card where the user can see a stored secret after entering their PIN (opt-in, see above) |

`submit_secret`, `cancel_secret_request`, `secret_request_status`, `reveal_secret_value` and `reveal_status` are **app-only** (`visibility: ["app"]`): only the card can call them, not the model.

There is deliberately **no `get_secret` tool**. `show_secret` only opens a card. The value goes to the card after your PIN and never to the model.

## CLI

```
hushbox init                 setup wizard
hushbox set NAME [--to ID]   masked prompt in your terminal, then store
hushbox list                 what's stored where (names only)
hushbox doctor               check each destination is reachable / unlocked
hushbox install              add to Claude Desktop / Claude Code
hushbox serve                MCP server on stdio
hushbox agent                connect to your relay (remote mode)
hushbox approve CODE         approve a claude.ai / phone connection
hushbox reveal setup|off|unlock|log   showing stored secrets (opt-in)
```

## Security model

See [SECURITY.md](SECURITY.md). In short:

- **End-to-end encrypted submit.** Each request has a fresh ECDH P-256 key pair. The card derives an AES-256-GCM key (HKDF-SHA-256, bound to the request id) and sends only ciphertext through the host. The plaintext exists only in the card and inside the hushbox process on your machine.
- **Capability tokens.** The card's token goes in the tool result `_meta` (for the UI, not the model's text) or in the URL fragment of the local page (never sent to the server or written to logs). Tokens are single-use and expire after `timeoutSeconds`.
- **Local page hardening.** It binds to `127.0.0.1` only, checks the Host header (DNS-rebinding) and the Origin, sends a strict CSP and `no-store`, and won't render in a frame.
- **Redaction.** Backend error output is scrubbed of the value before it can reach the model.

## Roadmap

- Publish to npm
- Windows Credential Manager backend
- Smaller card bundle (currently ~1.4 MB, mostly zod + A2UI core)
- `rotate_secret` / "is this set?" checks per backend

## Development

```bash
npm install
npm test          # builds UI + server, runs unit and MCP integration tests
```

MIT © Division Software
