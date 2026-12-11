# Security

## What hushbox protects against

- A secret ending up in the **chat transcript or model context**, because nobody pastes it there.
- A secret ending up in **client or host logs**. The in-chat card sends only AES-256-GCM ciphertext; keys are per request (ECDH P-256 + HKDF-SHA-256, request id bound as AAD).
- A secret showing up in **process listings**. Backends receive it on stdin, never in argv.
- **Other local web pages** submitting to the local input page. Host and Origin checks, a single-use token in the URL fragment, a strict CSP, and binding to 127.0.0.1 only.
- The **model calling the submit tool**. `submit_secret` is app-only and also requires the per-request token, which never appears in model-visible text.

## What it does not protect against

- Malware or another user with access to your account on the same machine.
- A compromised MCP host that renders a fake card. Check that the card comes from the `hushbox` server.
- An agent that later reads the secret back from where it was stored (e.g. `cat .env`). hushbox keeps secrets out of the conversation when they are entered. Choose destinations (keychain, password manager, vault references) and permissions that also keep your agent from reading them back if that matters to you.

## Remote mode (relay Worker)

- The Worker relays MCP JSON-RPC. Secrets cross it only as ECDH/AES-GCM ciphertext made by the card for a per-request key that never leaves your agent, so a compromised Worker, Cloudflare account or log cannot read them. It can, however, see request metadata (secret names, descriptions, destination ids, stored references) and can drop, delay or replay messages. The card HTML also travels through the relay, so a malicious Worker could swap in a card that sends the value elsewhere: treat your own Cloudflare account and deployment as trusted for card integrity.
- Agent auth: the agent token is sent in the WebSocket subprotocol; the Worker stores only its SHA-256 (`AGENT_TOKEN_SHA256`) and compares in constant time. Anyone with the token can impersonate your agent and receive relayed MCP traffic (including ciphertext requests), so treat it like a password and rotate by re-running `wrangler secret put`.
- Client auth: OAuth 2.1 with PKCE and dynamic client registration. Anyone can register a client and open `/authorize`, so authorization is not granted by the Worker: it needs your approval on the computer running the agent. The dialog shows the client name (self-declared, so untrusted) and a code that must match the page you are looking at. Do not approve a code you did not just see. Codes are single-use, expire after 5 minutes, and at most 5 approval prompts per 10 minutes are sent.
- Once approved, a client holds an OAuth token and can call every hushbox tool; each secret still needs you to type it into a card. Revoke by redeploying with a new KV namespace or deleting the grants in `OAUTH_KV`.
- The 127.0.0.1 page and browser methods are never used remotely.

## Reporting

Please open a private security advisory on GitHub rather than a public issue.
