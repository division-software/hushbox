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

## Reporting

Please open a private security advisory on GitHub rather than a public issue.
