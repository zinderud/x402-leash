# Security Policy & Threat Model

## What `x402-leash` Protects Against

- **Private key exposure to untrusted agents or MCP configs:** Keys stay encrypted at rest (`scrypt` + `AES-256-GCM`), optionally unlocked via macOS Keychain (`--keychain`), and are decrypted only inside the local proxy process memory.
- **Runaway spending, loops & race conditions:** Atomic `bigint` mutex reservation enforces global `maxPerRequestUsdc`, `maxPerSessionUsdc`, rolling 24-hour `maxPerDayUsdc`, per-domain/per-payee caps, `maxPaymentsPerMinute`, same-URL `loopDetection` (with optional auto-kill), single-instance `daemon.lock`, and bounded approval prompt timeouts (`approvalTimeoutSeconds`).
- **Wrong network, asset, domain, or payee:** Deny-by-default (`allowedDomains: []`), HTTPS-only for public hosts, localhost/loopback blocked (including `https://localhost`) unless `allowLocalhost: true`, full IPv4/IPv6 private & transition-range SSRF blocking, and `resource.url` origin checks.
- **Redirect leakage, DNS rebinding TOCTOU, OOM, and browser CSRF:** `redirect: "manual"`, connect-time guarded DNS lookup (`undici` `Agent` `connect.lookup`), bounded upstream response size (`maxResponseBytes`), loopback-only `Host` header check, `Origin` / `Sec-Fetch-Site` blocking, and constant-time `X-Leash-Token` authentication.
- **Audit log integrity & CSV safety:** SHA-256 hash-chained `ledger.jsonl` verifiable via `x402-leash ledger --verify` and rotatable via `--rotate`; CSV exports neutralize spreadsheet formula injection (`=`, `+`, `-`, `@`).
- **Lingering authorizations:** Challenges with `maxTimeoutSeconds` exceeding the policy ceiling (default `300s`) are rejected.
- **Defense-in-depth:** Mirrors your per-request limit and asset allowlist inside `@x402/core`'s native `spendControls` (re-synced on policy hot-reload).

## Explicit Limitations (Read Before Using Mainnet)

- **Use a dedicated burner/agent wallet** funded only with what you can afford to lose.
- **Malicious server returning `402` after receiving a signature:** If an allowed upstream receives a valid EIP-3009 signature and dishonestly returns HTTP `402`, `x402-leash` releases the soft reservation; the server could still attempt on-chain settlement before `maxTimeoutSeconds` expires. Keep `allowedDomains`, `allowedPayees`, and `maxTimeoutSeconds` tight.
- **Same-user local privilege:** Any local process running as the same OS user that can read `~/.x402-leash/session.token` can ask the proxy to sign *within* policy limits (though it still cannot extract the raw private key or bypass caps/kill-switch).
- **Windows file permissions:** POSIX `0600` mode flags are enforced on Linux/macOS (and native WSL ext4 `$HOME`). On native Windows NTFS drives, verify folder ACLs restrict access to your user account.

## Reporting a Vulnerability

Do not open a public GitHub issue for security vulnerabilities. Use GitHub Security Advisories (**Security -> Advisories -> Report a vulnerability**) on this repository.
