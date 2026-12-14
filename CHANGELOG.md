# Changelog

All notable changes to `x402-leash` will be documented in this file.

## [Unreleased]

### Security
- Closed `https://localhost` / `https://127.0.0.1` / `https://[::1]` SSRF bypass when `allowLocalhost` is `false`.
- Closed DNS rebinding TOCTOU gap using an `undici` connect-time guarded DNS lookup (`src/utils/net.ts`, `src/proxy/upstream.ts`).
- Expanded private/reserved IP blocking via `node:net` `BlockList` (`192.0.0.0/24`, `198.18.0.0/15`, `224.0.0.0/4`, `240.0.0.0/4`, `255.255.255.255`, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, Teredo `2001::/32`, IPv4-mapped hex IPv6).
- Bounded upstream response sizes (`maxResponseBytes`) on `/proxy` and `/mcp` and added live streaming for `/proxy` SSE responses.
- Added interactive approval timeouts (`approvalTimeoutSeconds`, default `60s`) so reservations cannot hang indefinitely.
- Enforced single-instance daemon lock (`daemon.lock`) to prevent parallel daemons from overspending shared daily caps.
- Neutralized spreadsheet CSV formula injection (`=`, `+`, `-`, `@`) in `ledger --csv`.
- Replaced mock server regex signature check with cryptographic EIP-3009 `TransferWithAuthorization` verification via `viem`.

### Added
- Incremental hash-chained JSONL ledger (`seq`, `prevHash`, `hash`) with `ledger --verify` and `ledger --rotate`.
- Rate limiting (`maxPaymentsPerMinute`) and same-URL loop detection (`loopDetection` with optional `autoKill`).
- Per-domain (`perDomainCaps`) and per-payee (`perPayeeCaps`) spending caps.
- Policy hot-reload via `SIGHUP` or `--watch-policy` (including live `@x402/core` `spendControls` refresh).
- Optional webhook (`--webhook` / `notifyWebhookUrl`) and local OS desktop notifications (`--notify` / `notifyDesktop`).
- `x402-leash balance` (on-chain ETH + USDC balances) and `x402-leash doctor` (permissions, keystore, policy, ledger integrity, optional `--rpc`).
- Live daemon `/health` probing and extended policy display in `x402-leash status` (plus `--json`).
- macOS Keychain passphrase integration (`init --keychain`, `start --keychain`).
- `oxlint`, `prettier`, V8 test coverage, cross-OS CI matrix, and npm provenance publish workflow.

### Fixed
- Preserved multiple `Set-Cookie` headers when proxying upstream responses.
- Fixed graceful shutdown hanging on keep-alive / open SSE connections via `server.closeAllConnections()`.
- Aligned `PolicySchema.allowedNetworks` with signer-supported EVM networks (`eip155:8453`, `eip155:84532`).
- Loaded CLI `--version` dynamically from `package.json`.

## [0.1.0] - 2026-12-14

- Initial release of `x402-leash` HTTP proxy, MCP bridge, policy engine, keystore vault, and CLI.
