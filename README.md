# x402-leash

[![npm version](https://img.shields.io/npm/v/x402-leash.svg)](https://www.npmjs.com/package/x402-leash)
[![CI](https://github.com/zinderud/x402-leash/actions/workflows/ci.yml/badge.svg)](https://github.com/zinderud/x402-leash/actions/workflows/ci.yml)
[![Node.js >= 20](https://img.shields.io/node/v/x402-leash.svg)](https://nodejs.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

Process-isolated local CLI proxy and MCP bridge with fail-closed spending caps, domain/payee allowlists, interactive approval prompts, and an instant kill-switch for **x402 v2** AI agent payments.

Stop pasting `WALLET_PRIVATE_KEY` into agent frameworks or third-party MCP configs.

## How It Works

```text
Untrusted Agent / Cursor / Claude (no private key)
        │  HTTP (/proxy/<url>) or MCP (/mcp/<url> or stdio bridge)
        ▼
x402-leash (127.0.0.1:4020, X-Leash-Token auth)
  ├── Fail-closed Policy Engine (bigint caps + async mutex)
  ├── Instant file-based kill-switch (~/.x402-leash/KILL)
  ├── Isolated scrypt + AES-256-GCM keystore signer
  └── Append-only audit log (~/.x402-leash/ledger.jsonl)
        │  x402 v2 PAYMENT-SIGNATURE / _meta["x402/payment"]
        ▼
Paid API or Remote Streamable HTTP MCP Server
```

## Try the Offline Demo (No Funds Required)

```bash
npx x402-leash demo
```

Spins up an ephemeral signer, a local mock x402 v2 server, and the proxy: pays a `$0.01` request with a real EIP-3009 signature, blocks a `$5.00` challenge exceeding `maxPerRequestUsdc`, triggers the kill-switch, and blocks subsequent calls.

## Quick Start

```bash
# 1. Create an encrypted local wallet + fail-closed policy.json (defaults to Base Sepolia)
npx x402-leash init

# 2. Start the local daemon (allow only trusted domains)
npx x402-leash start --allow api.example.com --max-req 0.05 --max-day 2.00 --ask-above 0.02

# 3. Call a paid API from your agent or script (no wallet key needed)
TOKEN=$(cat ~/.x402-leash/session.token)
curl -H "X-Leash-Token: $TOKEN" \
  "http://127.0.0.1:4020/proxy/https://api.example.com/data"

# 4. Emergency stop from any terminal
npx x402-leash kill "suspicious loop"
npx x402-leash resume
```

## Claude Desktop / Cursor (MCP Bridge)

Keep `x402-leash start --allow paid-mcp.example.com` running in a terminal so all caps, `--ask-above` prompts, and `kill` stay in one place. Add this to `claude_desktop_config.json` or `.cursor/mcp.json` (zero secrets in config; `session.token` is auto-loaded):

```json
{
  "mcpServers": {
    "paid-service": {
      "command": "npx",
      "args": ["x402-leash", "mcp", "--url", "https://paid-mcp.example.com/mcp"]
    }
  }
}
```

Clients with native Streamable HTTP MCP support can also target `http://127.0.0.1:4020/mcp/https://paid-mcp.example.com/mcp` with `X-Leash-Token`. Only payable MCP methods (`tools/call`, `resources/read`, `prompts/get`) are ever auto-paid; discovery calls like `initialize` and `tools/list` are never signed.

Supports official x402 v2 MCP JSON-RPC `structuredContent` challenges, `content[0].text` fallback, JSON-RPC error codes `-32042` / `402`, `text/event-stream` (SSE) responses, and HTTP `402` fallback.

## Policy Configuration (`~/.x402-leash/policy.json`)

| Field | Default | Description |
| --- | --- | --- |
| `maxPerRequestUsdc` | `"0.05"` | Max USDC per single payment (mirrored to `@x402/core` `spendControls`). |
| `maxPerSessionUsdc` | `"0.50"` | Max cumulative USDC for the current proxy process. |
| `maxPerDayUsdc` | `"2.00"` | Rolling 24-hour USDC cap backed by hash-chained `ledger.jsonl`. |
| `askAboveUsdc` | (unset) | Require terminal `[y/N]` confirmation above this amount (fails closed if non-TTY). |
| `approvalTimeoutSeconds` | `60` | Auto-deny interactive approval prompts after this many seconds (`5..600`). |
| `maxTimeoutSeconds` | `300` | Reject payment authorizations valid longer than this window (`5..3600`). |
| `maxPaymentsPerMinute` | (unset) | Optional payment rate limit per rolling 60 seconds (`1..1000`). |
| `loopDetection` | (unset) | Detect repeated payments to the same URL (`{ maxRepeats, windowSeconds, autoKill }`). |
| `perDomainCaps` | `{}` | Optional per-domain `{ maxPerRequestUsdc?, maxPerDayUsdc? }` overrides (supports `*.example.com`). |
| `perPayeeCaps` | `{}` | Optional per-payee EVM address `{ maxPerRequestUsdc?, maxPerDayUsdc? }` overrides. |
| `allowedDomains` | `[]` | Exact hosts or `*.example.com` wildcards. Empty = block everything. |
| `allowedPayees` | `[]` | Optional EVM recipient address allowlist. Empty = any payee on allowed domains. |
| `allowedNetworks` | `["eip155:84532"]` | Supported CAIP-2 EVM networks (`eip155:84532` Base Sepolia, `eip155:8453` Base Mainnet). |
| `allowedAssets` | Base USDC | Map of CAIP-2 network to allowed ERC-20 contract addresses. |
| `allowLocalhost` | `false` | Allow `localhost` / `127.0.0.1` / `[::1]` targets (HTTP or HTTPS) for local testing only. |
| `notifyWebhookUrl` | (unset) | Optional HTTPS (or localhost) webhook URL receiving payment/block event JSON payloads. |
| `notifyDesktop` | `false` | Emit local OS desktop notifications (macOS / Linux) on proxy events. |

## Commands

- `x402-leash init [--import] [--network base-sepolia|base] [--keychain] [--force]`
- `x402-leash start [-p 4020] [--policy file] [--allow domains] [--max-req usdc] [--max-session usdc] [--max-day usdc] [--ask-above usdc] [--approval-timeout sec] [--max-rpm n] [--webhook url] [--notify] [--watch-policy] [--keychain] [--allow-localhost] [--no-auth]`
- `x402-leash mcp --url <remote-mcp-url> [--proxy http://127.0.0.1:4020] [-H "Name: Value"]`
- `x402-leash kill [reason...]` / `x402-leash resume`
- `x402-leash status [--json]`
- `x402-leash balance [--json]`
- `x402-leash doctor [--rpc] [--json]`
- `x402-leash ledger [--today] [--csv] [--verify] [--rotate] [-n 50]`
- `x402-leash demo`

Send `SIGHUP` (`kill -HUP <pid>`) or pass `--watch-policy` to hot-reload `policy.json` without restarting the proxy.

Override the state directory via `X402_LEASH_HOME`. Override RPC endpoints (if needed) via `BASE_RPC_URL` and `BASE_SEPOLIA_RPC_URL`.

## Security

Built on Node 20+ with `@x402/core` and `@x402/evm` (`>=2.32.0`). See [SECURITY.md](./SECURITY.md) for the full threat model and known limitations. Always fund agent wallets as low-balance burner accounts.

## License

MIT
