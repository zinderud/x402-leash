import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { Command } from "commander";
import { generatePrivateKey } from "viem/accounts";
import { saveEncryptedKeystore, unlockKeystore, type EncryptedKeystore } from "./keystore/vault.js";
import { LedgerStore } from "./ledger/store.js";
import { startMockX402Server } from "./mock/test-server.js";
import { PolicyEngine } from "./policy/engine.js";
import { BASE_MAINNET, BASE_SEPOLIA, PolicySchema, type LeashPolicy } from "./policy/schema.js";
import { startLeashProxy, type ProxyEvent } from "./proxy/http-proxy.js";
import { parseCliHeaders, runMcpStdioBridge } from "./proxy/mcp-wrapper.js";
import { createX402Signer } from "./proxy/signer.js";
import { atomicToUsdc, resolveLeashPaths } from "./utils/paths.js";
import { confirmAction, readSecret } from "./utils/prompt.js";

function loadPolicy(filePath: string): LeashPolicy {
    if (!existsSync(filePath)) return PolicySchema.parse({});
    const raw = JSON.parse(readFileSync(filePath, "utf8")) as unknown;
    return PolicySchema.parse(raw);
}

function logEvent(event: ProxyEvent): void {
    const ts = new Date().toISOString().slice(11, 19);
    switch (event.type) {
        case "paid":
            console.error(
                `[${ts}] PAID       $${event.amountUsdc} USDC -> ${event.payTo} (${event.network}) ${event.targetUrl}${event.txHash ? ` tx=${event.txHash.slice(0, 14)}...` : ""
                }`,
            );
            break;
        case "unconfirmed":
            console.error(
                `[${ts}] UNCONFIRMED $${event.amountUsdc} USDC -> ${event.payTo} | ${event.reason}`,
            );
            break;
        case "denied":
            console.error(`[${ts}] BLOCKED    [${event.code}] ${event.targetUrl} | ${event.reason}`);
            break;
        case "aborted":
            console.error(`[${ts}] ABORTED    $${event.amountUsdc} USDC ${event.targetUrl} | ${event.reason}`);
            break;
    }
}

async function obtainPassphrase(promptLabel: string): Promise<string> {
    const fromEnv = process.env.X402_LEASH_PASSPHRASE;
    if (fromEnv !== undefined) {
        delete process.env.X402_LEASH_PASSPHRASE;
        return fromEnv;
    }
    return readSecret(promptLabel);
}

const program = new Command();

program
    .name("x402-leash")
    .description("Process-isolated local CLI proxy with spending caps and kill-switch for x402 payments")
    .version("0.1.0");

program
    .command("init")
    .description("Create an encrypted local agent wallet and default fail-closed policy.json")
    .option("--import", "Import an existing 0x-prefixed private key instead of generating a new one")
    .option("--network <net>", "Default network: base-sepolia or base", "base-sepolia")
    .option("--force", "Overwrite existing keystore.json", false)
    .action(async (opts: { import?: boolean; network: string; force: boolean }) => {
        const paths = resolveLeashPaths();
        const network =
            opts.network === "base"
                ? BASE_MAINNET
                : opts.network === "base-sepolia"
                    ? BASE_SEPOLIA
                    : null;

        if (!network) {
            throw new Error(`Invalid --network "${opts.network}". Use "base-sepolia" or "base".`);
        }

        let existingKey: string | undefined;
        if (opts.import) {
            existingKey = await readSecret("Private key (0x...): ");
        }

        const pass1 = await obtainPassphrase("New keystore passphrase (min 10 chars): ");
        if (process.stdin.isTTY) {
            const pass2 = await readSecret("Confirm passphrase: ");
            if (pass1 !== pass2) {
                throw new Error("Passphrases do not match.");
            }
        }

        const { address, filePath } = saveEncryptedKeystore(paths.keystoreFile, pass1, existingKey, opts.force);

        if (!existsSync(paths.policyFile) || opts.force) {
            const defaultPolicy = PolicySchema.parse({ allowedNetworks: [network] });
            mkdirSync(dirname(paths.policyFile), { recursive: true, mode: 0o700 });
            writeFileSync(paths.policyFile, `${JSON.stringify(defaultPolicy, null, 2)}\n`, {
                encoding: "utf8",
                mode: 0o600,
            });
        }

        console.log(`Wallet initialized: ${address}`);
        console.log(`Keystore:           ${filePath} (mode 0600)`);
        console.log(`Policy:             ${paths.policyFile}`);
        console.log(`Default network:    ${network}`);
        console.log("\nNext: add trusted hosts to policy.json (allowedDomains) or pass --allow <domain> when starting.");
    });

program
    .command("start")
    .description("Unlock wallet in-process and start the local 127.0.0.1 x402 payment proxy")
    .option("-p, --port <port>", "Local port to listen on", "4020")
    .option("--policy <file>", "Path to custom policy.json")
    .option("--allow <domains>", "Comma-separated allowed domain overrides (e.g. api.example.com,*.trusted.io)")
    .option("--max-req <usdc>", "Override maxPerRequestUsdc")
    .option("--max-session <usdc>", "Override maxPerSessionUsdc")
    .option("--max-day <usdc>", "Override maxPerDayUsdc")
    .option("--ask-above <usdc>", "Prompt [y/N] in terminal above this USDC amount")
    .option("--allow-localhost", "Allow plain HTTP calls to localhost / 127.0.0.1 (testing only)")
    .option("--no-auth", "Disable X-Leash-Token check on 127.0.0.1 (not recommended)")
    .action(
        async (opts: {
            port: string;
            policy?: string;
            allow?: string;
            maxReq?: string;
            maxSession?: string;
            maxDay?: string;
            askAbove?: string;
            allowLocalhost?: boolean;
            auth: boolean;
        }) => {
            const paths = resolveLeashPaths();
            const basePolicy = loadPolicy(opts.policy ?? paths.policyFile);

            const merged = PolicySchema.parse({
                ...basePolicy,
                ...(opts.allow
                    ? { allowedDomains: opts.allow.split(",").map((d) => d.trim()).filter(Boolean) }
                    : {}),
                ...(opts.maxReq ? { maxPerRequestUsdc: opts.maxReq } : {}),
                ...(opts.maxSession ? { maxPerSessionUsdc: opts.maxSession } : {}),
                ...(opts.maxDay ? { maxPerDayUsdc: opts.maxDay } : {}),
                ...(opts.askAbove ? { askAboveUsdc: opts.askAbove } : {}),
                ...(opts.allowLocalhost !== undefined ? { allowLocalhost: opts.allowLocalhost } : {}),
            });

            const port = Number(opts.port);
            if (!Number.isInteger(port) || port < 0 || port > 65535) {
                throw new Error(`Invalid port: "${opts.port}"`);
            }

            const passphrase = await obtainPassphrase("Keystore passphrase: ");
            const privateKey = unlockKeystore(paths.keystoreFile, passphrase);

            const ledger = new LedgerStore(paths.ledgerFile);
            const engine = new PolicyEngine(merged, ledger, paths.killFile);
            const signer = createX402Signer(privateKey, merged);

            const authToken = opts.auth ? randomBytes(32).toString("hex") : undefined;

            const running = await startLeashProxy({
                host: "127.0.0.1",
                port,
                policy: merged,
                engine,
                signer,
                killFilePath: paths.killFile,
                authToken,
                onApproval: process.stdin.isTTY
                    ? (req) =>
                        confirmAction(
                            `Approve payment of $${req.amountUsdc} USDC to ${req.payTo} (${req.hostname} / ${req.network}${
                                req.resourceLabel ? ` / ${req.resourceLabel}` : ""
                            })?`,
                        )
                    : undefined,
                onEvent: logEvent,
            });

            if (authToken) {
                mkdirSync(dirname(paths.tokenFile), { recursive: true, mode: 0o700 });
                writeFileSync(paths.tokenFile, `${authToken}\n`, { encoding: "utf8", mode: 0o600 });
                console.error(`Auth token file: ${paths.tokenFile} (header: X-Leash-Token; auto-loaded by "mcp")`);
            } else {
                if (existsSync(paths.tokenFile)) unlinkSync(paths.tokenFile);
                console.error("WARNING: Local X-Leash-Token auth is DISABLED (--no-auth).");
            }

            console.error(`x402-leash listening on ${running.url}/proxy/<target-url>`);
            console.error(`MCP endpoint:    ${running.url}/mcp/<target-mcp-url>`);
            console.error(`Signer address:  ${signer.address}`);
            console.error(`Networks:        ${merged.allowedNetworks.join(", ")}`);
            console.error(
                `Caps (USDC):     req=$${merged.maxPerRequestUsdc} | session=$${merged.maxPerSessionUsdc} | 24h=$${merged.maxPerDayUsdc}${merged.askAboveUsdc ? ` | askAbove=$${merged.askAboveUsdc}` : ""
                }`,
            );
            console.error(
                `Allowed domains: ${merged.allowedDomains.length > 0 ? merged.allowedDomains.join(", ") : "(NONE - fail-closed)"}`,
            );
            if (existsSync(paths.killFile)) {
                console.error(`WARNING:         KILL-SWITCH IS ACTIVE (${paths.killFile}). Run "x402-leash resume" to allow signing.`);
            }
            console.error(`Emergency stop:  run "x402-leash kill" in another terminal.\n`);

            const shutdown = async () => {
                console.error("\nShutting down x402-leash...");
                await running.close();
                if (authToken && existsSync(paths.tokenFile)) {
                    try {
                        if (readFileSync(paths.tokenFile, "utf8").trim() === authToken) {
                            unlinkSync(paths.tokenFile);
                        }
                    } catch {
                        // Kapanış temizliği hata verirse sessizce çık
                    }
                }
                process.exit(0);
            };
            process.once("SIGINT", shutdown);
            process.once("SIGTERM", shutdown);
        },
    );

program
    .command("kill [reason...]")
    .description("Immediately block all x402 signing across running local proxies")
    .action((reasonParts: string[]) => {
        const paths = resolveLeashPaths();
        const reason = reasonParts.join(" ").trim() || "Manual kill-switch triggered";
        mkdirSync(dirname(paths.killFile), { recursive: true, mode: 0o700 });
        writeFileSync(paths.killFile, `${new Date().toISOString()} ${reason}\n`, {
            encoding: "utf8",
            mode: 0o600,
        });
        console.log(`KILL-SWITCH ACTIVATED: ${paths.killFile}`);
    });

program
    .command("resume")
    .description("Clear the kill-switch lock file and re-enable policy-gated signing")
    .action(() => {
        const paths = resolveLeashPaths();
        if (!existsSync(paths.killFile)) {
            console.log("Kill-switch is already inactive.");
            return;
        }
        unlinkSync(paths.killFile);
        console.log("Kill-switch cleared.");
    });

program
    .command("status")
    .description("Show wallet address, kill-switch status, policy caps, and rolling 24h spend")
    .action(() => {
        const paths = resolveLeashPaths();
        let address = "(not initialized)";
        if (existsSync(paths.keystoreFile)) {
            const ks = JSON.parse(readFileSync(paths.keystoreFile, "utf8")) as EncryptedKeystore;
            address = ks.address;
        }

        const policy = loadPolicy(paths.policyFile);
        const ledger = new LedgerStore(paths.ledgerFile);
        const dailySpend = atomicToUsdc(ledger.getRollingDailySpend());

        console.log(`Home dir:        ${paths.homeDir}`);
        console.log(`Wallet:          ${address}`);
        console.log(`Kill-switch:     ${existsSync(paths.killFile) ? "ACTIVE (blocking all payments)" : "inactive"}`);
        console.log(`Rolling 24h:     $${dailySpend} / $${policy.maxPerDayUsdc} USDC`);
        console.log(`Caps (req/sess): $${policy.maxPerRequestUsdc} / $${policy.maxPerSessionUsdc} USDC`);
        console.log(`Networks:        ${policy.allowedNetworks.join(", ")}`);
        console.log(`Allowed domains: ${policy.allowedDomains.length > 0 ? policy.allowedDomains.join(", ") : "(none)"}`);
    });

program
    .command("ledger")
    .description("Inspect local JSONL payment audit log")
    .option("--today", "Show only the last 24 hours", false)
    .option("--csv", "Output as CSV", false)
    .option("-n, --limit <count>", "Maximum rows to display (from newest)", "50")
    .action((opts: { today: boolean; csv: boolean; limit: string }) => {
        const paths = resolveLeashPaths();
        const ledger = new LedgerStore(paths.ledgerFile);
        let entries = ledger.readAll();

        if (opts.today) {
            const cutoff = Date.now() - 24 * 60 * 60 * 1000;
            entries = entries.filter((e) => Date.parse(e.timestamp) >= cutoff);
        }

        const limit = Math.max(1, Number(opts.limit) || 50);
        const slice = entries.slice(-limit);

        if (opts.csv) {
            console.log("timestamp,status,amount_usdc,network,hostname,pay_to,tx_hash,reason");
            for (const e of slice) {
                const amt = e.amountAtomic ? atomicToUsdc(BigInt(e.amountAtomic)) : "";
                const reason = (e.reason ?? "").replace(/"/g, '""');
                console.log(
                    `${e.timestamp},${e.status},${amt},${e.network ?? ""},${e.hostname},${e.payTo ?? ""},${e.txHash ?? ""},"${reason}"`,
                );
            }
            return;
        }

        if (slice.length === 0) {
            console.log("No ledger entries yet.");
            return;
        }

        for (const e of slice) {
            const amt = e.amountAtomic ? `$${atomicToUsdc(BigInt(e.amountAtomic))}` : "-";
            console.log(
                `${e.timestamp}  ${e.status.padEnd(18)}  ${amt.padEnd(10)}  ${e.hostname}  ${e.txHash ?? e.reason ?? ""}`,
            );
        }
    });

program
    .command("demo")
    .description("Run a self-contained offline demo against a local mock x402 v2 server")
    .action(async () => {
        const tempDir = mkdtempSync(join(tmpdir(), "x402-leash-demo-"));
        const killFile = join(tempDir, "KILL");
        const ledger = new LedgerStore(join(tempDir, "ledger.jsonl"));
        const policy = PolicySchema.parse({
            allowedDomains: ["127.0.0.1"],
            allowedNetworks: [BASE_SEPOLIA],
            maxPerRequestUsdc: "0.05",
            maxPerSessionUsdc: "0.10",
            maxPerDayUsdc: "1.00",
            allowLocalhost: true,
        });

        const mock = await startMockX402Server(0);
        const signer = createX402Signer(generatePrivateKey(), policy);
        const engine = new PolicyEngine(policy, ledger, killFile);
        const proxy = await startLeashProxy({
            port: 0,
            policy,
            engine,
            signer,
            killFilePath: killFile,
            onEvent: logEvent,
        });

        try {
            console.log(`Ephemeral signer: ${signer.address}`);
            console.log(`Mock x402 API:    ${mock.url}`);
            console.log(`Leash proxy:      ${proxy.url}\n`);

            const r1 = await fetch(`${proxy.url}/proxy/${mock.url}/weather?city=Samsun`);
            console.log(`1) GET /weather ($0.01)    -> HTTP ${r1.status}`, await r1.json());

            const r2 = await fetch(`${proxy.url}/proxy/${mock.url}/expensive`);
            console.log(`2) GET /expensive ($5.00)  -> HTTP ${r2.status}`, await r2.json());

            writeFileSync(killFile, "demo kill");
            const r3 = await fetch(`${proxy.url}/proxy/${mock.url}/weather?city=Samsun`);
            console.log(`3) After kill-switch       -> HTTP ${r3.status}`, await r3.json());

            console.log(`\nTotal spent in demo: $${atomicToUsdc(ledger.getRollingDailySpend())} USDC`);
        } finally {
            await proxy.close();
            await mock.close();
            rmSync(tempDir, { recursive: true, force: true });
        }
    });

program
    .command("mcp")
    .description("Bridge MCP stdio (Claude Desktop / Cursor) to a remote Streamable HTTP MCP server via x402-leash")
    .requiredOption("--url <remoteUrl>", "Remote Streamable HTTP MCP endpoint URL")
    .option("--proxy <proxyUrl>", "Running x402-leash daemon base URL", "http://127.0.0.1:4020")
    .option(
        "-H, --header <header>",
        'Extra upstream header (repeatable), e.g. "Authorization: Bearer ..."',
        (val: string, prev: string[]) => [...prev, val],
        [] as string[],
    )
    .action(async (opts: { url: string; proxy: string; header: string[] }) => {
        await runMcpStdioBridge({
            remoteUrl: opts.url,
            proxyBaseUrl: opts.proxy,
            extraHeaders: parseCliHeaders(opts.header),
        });
    });

program.parseAsync(process.argv).catch((err: unknown) => {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
});