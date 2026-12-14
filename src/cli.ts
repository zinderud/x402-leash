import { randomBytes } from "node:crypto";
import {
    existsSync,
    mkdirSync,
    mkdtempSync,
    readFileSync,
    rmSync,
    unlinkSync,
    watch,
    writeFileSync,
    type FSWatcher,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { Command } from "commander";
import { generatePrivateKey } from "viem/accounts";
import pkg from "../package.json" with { type: "json" };
import { fetchWalletBalances, probeRunningDaemon, runDoctor } from "./cli/diagnostics.js";
import { loadPassphraseFromKeychain, savePassphraseToKeychain } from "./keystore/keychain.js";
import { saveEncryptedKeystore, unlockKeystore, type EncryptedKeystore } from "./keystore/vault.js";
import { LedgerStore } from "./ledger/store.js";
import { startMockX402Server } from "./mock/test-server.js";
import { PolicyEngine } from "./policy/engine.js";
import { BASE_MAINNET, BASE_SEPOLIA, PolicySchema, type LeashPolicy } from "./policy/schema.js";
import { startLeashProxy, type ProxyEvent } from "./proxy/http-proxy.js";
import { parseCliHeaders, runMcpStdioBridge } from "./proxy/mcp-wrapper.js";
import { createX402Signer } from "./proxy/signer.js";
import { formatCsvRow } from "./utils/csv.js";
import { acquireDaemonLock } from "./utils/lock.js";
import { createEventNotifier } from "./utils/notify.js";
import { atomicToUsdc, resolveLeashPaths } from "./utils/paths.js";
import { confirmAction, readSecret } from "./utils/prompt.js";

function loadPolicy(filePath: string): LeashPolicy {
    if (!existsSync(filePath)) return PolicySchema.parse({});
    const raw = JSON.parse(readFileSync(filePath, "utf8")) as unknown;
    return PolicySchema.parse(raw);
}

interface StartOverrides {
    allow?: string;
    maxReq?: string;
    maxSession?: string;
    maxDay?: string;
    askAbove?: string;
    allowLocalhost?: boolean;
    maxRpm?: string;
    approvalTimeout?: string;
    webhook?: string;
    notify?: boolean;
}

function mergePolicyWithCli(basePolicy: LeashPolicy, opts: StartOverrides): LeashPolicy {
    const maxRpm = opts.maxRpm !== undefined ? Number(opts.maxRpm) : undefined;
    const approvalTimeout = opts.approvalTimeout !== undefined ? Number(opts.approvalTimeout) : undefined;

    return PolicySchema.parse({
        ...basePolicy,
        ...(opts.allow
            ? {
                  allowedDomains: opts.allow
                      .split(",")
                      .map((d) => d.trim())
                      .filter(Boolean),
              }
            : {}),
        ...(opts.maxReq ? { maxPerRequestUsdc: opts.maxReq } : {}),
        ...(opts.maxSession ? { maxPerSessionUsdc: opts.maxSession } : {}),
        ...(opts.maxDay ? { maxPerDayUsdc: opts.maxDay } : {}),
        ...(opts.askAbove ? { askAboveUsdc: opts.askAbove } : {}),
        ...(opts.allowLocalhost !== undefined ? { allowLocalhost: opts.allowLocalhost } : {}),
        ...(maxRpm !== undefined ? { maxPaymentsPerMinute: maxRpm } : {}),
        ...(approvalTimeout !== undefined ? { approvalTimeoutSeconds: approvalTimeout } : {}),
        ...(opts.webhook ? { notifyWebhookUrl: opts.webhook } : {}),
        ...(opts.notify !== undefined ? { notifyDesktop: opts.notify } : {}),
    });
}

function logEvent(event: ProxyEvent): void {
    const ts = new Date().toISOString().slice(11, 19);
    switch (event.type) {
        case "paid":
            console.error(
                `[${ts}] PAID       $${event.amountUsdc} USDC -> ${event.payTo} (${event.network}) ${event.targetUrl}${
                    event.txHash ? ` tx=${event.txHash.slice(0, 14)}...` : ""
                }`,
            );
            break;
        case "unconfirmed":
            console.error(`[${ts}] UNCONFIRMED $${event.amountUsdc} USDC -> ${event.payTo} | ${event.reason}`);
            break;
        case "denied":
            console.error(`[${ts}] BLOCKED    [${event.code}] ${event.targetUrl} | ${event.reason}`);
            break;
        case "aborted":
            console.error(`[${ts}] ABORTED    $${event.amountUsdc} USDC ${event.targetUrl} | ${event.reason}`);
            break;
    }
}

async function obtainPassphrase(promptLabel: string, homeDir: string, useKeychain = false): Promise<string> {
    if (useKeychain) {
        return loadPassphraseFromKeychain(homeDir);
    }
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
    .version(pkg.version);

program
    .command("init")
    .description("Create an encrypted local agent wallet and default fail-closed policy.json")
    .option("--import", "Import an existing 0x-prefixed private key instead of generating a new one")
    .option("--network <net>", "Default network: base-sepolia or base", "base-sepolia")
    .option("--keychain", "Store keystore passphrase in macOS Keychain (macOS only)", false)
    .option("--force", "Overwrite existing keystore.json", false)
    .action(async (opts: { import?: boolean; network: string; keychain: boolean; force: boolean }) => {
        const paths = resolveLeashPaths();
        const network = opts.network === "base" ? BASE_MAINNET : opts.network === "base-sepolia" ? BASE_SEPOLIA : null;

        if (!network) {
            throw new Error(`Invalid --network "${opts.network}". Use "base-sepolia" or "base".`);
        }

        let existingKey: string | undefined;
        if (opts.import) {
            existingKey = await readSecret("Private key (0x...): ");
        }

        const pass1 = await obtainPassphrase("New keystore passphrase (min 10 chars): ", paths.homeDir, false);
        if (process.stdin.isTTY) {
            const pass2 = await readSecret("Confirm passphrase: ");
            if (pass1 !== pass2) {
                throw new Error("Passphrases do not match.");
            }
        }

        const { address, filePath } = saveEncryptedKeystore(paths.keystoreFile, pass1, existingKey, opts.force);

        if (opts.keychain) {
            savePassphraseToKeychain(paths.homeDir, pass1);
        }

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
        if (opts.keychain) {
            console.log(`Keychain:           passphrase saved to macOS Keychain (use "start --keychain")`);
        }
        console.log(
            "\nNext: add trusted hosts to policy.json (allowedDomains) or pass --allow <domain> when starting.",
        );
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
    .option("--approval-timeout <seconds>", "Seconds before interactive approval auto-denies")
    .option("--max-rpm <count>", "Max payments per minute rate limit")
    .option("--webhook <url>", "POST payment/block events to an HTTPS (or localhost) webhook URL")
    .option("--notify", "Send local OS desktop notifications for proxy events")
    .option("--watch-policy", "Automatically reload policy.json when edited on disk", false)
    .option("--keychain", "Load keystore passphrase from macOS Keychain (macOS only)", false)
    .option("--allow-localhost", "Allow plain HTTP calls to localhost / 127.0.0.1 (testing only)")
    .option("--no-auth", "Disable X-Leash-Token check on 127.0.0.1 (not recommended)")
    .action(
        async (
            opts: StartOverrides & {
                port: string;
                policy?: string;
                watchPolicy: boolean;
                keychain: boolean;
                auth: boolean;
            },
        ) => {
            const paths = resolveLeashPaths();
            const policyPath = opts.policy ?? paths.policyFile;
            let activePolicy = mergePolicyWithCli(loadPolicy(policyPath), opts);

            const port = Number(opts.port);
            if (!Number.isInteger(port) || port < 0 || port > 65535) {
                throw new Error(`Invalid port: "${opts.port}"`);
            }

            const lock = acquireDaemonLock(paths.lockFile, { host: "127.0.0.1", port });

            let watcher: FSWatcher | null = null;
            let reloadTimer: ReturnType<typeof setTimeout> | null = null;

            try {
                const passphrase = await obtainPassphrase("Keystore passphrase: ", paths.homeDir, opts.keychain);
                const privateKey = unlockKeystore(paths.keystoreFile, passphrase);

                const ledger = new LedgerStore(paths.ledgerFile);
                const engine = new PolicyEngine(activePolicy, ledger, paths.killFile);
                const signer = createX402Signer(privateKey, activePolicy);
                const authToken = opts.auth ? randomBytes(32).toString("hex") : undefined;

                const notifier = createEventNotifier(() => ({
                    webhookUrl: activePolicy.notifyWebhookUrl,
                    desktop: activePolicy.notifyDesktop,
                    onError: (err) => {
                        console.error(
                            `[x402-leash] Notification failed: ${err instanceof Error ? err.message : String(err)}`,
                        );
                    },
                }));

                const running = await startLeashProxy({
                    host: "127.0.0.1",
                    port,
                    policy: activePolicy,
                    engine,
                    signer,
                    signerFactory: (nextPolicy) => createX402Signer(privateKey, nextPolicy),
                    killFilePath: paths.killFile,
                    authToken,
                    onApproval: process.stdin.isTTY
                        ? (req) =>
                              confirmAction(
                                  `Approve payment of $${req.amountUsdc} USDC to ${req.payTo} (${req.hostname} / ${req.network}${
                                      req.resourceLabel ? ` / ${req.resourceLabel}` : ""
                                  })?`,
                                  { timeoutMs: activePolicy.approvalTimeoutSeconds * 1000 },
                              )
                        : undefined,
                    onEvent: (event) => {
                        logEvent(event);
                        void notifier(event);
                    },
                });

                lock.updatePort(running.port);

                if (authToken) {
                    mkdirSync(dirname(paths.tokenFile), { recursive: true, mode: 0o700 });
                    writeFileSync(paths.tokenFile, `${authToken}\n`, { encoding: "utf8", mode: 0o600 });
                    console.error(`Auth token file: ${paths.tokenFile} (header: X-Leash-Token; auto-loaded by "mcp")`);
                } else {
                    if (existsSync(paths.tokenFile)) unlinkSync(paths.tokenFile);
                    console.error("WARNING: Local X-Leash-Token auth is DISABLED (--no-auth).");
                }

                const reloadPolicyFromDisk = async (trigger: string) => {
                    try {
                        const reloaded = mergePolicyWithCli(loadPolicy(policyPath), opts);
                        await running.reloadPolicy(reloaded);
                        activePolicy = reloaded;
                        console.error(
                            `[x402-leash] Policy reloaded (${trigger}): domains=[${reloaded.allowedDomains.join(", ")}] req=$${reloaded.maxPerRequestUsdc} day=$${reloaded.maxPerDayUsdc}`,
                        );
                    } catch (err) {
                        console.error(
                            `[x402-leash] Policy reload failed (${trigger}); keeping previous policy: ${
                                err instanceof Error ? err.message : String(err)
                            }`,
                        );
                    }
                };

                process.on("SIGHUP", () => {
                    void reloadPolicyFromDisk("SIGHUP");
                });

                if (opts.watchPolicy && existsSync(policyPath)) {
                    watcher = watch(policyPath, () => {
                        if (reloadTimer) clearTimeout(reloadTimer);
                        reloadTimer = setTimeout(() => {
                            void reloadPolicyFromDisk("file-watch");
                        }, 150);
                    });
                }

                console.error(`x402-leash listening on ${running.url}/proxy/<target-url>`);
                console.error(`MCP endpoint:    ${running.url}/mcp/<target-mcp-url>`);
                console.error(`Signer address:  ${signer.address}`);
                console.error(`Networks:        ${activePolicy.allowedNetworks.join(", ")}`);
                console.error(
                    `Caps (USDC):     req=$${activePolicy.maxPerRequestUsdc} | session=$${activePolicy.maxPerSessionUsdc} | 24h=$${activePolicy.maxPerDayUsdc}${
                        activePolicy.askAboveUsdc ? ` | askAbove=$${activePolicy.askAboveUsdc}` : ""
                    }`,
                );
                console.error(
                    `Allowed domains: ${
                        activePolicy.allowedDomains.length > 0
                            ? activePolicy.allowedDomains.join(", ")
                            : "(NONE - fail-closed)"
                    }`,
                );
                if (activePolicy.maxPaymentsPerMinute) {
                    console.error(`Rate limit:      ${activePolicy.maxPaymentsPerMinute} payments/min`);
                }
                if (activePolicy.loopDetection) {
                    console.error(
                        `Loop detection:  max ${activePolicy.loopDetection.maxRepeats} repeats / ${activePolicy.loopDetection.windowSeconds}s (autoKill=${activePolicy.loopDetection.autoKill})`,
                    );
                }
                console.error(
                    `Hot reload:      kill -HUP ${process.pid}${opts.watchPolicy ? " (or edit policy.json)" : ""}`,
                );
                if (existsSync(paths.killFile)) {
                    console.error(
                        `WARNING:         KILL-SWITCH IS ACTIVE (${paths.killFile}). Run "x402-leash resume" to allow signing.`,
                    );
                }
                console.error(`Emergency stop:  run "x402-leash kill" in another terminal.\n`);

                const shutdown = async () => {
                    console.error("\nShutting down x402-leash...");
                    if (reloadTimer) clearTimeout(reloadTimer);
                    watcher?.close();
                    await running.close();
                    lock.release();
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
            } catch (err) {
                watcher?.close();
                lock.release();
                throw err;
            }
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
    .description("Show wallet address, live daemon state, kill-switch status, policy caps, and rolling 24h spend")
    .option("--json", "Output status as JSON", false)
    .action(async (opts: { json: boolean }) => {
        const paths = resolveLeashPaths();
        let address: string | null = null;
        if (existsSync(paths.keystoreFile)) {
            const ks = JSON.parse(readFileSync(paths.keystoreFile, "utf8")) as EncryptedKeystore;
            address = ks.address;
        }

        const policy = loadPolicy(paths.policyFile);
        const ledger = new LedgerStore(paths.ledgerFile);
        const dailySpend = atomicToUsdc(ledger.getRollingDailySpend());
        const killActive = existsSync(paths.killFile);
        const daemon = await probeRunningDaemon(paths);

        if (opts.json) {
            console.log(
                JSON.stringify(
                    {
                        homeDir: paths.homeDir,
                        wallet: address,
                        killActive,
                        rolling24hUsdc: dailySpend,
                        daemon,
                        policy,
                    },
                    null,
                    2,
                ),
            );
            return;
        }

        console.log(`Home dir:        ${paths.homeDir}`);
        console.log(`Wallet:          ${address ?? "(not initialized)"}`);
        if (daemon.running) {
            const liveDetail = daemon.health
                ? `session=$${daemon.health.sessionSpentUsdc ?? "0"} reserved=$${daemon.health.reservedUsdc ?? "0"}`
                : "health unreachable";
            console.log(`Daemon:          RUNNING (PID ${daemon.pid} at ${daemon.url} | ${liveDetail})`);
        } else if (daemon.staleLock) {
            console.log(`Daemon:          stopped (stale lock for PID ${daemon.pid})`);
        } else {
            console.log(`Daemon:          stopped`);
        }
        console.log(`Kill-switch:     ${killActive ? "ACTIVE (blocking all payments)" : "inactive"}`);
        console.log(`Rolling 24h:     $${dailySpend} / $${policy.maxPerDayUsdc} USDC`);
        console.log(
            `Caps (req/sess): $${policy.maxPerRequestUsdc} / $${policy.maxPerSessionUsdc} USDC${
                policy.askAboveUsdc
                    ? ` (askAbove=$${policy.askAboveUsdc}, timeout=${policy.approvalTimeoutSeconds}s)`
                    : ""
            }`,
        );
        console.log(`Networks:        ${policy.allowedNetworks.join(", ")}`);
        console.log(
            `Allowed domains: ${policy.allowedDomains.length > 0 ? policy.allowedDomains.join(", ") : "(none)"}`,
        );
        console.log(
            `Allowed payees:  ${policy.allowedPayees.length > 0 ? policy.allowedPayees.join(", ") : "(any on allowed domains)"}`,
        );
        if (policy.maxPaymentsPerMinute) {
            console.log(`Rate limit:      ${policy.maxPaymentsPerMinute} payments/min`);
        }
        if (policy.loopDetection) {
            console.log(
                `Loop detection:  ${policy.loopDetection.maxRepeats} repeats / ${policy.loopDetection.windowSeconds}s (autoKill=${policy.loopDetection.autoKill})`,
            );
        }
        const domainCapKeys = Object.keys(policy.perDomainCaps);
        if (domainCapKeys.length > 0) {
            console.log(`Domain caps:     ${domainCapKeys.join(", ")}`);
        }
        const payeeCapKeys = Object.keys(policy.perPayeeCaps);
        if (payeeCapKeys.length > 0) {
            console.log(`Payee caps:      ${payeeCapKeys.join(", ")}`);
        }
    });

program
    .command("balance")
    .description("Fetch on-chain ETH and USDC balances for the initialized agent wallet")
    .option("--json", "Output balances as JSON", false)
    .action(async (opts: { json: boolean }) => {
        const paths = resolveLeashPaths();
        if (!existsSync(paths.keystoreFile)) {
            throw new Error(`Keystore not found at ${paths.keystoreFile}. Run "x402-leash init" first.`);
        }
        const ks = JSON.parse(readFileSync(paths.keystoreFile, "utf8")) as EncryptedKeystore;
        const policy = loadPolicy(paths.policyFile);
        const reports = await fetchWalletBalances(ks.address, policy);

        if (opts.json) {
            console.log(JSON.stringify(reports, null, 2));
            return;
        }

        console.log(`Wallet: ${ks.address}`);
        for (const r of reports) {
            if (r.error) {
                console.log(`  ${r.chainName} (${r.network}): ERROR - ${r.error}`);
                continue;
            }
            const assetSummary = r.assets.map((a) => `$${a.balanceUsdc} USDC (${a.asset.slice(0, 10)}...)`).join(", ");
            console.log(`  ${r.chainName} (${r.network}): ${assetSummary || "(no assets)"} | ${r.ethBalance} ETH`);
        }
    });

program
    .command("doctor")
    .description("Verify wallet permissions, policy schema, ledger hash chain, and optional RPC connectivity")
    .option("--rpc", "Also test RPC connectivity for configured networks", false)
    .option("--json", "Output report as JSON", false)
    .action(async (opts: { rpc: boolean; json: boolean }) => {
        const paths = resolveLeashPaths();
        const report = await runDoctor(paths, { checkRpc: opts.rpc });

        if (opts.json) {
            console.log(JSON.stringify(report, null, 2));
        } else {
            for (const c of report.checks) {
                const tag = c.status === "pass" ? "PASS" : c.status === "warn" ? "WARN" : "FAIL";
                console.log(`[${tag}] ${c.name.padEnd(18)} ${c.detail}`);
            }
        }

        if (!report.ok) {
            process.exitCode = 1;
        }
    });

program
    .command("ledger")
    .description("Inspect, verify, or rotate the local hash-chained JSONL payment audit log")
    .option("--today", "Show only the last 24 hours", false)
    .option("--csv", "Output as CSV (with spreadsheet formula-injection protection)", false)
    .option("--verify", "Verify SHA-256 hash chain integrity", false)
    .option("--rotate", "Archive ledger entries older than 24 hours while preserving chain continuity", false)
    .option("-n, --limit <count>", "Maximum rows to display (from newest)", "50")
    .action((opts: { today: boolean; csv: boolean; verify: boolean; rotate: boolean; limit: string }) => {
        const paths = resolveLeashPaths();
        const ledger = new LedgerStore(paths.ledgerFile);

        if (opts.verify) {
            const result = ledger.verify();
            if (result.ok) {
                console.log(`Ledger OK: ${result.entries} entries verified.`);
            } else {
                console.error(
                    `Ledger verification FAILED${result.brokenAtLine ? ` at line ${result.brokenAtLine}` : ""}: ${result.reason}`,
                );
                process.exitCode = 1;
            }
            return;
        }

        if (opts.rotate) {
            const result = ledger.rotate();
            if (!result.archivePath) {
                console.log(`Nothing to rotate (${result.kept} entries within the last 24h).`);
            } else {
                console.log(`Rotated ${result.archived} entries to ${result.archivePath} (${result.kept} kept).`);
            }
            return;
        }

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
                console.log(
                    formatCsvRow([
                        e.timestamp,
                        e.status,
                        amt,
                        e.network ?? "",
                        e.hostname,
                        e.payTo ?? "",
                        e.txHash ?? "",
                        e.reason ?? "",
                    ]),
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
