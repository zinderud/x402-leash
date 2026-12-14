import { existsSync, readFileSync, statSync } from "node:fs";
import { createPublicClient, erc20Abi, formatEther, http, type Hex } from "viem";
import type { EncryptedKeystore } from "../keystore/vault.js";
import { LedgerStore } from "../ledger/store.js";
import { PolicySchema, type LeashPolicy } from "../policy/schema.js";
import { KNOWN_CHAINS, resolveRpcUrl } from "../proxy/signer.js";
import { isProcessAlive, readDaemonLock } from "../utils/lock.js";
import { atomicToUsdc, type LeashPaths } from "../utils/paths.js";

export interface NetworkBalanceReport {
    network: string;
    chainName: string;
    address: `0x${string}`;
    ethBalance: string;
    assets: Array<{ asset: `0x${string}`; balanceUsdc: string; balanceAtomic: string }>;
    error?: string;
}

export interface DoctorCheck {
    name: string;
    status: "pass" | "warn" | "fail";
    detail: string;
}

export interface DoctorReport {
    ok: boolean;
    checks: DoctorCheck[];
}

export interface LiveDaemonHealth {
    running: boolean;
    pid?: number;
    url?: string;
    staleLock?: boolean;
    health?: {
        address?: string;
        killActive?: boolean;
        sessionSpentUsdc?: string;
        reservedUsdc?: string;
    };
}

export async function probeRunningDaemon(paths: LeashPaths, timeoutMs = 1500): Promise<LiveDaemonHealth> {
    const lock = readDaemonLock(paths.lockFile);
    if (!lock) return { running: false };
    if (!isProcessAlive(lock.pid)) {
        return { running: false, pid: lock.pid, staleLock: true };
    }
    const url = `http://${lock.host}:${lock.port}`;
    const headers: Record<string, string> = {};
    if (existsSync(paths.tokenFile)) {
        const token = readFileSync(paths.tokenFile, "utf8").trim();
        if (token) headers["x-leash-token"] = token;
    }

    try {
        const res = await fetch(`${url}/health`, {
            headers,
            signal: AbortSignal.timeout(timeoutMs),
        });
        if (!res.ok) return { running: true, pid: lock.pid, url };
        const health = (await res.json()) as LiveDaemonHealth["health"];
        return { running: true, pid: lock.pid, url, health };
    } catch {
        return { running: true, pid: lock.pid, url };
    }
}

export async function fetchWalletBalances(
    address: `0x${string}`,
    policy: LeashPolicy,
): Promise<NetworkBalanceReport[]> {
    const reports: NetworkBalanceReport[] = [];

    for (const network of policy.allowedNetworks) {
        const chain = KNOWN_CHAINS[network];
        const client = createPublicClient({
            chain,
            transport: http(resolveRpcUrl(network), { timeout: 10_000 }),
        });

        try {
            const ethRaw = await client.getBalance({ address });
            const assets: NetworkBalanceReport["assets"] = [];
            for (const asset of policy.allowedAssets[network] ?? []) {
                const raw = await client.readContract({
                    address: asset as Hex,
                    abi: erc20Abi,
                    functionName: "balanceOf",
                    args: [address],
                });
                assets.push({
                    asset: asset as `0x${string}`,
                    balanceAtomic: raw.toString(),
                    balanceUsdc: atomicToUsdc(raw),
                });
            }
            reports.push({
                network,
                chainName: chain.name,
                address,
                ethBalance: formatEther(ethRaw),
                assets,
            });
        } catch (err) {
            reports.push({
                network,
                chainName: chain.name,
                address,
                ethBalance: "0",
                assets: [],
                error: err instanceof Error ? err.message : String(err),
            });
        }
    }

    return reports;
}

function checkPosixMode(filePath: string, expected: number, label: string): DoctorCheck {
    if (process.platform === "win32") {
        return { name: label, status: "pass", detail: "POSIX mode check skipped on Windows" };
    }
    const mode = statSync(filePath).mode & 0o777;
    if (mode !== expected) {
        return {
            name: label,
            status: "warn",
            detail: `Permissions are 0${mode.toString(8)}, expected 0${expected.toString(8)} (${filePath})`,
        };
    }
    return { name: label, status: "pass", detail: `Permissions 0${mode.toString(8)} OK` };
}

export async function runDoctor(paths: LeashPaths, options: { checkRpc?: boolean } = {}): Promise<DoctorReport> {
    const checks: DoctorCheck[] = [];

    // 1. Home dir
    if (!existsSync(paths.homeDir)) {
        checks.push({ name: "home_dir", status: "warn", detail: `Not initialized yet (${paths.homeDir})` });
    } else {
        checks.push(checkPosixMode(paths.homeDir, 0o700, "home_dir_perms"));
    }

    // 2. Keystore
    if (!existsSync(paths.keystoreFile)) {
        checks.push({
            name: "keystore",
            status: "fail",
            detail: `Missing keystore at ${paths.keystoreFile}. Run "x402-leash init".`,
        });
    } else {
        try {
            const ks = JSON.parse(readFileSync(paths.keystoreFile, "utf8")) as Partial<EncryptedKeystore>;
            if (ks.version !== 1 || ks.crypto?.cipher !== "aes-256-gcm" || ks.crypto?.kdf !== "scrypt" || !ks.address) {
                checks.push({
                    name: "keystore",
                    status: "fail",
                    detail: "Unsupported or corrupted keystore structure",
                });
            } else {
                checks.push({ name: "keystore", status: "pass", detail: `Valid encrypted keystore (${ks.address})` });
            }
        } catch (err) {
            checks.push({
                name: "keystore",
                status: "fail",
                detail: `Failed to parse keystore: ${err instanceof Error ? err.message : String(err)}`,
            });
        }
        checks.push(checkPosixMode(paths.keystoreFile, 0o600, "keystore_perms"));
    }

    // 3. Policy
    let parsedPolicy: LeashPolicy | null = null;
    if (!existsSync(paths.policyFile)) {
        checks.push({
            name: "policy",
            status: "warn",
            detail: `No policy.json found at ${paths.policyFile} (defaults will be fail-closed)`,
        });
        parsedPolicy = PolicySchema.parse({});
    } else {
        try {
            parsedPolicy = PolicySchema.parse(JSON.parse(readFileSync(paths.policyFile, "utf8")) as unknown);
            checks.push({
                name: "policy",
                status: "pass",
                detail: `Valid policy (networks: ${parsedPolicy.allowedNetworks.join(", ")})`,
            });
            if (parsedPolicy.allowedDomains.length === 0) {
                checks.push({
                    name: "allowed_domains",
                    status: "warn",
                    detail: "allowedDomains is empty (all outbound requests will be blocked unless --allow is passed)",
                });
            }
            if (parsedPolicy.allowLocalhost) {
                checks.push({
                    name: "allow_localhost",
                    status: "warn",
                    detail: "allowLocalhost is true (recommended for local testing only)",
                });
            }
        } catch (err) {
            checks.push({
                name: "policy",
                status: "fail",
                detail: `Invalid policy.json: ${err instanceof Error ? err.message : String(err)}`,
            });
        }
        checks.push(checkPosixMode(paths.policyFile, 0o600, "policy_perms"));
    }

    // 4. Ledger integrity
    const ledger = new LedgerStore(paths.ledgerFile);
    const verify = ledger.verify();
    if (!verify.ok) {
        checks.push({
            name: "ledger",
            status: "fail",
            detail: `Ledger integrity check failed${verify.brokenAtLine ? ` at line ${verify.brokenAtLine}` : ""}: ${verify.reason}`,
        });
    } else {
        checks.push({
            name: "ledger",
            status: "pass",
            detail: verify.entries === 0 ? "No ledger entries yet" : `Hash chain intact (${verify.entries} entries)`,
        });
    }

    // 5. Kill-switch & daemon lock
    if (existsSync(paths.killFile)) {
        checks.push({
            name: "kill_switch",
            status: "warn",
            detail: `Kill-switch is ACTIVE (${paths.killFile}); all payments are blocked`,
        });
    } else {
        checks.push({ name: "kill_switch", status: "pass", detail: "Kill-switch inactive" });
    }

    const daemon = await probeRunningDaemon(paths);
    if (daemon.staleLock) {
        checks.push({
            name: "daemon_lock",
            status: "warn",
            detail: `Stale daemon.lock found for dead PID ${daemon.pid} (will be cleaned up automatically on next start)`,
        });
    } else if (daemon.running) {
        checks.push({
            name: "daemon_lock",
            status: "pass",
            detail: `Daemon running (PID ${daemon.pid} at ${daemon.url})`,
        });
    } else {
        checks.push({ name: "daemon_lock", status: "pass", detail: "No daemon currently running" });
    }

    // 6. Optional RPC connectivity check
    if (options.checkRpc && parsedPolicy) {
        for (const network of parsedPolicy.allowedNetworks) {
            const chain = KNOWN_CHAINS[network];
            const client = createPublicClient({
                chain,
                transport: http(resolveRpcUrl(network), { timeout: 8000 }),
            });
            try {
                const chainId = await client.getChainId();
                checks.push({
                    name: `rpc:${network}`,
                    status: chainId === chain.id ? "pass" : "fail",
                    detail:
                        chainId === chain.id
                            ? `Connected to ${chain.name} (chainId=${chainId})`
                            : `RPC chainId mismatch: expected ${chain.id}, got ${chainId}`,
                });
            } catch (err) {
                checks.push({
                    name: `rpc:${network}`,
                    status: "fail",
                    detail: `RPC unreachable: ${err instanceof Error ? err.message : String(err)}`,
                });
            }
        }
    }

    return {
        ok: checks.every((c) => c.status !== "fail"),
        checks,
    };
}
