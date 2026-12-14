import { execFile } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { generatePrivateKey } from "viem/accounts";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import pkg from "../package.json" with { type: "json" };
import { LedgerStore } from "../src/ledger/store.js";
import { PolicyEngine } from "../src/policy/engine.js";
import { BASE_SEPOLIA, PolicySchema } from "../src/policy/schema.js";
import { startLeashProxy, type RunningLeashProxy } from "../src/proxy/http-proxy.js";
import { createX402Signer } from "../src/proxy/signer.js";
import { acquireDaemonLock } from "../src/utils/lock.js";

const execFileAsync = promisify(execFile);
const CLI_PATH = resolve("dist/cli.js");

async function runCli(
    args: string[],
    env: Record<string, string | undefined> = {},
): Promise<{ code: number; stdout: string; stderr: string }> {
    try {
        const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
            env: { ...process.env, ...env },
            timeout: 15_000,
        });
        return { code: 0, stdout, stderr };
    } catch (err) {
        const e = err as { code?: number; stdout?: string; stderr?: string };
        return { code: typeof e.code === "number" ? e.code : 1, stdout: e.stdout ?? "", stderr: e.stderr ?? "" };
    }
}

describe("CLI commands (E2E against built dist/cli.js)", () => {
    let homeDir: string;
    let rpcServer: Server | null = null;
    let proxy: RunningLeashProxy | null = null;

    beforeEach(() => {
        homeDir = mkdtempSync(join(tmpdir(), "x402-leash-cli-"));
    });

    afterEach(async () => {
        if (proxy) {
            await proxy.close();
            proxy = null;
        }
        if (rpcServer) {
            rpcServer.closeAllConnections?.();
            await new Promise<void>((r) => rpcServer!.close(() => r()));
            rpcServer = null;
        }
        rmSync(homeDir, { recursive: true, force: true });
    });

    it("prints version from package.json", async () => {
        const res = await runCli(["--version"], { X402_LEASH_HOME: homeDir });
        expect(res.code).toBe(0);
        expect(res.stdout.trim()).toBe(pkg.version);
    });

    it("runs init, status (including live daemon probe), kill, resume, ledger (--csv/--verify/--rotate), and doctor", async () => {
        const env = { X402_LEASH_HOME: homeDir, X402_LEASH_PASSPHRASE: "test-passphrase-1234" };

        // 1) init
        const initRes = await runCli(["init", "--network", "base-sepolia"], env);
        expect(initRes.code).toBe(0);
        expect(initRes.stdout).toContain("Wallet initialized: 0x");
        expect(existsSync(join(homeDir, "keystore.json"))).toBe(true);
        expect(existsSync(join(homeDir, "policy.json"))).toBe(true);

        // Customize policy with askAboveUsdc and allowedPayees so status renders them
        const policyPath = join(homeDir, "policy.json");
        const policyObj = JSON.parse(readFileSync(policyPath, "utf8")) as Record<string, unknown>;
        policyObj.askAboveUsdc = "0.02";
        policyObj.allowedDomains = ["api.example.com"];
        policyObj.allowedPayees = ["0x1111111111111111111111111111111111111111"];
        writeFileSync(policyPath, JSON.stringify(policyObj, null, 2), { mode: 0o600 });

        // 2) doctor passes on healthy workspace
        const docOk = await runCli(["doctor", "--json"], env);
        expect(docOk.code).toBe(0);
        const docReport = JSON.parse(docOk.stdout) as { ok: boolean };
        expect(docReport.ok).toBe(true);

        // 3) status shows askAbove, allowedPayees, and live daemon stats when daemon.lock + /health exist
        const parsedPolicy = PolicySchema.parse(policyObj);
        const ledger = new LedgerStore(join(homeDir, "ledger.jsonl"));
        const killFile = join(homeDir, "KILL");
        const authToken = "a".repeat(64);
        writeFileSync(join(homeDir, "session.token"), `${authToken}\n`, { mode: 0o600 });

        proxy = await startLeashProxy({
            port: 0,
            policy: parsedPolicy,
            engine: new PolicyEngine(parsedPolicy, ledger, killFile),
            signer: createX402Signer(generatePrivateKey(), parsedPolicy),
            killFilePath: killFile,
            authToken,
        });
        const lock = acquireDaemonLock(join(homeDir, "daemon.lock"), { host: "127.0.0.1", port: proxy.port });

        try {
            const statusRes = await runCli(["status"], env);
            expect(statusRes.code).toBe(0);
            expect(statusRes.stdout).toContain("Daemon:          RUNNING");
            expect(statusRes.stdout).toContain("askAbove=$0.02");
            expect(statusRes.stdout).toContain("0x1111111111111111111111111111111111111111");
            expect(statusRes.stdout).toContain("session=$0");
        } finally {
            lock.release();
        }

        // 4) kill & resume
        const killRes = await runCli(["kill", "runaway", "test"], env);
        expect(killRes.code).toBe(0);
        expect(existsSync(killFile)).toBe(true);

        const resumeRes = await runCli(["resume"], env);
        expect(resumeRes.code).toBe(0);
        expect(existsSync(killFile)).toBe(false);

        // 5) ledger --csv escapes formula injection, --verify passes, --rotate archives old entries
        const now = Date.now();
        ledger.append({
            timestamp: new Date(now - 30 * 60 * 60 * 1000).toISOString(),
            targetUrl: "https://api.example.com/old",
            hostname: "api.example.com",
            amountAtomic: "10000",
            status: "settled",
            reason: '=HYPERLINK("http://evil")',
        });
        ledger.append({
            timestamp: new Date(now - 1000).toISOString(),
            targetUrl: "https://api.example.com/new",
            hostname: "api.example.com",
            amountAtomic: "20000",
            status: "settled",
            reason: "+1+1",
        });

        const csvRes = await runCli(["ledger", "--csv"], env);
        expect(csvRes.code).toBe(0);
        expect(csvRes.stdout).toContain(`"'=HYPERLINK(""http://evil"")"`);
        expect(csvRes.stdout).toContain("'+1+1");

        const verifyOk = await runCli(["ledger", "--verify"], env);
        expect(verifyOk.code).toBe(0);
        expect(verifyOk.stdout).toContain("2 entries verified");

        const rotateRes = await runCli(["ledger", "--rotate"], env);
        expect(rotateRes.code).toBe(0);
        expect(rotateRes.stdout).toContain("Rotated 1 entries");

        // Tamper active ledger -> ledger --verify and doctor must fail with exit code 1
        const ledgerPath = join(homeDir, "ledger.jsonl");
        writeFileSync(ledgerPath, readFileSync(ledgerPath, "utf8").replace("20000", "99999"));
        const verifyFail = await runCli(["ledger", "--verify"], env);
        expect(verifyFail.code).toBe(1);
        const docFail = await runCli(["doctor"], env);
        expect(docFail.code).toBe(1);
    });

    it("queries on-chain ETH & USDC balances via balance command and RPC check via doctor --rpc", async () => {
        const env = { X402_LEASH_HOME: homeDir, X402_LEASH_PASSPHRASE: "test-passphrase-1234" };
        await runCli(["init", "--network", "base-sepolia"], env);

        // Local mock Ethereum JSON-RPC server
        rpcServer = createServer(async (req, res) => {
            const chunks: Buffer[] = [];
            for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
            const rpc = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { id: number; method: string };
            let result: string = "0x0";
            if (rpc.method === "eth_chainId") result = "0x14a34"; // 84532 (Base Sepolia)
            if (rpc.method === "eth_getBalance") result = "0xde0b6b3a7640000"; // 1 ETH
            if (rpc.method === "eth_call") {
                // 2.50 USDC = 2_500_000 = 0x2625a0 padded to 32 bytes
                result = `0x${2_500_000n.toString(16).padStart(64, "0")}`;
            }
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result }));
        });
        await new Promise<void>((r) => rpcServer!.listen(0, "127.0.0.1", r));
        const rpcPort = (rpcServer.address() as { port: number }).port;
        const rpcEnv = { ...env, BASE_SEPOLIA_RPC_URL: `http://127.0.0.1:${rpcPort}` };

        const balRes = await runCli(["balance", "--json"], rpcEnv);
        expect(balRes.code).toBe(0);
        const reports = JSON.parse(balRes.stdout) as Array<{
            network: string;
            ethBalance: string;
            assets: Array<{ balanceUsdc: string }>;
        }>;
        expect(reports).toHaveLength(1);
        expect(reports[0]!.network).toBe(BASE_SEPOLIA);
        expect(reports[0]!.ethBalance).toBe("1");
        expect(reports[0]!.assets[0]!.balanceUsdc).toBe("2.5");

        const docRpc = await runCli(["doctor", "--rpc", "--json"], rpcEnv);
        expect(docRpc.code).toBe(0);
        const docJson = JSON.parse(docRpc.stdout) as { ok: boolean; checks: Array<{ name: string; status: string }> };
        expect(docJson.ok).toBe(true);
        expect(docJson.checks.find((c) => c.name === `rpc:${BASE_SEPOLIA}`)?.status).toBe("pass");
    });
});
