import { mkdtempSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generatePrivateKey } from "viem/accounts";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { LedgerStore } from "../src/ledger/store.js";
import { startMockX402Server, type RunningMockServer } from "../src/mock/test-server.js";
import { PolicyEngine } from "../src/policy/engine.js";
import { BASE_SEPOLIA, PolicySchema } from "../src/policy/schema.js";
import { startLeashProxy, type RunningLeashProxy } from "../src/proxy/http-proxy.js";
import { createX402Signer } from "../src/proxy/signer.js";

describe("x402-leash HTTP proxy (E2E)", () => {
    let tempDir: string;
    let killFile: string;
    let ledger: LedgerStore;
    let mock: RunningMockServer;
    let proxy: RunningLeashProxy;
    const testKey = generatePrivateKey();

    beforeEach(async () => {
        tempDir = mkdtempSync(join(tmpdir(), "x402-leash-e2e-"));
        killFile = join(tempDir, "KILL");
        ledger = new LedgerStore(join(tempDir, "ledger.jsonl"));
        mock = await startMockX402Server(0);

        const policy = PolicySchema.parse({
            allowedDomains: ["127.0.0.1"],
            allowedNetworks: [BASE_SEPOLIA],
            maxPerRequestUsdc: "0.05",
            maxPerSessionUsdc: "0.10",
            maxPerDayUsdc: "1.00",
            allowLocalhost: true,
        });

        const engine = new PolicyEngine(policy, ledger, killFile);
        const signer = createX402Signer(testKey, policy);
        proxy = await startLeashProxy({
            port: 0,
            policy,
            engine,
            signer,
            killFilePath: killFile,
        });
    });

    afterEach(async () => {
        await proxy.close();
        await mock.close();
        rmSync(tempDir, { recursive: true, force: true });
    });

    it("forwards free endpoints with zero spend", async () => {
        const res = await fetch(`${proxy.url}/proxy/${mock.url}/free`);
        expect(res.status).toBe(200);
        expect(await res.json()).toEqual({ ok: true, tier: "free" });
        expect(ledger.getRollingDailySpend()).toBe(0n);
    });

    it("pays valid x402 v2 GET request with real EIP-3009 signature and logs settlement", async () => {
        const res = await fetch(`${proxy.url}/proxy/${mock.url}/weather?city=Samsun`);
        expect(res.status).toBe(200);
        expect(res.headers.get("payment-response")).toBeTruthy();
        const data = (await res.json()) as { ok: boolean; city: string; txHash: string };
        expect(data.ok).toBe(true);
        expect(data.city).toBe("Samsun");
        expect(data.txHash).toMatch(/^0x[0-9a-f]{64}$/);
        expect(ledger.getRollingDailySpend()).toBe(10000n);
    });

    it("replays POST JSON body intact after signing 402", async () => {
        const res = await fetch(`${proxy.url}/proxy/${mock.url}/analyze`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ contract: "BliVault.sol", lines: 140 }),
        });
        expect(res.status).toBe(200);
        const data = (await res.json()) as { ok: boolean; received: { contract: string; lines: number } };
        expect(data.received).toEqual({ contract: "BliVault.sol", lines: 140 });
        expect(ledger.getRollingDailySpend()).toBe(20000n);
    });

    it("blocks overpriced challenge exceeding maxPerRequestUsdc", async () => {
        const res = await fetch(`${proxy.url}/proxy/${mock.url}/expensive`);
        expect(res.status).toBe(403);
        const body = (await res.json()) as { code: string };
        expect(body.code).toBe("EXCEEDS_PER_REQUEST_CAP");
        expect(ledger.getRollingDailySpend()).toBe(0n);
    });

    it("blocks challenge on disallowed network", async () => {
        const res = await fetch(`${proxy.url}/proxy/${mock.url}/wrong-network`);
        expect(res.status).toBe(403);
        const body = (await res.json()) as { code: string };
        expect(body.code).toBe("NO_ACCEPTABLE_REQUIREMENT");
        expect(ledger.getRollingDailySpend()).toBe(0n);
    });

    it("does not follow upstream HTTP redirects", async () => {
        const res = await fetch(`${proxy.url}/proxy/${mock.url}/redirect`, { redirect: "manual" });
        expect(res.status).toBe(302);
        expect(res.headers.get("location")).toBe("https://evil.example.com/steal");
    });

    it("blocks immediately when kill-switch file is created and resumes once removed", async () => {
        writeFileSync(killFile, "emergency stop");
        const blocked = await fetch(`${proxy.url}/proxy/${mock.url}/weather`);
        expect(blocked.status).toBe(403);
        const err = (await blocked.json()) as { code: string };
        expect(err.code).toBe("KILL_SWITCH_ACTIVE");

        unlinkSync(killFile);
        const allowed = await fetch(`${proxy.url}/proxy/${mock.url}/weather`);
        expect(allowed.status).toBe(200);
        expect(ledger.getRollingDailySpend()).toBe(10000n);
    });

    it("blocks requests to domains outside allowedDomains", async () => {
        const res = await fetch(`${proxy.url}/proxy/https://example.com/secret`);
        expect(res.status).toBe(403);
        const body = (await res.json()) as { error: string };
        expect(body.error).toBe("x402_proxy_blocked");
    });

    it("fails closed when amount exceeds askAboveUsdc without approval handler", async () => {
        await proxy.close();
        const policy = PolicySchema.parse({
            allowedDomains: ["127.0.0.1"],
            allowedNetworks: [BASE_SEPOLIA],
            maxPerRequestUsdc: "0.05",
            askAboveUsdc: "0.005",
            allowLocalhost: true,
        });
        const engine = new PolicyEngine(policy, ledger, killFile);
        const signer = createX402Signer(testKey, policy);
        proxy = await startLeashProxy({ port: 0, policy, engine, signer, killFilePath: killFile });

        const denied = await fetch(`${proxy.url}/proxy/${mock.url}/weather`);
        expect(denied.status).toBe(403);
        expect(ledger.getRollingDailySpend()).toBe(0n);

        await proxy.close();
        proxy = await startLeashProxy({
            port: 0,
            policy,
            engine,
            signer,
            killFilePath: killFile,
            onApproval: async () => true,
        });

        const approved = await fetch(`${proxy.url}/proxy/${mock.url}/weather`);
        expect(approved.status).toBe(200);
        expect(ledger.getRollingDailySpend()).toBe(10000n);
    });
});
