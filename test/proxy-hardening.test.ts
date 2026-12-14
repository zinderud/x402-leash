import { mkdtempSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { generatePrivateKey } from "viem/accounts";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { LedgerStore } from "../src/ledger/store.js";
import { startMockX402Server, verifyEip3009PaymentPayload, type RunningMockServer } from "../src/mock/test-server.js";
import { PolicyEngine } from "../src/policy/engine.js";
import { BASE_SEPOLIA, DEFAULT_ALLOWED_ASSETS, PolicySchema } from "../src/policy/schema.js";
import { startLeashProxy, type RunningLeashProxy } from "../src/proxy/http-proxy.js";
import { createX402Signer } from "../src/proxy/signer.js";
import { confirmAction } from "../src/utils/prompt.js";

const SEPOLIA_USDC = DEFAULT_ALLOWED_ASSETS[BASE_SEPOLIA]![0]!;

describe("Proxy hardening: response caps, SSE streaming, cookies, timeouts, shutdown, hot-reload, EIP-3009", () => {
    let tempDir: string;
    let killFile: string;
    let ledger: LedgerStore;
    let customServer: Server | null = null;
    let mock: RunningMockServer | null = null;
    let proxy: RunningLeashProxy | null = null;

    beforeEach(() => {
        tempDir = mkdtempSync(join(tmpdir(), "x402-leash-hardening-"));
        killFile = join(tempDir, "KILL");
        ledger = new LedgerStore(join(tempDir, "ledger.jsonl"));
    });

    afterEach(async () => {
        if (proxy) {
            await proxy.close();
            proxy = null;
        }
        if (mock) {
            await mock.close();
            mock = null;
        }
        if (customServer) {
            customServer.closeAllConnections?.();
            await new Promise<void>((resolve, reject) => customServer!.close((e) => (e ? reject(e) : resolve())));
            customServer = null;
        }
        rmSync(tempDir, { recursive: true, force: true });
    });

    it("enforces maxResponseBytes on /proxy and /mcp, streams SSE without buffering, and preserves multiple Set-Cookie headers", async () => {
        let releaseSse!: () => void;
        const sseHold = new Promise<void>((r) => {
            releaseSse = r;
        });

        customServer = createServer(async (req, res) => {
            for await (const _c of req) {
                // drain
            }
            if (req.url === "/huge") {
                const payload = Buffer.alloc(4096, "A");
                res.writeHead(200, { "content-type": "text/plain", "content-length": String(payload.length) });
                res.end(payload);
                return;
            }
            if (req.url === "/mcp-huge") {
                const payload = JSON.stringify({ jsonrpc: "2.0", id: 1, result: { data: "X".repeat(4096) } });
                res.writeHead(200, { "content-type": "application/json", "content-length": String(payload.length) });
                res.end(payload);
                return;
            }
            if (req.url === "/cookies") {
                res.writeHead(200, {
                    "content-type": "application/json",
                    "set-cookie": ["a=1; Path=/", "b=2; HttpOnly"],
                });
                res.end(JSON.stringify({ ok: true }));
                return;
            }
            if (req.url === "/sse") {
                res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
                res.write("data: first-chunk\n\n");
                await sseHold;
                res.write("data: second-chunk\n\n");
                res.end();
                return;
            }
            res.writeHead(404);
            res.end();
        });

        await new Promise<void>((resolve) => customServer!.listen(0, "127.0.0.1", resolve));
        const port = (customServer.address() as { port: number }).port;
        const base = `http://127.0.0.1:${port}`;

        const policy = PolicySchema.parse({
            allowedDomains: ["127.0.0.1"],
            allowedNetworks: [BASE_SEPOLIA],
            allowLocalhost: true,
        });
        const engine = new PolicyEngine(policy, ledger, killFile);
        const signer = createX402Signer(generatePrivateKey(), policy);
        proxy = await startLeashProxy({
            port: 0,
            policy,
            engine,
            signer,
            killFilePath: killFile,
            maxResponseBytes: 1024,
        });

        // 1) Huge /proxy response rejected with 502
        const hugeRes = await fetch(`${proxy.url}/proxy/${base}/huge`);
        expect(hugeRes.status).toBe(502);
        expect(((await hugeRes.json()) as { error: string }).error).toBe("upstream_response_too_large");

        // 2) Huge /mcp response rejected with 502
        const mcpHugeRes = await fetch(`${proxy.url}/mcp/${base}/mcp-huge`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
        });
        expect(mcpHugeRes.status).toBe(502);
        expect(((await mcpHugeRes.json()) as { error: string }).error).toBe("upstream_response_too_large");

        // 3) Multiple Set-Cookie headers preserved
        const cookieRes = await fetch(`${proxy.url}/proxy/${base}/cookies`);
        expect(cookieRes.status).toBe(200);
        expect(cookieRes.headers.getSetCookie()).toEqual(["a=1; Path=/", "b=2; HttpOnly"]);

        // 4) SSE streamed incrementally BEFORE upstream ends
        const sseRes = await fetch(`${proxy.url}/proxy/${base}/sse`);
        expect(sseRes.status).toBe(200);
        const reader = sseRes.body!.getReader();
        const first = await reader.read();
        const firstText = new TextDecoder().decode(first.value);
        expect(firstText).toContain("first-chunk");

        // Now release second chunk and verify stream completes
        releaseSse();
        let rest = "";
        while (true) {
            const next = await reader.read();
            if (next.done) break;
            rest += new TextDecoder().decode(next.value);
        }
        expect(rest).toContain("second-chunk");
    });

    it("closes proxy promptly without hanging when an SSE stream is open", async () => {
        customServer = createServer((req, res) => {
            if (req.url === "/hang-sse") {
                res.writeHead(200, { "content-type": "text/event-stream" });
                res.write("data: alive\n\n");
                // Intentionally keep stream open
                return;
            }
            res.writeHead(200);
            res.end("ok");
        });
        await new Promise<void>((resolve) => customServer!.listen(0, "127.0.0.1", resolve));
        const port = (customServer.address() as { port: number }).port;

        const policy = PolicySchema.parse({
            allowedDomains: ["127.0.0.1"],
            allowedNetworks: [BASE_SEPOLIA],
            allowLocalhost: true,
        });
        proxy = await startLeashProxy({
            port: 0,
            policy,
            engine: new PolicyEngine(policy, ledger, killFile),
            signer: createX402Signer(generatePrivateKey(), policy),
            killFilePath: killFile,
        });

        const ac = new AbortController();
        const res = await fetch(`${proxy.url}/proxy/http://127.0.0.1:${port}/hang-sse`, { signal: ac.signal });
        const reader = res.body!.getReader();
        await reader.read();

        const start = Date.now();
        await proxy.close();
        proxy = null;
        const elapsed = Date.now() - start;
        ac.abort();

        expect(elapsed).toBeLessThan(2000);
    });

    it("times out hanging approval prompts, releases reservation, and allows subsequent payments", async () => {
        mock = await startMockX402Server(0);
        const policy = PolicySchema.parse({
            allowedDomains: ["127.0.0.1"],
            allowedNetworks: [BASE_SEPOLIA],
            maxPerRequestUsdc: "0.01",
            maxPerSessionUsdc: "0.01",
            askAboveUsdc: "0.005",
            allowLocalhost: true,
        });
        const engine = new PolicyEngine(policy, ledger, killFile);
        const signer = createX402Signer(generatePrivateKey(), policy);

        let shouldHang = true;
        proxy = await startLeashProxy({
            port: 0,
            policy,
            engine,
            signer,
            killFilePath: killFile,
            approvalTimeoutMs: 80,
            onApproval: () => (shouldHang ? new Promise<boolean>(() => undefined) : Promise.resolve(true)),
        });

        const timedOut = await fetch(`${proxy.url}/proxy/${mock.url}/weather`);
        expect(timedOut.status).toBe(403);
        const body = (await timedOut.json()) as { error: string };
        expect(body.error).toBe("x402_approval_timeout");
        expect(engine.getStats().reservedAtomic).toBe(0n);

        // Now approve -> succeeds because the $0.01 session cap was released
        shouldHang = false;
        const ok = await fetch(`${proxy.url}/proxy/${mock.url}/weather`);
        expect(ok.status).toBe(200);
        expect(ledger.getRollingDailySpend()).toBe(10000n);
    });

    it("times out interactive confirmAction helper on idle TTY stream", async () => {
        const input = new PassThrough();
        const output = new PassThrough();
        let captured = "";
        output.on("data", (c) => {
            captured += String(c);
        });

        const approved = await confirmAction("Proceed?", {
            timeoutMs: 60,
            input,
            output,
            forceInteractive: true,
        });
        expect(approved).toBe(false);
        expect(captured).toContain("timed out");
    });

    it("hot-reloads policy and signer spendControls live via reloadPolicy", async () => {
        mock = await startMockX402Server(0);
        const key = generatePrivateKey();
        const initialPolicy = PolicySchema.parse({
            allowedDomains: [],
            allowedNetworks: [BASE_SEPOLIA],
            maxPerRequestUsdc: "0.005",
            allowLocalhost: true,
        });
        const engine = new PolicyEngine(initialPolicy, ledger, killFile);
        proxy = await startLeashProxy({
            port: 0,
            policy: initialPolicy,
            engine,
            signer: createX402Signer(key, initialPolicy),
            signerFactory: (p) => createX402Signer(key, p),
            killFilePath: killFile,
        });

        // Initially blocked by empty allowedDomains
        const r1 = await fetch(`${proxy.url}/proxy/${mock.url}/weather`);
        expect(r1.status).toBe(403);

        // Reload policy to allow 127.0.0.1 and raise maxPerRequestUsdc to $0.05
        const nextPolicy = PolicySchema.parse({
            allowedDomains: ["127.0.0.1"],
            allowedNetworks: [BASE_SEPOLIA],
            maxPerRequestUsdc: "0.05",
            allowLocalhost: true,
        });
        await proxy.reloadPolicy(nextPolicy);

        const r2 = await fetch(`${proxy.url}/proxy/${mock.url}/weather`);
        expect(r2.status).toBe(200);
        expect(ledger.getRollingDailySpend()).toBe(10000n);
    });

    it("cryptographically verifies real EIP-3009 signatures and rejects tampered/expired payloads", async () => {
        const key = generatePrivateKey();
        const policy = PolicySchema.parse({
            allowedDomains: ["127.0.0.1"],
            allowedNetworks: [BASE_SEPOLIA],
            maxPerRequestUsdc: "0.05",
        });
        const signer = createX402Signer(key, policy);
        const payTo = "0x1111111111111111111111111111111111111111";
        const requirement = {
            scheme: "exact",
            network: BASE_SEPOLIA,
            asset: SEPOLIA_USDC,
            amount: "10000",
            payTo,
            maxTimeoutSeconds: 60,
            extra: { name: "USDC", version: "2" },
        };
        const paymentRequired = { x402Version: 2, accepts: [requirement] };

        const signed = await signer.signPayload(paymentRequired, requirement);
        const expected = { network: BASE_SEPOLIA, asset: SEPOLIA_USDC, amount: "10000", payTo };

        const ok = await verifyEip3009PaymentPayload(signed, expected);
        expect(ok.valid).toBe(true);
        if (ok.valid) expect(ok.payer.toLowerCase()).toBe(signer.address.toLowerCase());

        // Tamper signature byte -> cryptographic verification MUST fail
        const tampered = structuredClone(signed) as {
            payload: { signature: string; authorization: Record<string, string> };
        };
        const lastChar = tampered.payload.signature.endsWith("0") ? "1" : "0";
        tampered.payload.signature = `${tampered.payload.signature.slice(0, -1)}${lastChar}`;
        const badSig = await verifyEip3009PaymentPayload(tampered, expected);
        expect(badSig.valid).toBe(false);

        // Expired validBefore -> MUST fail
        const expired = await verifyEip3009PaymentPayload(signed, {
            ...expected,
            nowSeconds: Math.floor(Date.now() / 1000) + 10_000,
        });
        expect(expired.valid).toBe(false);

        // Wrong expected amount -> MUST fail
        const wrongAmt = await verifyEip3009PaymentPayload(signed, { ...expected, amount: "20000" });
        expect(wrongAmt.valid).toBe(false);
    });
});
