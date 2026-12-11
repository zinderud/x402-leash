import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer, request as httpRequest, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
    buildSanitizedEnv,
    saveEncryptedKeystore,
    unlockKeystore,
    type EncryptedKeystore,
} from "../src/keystore/vault.js";
import { LedgerStore } from "../src/ledger/store.js";
import { PolicyEngine, type PaymentRequiredLike } from "../src/policy/engine.js";
import { BASE_SEPOLIA, DEFAULT_ALLOWED_ASSETS, PolicySchema } from "../src/policy/schema.js";
import { startLeashProxy, type RunningLeashProxy } from "../src/proxy/http-proxy.js";
import { runMcpStdioBridge } from "../src/proxy/mcp-wrapper.js";
import { createX402Signer } from "../src/proxy/signer.js";

const PAYEE = "0x1111111111111111111111111111111111111111";
const SEPOLIA_USDC = DEFAULT_ALLOWED_ASSETS[BASE_SEPOLIA]![0]!;
const AUTH_TOKEN = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

function rawRequest(
    port: number,
    path: string,
    headers: Record<string, string> = {},
    method = "GET",
): Promise<{ status: number; body: string }> {
    return new Promise((resolve, reject) => {
        const req = httpRequest({ hostname: "127.0.0.1", port, path, method, headers }, (res) => {
            const chunks: Buffer[] = [];
            res.on("data", (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
            res.on("end", () =>
                resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }),
            );
        });
        req.on("error", reject);
        req.end();
    });
}

describe("Keystore vault & env scrubbing", () => {
    let dir: string;

    beforeEach(() => {
        dir = mkdtempSync(join(tmpdir(), "x402-leash-ks-"));
    });

    afterEach(() => {
        rmSync(dir, { recursive: true, force: true });
    });

    it("encrypts and unlocks a private key without writing plaintext to disk", () => {
        const keyFile = join(dir, "keystore.json");
        const rawKey = generatePrivateKey();
        const expectedAddr = privateKeyToAccount(rawKey).address;
        const saved = saveEncryptedKeystore(keyFile, "correct-horse-battery", rawKey);

        expect(existsSync(keyFile)).toBe(true);
        expect(saved.address).toBe(expectedAddr);
        const diskText = readFileSync(keyFile, "utf8");
        expect(diskText.toLowerCase()).not.toContain(rawKey.slice(2).toLowerCase());
        if (process.platform !== "win32") {
            expect(statSync(keyFile).mode & 0o777).toBe(0o600);
        }
        expect(unlockKeystore(keyFile, "correct-horse-battery")).toBe(rawKey);
        expect(() => unlockKeystore(keyFile, "wrong-passphrase-123")).toThrow();
    });

    it("detects ciphertext tampering, short passphrases, and accidental overwrite", () => {
        const keyFile = join(dir, "keystore.json");
        expect(() => saveEncryptedKeystore(keyFile, "short")).toThrow();
        saveEncryptedKeystore(keyFile, "strong-passphrase-01");
        expect(() => saveEncryptedKeystore(keyFile, "strong-passphrase-01")).toThrow();

        const parsed = JSON.parse(readFileSync(keyFile, "utf8")) as EncryptedKeystore;
        const first = parsed.crypto.ciphertext.startsWith("0") ? "1" : "0";
        parsed.crypto.ciphertext = `${first}${parsed.crypto.ciphertext.slice(1)}`;
        writeFileSync(keyFile, JSON.stringify(parsed));

        expect(() => unlockKeystore(keyFile, "strong-passphrase-01")).toThrow();
    });

    it("strips sensitive wallet environment variables for child processes", () => {
        const clean = buildSanitizedEnv({
            PATH: "/usr/bin",
            PRIVATE_KEY: "0x1",
            WALLET_PRIVATE_KEY: "0x2",
            EVM_PRIVATE_KEY: "0x3",
            X402_PRIVATE_KEY: "0x4",
            MNEMONIC: "word",
            SEED_PHRASE: "word",
            SAFE_VAR: "ok",
        });

        expect(clean.PATH).toBe("/usr/bin");
        expect(clean.SAFE_VAR).toBe("ok");
        expect(clean.PRIVATE_KEY).toBeUndefined();
        expect(clean.WALLET_PRIVATE_KEY).toBeUndefined();
        expect(clean.EVM_PRIVATE_KEY).toBeUndefined();
        expect(clean.X402_PRIVATE_KEY).toBeUndefined();
        expect(clean.MNEMONIC).toBeUndefined();
        expect(clean.SEED_PHRASE).toBeUndefined();
    });
});

describe("Challenge integrity (resource origin & maxTimeoutSeconds)", () => {
    let dir: string;
    let engine: PolicyEngine;

    beforeEach(() => {
        dir = mkdtempSync(join(tmpdir(), "x402-leash-int-"));
        const ledger = new LedgerStore(join(dir, "ledger.jsonl"));
        const policy = PolicySchema.parse({
            allowedDomains: ["api.example.com"],
            allowedNetworks: [BASE_SEPOLIA],
            maxTimeoutSeconds: 120,
        });
        engine = new PolicyEngine(policy, ledger, join(dir, "KILL"));
    });

    afterEach(() => {
        rmSync(dir, { recursive: true, force: true });
    });

    it("rejects cross-origin HTTP resource.url and blocks mcp:// on HTTP routes", async () => {
        const crossOrigin: PaymentRequiredLike = {
            x402Version: 2,
            resource: { url: "https://evil.example.com/drain" },
            accepts: [{ scheme: "exact", network: BASE_SEPOLIA, asset: SEPOLIA_USDC, amount: "10000", payTo: PAYEE }],
        };
        const r1 = await engine.evaluateAndReserve("https://api.example.com/data", crossOrigin);
        expect(r1.allowed).toBe(false);
        if (!r1.allowed) expect(r1.code).toBe("RESOURCE_MISMATCH");

        const mcpScheme: PaymentRequiredLike = {
            x402Version: 2,
            resource: { url: "mcp://tool/search" },
            accepts: [{ scheme: "exact", network: BASE_SEPOLIA, asset: SEPOLIA_USDC, amount: "10000", payTo: PAYEE }],
        };
        const rHttp = await engine.evaluateAndReserve("https://api.example.com/data", mcpScheme, Date.now(), false);
        const rMcp = await engine.evaluateAndReserve("https://api.example.com/mcp", mcpScheme, Date.now(), true);
        expect(rHttp.allowed).toBe(false);
        expect(rMcp.allowed).toBe(true);
    });

    it("rejects excessive or non-positive maxTimeoutSeconds", async () => {
        const oneYear: PaymentRequiredLike = {
            x402Version: 2,
            accepts: [
                {
                    scheme: "exact",
                    network: BASE_SEPOLIA,
                    asset: SEPOLIA_USDC,
                    amount: "10000",
                    payTo: PAYEE,
                    maxTimeoutSeconds: 31_536_000,
                },
            ],
        };
        const zero: PaymentRequiredLike = {
            x402Version: 2,
            accepts: [
                {
                    scheme: "exact",
                    network: BASE_SEPOLIA,
                    asset: SEPOLIA_USDC,
                    amount: "10000",
                    payTo: PAYEE,
                    maxTimeoutSeconds: 0,
                },
            ],
        };
        expect((await engine.evaluateAndReserve("https://api.example.com/data", oneYear)).allowed).toBe(false);
        expect((await engine.evaluateAndReserve("https://api.example.com/data", zero)).allowed).toBe(false);
    });
});

describe("Local proxy surface hardening", () => {
    let dir: string;
    let echoServer: Server;
    let echoPort: number;
    let lastHeaders: Record<string, string | string[] | undefined> = {};
    let proxy: RunningLeashProxy;

    beforeEach(async () => {
        dir = mkdtempSync(join(tmpdir(), "x402-leash-hard-"));
        lastHeaders = {};
        echoServer = createServer(async (req, res) => {
            for await (const _chunk of req) {
                // drain body
            }
            lastHeaders = req.headers;
            res.writeHead(200, { "content-type": "application/json" });
            if (req.method === "POST") {
                res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { ok: true } }));
                return;
            }
            res.end(JSON.stringify({ ok: true }));
        });
        await new Promise<void>((resolve) => echoServer.listen(0, "127.0.0.1", resolve));
        echoPort = (echoServer.address() as { port: number }).port;

        const policy = PolicySchema.parse({
            allowedDomains: ["127.0.0.1"],
            allowedNetworks: [BASE_SEPOLIA],
            allowLocalhost: true,
        });
        const ledger = new LedgerStore(join(dir, "ledger.jsonl"));
        const killFile = join(dir, "KILL");
        const engine = new PolicyEngine(policy, ledger, killFile);
        const signer = createX402Signer(generatePrivateKey(), policy);
        proxy = await startLeashProxy({
            port: 0,
            policy,
            engine,
            signer,
            killFilePath: killFile,
            authToken: AUTH_TOKEN,
        });
    });

    afterEach(async () => {
        await proxy.close();
        await new Promise<void>((resolve, reject) => echoServer.close((e) => (e ? reject(e) : resolve())));
        rmSync(dir, { recursive: true, force: true });
    });

    it("enforces X-Leash-Token, strips sensitive headers upstream, and minimizes unauthenticated /health", async () => {
        const healthAnon = await rawRequest(proxy.port, "/health");
        expect(healthAnon.status).toBe(200);
        expect(JSON.parse(healthAnon.body)).toEqual({ ok: true, authRequired: true });

        const healthAuth = await rawRequest(proxy.port, "/health", { "x-leash-token": AUTH_TOKEN });
        expect((JSON.parse(healthAuth.body) as { address?: string }).address).toMatch(/^0x/);

        const missing = await rawRequest(proxy.port, `/proxy/http://127.0.0.1:${echoPort}/ok`);
        const wrong = await rawRequest(proxy.port, `/proxy/http://127.0.0.1:${echoPort}/ok`, {
            "x-leash-token": "wrong",
        });
        expect(missing.status).toBe(401);
        expect(wrong.status).toBe(401);

        const ok = await rawRequest(proxy.port, `/proxy/http://127.0.0.1:${echoPort}/ok`, {
            "x-leash-token": AUTH_TOKEN,
            "payment-signature": "forged",
            "x-payment": "forged-v1",
            "x-custom": "keep",
        });
        expect(ok.status).toBe(200);
        expect(lastHeaders["x-leash-token"]).toBeUndefined();
        expect(lastHeaders["payment-signature"]).toBeUndefined();
        expect(lastHeaders["x-payment"]).toBeUndefined();
        expect(lastHeaders["x-custom"]).toBe("keep");
    });

    it("blocks DNS rebinding (Host) and browser CSRF (Origin / Sec-Fetch-Site)", async () => {
        const badHost = await rawRequest(proxy.port, "/health", { host: "evil.example.com:4020" });
        const badOrigin = await rawRequest(proxy.port, "/health", { origin: "https://evil.example.com" });
        const badFetchSite = await rawRequest(proxy.port, "/health", { "sec-fetch-site": "cross-site" });

        expect(badHost.status).toBe(403);
        expect(badOrigin.status).toBe(403);
        expect(badFetchSite.status).toBe(403);
    });

    it("blocks embedded URL credentials and non-HTTP schemes", async () => {
        const creds = await rawRequest(
            proxy.port,
            `/proxy/http://user:pass@127.0.0.1:${echoPort}/ok`,
            { "x-leash-token": AUTH_TOKEN },
        );
        const fileScheme = await rawRequest(proxy.port, "/proxy/file:///etc/passwd", {
            "x-leash-token": AUTH_TOKEN,
        });

        expect(creds.status).toBe(403);
        expect(fileScheme.status).toBe(403);
    });

    it("auto-loads session.token inside the MCP stdio bridge", async () => {
        const tokenFile = join(dir, "session.token");
        writeFileSync(tokenFile, `${AUTH_TOKEN}\n`);

        const runWith = async (file: string) => {
            const input = new PassThrough();
            const output = new PassThrough();
            const chunks: string[] = [];
            output.on("data", (c) => chunks.push(String(c)));

            const p = runMcpStdioBridge({
                remoteUrl: `http://127.0.0.1:${echoPort}/mcp`,
                proxyBaseUrl: proxy.url,
                tokenFile: file,
                input,
                output,
                log: () => undefined,
            });

            input.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" })}\n`);
            input.end();
            await p;

            return JSON.parse(chunks.join("").trim()) as { result?: { ok: boolean }; error?: { code: number } };
        };

        expect((await runWith(tokenFile)).result?.ok).toBe(true);
        expect((await runWith(join(dir, "missing.token"))).error?.code).toBe(-32003);
    });
});
