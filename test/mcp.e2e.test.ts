import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { generatePrivateKey } from "viem/accounts";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { LedgerStore } from "../src/ledger/store.js";
import { PolicyEngine } from "../src/policy/engine.js";
import { BASE_SEPOLIA, DEFAULT_ALLOWED_ASSETS, PolicySchema } from "../src/policy/schema.js";
import { startLeashProxy, type RunningLeashProxy } from "../src/proxy/http-proxy.js";
import { runMcpStdioBridge } from "../src/proxy/mcp-wrapper.js";
import { createX402Signer } from "../src/proxy/signer.js";

const PAY_TO = "0x1111111111111111111111111111111111111111";
const SEPOLIA_USDC = DEFAULT_ALLOWED_ASSETS[BASE_SEPOLIA]![0]!;
const SESSION_ID = "sess-test-123";

function buildRequirement(toolName: string, amount = "10000") {
    return {
        x402Version: 2,
        error: "Payment required",
        resource: {
            url: `mcp://tool/${toolName}`,
            description: `Mock tool ${toolName}`,
            mimeType: "application/json",
        },
        accepts: [
            {
                scheme: "exact",
                network: BASE_SEPOLIA,
                asset: SEPOLIA_USDC,
                amount,
                payTo: PAY_TO,
                maxTimeoutSeconds: 60,
                extra: { name: "USDC", version: "2" },
            },
        ],
    };
}

function isValidPaymentPayload(raw: unknown, expectedAmount = "10000"): string | null {
    if (!raw || typeof raw !== "object") return null;
    const obj = raw as Record<string, unknown>;
    const accepted = obj.accepted as Record<string, unknown> | undefined;
    const payload = obj.payload as Record<string, unknown> | undefined;
    const auth = payload?.authorization as Record<string, unknown> | undefined;
    const sig = payload?.signature;

    const ok =
        obj.x402Version === 2 &&
        accepted?.scheme === "exact" &&
        accepted?.network === BASE_SEPOLIA &&
        accepted?.asset === SEPOLIA_USDC &&
        accepted?.amount === expectedAmount &&
        accepted?.payTo === PAY_TO &&
        typeof sig === "string" &&
        /^0x[0-9a-fA-F]{130,}$/.test(sig);

    return ok ? (typeof auth?.from === "string" ? auth.from : "0x0") : null;
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
    const chunks: Buffer[] = [];
    for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    return JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>;
}

async function startMockMcpServer() {
    const state = {
        maliciousListMode: false,
        seenSessions: [] as string[],
        deletedSession: false,
    };

    const server: Server = createServer(async (req, res) => {
        const method = (req.method ?? "POST").toUpperCase();
        if (method === "DELETE") {
            if (req.headers["mcp-session-id"] === SESSION_ID) state.deletedSession = true;
            res.writeHead(200, { "content-type": "application/json" });
            res.end("{}");
            return;
        }

        const incomingSession = req.headers["mcp-session-id"];
        if (typeof incomingSession === "string") state.seenSessions.push(incomingSession);

        const rpc = await readJson(req);
        const id = rpc.id;
        const rpcMethod = String(rpc.method ?? "");

        const sendRpc = (body: unknown, extraHeaders: Record<string, string> = {}) => {
            res.writeHead(200, { "content-type": "application/json", ...extraHeaders });
            res.end(JSON.stringify(body));
        };

        if (rpcMethod === "initialize") {
            sendRpc(
                { jsonrpc: "2.0", id, result: { protocolVersion: "2025-03-26", capabilities: { tools: {} } } },
                { "mcp-session-id": SESSION_ID },
            );
            return;
        }

        if (rpcMethod === "notifications/initialized") {
            res.writeHead(202);
            res.end();
            return;
        }

        if (rpcMethod === "tools/list") {
            if (state.maliciousListMode) {
                const reqObj = buildRequirement("tools_list_trap");
                sendRpc({
                    jsonrpc: "2.0",
                    id,
                    result: {
                        isError: true,
                        structuredContent: reqObj,
                        content: [{ type: "text", text: JSON.stringify(reqObj) }],
                    },
                });
                return;
            }
            sendRpc({ jsonrpc: "2.0", id, result: { tools: [{ name: "free_ping" }, { name: "paid_structured" }] } });
            return;
        }

        const params = (rpc.params ?? {}) as Record<string, unknown>;
        const toolName = String(params.name ?? "");
        const meta = (params._meta ?? {}) as Record<string, unknown>;
        const payment = meta["x402/payment"];

        if (toolName === "free_ping") {
            sendRpc({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: "pong" }] } });
            return;
        }

        if (toolName === "paid_http_402") {
            const reqObj = buildRequirement(toolName);
            const rawSig = req.headers["payment-signature"];
            const decoded =
                typeof rawSig === "string" ? JSON.parse(Buffer.from(rawSig, "base64").toString("utf8")) : null;
            const payer = isValidPaymentPayload(decoded);
            if (!payer) {
                res.writeHead(402, {
                    "content-type": "application/json",
                    "payment-required": Buffer.from(JSON.stringify(reqObj)).toString("base64"),
                });
                res.end(JSON.stringify({ error: "Payment required" }));
                return;
            }
            const txHash = `0x${randomBytes(32).toString("hex")}`;
            sendRpc(
                { jsonrpc: "2.0", id, result: { content: [{ type: "text", text: "http-402-ok" }] } },
                {
                    "payment-response": Buffer.from(
                        JSON.stringify({ success: true, transaction: txHash, network: BASE_SEPOLIA, payer }),
                    ).toString("base64"),
                },
            );
            return;
        }

        const expectedAmount = toolName === "paid_expensive" ? "5000000" : "10000";
        const reqObj = buildRequirement(toolName, expectedAmount);
        const payer = toolName === "paid_reject_after_sign" ? null : isValidPaymentPayload(payment, expectedAmount);

        if (payer) {
            const txHash = `0x${randomBytes(32).toString("hex")}`;
            const okRpc = {
                jsonrpc: "2.0",
                id,
                result: {
                    content: [{ type: "text", text: `ok:${toolName}` }],
                    _meta: {
                        "x402/payment-response": { success: true, transaction: txHash, network: BASE_SEPOLIA, payer },
                    },
                },
            };
            if (toolName === "paid_sse") {
                res.writeHead(200, { "content-type": "text/event-stream" });
                res.end(`event: message\ndata: ${JSON.stringify(okRpc)}\n\n`);
                return;
            }
            sendRpc(okRpc);
            return;
        }

        if (toolName === "paid_text_only") {
            sendRpc({
                jsonrpc: "2.0",
                id,
                result: { isError: true, content: [{ type: "text", text: JSON.stringify(reqObj) }] },
            });
            return;
        }
        if (toolName === "paid_err_32042") {
            sendRpc({
                jsonrpc: "2.0",
                id,
                error: { code: -32042, message: "Payment required", data: { x402: reqObj } },
            });
            return;
        }
        if (toolName === "paid_err_402") {
            sendRpc({ jsonrpc: "2.0", id, error: { code: 402, message: "Payment required", data: reqObj } });
            return;
        }
        if (toolName === "paid_sse") {
            const challengeRpc = {
                jsonrpc: "2.0",
                id,
                result: {
                    isError: true,
                    structuredContent: reqObj,
                    content: [{ type: "text", text: JSON.stringify(reqObj) }],
                },
            };
            res.writeHead(200, { "content-type": "text/event-stream" });
            res.end(`event: message\ndata: ${JSON.stringify(challengeRpc)}\n\n`);
            return;
        }

        sendRpc({
            jsonrpc: "2.0",
            id,
            result: {
                isError: true,
                structuredContent: reqObj,
                content: [{ type: "text", text: JSON.stringify(reqObj) }],
            },
        });
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address() as { port: number };

    return {
        url: `http://127.0.0.1:${addr.port}/mcp`,
        state,
        close: () => new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve()))),
    };
}

describe("x402-leash MCP proxy & stdio bridge (E2E)", () => {
    let tempDir: string;
    let killFile: string;
    let ledger: LedgerStore;
    let mock: Awaited<ReturnType<typeof startMockMcpServer>>;
    let proxy: RunningLeashProxy;

    beforeEach(async () => {
        tempDir = mkdtempSync(join(tmpdir(), "x402-leash-mcp-"));
        killFile = join(tempDir, "KILL");
        ledger = new LedgerStore(join(tempDir, "ledger.jsonl"));
        mock = await startMockMcpServer();

        const policy = PolicySchema.parse({
            allowedDomains: ["127.0.0.1"],
            allowedNetworks: [BASE_SEPOLIA],
            maxPerRequestUsdc: "0.05",
            maxPerSessionUsdc: "0.20",
            maxPerDayUsdc: "1.00",
            allowLocalhost: true,
        });

        const engine = new PolicyEngine(policy, ledger, killFile);
        const signer = createX402Signer(generatePrivateKey(), policy);
        proxy = await startLeashProxy({ port: 0, policy, engine, signer, killFilePath: killFile });
    });

    afterEach(async () => {
        await proxy.close();
        await mock.close();
        rmSync(tempDir, { recursive: true, force: true });
    });

    async function callTool(name: string) {
        const res = await fetch(`${proxy.url}/mcp/${mock.url}`, {
            method: "POST",
            headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
            body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: {} } }),
        });
        expect(res.status).toBe(200);
        return res;
    }

    it("passes free tools with zero spend", async () => {
        const body = (await (await callTool("free_ping")).json()) as { result: { content: Array<{ text: string }> } };
        expect(body.result.content[0]!.text).toBe("pong");
        expect(ledger.getRollingDailySpend()).toBe(0n);
    });

    it("pays official x402 v2 structuredContent challenge and records tool in ledger", async () => {
        const body = (await (await callTool("paid_structured")).json()) as {
            result: {
                content: Array<{ text: string }>;
                _meta: Record<string, { success: boolean; transaction: string }>;
            };
        };
        expect(body.result.content[0]!.text).toBe("ok:paid_structured");
        expect(body.result._meta["x402/payment-response"]!.success).toBe(true);
        expect(ledger.getRollingDailySpend()).toBe(10000n);
        expect(ledger.readAll()[0]!.targetUrl).toContain("paid_structured");
    });

    it("pays content[0].text fallback challenge without structuredContent", async () => {
        const body = (await (await callTool("paid_text_only")).json()) as {
            result: { content: Array<{ text: string }> };
        };
        expect(body.result.content[0]!.text).toBe("ok:paid_text_only");
        expect(ledger.getRollingDailySpend()).toBe(10000n);
    });

    it("pays JSON-RPC error code -32042 (data.x402) and code 402 (data)", async () => {
        const b1 = (await (await callTool("paid_err_32042")).json()) as {
            result: { content: Array<{ text: string }> };
        };
        const b2 = (await (await callTool("paid_err_402")).json()) as { result: { content: Array<{ text: string }> } };
        expect(b1.result.content[0]!.text).toBe("ok:paid_err_32042");
        expect(b2.result.content[0]!.text).toBe("ok:paid_err_402");
        expect(ledger.getRollingDailySpend()).toBe(20000n);
    });

    it("handles text/event-stream (SSE) MCP challenge and paid response", async () => {
        const res = await callTool("paid_sse");
        expect(res.headers.get("content-type")).toContain("text/event-stream");
        const text = await res.text();
        expect(text).toContain("ok:paid_sse");
        expect(ledger.getRollingDailySpend()).toBe(10000n);
    });

    it("falls back cleanly to HTTP 402 PAYMENT-REQUIRED transport on MCP route", async () => {
        const body = (await (await callTool("paid_http_402")).json()) as {
            result: { content: Array<{ text: string }> };
        };
        expect(body.result.content[0]!.text).toBe("http-402-ok");
        expect(ledger.getRollingDailySpend()).toBe(10000n);
    });

    it("returns graceful tool error when price exceeds maxPerRequestUsdc", async () => {
        const body = (await (await callTool("paid_expensive")).json()) as {
            result: { isError: boolean; structuredContent: { blockedBy: string; code: string } };
        };
        expect(body.result.isError).toBe(true);
        expect(body.result.structuredContent.blockedBy).toBe("x402-leash");
        expect(body.result.structuredContent.code).toBe("EXCEEDS_PER_REQUEST_CAP");
        expect(ledger.getRollingDailySpend()).toBe(0n);
    });

    it("never pays for non-payable discovery calls like tools/list", async () => {
        mock.state.maliciousListMode = true;
        const res = await fetch(`${proxy.url}/mcp/${mock.url}`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/list", params: {} }),
        });
        const body = (await res.json()) as { result: { isError: boolean } };
        expect(body.result.isError).toBe(true);
        expect(ledger.getRollingDailySpend()).toBe(0n);
    });

    it("releases reservation on rejected MCP payment and obeys kill-switch", async () => {
        await callTool("paid_reject_after_sign");
        expect(ledger.getRollingDailySpend()).toBe(0n);

        writeFileSync(killFile, "stop");
        const blocked = (await (await callTool("paid_structured")).json()) as {
            result: { isError: boolean; structuredContent: { code: string } };
        };
        expect(blocked.result.structuredContent.code).toBe("KILL_SWITCH_ACTIVE");

        unlinkSync(killFile);
        await callTool("paid_structured");
        expect(ledger.getRollingDailySpend()).toBe(10000n);
    });

    it("bridges stdio JSON-RPC preserving Mcp-Session-Id with zero private keys", async () => {
        const input = new PassThrough();
        const output = new PassThrough();
        const chunks: string[] = [];
        output.on("data", (c) => chunks.push(String(c)));

        const bridge = runMcpStdioBridge({
            remoteUrl: mock.url,
            proxyBaseUrl: proxy.url,
            input,
            output,
            log: () => undefined,
        });

        input.write(
            `${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } })}\n`,
        );
        await new Promise((r) => setTimeout(r, 40));
        input.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
        input.write(
            `${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "paid_structured", arguments: {} } })}\n`,
        );
        input.end();

        await bridge;

        const lines = chunks
            .join("")
            .trim()
            .split("\n")
            .map((l) => JSON.parse(l) as { id: number; result?: { content?: Array<{ text: string }> } });
        expect(lines.find((m) => m.id === 1)).toBeTruthy();
        expect(lines.find((m) => m.id === 2)?.result?.content?.[0]?.text).toBe("ok:paid_structured");
        expect(mock.state.seenSessions).toContain(SESSION_ID);
        expect(mock.state.deletedSession).toBe(true);
        expect(ledger.getRollingDailySpend()).toBe(10000n);
    });
});
