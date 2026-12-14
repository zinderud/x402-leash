import { existsSync, readFileSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { createInterface } from "node:readline";
import type { DenialCode, PaymentRequiredLike, PaymentReservation } from "../policy/engine.js";
import { atomicToUsdc, resolveLeashPaths } from "../utils/paths.js";
import {
    awaitApprovalWithTimeout,
    buildForwardHeaders,
    extractBlockedAddressError,
    parsePaymentRequiredHeader,
    readRequestBody,
    sendJson,
    validateOutboundUrl,
    type LeashProxyOptions,
} from "./http-proxy.js";
import type { SettleReceipt } from "./signer.js";
import {
    readBodyLimited,
    relayBufferedResponse,
    ResponseTooLargeError,
    streamResponse,
    type UpstreamClient,
    type UpstreamResponse,
} from "./upstream.js";

const PAYABLE_MCP_METHODS = new Set(["tools/call", "resources/read", "prompts/get"]);
const MCP_PAYMENT_META_KEY = "x402/payment";
const MCP_RECEIPT_META_KEY = "x402/payment-response";
const MAX_CHALLENGE_TEXT_BYTES = 64 * 1024;
const FORBIDDEN_CLI_HEADERS = new Set(["payment-signature", "x-payment", "x-leash-token", "host", "content-length"]);

export interface ResolvedMcpProxyOptions extends LeashProxyOptions {
    upstream: UpstreamClient;
    maxBodyBytes: number;
    maxResponseBytes: number;
    upstreamTimeoutMs: number;
    approvalTimeoutMs: number;
}

export interface McpStdioBridgeOptions {
    remoteUrl: string;
    proxyBaseUrl?: string;
    authToken?: string;
    tokenFile?: string;
    extraHeaders?: Record<string, string>;
    input?: NodeJS.ReadableStream;
    output?: NodeJS.WritableStream;
    log?: (line: string) => void;
}

function isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asPaymentRequired(value: unknown): (PaymentRequiredLike & Record<string, unknown>) | null {
    if (!isRecord(value)) return null;
    if (typeof value.x402Version !== "number" || !Array.isArray(value.accepts)) return null;
    return value as PaymentRequiredLike & Record<string, unknown>;
}

/** Resmi x402 v2 MCP ve @x402/mcp istemcisinin desteklediği 4 PaymentRequired şeklini ayıklar. */
export function extractMcpPaymentRequired(
    rpc: Record<string, unknown>,
): (PaymentRequiredLike & Record<string, unknown>) | null {
    if (isRecord(rpc.result) && rpc.result.isError === true) {
        const fromStructured = asPaymentRequired(rpc.result.structuredContent);
        if (fromStructured) return fromStructured;

        if (Array.isArray(rpc.result.content) && rpc.result.content.length > 0) {
            const first = rpc.result.content[0];
            if (isRecord(first) && typeof first.text === "string" && first.text.length <= MAX_CHALLENGE_TEXT_BYTES) {
                try {
                    return asPaymentRequired(JSON.parse(first.text));
                } catch {
                    return null;
                }
            }
        }
        return null;
    }

    if (isRecord(rpc.error) && (rpc.error.code === -32042 || rpc.error.code === 402)) {
        const data = rpc.error.data;
        if (isRecord(data)) {
            if (rpc.error.code === -32042) {
                const nested = asPaymentRequired(data.x402);
                if (nested) return nested;
            }
            return asPaymentRequired(data);
        }
    }

    return null;
}

export function extractMcpReceipt(rpc: Record<string, unknown>): SettleReceipt | null {
    if (!isRecord(rpc.result) || !isRecord(rpc.result._meta)) return null;
    const raw = rpc.result._meta[MCP_RECEIPT_META_KEY];
    if (!isRecord(raw)) return null;
    return {
        success: typeof raw.success === "boolean" ? raw.success : undefined,
        transaction: typeof raw.transaction === "string" ? raw.transaction : undefined,
        network: typeof raw.network === "string" ? raw.network : undefined,
        payer: typeof raw.payer === "string" ? raw.payer : undefined,
    };
}

export function extractRpcEventsFromSse(sseText: string): string[] {
    const blocks = sseText.replace(/\r\n/g, "\n").split("\n\n");
    const messages: string[] = [];

    for (const block of blocks) {
        const dataLines: string[] = [];
        for (const line of block.split("\n")) {
            if (line.startsWith("data:")) {
                dataLines.push(line.slice(5).trimStart());
            }
        }
        if (dataLines.length === 0) continue;
        const raw = dataLines.join("\n").trim();
        if (!raw || raw === "[DONE]") continue;
        messages.push(raw);
    }

    return messages;
}

function parseRpcFromBufferedHttp(
    contentType: string,
    bodyBuf: Buffer,
    expectedId: unknown,
): Record<string, unknown> | null {
    const text = bodyBuf.toString("utf8").trim();
    if (!text) return null;

    if (contentType.includes("text/event-stream")) {
        let fallback: Record<string, unknown> | null = null;
        for (const raw of extractRpcEventsFromSse(text)) {
            try {
                const parsed: unknown = JSON.parse(raw);
                if (!isRecord(parsed)) continue;
                if (expectedId !== undefined && "id" in parsed && parsed.id === expectedId) {
                    return parsed;
                }
                if ("result" in parsed || "error" in parsed) {
                    fallback = parsed;
                }
            } catch {
                // JSON olmayan SSE olayı atlanır
            }
        }
        return fallback;
    }

    if (contentType.includes("application/json")) {
        try {
            const parsed: unknown = JSON.parse(text);
            return isRecord(parsed) ? parsed : null;
        } catch {
            return null;
        }
    }

    return null;
}

function withMcpPaymentMeta(
    rpcRequest: Record<string, unknown>,
    paymentPayload?: Record<string, unknown>,
): Record<string, unknown> {
    if (rpcRequest.params === undefined && !paymentPayload) {
        return { ...rpcRequest };
    }

    const baseParams = isRecord(rpcRequest.params) ? { ...rpcRequest.params } : {};
    const baseMeta = isRecord(baseParams._meta) ? { ...baseParams._meta } : {};
    delete baseMeta[MCP_PAYMENT_META_KEY];

    if (paymentPayload) {
        baseMeta[MCP_PAYMENT_META_KEY] = paymentPayload;
        baseParams._meta = baseMeta;
    } else if (Object.keys(baseMeta).length > 0) {
        baseParams._meta = baseMeta;
    } else {
        delete baseParams._meta;
    }

    return { ...rpcRequest, params: baseParams };
}

function extractItemLabel(method: string, params: unknown): string {
    if (!isRecord(params)) return method;
    if (method === "tools/call" && typeof params.name === "string") return `${method}:${params.name}`;
    if (method === "resources/read" && typeof params.uri === "string") return `${method}:${params.uri}`;
    if (method === "prompts/get" && typeof params.name === "string") return `${method}:${params.name}`;
    return method;
}

/** Engellenen ödemeyi MCP oturumunu koparmadan istemciye/LLM'e temiz biçimde bildirir. */
function sendMcpBlockedRpc(
    res: ServerResponse,
    upstreamHeaders: UpstreamResponse["headers"],
    id: unknown,
    method: string,
    code: string,
    reason: string,
): void {
    const sessionId = upstreamHeaders.get("mcp-session-id");
    const payload =
        method === "tools/call"
            ? {
                  jsonrpc: "2.0",
                  id,
                  result: {
                      isError: true,
                      content: [
                          {
                              type: "text",
                              text: `Payment blocked by x402-leash [${code}]: ${reason}`,
                          },
                      ],
                      structuredContent: {
                          blockedBy: "x402-leash",
                          code,
                          reason,
                      },
                  },
              }
            : {
                  jsonrpc: "2.0",
                  id,
                  error: {
                      code: -32003,
                      message: `Payment blocked by x402-leash [${code}]: ${reason}`,
                      data: { blockedBy: "x402-leash", code, reason },
                  },
              };

    const body = JSON.stringify(payload);
    const headers: Record<string, string> = {
        "content-type": "application/json; charset=utf-8",
        "content-length": String(Buffer.byteLength(body)),
        "cache-control": "no-store",
    };
    if (sessionId) headers["mcp-session-id"] = sessionId;
    res.writeHead(200, headers);
    res.end(body);
}

async function authorizePayment(
    policyTargetUrl: string,
    resourceLabel: string,
    paymentRequired: PaymentRequiredLike & Record<string, unknown>,
    options: ResolvedMcpProxyOptions,
): Promise<
    | { ok: true; reservation: PaymentReservation; amountUsdc: string }
    | {
          ok: false;
          code: DenialCode | "APPROVAL_REQUIRED" | "APPROVAL_TIMEOUT" | "REJECTED_BY_USER";
          reason: string;
      }
> {
    const decision = await options.engine.evaluateAndReserve(policyTargetUrl, paymentRequired, Date.now(), true);
    if (!decision.allowed) {
        options.onEvent?.({
            type: "denied",
            targetUrl: policyTargetUrl,
            code: decision.code,
            reason: decision.reason,
        });
        return { ok: false, code: decision.code, reason: decision.reason };
    }

    const { reservation } = decision;
    const amountUsdc = atomicToUsdc(reservation.amountAtomic);

    if (reservation.requiresApproval) {
        if (!options.onApproval) {
            const reason = "Payment exceeds askAboveUsdc threshold in non-interactive mode";
            await reservation.release(reason);
            options.onEvent?.({ type: "aborted", targetUrl: policyTargetUrl, amountUsdc, reason });
            return { ok: false, code: "APPROVAL_REQUIRED", reason };
        }

        const outcome = await awaitApprovalWithTimeout(
            options.onApproval,
            {
                targetUrl: policyTargetUrl,
                hostname: reservation.hostname,
                amountUsdc,
                payTo: reservation.requirement.payTo,
                network: reservation.requirement.network,
                resourceLabel,
            },
            options.approvalTimeoutMs,
        );

        if (outcome !== "approved") {
            const isTimeout = outcome === "timeout";
            const reason = isTimeout
                ? `Operator approval timed out after ${Math.ceil(options.approvalTimeoutMs / 1000)}s`
                : "Rejected by operator approval prompt";
            await reservation.release(reason);
            options.onEvent?.({ type: "aborted", targetUrl: policyTargetUrl, amountUsdc, reason });
            return { ok: false, code: isTimeout ? "APPROVAL_TIMEOUT" : "REJECTED_BY_USER", reason };
        }
    }

    if (existsSync(options.killFilePath)) {
        const reason = "Kill-switch activated before signing";
        await reservation.release(reason);
        options.onEvent?.({
            type: "denied",
            targetUrl: policyTargetUrl,
            code: "KILL_SWITCH_ACTIVE",
            reason,
        });
        return { ok: false, code: "KILL_SWITCH_ACTIVE", reason };
    }

    return { ok: true, reservation, amountUsdc };
}

export async function handleMcpHttpRequest(
    req: IncomingMessage,
    res: ServerResponse,
    rawTargetUrl: string,
    options: ResolvedMcpProxyOptions,
): Promise<void> {
    const check = await validateOutboundUrl(rawTargetUrl, options.policy);
    if (!check.ok) {
        options.onEvent?.({ type: "denied", targetUrl: rawTargetUrl, code: "PROXY_BLOCKED", reason: check.reason });
        sendJson(res, 403, { error: "x402_proxy_blocked", reason: check.reason });
        return;
    }

    check.url.hash = "";
    const normalizedUrl = check.url.toString();
    const method = (req.method ?? "POST").toUpperCase();

    if (method !== "POST") {
        const controller = new AbortController();
        const onClose = () => controller.abort();
        req.once("close", onClose);
        const signal = method === "GET" ? controller.signal : AbortSignal.timeout(options.upstreamTimeoutMs);

        let upstreamRes: UpstreamResponse;
        try {
            upstreamRes = await options.upstream.fetch(normalizedUrl, {
                method,
                headers: buildForwardHeaders(req.headers),
                redirect: "manual",
                signal,
            });
        } catch (err) {
            req.off("close", onClose);
            const blocked = extractBlockedAddressError(err);
            if (blocked) {
                options.onEvent?.({
                    type: "denied",
                    targetUrl: normalizedUrl,
                    code: "PROXY_BLOCKED",
                    reason: blocked.message,
                });
                sendJson(res, 403, { error: "x402_proxy_blocked", reason: blocked.message });
                return;
            }
            if (!res.headersSent) {
                sendJson(res, 502, {
                    error: "upstream_fetch_failed",
                    reason: err instanceof Error ? err.message : "Network error",
                });
            }
            return;
        }

        try {
            await streamResponse(upstreamRes, res, options.maxResponseBytes);
        } catch (err) {
            if (err instanceof ResponseTooLargeError && !res.headersSent) {
                sendJson(res, 502, {
                    error: "upstream_response_too_large",
                    maxResponseBytes: err.maxBytes,
                    reason: err.message,
                });
            } else {
                throw err;
            }
        } finally {
            req.off("close", onClose);
        }
        return;
    }

    let body: Buffer | undefined;
    try {
        body = await readRequestBody(req, options.maxBodyBytes);
    } catch (err) {
        if (err instanceof Error && err.message === "BODY_TOO_LARGE") {
            sendJson(res, 413, { error: "payload_too_large", maxBodyBytes: options.maxBodyBytes });
            return;
        }
        throw err;
    }

    let rpcRequest: Record<string, unknown> | null = null;
    if (body && body.length > 0) {
        try {
            const parsed: unknown = JSON.parse(body.toString("utf8"));
            if (isRecord(parsed)) rpcRequest = parsed;
        } catch {
            rpcRequest = null;
        }
    }

    const rpcMethod = typeof rpcRequest?.method === "string" ? rpcRequest.method : "";
    const hasId = rpcRequest !== null && "id" in rpcRequest && rpcRequest.id !== undefined;
    const isPayable = hasId && PAYABLE_MCP_METHODS.has(rpcMethod);
    const cleanedRpc = rpcRequest && isPayable ? withMcpPaymentMeta(rpcRequest) : rpcRequest;
    const initialBodyBytes = cleanedRpc
        ? new Uint8Array(Buffer.from(JSON.stringify(cleanedRpc), "utf8"))
        : body
          ? new Uint8Array(body)
          : undefined;

    let initialRes: UpstreamResponse;
    try {
        initialRes = await options.upstream.fetch(normalizedUrl, {
            method: "POST",
            headers: buildForwardHeaders(req.headers, cleanedRpc ? { "content-type": "application/json" } : undefined),
            body: initialBodyBytes,
            redirect: "manual",
            signal: AbortSignal.timeout(options.upstreamTimeoutMs),
        });
    } catch (err) {
        const blocked = extractBlockedAddressError(err);
        if (blocked) {
            options.onEvent?.({
                type: "denied",
                targetUrl: normalizedUrl,
                code: "PROXY_BLOCKED",
                reason: blocked.message,
            });
            sendJson(res, 403, { error: "x402_proxy_blocked", reason: blocked.message });
            return;
        }
        sendJson(res, 502, {
            error: "upstream_fetch_failed",
            reason: err instanceof Error ? err.message : "Network error",
        });
        return;
    }

    let initialBuf: Buffer;
    try {
        initialBuf = await readBodyLimited(initialRes, options.maxResponseBytes);
    } catch (err) {
        if (err instanceof ResponseTooLargeError) {
            sendJson(res, 502, {
                error: "upstream_response_too_large",
                maxResponseBytes: err.maxBytes,
                reason: err.message,
            });
            return;
        }
        throw err;
    }

    const initialContentType = (initialRes.headers.get("content-type") ?? "").toLowerCase();

    // Keşif çağrıları (initialize, tools/list vb.) veya batch istekler asla otomatik ödenmez
    if (!isPayable || !cleanedRpc) {
        relayBufferedResponse(initialRes.status, initialRes.headers, initialBuf, res);
        return;
    }

    const rpcId = cleanedRpc.id;
    const itemLabel = extractItemLabel(rpcMethod, cleanedRpc.params);
    const policyTargetUrl = `${normalizedUrl}#mcp:${encodeURIComponent(itemLabel)}`;

    // 1) Yedek yol: HTTP 402 + PAYMENT-REQUIRED başlığı kullanan MCP sunucuları
    if (initialRes.status === 402) {
        const paymentRequired = parsePaymentRequiredHeader(initialRes.headers.get("payment-required"));
        if (!paymentRequired) {
            relayBufferedResponse(initialRes.status, initialRes.headers, initialBuf, res);
            return;
        }

        const auth = await authorizePayment(policyTargetUrl, itemLabel, paymentRequired, options);
        if (!auth.ok) {
            sendMcpBlockedRpc(res, initialRes.headers, rpcId, rpcMethod, auth.code, auth.reason);
            return;
        }

        const { reservation, amountUsdc } = auth;
        let paymentHeaders: Record<string, string>;
        try {
            paymentHeaders = await options.signer.sign(paymentRequired, reservation.requirement);
        } catch (err) {
            const reason = `Signing failed: ${err instanceof Error ? err.message : "unknown error"}`;
            await reservation.release(reason);
            options.onEvent?.({ type: "aborted", targetUrl: policyTargetUrl, amountUsdc, reason });
            sendMcpBlockedRpc(res, initialRes.headers, rpcId, rpcMethod, "SIGNING_FAILED", reason);
            return;
        }

        let paidRes: UpstreamResponse;
        try {
            paidRes = await options.upstream.fetch(normalizedUrl, {
                method: "POST",
                headers: buildForwardHeaders(req.headers, { "content-type": "application/json", ...paymentHeaders }),
                body: initialBodyBytes,
                redirect: "manual",
                signal: AbortSignal.timeout(options.upstreamTimeoutMs),
            });
        } catch (err) {
            const blocked = extractBlockedAddressError(err);
            if (blocked) {
                await reservation.release(blocked.message);
                options.onEvent?.({
                    type: "denied",
                    targetUrl: policyTargetUrl,
                    code: "PROXY_BLOCKED",
                    reason: blocked.message,
                });
                sendMcpBlockedRpc(res, initialRes.headers, rpcId, rpcMethod, "PROXY_BLOCKED", blocked.message);
                return;
            }
            const reason = `MCP HTTP retry failed after transmitting signature: ${
                err instanceof Error ? err.message : "network error"
            }`;
            await reservation.commit("signed_unconfirmed", undefined, reason);
            options.onEvent?.({
                type: "unconfirmed",
                targetUrl: policyTargetUrl,
                amountUsdc,
                payTo: reservation.requirement.payTo,
                reason,
            });
            sendMcpBlockedRpc(res, initialRes.headers, rpcId, rpcMethod, "RETRY_FAILED_UNCONFIRMED", reason);
            return;
        }

        const receipt = options.signer.decodeReceipt(paidRes.headers);
        let paidBuf: Buffer;
        try {
            paidBuf = await readBodyLimited(paidRes, options.maxResponseBytes);
        } catch (err) {
            if (err instanceof ResponseTooLargeError) {
                const reason = `Upstream MCP response exceeded ${err.maxBytes} bytes after receiving signed payment`;
                await reservation.commit("signed_unconfirmed", receipt?.transaction, reason);
                options.onEvent?.({
                    type: "unconfirmed",
                    targetUrl: policyTargetUrl,
                    amountUsdc,
                    payTo: reservation.requirement.payTo,
                    reason,
                });
                sendJson(res, 502, {
                    error: "upstream_response_too_large",
                    maxResponseBytes: err.maxBytes,
                    reason,
                });
                return;
            }
            throw err;
        }

        if (paidRes.ok) {
            await reservation.commit("settled", receipt?.transaction);
            options.onEvent?.({
                type: "paid",
                targetUrl: policyTargetUrl,
                amountUsdc,
                payTo: reservation.requirement.payTo,
                network: reservation.requirement.network,
                txHash: receipt?.transaction,
            });
        } else if (paidRes.status === 402 && !receipt?.transaction && receipt?.success !== true) {
            const reason = "Upstream MCP server rejected signed HTTP payment (402)";
            await reservation.release(reason);
            options.onEvent?.({ type: "aborted", targetUrl: policyTargetUrl, amountUsdc, reason });
        } else {
            const reason = `Upstream MCP server returned HTTP ${paidRes.status} after receiving signed payment`;
            await reservation.commit("signed_unconfirmed", receipt?.transaction, reason);
            options.onEvent?.({
                type: "unconfirmed",
                targetUrl: policyTargetUrl,
                amountUsdc,
                payTo: reservation.requirement.payTo,
                reason,
            });
        }

        relayBufferedResponse(paidRes.status, paidRes.headers, paidBuf, res);
        return;
    }

    // 2) Resmi x402 v2 MCP transport yolu: HTTP 2xx + JSON-RPC PaymentRequired zarfı
    if (!initialRes.ok || initialRes.status === 202 || initialRes.status === 204) {
        relayBufferedResponse(initialRes.status, initialRes.headers, initialBuf, res);
        return;
    }

    const initialRpc = parseRpcFromBufferedHttp(initialContentType, initialBuf, rpcId);
    const paymentRequired = initialRpc ? extractMcpPaymentRequired(initialRpc) : null;
    if (!paymentRequired) {
        relayBufferedResponse(initialRes.status, initialRes.headers, initialBuf, res);
        return;
    }

    const auth = await authorizePayment(policyTargetUrl, itemLabel, paymentRequired, options);
    if (!auth.ok) {
        sendMcpBlockedRpc(res, initialRes.headers, rpcId, rpcMethod, auth.code, auth.reason);
        return;
    }

    const { reservation, amountUsdc } = auth;
    let paymentPayload: Record<string, unknown>;
    try {
        paymentPayload = await options.signer.signPayload(paymentRequired, reservation.requirement);
    } catch (err) {
        const reason = `Signing failed: ${err instanceof Error ? err.message : "unknown error"}`;
        await reservation.release(reason);
        options.onEvent?.({ type: "aborted", targetUrl: policyTargetUrl, amountUsdc, reason });
        sendMcpBlockedRpc(res, initialRes.headers, rpcId, rpcMethod, "SIGNING_FAILED", reason);
        return;
    }

    const retryRpcBody = Buffer.from(JSON.stringify(withMcpPaymentMeta(cleanedRpc, paymentPayload)), "utf8");
    const retrySessionId = initialRes.headers.get("mcp-session-id");
    const extraHeaders: Record<string, string> = { "content-type": "application/json" };
    if (retrySessionId && !req.headers["mcp-session-id"]) {
        extraHeaders["mcp-session-id"] = retrySessionId;
    }

    let paidRes: UpstreamResponse;
    try {
        paidRes = await options.upstream.fetch(normalizedUrl, {
            method: "POST",
            headers: buildForwardHeaders(req.headers, extraHeaders),
            body: new Uint8Array(retryRpcBody),
            redirect: "manual",
            signal: AbortSignal.timeout(options.upstreamTimeoutMs),
        });
    } catch (err) {
        const blocked = extractBlockedAddressError(err);
        if (blocked) {
            await reservation.release(blocked.message);
            options.onEvent?.({
                type: "denied",
                targetUrl: policyTargetUrl,
                code: "PROXY_BLOCKED",
                reason: blocked.message,
            });
            sendMcpBlockedRpc(res, initialRes.headers, rpcId, rpcMethod, "PROXY_BLOCKED", blocked.message);
            return;
        }
        const reason = `MCP retry failed after transmitting _meta["x402/payment"]: ${
            err instanceof Error ? err.message : "network error"
        }`;
        await reservation.commit("signed_unconfirmed", undefined, reason);
        options.onEvent?.({
            type: "unconfirmed",
            targetUrl: policyTargetUrl,
            amountUsdc,
            payTo: reservation.requirement.payTo,
            reason,
        });
        sendMcpBlockedRpc(res, initialRes.headers, rpcId, rpcMethod, "RETRY_FAILED_UNCONFIRMED", reason);
        return;
    }

    let paidBuf: Buffer;
    try {
        paidBuf = await readBodyLimited(paidRes, options.maxResponseBytes);
    } catch (err) {
        if (err instanceof ResponseTooLargeError) {
            const reason = `Upstream MCP response exceeded ${err.maxBytes} bytes after transmitting payment`;
            await reservation.commit("signed_unconfirmed", undefined, reason);
            options.onEvent?.({
                type: "unconfirmed",
                targetUrl: policyTargetUrl,
                amountUsdc,
                payTo: reservation.requirement.payTo,
                reason,
            });
            sendJson(res, 502, {
                error: "upstream_response_too_large",
                maxResponseBytes: err.maxBytes,
                reason,
            });
            return;
        }
        throw err;
    }

    const paidContentType = (paidRes.headers.get("content-type") ?? "").toLowerCase();
    const paidRpc = paidRes.ok ? parseRpcFromBufferedHttp(paidContentType, paidBuf, rpcId) : null;
    const receipt = paidRpc ? extractMcpReceipt(paidRpc) : null;

    if (paidRpc && (receipt?.success === true || Boolean(receipt?.transaction))) {
        await reservation.commit("settled", receipt?.transaction);
        options.onEvent?.({
            type: "paid",
            targetUrl: policyTargetUrl,
            amountUsdc,
            payTo: reservation.requirement.payTo,
            network: reservation.requirement.network,
            txHash: receipt?.transaction,
        });
    } else if (paidRpc && extractMcpPaymentRequired(paidRpc) && !receipt?.transaction && receipt?.success !== true) {
        const reason = "Upstream MCP server rejected signed payment";
        await reservation.release(reason);
        options.onEvent?.({ type: "aborted", targetUrl: policyTargetUrl, amountUsdc, reason });
    } else if (paidRpc && receipt?.success === false && !receipt?.transaction) {
        const reason = "Upstream MCP server reported settlement failure (no txHash)";
        await reservation.release(reason);
        options.onEvent?.({ type: "aborted", targetUrl: policyTargetUrl, amountUsdc, reason });
    } else {
        const reason = paidRpc
            ? 'MCP call returned without confirmed _meta["x402/payment-response"] receipt'
            : `Upstream MCP server returned HTTP ${paidRes.status} after receiving signed payment`;
        await reservation.commit("signed_unconfirmed", receipt?.transaction, reason);
        options.onEvent?.({
            type: "unconfirmed",
            targetUrl: policyTargetUrl,
            amountUsdc,
            payTo: reservation.requirement.payTo,
            reason,
        });
    }

    relayBufferedResponse(paidRes.status, paidRes.headers, paidBuf, res);
}

export function parseCliHeaders(rawHeaders: string[]): Record<string, string> {
    const out: Record<string, string> = {};
    for (const item of rawHeaders) {
        const idx = item.indexOf(":");
        if (idx <= 0) {
            throw new Error(`Invalid --header value "${item}". Expected "Name: Value".`);
        }
        const name = item.slice(0, idx).trim();
        const value = item.slice(idx + 1).trim();
        if (!name || FORBIDDEN_CLI_HEADERS.has(name.toLowerCase())) {
            throw new Error(`Disallowed header name "${name}".`);
        }
        out[name] = value;
    }
    return out;
}

function resolveBridgeToken(options: McpStdioBridgeOptions, isLoopback: boolean): string | null {
    if (options.authToken) return options.authToken.trim();
    if (!isLoopback) return null;
    const envToken = process.env.X402_LEASH_TOKEN;
    if (envToken) return envToken.trim();
    const filePath = options.tokenFile ?? resolveLeashPaths().tokenFile;
    if (existsSync(filePath)) {
        const content = readFileSync(filePath, "utf8").trim();
        return content || null;
    }
    return null;
}

/** Claude Desktop / Cursor gibi stdio MCP istemcilerini çalışan yerel x402-leash daemon'una bağlar. */
export async function runMcpStdioBridge(options: McpStdioBridgeOptions): Promise<void> {
    const proxyBase = new URL(options.proxyBaseUrl ?? "http://127.0.0.1:4020");
    const proxyHost = proxyBase.hostname.toLowerCase();
    const isLoopback = proxyHost === "127.0.0.1" || proxyHost === "localhost" || proxyHost === "[::1]";
    if (!isLoopback && proxyBase.protocol !== "https:") {
        throw new Error("Refusing plain HTTP --proxy pointing to a non-loopback address.");
    }

    const remote = new URL(options.remoteUrl);
    const endpoint = `${proxyBase.origin}/mcp/${remote.toString()}`;
    const input = options.input ?? process.stdin;
    const output = options.output ?? process.stdout;
    const log = options.log ?? ((line: string) => console.error(`[x402-leash mcp] ${line}`));

    let sessionId: string | null = null;
    let protocolVersion: string | null = null;
    const inFlight = new Set<Promise<void>>();

    const writeLine = (jsonLine: string) => {
        const singleLine = jsonLine.replace(/[\r\n]+/g, " ").trim();
        if (singleLine) output.write(`${singleLine}\n`);
    };

    const writeRpcError = (id: unknown, code: number, message: string) => {
        writeLine(JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } }));
    };

    const processLine = async (rawLine: string) => {
        const trimmed = rawLine.trim();
        if (!trimmed) return;

        let msg: unknown;
        try {
            msg = JSON.parse(trimmed);
        } catch {
            writeRpcError(null, -32700, "Parse error: invalid JSON on stdin");
            return;
        }

        const msgObj = isRecord(msg) ? msg : null;
        const hasId = msgObj !== null && "id" in msgObj && msgObj.id !== undefined;

        if (
            msgObj?.method === "initialize" &&
            isRecord(msgObj.params) &&
            typeof msgObj.params.protocolVersion === "string"
        ) {
            protocolVersion = msgObj.params.protocolVersion;
        }

        const headers: Record<string, string> = {
            ...options.extraHeaders,
            "content-type": "application/json",
            accept: "application/json, text/event-stream",
        };
        if (sessionId) headers["mcp-session-id"] = sessionId;
        if (protocolVersion) headers["mcp-protocol-version"] = protocolVersion;
        const token = resolveBridgeToken(options, isLoopback);
        if (token) headers["x-leash-token"] = token;

        let res: Response;
        try {
            res = await fetch(endpoint, {
                method: "POST",
                headers,
                body: trimmed,
                redirect: "manual",
            });
        } catch (err) {
            const detail = err instanceof Error ? err.message : "Connection failed";
            log(`Failed to reach local proxy at ${proxyBase.origin}: ${detail}`);
            if (hasId) {
                writeRpcError(
                    msgObj.id,
                    -32000,
                    `Cannot reach x402-leash daemon at ${proxyBase.origin}. Start it with "x402-leash start --allow ${remote.hostname}".`,
                );
            }
            return;
        }

        const nextSession = res.headers.get("mcp-session-id");
        if (nextSession) sessionId = nextSession;

        if (res.status === 202 || res.status === 204) return;

        const text = (await res.text()).trim();
        const contentType = (res.headers.get("content-type") ?? "").toLowerCase();

        if (!res.ok) {
            if (hasId) {
                let reason = text || `HTTP ${res.status}`;
                try {
                    const parsed = JSON.parse(text) as { reason?: string; error?: string };
                    reason = parsed.reason ?? parsed.error ?? reason;
                } catch {
                    // Düz metin bırakılır
                }
                writeRpcError(msgObj.id, -32003, `x402-leash proxy error (HTTP ${res.status}): ${reason}`);
            }
            return;
        }

        if (!text) return;

        if (contentType.includes("text/event-stream")) {
            for (const eventData of extractRpcEventsFromSse(text)) {
                writeLine(eventData);
            }
            return;
        }

        writeLine(text);
    };

    log(`Bridging stdio <-> ${remote.toString()} via ${proxyBase.origin}`);

    const rl = createInterface({ input, crlfDelay: Infinity });
    await new Promise<void>((resolve) => {
        rl.on("line", (line) => {
            const task = processLine(line).finally(() => inFlight.delete(task));
            inFlight.add(task);
        });
        rl.once("close", resolve);
    });

    await Promise.allSettled(inFlight);

    if (sessionId) {
        try {
            const token = resolveBridgeToken(options, isLoopback);
            await fetch(endpoint, {
                method: "DELETE",
                headers: {
                    ...options.extraHeaders,
                    ...(token ? { "x-leash-token": token } : {}),
                    "mcp-session-id": sessionId,
                },
                signal: AbortSignal.timeout(3000),
            });
        } catch {
            // Kapanış temizliği hata verirse sessizce çık
        }
    }
}
