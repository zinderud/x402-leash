import { timingSafeEqual } from "node:crypto";
import { lookup } from "node:dns/promises";
import { existsSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { isIP } from "node:net";
import { matchesDomain, type DenialCode, type PaymentRequiredLike, type PolicyEngine } from "../policy/engine.js";
import type { LeashPolicy } from "../policy/schema.js";
import { BlockedAddressError, isLocalHostname, isPrivateOrReservedIp, stripIpv6Brackets } from "../utils/net.js";
import { atomicToUsdc } from "../utils/paths.js";
import { handleMcpHttpRequest } from "./mcp-wrapper.js";
import type { PaymentSigner } from "./signer.js";
import {
    createUpstreamClient,
    ResponseTooLargeError,
    streamResponse,
    STRIP_RESPONSE_HEADERS,
    type UpstreamClient,
    type UpstreamResponse,
} from "./upstream.js";

export { STRIP_RESPONSE_HEADERS };

export type ProxyEvent =
    | { type: "paid"; targetUrl: string; amountUsdc: string; payTo: string; network: string; txHash?: string }
    | { type: "unconfirmed"; targetUrl: string; amountUsdc: string; payTo: string; reason: string }
    | { type: "denied"; targetUrl: string; code: DenialCode | "PROXY_BLOCKED"; reason: string }
    | { type: "aborted"; targetUrl: string; amountUsdc: string; reason: string };

export interface ApprovalRequest {
    targetUrl: string;
    hostname: string;
    amountUsdc: string;
    payTo: string;
    network: string;
    resourceLabel?: string;
}

export interface LeashProxyOptions {
    host?: string;
    port: number;
    policy: LeashPolicy;
    engine: PolicyEngine;
    signer: PaymentSigner;
    signerFactory?: (policy: LeashPolicy) => PaymentSigner;
    killFilePath: string;
    authToken?: string;
    maxBodyBytes?: number;
    maxResponseBytes?: number;
    upstreamTimeoutMs?: number;
    approvalTimeoutMs?: number;
    onApproval?: (req: ApprovalRequest) => Promise<boolean>;
    onEvent?: (event: ProxyEvent) => void;
}

export interface RunningLeashProxy {
    server: Server;
    host: string;
    port: number;
    url: string;
    reloadPolicy: (newPolicy: LeashPolicy) => Promise<void>;
    close: () => Promise<void>;
}

const DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB
const DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024; // 10 MB
const DEFAULT_UPSTREAM_TIMEOUT_MS = 30_000;
const MAX_HEADER_BYTES = 64 * 1024;
const PROXY_PREFIX = "/proxy/";
const MCP_PREFIX = "/mcp/";

const STRIP_REQUEST_HEADERS = new Set([
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
    "payment-signature",
    "x-payment",
    "x-leash-token",
]);

const LOOPBACK_HOST_HEADER_RE = /^(localhost|127\.0\.0\.1|\[::1\])(:\d{1,5})?$/i;

function isLoopbackHostHeader(hostHeader: string | undefined): boolean {
    return typeof hostHeader === "string" && LOOPBACK_HOST_HEADER_RE.test(hostHeader.trim());
}

function hasDisallowedBrowserHeaders(headers: IncomingMessage["headers"]): string | null {
    if (headers.origin !== undefined) {
        return "Browser cross-origin requests (Origin header) are forbidden";
    }
    const fetchSite = typeof headers["sec-fetch-site"] === "string" ? headers["sec-fetch-site"].toLowerCase() : "";
    if (fetchSite && fetchSite !== "none") {
        return `Disallowed Sec-Fetch-Site header "${fetchSite}"`;
    }
    return null;
}

function tokensMatch(expected: string, provided: string): boolean {
    const a = Buffer.from(expected, "utf8");
    const b = Buffer.from(provided, "utf8");
    if (a.length !== b.length) return false;
    return timingSafeEqual(a, b);
}

export function extractBlockedAddressError(err: unknown): BlockedAddressError | null {
    let cur: unknown = err;
    for (let depth = 0; depth < 4 && cur; depth++) {
        if (cur instanceof BlockedAddressError) return cur;
        if (typeof cur === "object" && "cause" in cur) {
            cur = (cur as { cause?: unknown }).cause;
        } else {
            break;
        }
    }
    return null;
}

export async function awaitApprovalWithTimeout(
    onApproval: (req: ApprovalRequest) => Promise<boolean>,
    req: ApprovalRequest,
    timeoutMs: number,
): Promise<"approved" | "rejected" | "timeout"> {
    if (timeoutMs <= 0) {
        return (await onApproval(req)) ? "approved" : "rejected";
    }
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
        const result = await Promise.race<"approved" | "rejected" | "timeout">([
            onApproval(req).then(
                (ok) => (ok ? "approved" : "rejected"),
                () => "rejected",
            ),
            new Promise<"timeout">((resolve) => {
                timer = setTimeout(() => resolve("timeout"), timeoutMs);
                timer.unref?.();
            }),
        ]);
        return result;
    } finally {
        if (timer) clearTimeout(timer);
    }
}

function extractTargetUrl(reqUrl: string | undefined, prefix = PROXY_PREFIX): string | null {
    if (!reqUrl || !reqUrl.startsWith(prefix)) return null;
    const raw = reqUrl.slice(prefix.length);
    if (!raw) return null;
    if (/^https?%3a%2f%2f/i.test(raw)) {
        try {
            return decodeURIComponent(raw);
        } catch {
            return null;
        }
    }
    return raw;
}

function hasControlChars(text: string): boolean {
    for (let i = 0; i < text.length; i++) {
        const code = text.charCodeAt(i);
        if (code <= 0x1f || code === 0x7f) return true;
    }
    return false;
}

export async function validateOutboundUrl(
    rawUrl: string,
    policy: LeashPolicy,
): Promise<{ ok: true; url: URL } | { ok: false; reason: string }> {
    if (hasControlChars(rawUrl)) {
        return { ok: false, reason: "Control characters in target URL are forbidden" };
    }
    let parsed: URL;
    try {
        parsed = new URL(rawUrl);
    } catch {
        return { ok: false, reason: "Malformed target URL" };
    }

    if (parsed.username || parsed.password) {
        return { ok: false, reason: "Credentials in target URL are forbidden" };
    }

    const hostname = stripIpv6Brackets(parsed.hostname.toLowerCase()).replace(/\.$/, "");
    const isLocal = isLocalHostname(hostname);
    const protocolOk = isLocal
        ? policy.allowLocalhost && (parsed.protocol === "http:" || parsed.protocol === "https:")
        : parsed.protocol === "https:";

    if (!protocolOk) {
        return { ok: false, reason: `Disallowed protocol/host: ${parsed.protocol}//${hostname}` };
    }

    const domainAllowed = policy.allowedDomains.some((pat) => matchesDomain(hostname, pat));
    if (!domainAllowed) {
        return { ok: false, reason: `Domain "${hostname}" is not in allowedDomains` };
    }

    if (!isLocal) {
        if (isIP(hostname) !== 0) {
            if (isPrivateOrReservedIp(hostname)) {
                return { ok: false, reason: `Target IP "${hostname}" is private or reserved` };
            }
        } else {
            try {
                const records = await lookup(hostname, { all: true });
                if (records.length === 0 || records.some((r) => isPrivateOrReservedIp(r.address))) {
                    return { ok: false, reason: `Target host "${hostname}" resolves to a private or reserved IP` };
                }
            } catch {
                return { ok: false, reason: `Failed to resolve host "${hostname}"` };
            }
        }
    }

    return { ok: true, url: parsed };
}

export async function readRequestBody(req: IncomingMessage, maxBytes: number): Promise<Buffer | undefined> {
    const method = (req.method ?? "GET").toUpperCase();
    if (method === "GET" || method === "HEAD") return undefined;

    const chunks: Buffer[] = [];
    let total = 0;

    for await (const chunk of req) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        total += buf.length;
        if (total > maxBytes) {
            throw new Error("BODY_TOO_LARGE");
        }
        chunks.push(buf);
    }

    return chunks.length > 0 ? Buffer.concat(chunks) : undefined;
}

export function buildForwardHeaders(
    incoming: IncomingMessage["headers"],
    extra?: Record<string, string>,
): Array<[string, string]> {
    const out: Array<[string, string]> = [];
    const extraKeys = new Set(extra ? Object.keys(extra).map((k) => k.toLowerCase()) : []);
    for (const [key, value] of Object.entries(incoming)) {
        const lower = key.toLowerCase();
        if (!value || STRIP_REQUEST_HEADERS.has(lower) || extraKeys.has(lower)) continue;
        if (Array.isArray(value)) {
            for (const item of value) out.push([lower, item]);
        } else {
            out.push([lower, value]);
        }
    }
    if (extra) {
        for (const [key, value] of Object.entries(extra)) {
            out.push([key.toLowerCase(), value]);
        }
    }
    return out;
}

export function parsePaymentRequiredHeader(raw: string | null): (PaymentRequiredLike & Record<string, unknown>) | null {
    if (!raw || raw.length > MAX_HEADER_BYTES) return null;
    try {
        const json = Buffer.from(raw, "base64").toString("utf8");
        const parsed = JSON.parse(json) as unknown;
        if (!parsed || typeof parsed !== "object") return null;
        const obj = parsed as Record<string, unknown>;
        if (typeof obj.x402Version !== "number" || !Array.isArray(obj.accepts)) return null;
        return obj as PaymentRequiredLike & Record<string, unknown>;
    } catch {
        return null;
    }
}

export function sendJson(res: ServerResponse, status: number, body: unknown): void {
    const payload = JSON.stringify(body);
    res.writeHead(status, {
        "content-type": "application/json; charset=utf-8",
        "content-length": Buffer.byteLength(payload),
        "cache-control": "no-store",
    });
    res.end(payload);
}

async function relayOrReportTooLarge(
    upstream: UpstreamResponse,
    res: ServerResponse,
    maxResponseBytes: number,
): Promise<void> {
    try {
        await streamResponse(upstream, res, maxResponseBytes);
    } catch (err) {
        if (err instanceof ResponseTooLargeError && !res.headersSent) {
            sendJson(res, 502, {
                error: "upstream_response_too_large",
                maxResponseBytes: err.maxBytes,
                reason: err.message,
            });
            return;
        }
        throw err;
    }
}

export async function startLeashProxy(options: LeashProxyOptions): Promise<RunningLeashProxy> {
    const host = options.host ?? "127.0.0.1";
    const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
    const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    const timeoutMs = options.upstreamTimeoutMs ?? DEFAULT_UPSTREAM_TIMEOUT_MS;

    let currentPolicy: LeashPolicy = options.policy;
    let currentSigner: PaymentSigner = options.signer;
    const upstream: UpstreamClient = createUpstreamClient(() => currentPolicy.allowLocalhost);

    const server = createServer(async (req, res) => {
        try {
            if (!isLoopbackHostHeader(req.headers.host)) {
                sendJson(res, 403, {
                    error: "x402_invalid_host",
                    reason: "Non-loopback Host header rejected",
                });
                return;
            }

            const browserErr = hasDisallowedBrowserHeaders(req.headers);
            if (browserErr) {
                sendJson(res, 403, {
                    error: "x402_browser_origin_blocked",
                    reason: browserErr,
                });
                return;
            }

            const providedToken =
                typeof req.headers["x-leash-token"] === "string" ? req.headers["x-leash-token"].trim() : "";
            const isAuthorized = !options.authToken || tokensMatch(options.authToken, providedToken);

            if (req.url === "/health" && req.method === "GET") {
                if (!isAuthorized) {
                    sendJson(res, 200, { ok: true, authRequired: true });
                    return;
                }
                const stats = options.engine.getStats();
                sendJson(res, 200, {
                    ok: true,
                    authRequired: Boolean(options.authToken),
                    address: currentSigner.address,
                    killActive: stats.killActive,
                    sessionSpentUsdc: atomicToUsdc(stats.sessionSpentAtomic),
                    reservedUsdc: atomicToUsdc(stats.reservedAtomic),
                    maxPerRequestUsdc: currentPolicy.maxPerRequestUsdc,
                    maxPerSessionUsdc: currentPolicy.maxPerSessionUsdc,
                    maxPerDayUsdc: currentPolicy.maxPerDayUsdc,
                    allowedDomains: currentPolicy.allowedDomains,
                });
                return;
            }

            if (!isAuthorized) {
                sendJson(res, 401, {
                    error: "x402_unauthorized",
                    reason: "Missing or invalid X-Leash-Token header",
                });
                return;
            }

            const approvalTimeoutMs = options.approvalTimeoutMs ?? currentPolicy.approvalTimeoutSeconds * 1000;

            const mcpTargetUrl = extractTargetUrl(req.url, MCP_PREFIX);
            if (mcpTargetUrl) {
                await handleMcpHttpRequest(req, res, mcpTargetUrl, {
                    ...options,
                    policy: currentPolicy,
                    signer: currentSigner,
                    upstream,
                    maxBodyBytes,
                    maxResponseBytes,
                    upstreamTimeoutMs: timeoutMs,
                    approvalTimeoutMs,
                });
                return;
            }

            const targetUrl = extractTargetUrl(req.url);
            if (!targetUrl) {
                sendJson(res, 400, {
                    error: "invalid_proxy_path",
                    hint: "Send requests to /proxy/<https://target-api-url> or /mcp/<https://target-mcp-url>",
                });
                return;
            }

            const check = await validateOutboundUrl(targetUrl, currentPolicy);
            if (!check.ok) {
                options.onEvent?.({ type: "denied", targetUrl, code: "PROXY_BLOCKED", reason: check.reason });
                sendJson(res, 403, { error: "x402_proxy_blocked", reason: check.reason });
                return;
            }

            let body: Buffer | undefined;
            try {
                body = await readRequestBody(req, maxBodyBytes);
            } catch (err) {
                if (err instanceof Error && err.message === "BODY_TOO_LARGE") {
                    sendJson(res, 413, { error: "payload_too_large", maxBodyBytes });
                    return;
                }
                throw err;
            }

            const method = (req.method ?? "GET").toUpperCase();
            const requestBody = body ? new Uint8Array(body) : undefined;
            check.url.hash = "";
            const normalizedUrl = check.url.toString();

            const abortController = new AbortController();
            const onReqClose = () => abortController.abort();
            req.once("close", onReqClose);
            const initialSignal = AbortSignal.any([abortController.signal, AbortSignal.timeout(timeoutMs)]);

            let initialRes: UpstreamResponse;
            try {
                initialRes = await upstream.fetch(normalizedUrl, {
                    method,
                    headers: buildForwardHeaders(req.headers),
                    body: requestBody,
                    redirect: "manual",
                    signal: initialSignal,
                });
            } catch (err) {
                req.off("close", onReqClose);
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

            if (initialRes.status !== 402) {
                try {
                    await relayOrReportTooLarge(initialRes, res, maxResponseBytes);
                } finally {
                    req.off("close", onReqClose);
                }
                return;
            }

            req.off("close", onReqClose);
            const paymentRequired = parsePaymentRequiredHeader(initialRes.headers.get("payment-required"));
            if (!paymentRequired) {
                await relayOrReportTooLarge(initialRes, res, maxResponseBytes);
                return;
            }
            await initialRes.body?.cancel().catch(() => undefined);

            const decision = await options.engine.evaluateAndReserve(normalizedUrl, paymentRequired);
            if (!decision.allowed) {
                options.onEvent?.({
                    type: "denied",
                    targetUrl: normalizedUrl,
                    code: decision.code,
                    reason: decision.reason,
                });
                sendJson(res, 403, {
                    error: "x402_payment_blocked",
                    code: decision.code,
                    reason: decision.reason,
                });
                return;
            }

            const { reservation } = decision;
            const amountUsdc = atomicToUsdc(reservation.amountAtomic);

            if (reservation.requiresApproval) {
                if (!options.onApproval) {
                    const reason = "Payment exceeds askAboveUsdc threshold in non-interactive mode";
                    await reservation.release(reason);
                    options.onEvent?.({ type: "aborted", targetUrl: normalizedUrl, amountUsdc, reason });
                    sendJson(res, 403, { error: "x402_approval_required", reason, amountUsdc });
                    return;
                }

                const approvalOutcome = await awaitApprovalWithTimeout(
                    options.onApproval,
                    {
                        targetUrl: normalizedUrl,
                        hostname: reservation.hostname,
                        amountUsdc,
                        payTo: reservation.requirement.payTo,
                        network: reservation.requirement.network,
                    },
                    approvalTimeoutMs,
                );

                if (approvalOutcome !== "approved") {
                    const isTimeout = approvalOutcome === "timeout";
                    const reason = isTimeout
                        ? `Operator approval timed out after ${Math.ceil(approvalTimeoutMs / 1000)}s`
                        : "Rejected by operator approval prompt";
                    await reservation.release(reason);
                    options.onEvent?.({ type: "aborted", targetUrl: normalizedUrl, amountUsdc, reason });
                    sendJson(res, 403, {
                        error: isTimeout ? "x402_approval_timeout" : "x402_payment_rejected_by_user",
                        reason,
                        amountUsdc,
                    });
                    return;
                }
            }

            // Onay beklenirken kill-switch tetiklendiyse imzalamadan önce son kez kontrol et
            if (existsSync(options.killFilePath)) {
                const reason = "Kill-switch activated before signing";
                await reservation.release(reason);
                options.onEvent?.({ type: "denied", targetUrl: normalizedUrl, code: "KILL_SWITCH_ACTIVE", reason });
                sendJson(res, 403, { error: "x402_payment_blocked", code: "KILL_SWITCH_ACTIVE", reason });
                return;
            }

            let paymentHeaders: Record<string, string>;
            try {
                paymentHeaders = await currentSigner.sign(paymentRequired, reservation.requirement);
            } catch (err) {
                const reason = `Signing failed: ${err instanceof Error ? err.message : "unknown error"}`;
                await reservation.release(reason);
                options.onEvent?.({ type: "aborted", targetUrl: normalizedUrl, amountUsdc, reason });
                sendJson(res, 502, { error: "x402_signing_failed", reason });
                return;
            }

            let paidRes: UpstreamResponse;
            try {
                paidRes = await upstream.fetch(normalizedUrl, {
                    method,
                    headers: buildForwardHeaders(req.headers, paymentHeaders),
                    body: requestBody,
                    redirect: "manual",
                    signal: AbortSignal.timeout(timeoutMs),
                });
            } catch (err) {
                const blocked = extractBlockedAddressError(err);
                if (blocked) {
                    // Bağlantı kurulmadan DNS rebinding engellendi -> imza ağa gönderilmedi
                    await reservation.release(blocked.message);
                    options.onEvent?.({
                        type: "denied",
                        targetUrl: normalizedUrl,
                        code: "PROXY_BLOCKED",
                        reason: blocked.message,
                    });
                    sendJson(res, 403, { error: "x402_proxy_blocked", reason: blocked.message });
                    return;
                }
                const reason = `Upstream retry failed after transmitting signature: ${
                    err instanceof Error ? err.message : "network error"
                }`;
                await reservation.commit("signed_unconfirmed", undefined, reason);
                options.onEvent?.({
                    type: "unconfirmed",
                    targetUrl: normalizedUrl,
                    amountUsdc,
                    payTo: reservation.requirement.payTo,
                    reason,
                });
                sendJson(res, 502, { error: "x402_retry_failed_unconfirmed", reason });
                return;
            }

            const receipt = currentSigner.decodeReceipt(paidRes.headers);

            if (paidRes.ok) {
                await reservation.commit("settled", receipt?.transaction);
                options.onEvent?.({
                    type: "paid",
                    targetUrl: normalizedUrl,
                    amountUsdc,
                    payTo: reservation.requirement.payTo,
                    network: reservation.requirement.network,
                    txHash: receipt?.transaction,
                });
            } else if (paidRes.status === 402 && !receipt?.transaction && receipt?.success !== true) {
                const reason = "Upstream rejected signed payment (HTTP 402)";
                await reservation.release(reason);
                options.onEvent?.({ type: "aborted", targetUrl: normalizedUrl, amountUsdc, reason });
            } else {
                const reason = `Upstream returned HTTP ${paidRes.status} after receiving signed payment`;
                await reservation.commit("signed_unconfirmed", receipt?.transaction, reason);
                options.onEvent?.({
                    type: "unconfirmed",
                    targetUrl: normalizedUrl,
                    amountUsdc,
                    payTo: reservation.requirement.payTo,
                    reason,
                });
            }

            await relayOrReportTooLarge(paidRes, res, maxResponseBytes);
        } catch (err) {
            if (!res.headersSent) {
                sendJson(res, 500, {
                    error: "internal_proxy_error",
                    reason: err instanceof Error ? err.message : "Unexpected error",
                });
            }
        }
    });

    await new Promise<void>((resolve, reject) => {
        server.once("error", reject);
        server.listen(options.port, host, () => {
            server.off("error", reject);
            resolve();
        });
    });

    const address = server.address();
    if (!address || typeof address === "string") {
        throw new Error("Failed to bind TCP port for x402-leash proxy.");
    }

    return {
        server,
        host,
        port: address.port,
        url: `http://${host}:${address.port}`,
        reloadPolicy: async (newPolicy: LeashPolicy) => {
            const nextSigner = options.signerFactory ? options.signerFactory(newPolicy) : currentSigner;
            await options.engine.updatePolicy(newPolicy);
            currentPolicy = newPolicy;
            currentSigner = nextSigner;
        },
        close: async () => {
            server.closeIdleConnections?.();
            server.closeAllConnections?.();
            await Promise.all([
                new Promise<void>((resolve, reject) => {
                    server.close((err) => (err ? reject(err) : resolve()));
                }),
                upstream.close(),
            ]);
        },
    };
}
