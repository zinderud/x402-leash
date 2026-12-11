import { timingSafeEqual } from "node:crypto";
import { lookup } from "node:dns/promises";
import { existsSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { isIP } from "node:net";
import {
    matchesDomain,
    type DenialCode,
    type PaymentRequiredLike,
    type PolicyEngine,
} from "../policy/engine.js";
import type { LeashPolicy } from "../policy/schema.js";
import { atomicToUsdc } from "../utils/paths.js";
import type { PaymentSigner } from "./signer.js";
import { handleMcpHttpRequest } from "./mcp-wrapper.js";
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
    killFilePath: string;
    authToken?: string;
    maxBodyBytes?: number;
    upstreamTimeoutMs?: number;
    onApproval?: (req: ApprovalRequest) => Promise<boolean>;
    onEvent?: (event: ProxyEvent) => void;
}

export interface RunningLeashProxy {
    server: Server;
    host: string;
    port: number;
    url: string;
    close: () => Promise<void>;
}

const DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB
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

export const STRIP_RESPONSE_HEADERS = new Set([
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "content-encoding",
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

function isPrivateOrReservedIp(ip: string): boolean {
    const lower = ip.toLowerCase();
    if (lower.startsWith("::ffff:")) {
        return isPrivateOrReservedIp(lower.slice(7));
    }

    const version = isIP(lower);
    if (version === 4) {
        const parts = lower.split(".").map(Number);
        const a = parts[0]!;
        const b = parts[1]!;
        if (a === 0 || a === 10 || a === 127) return true;
        if (a === 169 && b === 254) return true; // link-local / cloud metadata
        if (a === 172 && b >= 16 && b <= 31) return true;
        if (a === 192 && b === 168) return true;
        if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
        return false;
    }

    if (version === 6) {
        if (lower === "::" || lower === "::1") return true;
        if (lower.startsWith("fc") || lower.startsWith("fd")) return true; // ULA
        if (/^fe[89ab]/.test(lower)) return true; // link-local
        return false;
    }

    return true;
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

export async function validateOutboundUrl(rawUrl: string, policy: LeashPolicy): Promise<{ ok: true; url: URL } | { ok: false; reason: string }> {
    if (/[\u0000-\u001f\u007f]/.test(rawUrl)) {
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

    const hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
    const isLocal = hostname === "localhost" || hostname === "127.0.0.1";
    const protocolOk =
        parsed.protocol === "https:" ||
        (policy.allowLocalhost && isLocal && parsed.protocol === "http:");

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

export function buildForwardHeaders(incoming: IncomingMessage["headers"], extra?: Record<string, string>): Headers {
    const out = new Headers();
    for (const [key, value] of Object.entries(incoming)) {
        if (!value || STRIP_REQUEST_HEADERS.has(key.toLowerCase())) continue;
        if (Array.isArray(value)) {
            for (const item of value) out.append(key, item);
        } else {
            out.set(key, value);
        }
    }
    if (extra) {
        for (const [key, value] of Object.entries(extra)) {
            out.set(key, value);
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

async function relayResponse(upstream: Response, res: ServerResponse): Promise<void> {
    const headers: Record<string, string> = {};
    upstream.headers.forEach((value, key) => {
        if (STRIP_RESPONSE_HEADERS.has(key.toLowerCase())) return;
        headers[key] = value;
    });
    const body = Buffer.from(await upstream.arrayBuffer());
    headers["content-length"] = String(body.length);
    res.writeHead(upstream.status, headers);
    res.end(body);
}

export async function startLeashProxy(options: LeashProxyOptions): Promise<RunningLeashProxy> {
    const host = options.host ?? "127.0.0.1";
    const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
    const timeoutMs = options.upstreamTimeoutMs ?? DEFAULT_UPSTREAM_TIMEOUT_MS;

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
                    address: options.signer.address,
                    killActive: stats.killActive,
                    sessionSpentUsdc: atomicToUsdc(stats.sessionSpentAtomic),
                    reservedUsdc: atomicToUsdc(stats.reservedAtomic),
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

            const mcpTargetUrl = extractTargetUrl(req.url, MCP_PREFIX);
            if (mcpTargetUrl) {
                await handleMcpHttpRequest(req, res, mcpTargetUrl, {
                    ...options,
                    maxBodyBytes,
                    upstreamTimeoutMs: timeoutMs,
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

            const check = await validateOutboundUrl(targetUrl, options.policy);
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

            let initialRes: Response;
            try {
                initialRes = await fetch(normalizedUrl, {
                    method,
                    headers: buildForwardHeaders(req.headers),
                    body: requestBody,
                    redirect: "manual",
                    signal: AbortSignal.timeout(timeoutMs),
                });
            } catch (err) {
                sendJson(res, 502, {
                    error: "upstream_fetch_failed",
                    reason: err instanceof Error ? err.message : "Network error",
                });
                return;
            }

            if (initialRes.status !== 402) {
                await relayResponse(initialRes, res);
                return;
            }

            const paymentRequired = parsePaymentRequiredHeader(initialRes.headers.get("payment-required"));
            if (!paymentRequired) {
                await relayResponse(initialRes, res);
                return;
            }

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

                const approved = await options.onApproval({
                    targetUrl: normalizedUrl,
                    hostname: reservation.hostname,
                    amountUsdc,
                    payTo: reservation.requirement.payTo,
                    network: reservation.requirement.network,
                });

                if (!approved) {
                    const reason = "Rejected by operator approval prompt";
                    await reservation.release(reason);
                    options.onEvent?.({ type: "aborted", targetUrl: normalizedUrl, amountUsdc, reason });
                    sendJson(res, 403, { error: "x402_payment_rejected_by_user", reason, amountUsdc });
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
                paymentHeaders = await options.signer.sign(paymentRequired, reservation.requirement);
            } catch (err) {
                const reason = `Signing failed: ${err instanceof Error ? err.message : "unknown error"}`;
                await reservation.release(reason);
                options.onEvent?.({ type: "aborted", targetUrl: normalizedUrl, amountUsdc, reason });
                sendJson(res, 502, { error: "x402_signing_failed", reason });
                return;
            }

            let paidRes: Response;
            try {
                paidRes = await fetch(normalizedUrl, {
                    method,
                    headers: buildForwardHeaders(req.headers, paymentHeaders),
                    body: requestBody,
                    redirect: "manual",
                    signal: AbortSignal.timeout(timeoutMs),
                });
            } catch (err) {
                const reason = `Upstream retry failed after transmitting signature: ${err instanceof Error ? err.message : "network error"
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

            const receipt = options.signer.decodeReceipt(paidRes.headers);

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

            await relayResponse(paidRes, res);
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
        close: () =>
            new Promise<void>((resolve, reject) => {
                server.close((err) => (err ? reject(err) : resolve()));
            }),
    };
}