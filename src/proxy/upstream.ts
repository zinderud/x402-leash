import type { OutgoingHttpHeaders, ServerResponse } from "node:http";
import { Agent, fetch as undiciFetch, type RequestInit, type Response } from "undici";
import { createGuardedLookup } from "../utils/net.js";

export type UpstreamResponse = Response;
export type UpstreamRequestInit = Omit<RequestInit, "dispatcher">;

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
    "set-cookie",
]);

export class ResponseTooLargeError extends Error {
    readonly code = "RESPONSE_TOO_LARGE";
    constructor(readonly maxBytes: number) {
        super(`Upstream response exceeds maxResponseBytes (${maxBytes})`);
    }
}

export interface UpstreamClient {
    fetch(url: string, init: UpstreamRequestInit): Promise<UpstreamResponse>;
    close(): Promise<void>;
}

/**
 * Bağlantı anında DNS sonucunu doğrulayan (DNS rebinding / SSRF TOCTOU korumalı) upstream HTTP istemcisi.
 * allowLoopback bir getter'dır; politika hot-reload edildiğinde yeni değer anında geçerli olur.
 */
export function createUpstreamClient(allowLoopback: () => boolean): UpstreamClient {
    const strictLookup = createGuardedLookup(false);
    const loopbackLookup = createGuardedLookup(true);
    const agent = new Agent({
        connect: {
            lookup: ((hostname: string, options: { all?: boolean }, callback: never) =>
                (allowLoopback() ? loopbackLookup : strictLookup)(hostname, options, callback)) as never,
        },
    });

    return {
        fetch: (url, init) => undiciFetch(url, { ...init, dispatcher: agent }),
        close: async () => {
            await agent.destroy();
        },
    };
}

/** Yanıt başlıklarını hop-by-hop başlıklar olmadan kopyalar; birden çok Set-Cookie başlığını korur. */
export function collectResponseHeaders(headers: Response["headers"]): OutgoingHttpHeaders {
    const out: OutgoingHttpHeaders = {};
    headers.forEach((value, key) => {
        if (STRIP_RESPONSE_HEADERS.has(key.toLowerCase())) return;
        out[key] = value;
    });
    const cookies = headers.getSetCookie();
    if (cookies.length > 0) out["set-cookie"] = cookies;
    return out;
}

function declaredLength(headers: Response["headers"]): number | null {
    if (headers.get("content-encoding")) return null;
    const raw = headers.get("content-length");
    if (raw === null || !/^\d+$/.test(raw)) return null;
    return Number(raw);
}

/** Upstream gövdesini maxBytes sınırıyla belleğe okur; sınır aşılırsa akışı iptal eder. */
export async function readBodyLimited(res: UpstreamResponse, maxBytes: number): Promise<Buffer> {
    const declared = declaredLength(res.headers);
    if (declared !== null && declared > maxBytes) {
        await res.body?.cancel().catch(() => undefined);
        throw new ResponseTooLargeError(maxBytes);
    }
    if (!res.body) return Buffer.alloc(0);

    const chunks: Buffer[] = [];
    let total = 0;
    for await (const chunk of res.body) {
        total += chunk.byteLength;
        if (total > maxBytes) {
            throw new ResponseTooLargeError(maxBytes);
        }
        chunks.push(Buffer.from(chunk));
    }
    return Buffer.concat(chunks);
}

function waitForDrainOrClose(res: ServerResponse): Promise<void> {
    return new Promise((resolve) => {
        const done = () => {
            res.off("drain", done);
            res.off("close", done);
            resolve();
        };
        res.once("drain", done);
        res.once("close", done);
    });
}

/**
 * Upstream yanıtını tamponlamadan istemciye akıtır.
 * text/event-stream dışındaki gövdeler maxBytes ile sınırlanır; sınır aşılırsa bağlantı kesilir.
 * Başlıklar yazılmadan önce bildirilen Content-Length sınırı aşıyorsa ResponseTooLargeError fırlatır.
 */
export async function streamResponse(
    upstream: UpstreamResponse,
    res: ServerResponse,
    maxBytes: number,
    extraHeaders: OutgoingHttpHeaders = {},
): Promise<void> {
    const contentType = (upstream.headers.get("content-type") ?? "").toLowerCase();
    const isSse = contentType.includes("text/event-stream");
    const declared = declaredLength(upstream.headers);

    if (!isSse && declared !== null && declared > maxBytes) {
        await upstream.body?.cancel().catch(() => undefined);
        throw new ResponseTooLargeError(maxBytes);
    }

    const headers = { ...collectResponseHeaders(upstream.headers), ...extraHeaders };
    if (declared !== null) headers["content-length"] = String(declared);
    if (isSse) headers["cache-control"] = "no-cache";
    res.writeHead(upstream.status, headers);

    if (!upstream.body) {
        res.end();
        return;
    }

    let total = 0;
    try {
        for await (const chunk of upstream.body) {
            if (res.destroyed) break;
            total += chunk.byteLength;
            if (!isSse && total > maxBytes) {
                res.destroy(new ResponseTooLargeError(maxBytes));
                break;
            }
            if (!res.write(chunk)) await waitForDrainOrClose(res);
        }
        if (!res.destroyed && !res.writableEnded) res.end();
    } catch {
        if (!res.destroyed) res.destroy();
    }
}

/** Önceden tamponlanmış upstream gövdesini istemciye iletir. */
export function relayBufferedResponse(
    status: number,
    upstreamHeaders: Response["headers"],
    bodyBuf: Buffer,
    res: ServerResponse,
): void {
    const headers = collectResponseHeaders(upstreamHeaders);
    headers["content-length"] = String(bodyBuf.length);
    res.writeHead(status, headers);
    res.end(bodyBuf);
}
