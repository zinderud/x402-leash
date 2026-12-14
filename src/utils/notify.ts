import { execFile } from "node:child_process";
import type { ProxyEvent } from "../proxy/http-proxy.js";

export interface NotifierOptions {
    webhookUrl?: string;
    desktop?: boolean;
    timeoutMs?: number;
    fetchImpl?: typeof fetch;
    onError?: (err: unknown) => void;
}

function formatEventTitle(event: ProxyEvent): string {
    switch (event.type) {
        case "paid":
            return `x402-leash: Paid $${event.amountUsdc} USDC`;
        case "denied":
            return `x402-leash: Blocked [${event.code}]`;
        case "unconfirmed":
            return `x402-leash: Unconfirmed $${event.amountUsdc} USDC`;
        case "aborted":
            return `x402-leash: Aborted $${event.amountUsdc} USDC`;
    }
}

function formatEventBody(event: ProxyEvent): string {
    switch (event.type) {
        case "paid":
            return `${event.payTo} (${event.network}) ${event.targetUrl}`;
        case "denied":
            return `${event.reason} (${event.targetUrl})`;
        case "unconfirmed":
        case "aborted":
            return `${event.reason} (${event.targetUrl})`;
    }
}

function sanitizeAppleScriptString(value: string): string {
    return value
        .replace(/\\/g, "\\\\")
        .replace(/"/g, '\\"')
        .replace(/[\r\n]+/g, " ")
        .slice(0, 240);
}

function sendDesktopNotification(title: string, body: string, onError?: (err: unknown) => void): void {
    if (process.platform === "darwin") {
        const script = `display notification "${sanitizeAppleScriptString(body)}" with title "${sanitizeAppleScriptString(title)}"`;
        execFile("osascript", ["-e", script], { timeout: 5000 }, (err) => {
            if (err) onError?.(err);
        });
        return;
    }
    if (process.platform === "linux") {
        execFile("notify-send", [title.slice(0, 120), body.slice(0, 240)], { timeout: 5000 }, (err) => {
            if (err) onError?.(err);
        });
    }
}

/**
 * Ödeme/engelleme olaylarını opsiyonel webhook ve masaüstü bildirimine iletir.
 * Hatalar asla ana ödeme akışını kesmez.
 */
export function createEventNotifier(getOptions: () => NotifierOptions): (event: ProxyEvent) => Promise<void> {
    return async (event: ProxyEvent) => {
        const opts = getOptions();
        if (opts.desktop) {
            sendDesktopNotification(formatEventTitle(event), formatEventBody(event), opts.onError);
        }

        if (opts.webhookUrl) {
            const fetchFn = opts.fetchImpl ?? fetch;
            const timeoutMs = opts.timeoutMs ?? 5000;
            try {
                const res = await fetchFn(opts.webhookUrl, {
                    method: "POST",
                    headers: { "content-type": "application/json" },
                    body: JSON.stringify({
                        source: "x402-leash",
                        timestamp: new Date().toISOString(),
                        event,
                    }),
                    redirect: "manual",
                    signal: AbortSignal.timeout(timeoutMs),
                });
                if (!res.ok) {
                    opts.onError?.(new Error(`Webhook responded with HTTP ${res.status}`));
                }
            } catch (err) {
                opts.onError?.(err);
            }
        }
    };
}
