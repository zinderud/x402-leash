import { createInterface } from "node:readline/promises";

export async function readSecret(label: string): Promise<string> {
    if (!process.stdin.isTTY) {
        const rl = createInterface({ input: process.stdin, output: process.stderr });
        try {
            return (await rl.question(label)).trim();
        } finally {
            rl.close();
        }
    }

    return new Promise((resolve, reject) => {
        const stdin = process.stdin;
        const stderr = process.stderr;
        const wasRaw = stdin.isRaw;
        let value = "";

        const cleanup = () => {
            stdin.off("data", onData);
            stdin.setRawMode(Boolean(wasRaw));
            stdin.pause();
        };

        const onData = (chunk: Buffer) => {
            const text = chunk.toString("utf8");
            for (const ch of text) {
                if (ch === "\r" || ch === "\n") {
                    stderr.write("\n");
                    cleanup();
                    resolve(value);
                    return;
                }
                if (ch === "\u0003") {
                    stderr.write("\n");
                    cleanup();
                    reject(new Error("Aborted by user."));
                    return;
                }
                if (ch === "\u007f" || ch === "\b") {
                    if (value.length > 0) value = value.slice(0, -1);
                    continue;
                }
                value += ch;
            }
        };

        stderr.write(label);
        stdin.setRawMode(true);
        stdin.resume();
        stdin.on("data", onData);
    });
}

export const DEFAULT_APPROVAL_TIMEOUT_MS = 60_000;

export interface ConfirmOptions {
    timeoutMs?: number;
    input?: NodeJS.ReadableStream;
    output?: NodeJS.WritableStream;
    forceInteractive?: boolean;
}

let promptQueue: Promise<unknown> = Promise.resolve();

/**
 * Eşzamanlı onay isteklerini sıraya koyar; Enter, bilinmeyen yanıt veya zaman aşımında false (fail-closed) döner.
 */
export function confirmAction(question: string, options: number | ConfirmOptions = {}): Promise<boolean> {
    const opts: ConfirmOptions = typeof options === "number" ? { timeoutMs: options } : options;
    const timeoutMs = opts.timeoutMs ?? DEFAULT_APPROVAL_TIMEOUT_MS;
    const input = opts.input ?? process.stdin;
    const output = opts.output ?? process.stderr;
    const interactive = opts.forceInteractive ?? Boolean((input as NodeJS.ReadStream).isTTY);

    const run = async (): Promise<boolean> => {
        if (!interactive) return false;
        const rl = createInterface({ input, output });
        const ac = new AbortController();
        const timer =
            timeoutMs > 0
                ? setTimeout(() => {
                      ac.abort();
                  }, timeoutMs)
                : undefined;
        timer?.unref?.();

        try {
            const timeoutHint = timeoutMs > 0 ? ` (${Math.ceil(timeoutMs / 1000)}s)` : "";
            const answer = (await rl.question(`${question} [y/N]${timeoutHint}: `, { signal: ac.signal }))
                .trim()
                .toLowerCase();
            return answer === "y" || answer === "yes";
        } catch {
            if (ac.signal.aborted) {
                output.write("\n[x402-leash] Approval prompt timed out — denied.\n");
            }
            return false;
        } finally {
            if (timer) clearTimeout(timer);
            rl.close();
        }
    };

    const next = promptQueue.then(run, run);
    promptQueue = next.catch(() => undefined);
    return next;
}
