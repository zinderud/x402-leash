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

let promptQueue: Promise<unknown> = Promise.resolve();

/** Eşzamanlı onay isteklerini sıraya koyar; Enter veya bilinmeyen yanıtta false döner. */
export function confirmAction(question: string): Promise<boolean> {
    const run = async (): Promise<boolean> => {
        if (!process.stdin.isTTY) return false;
        const rl = createInterface({ input: process.stdin, output: process.stderr });
        try {
            const answer = (await rl.question(`${question} [y/N]: `)).trim().toLowerCase();
            return answer === "y" || answer === "yes";
        } finally {
            rl.close();
        }
    };

    const next = promptQueue.then(run, run);
    promptQueue = next.catch(() => undefined);
    return next;
}