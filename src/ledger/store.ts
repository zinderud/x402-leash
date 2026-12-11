import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";

export type LedgerStatus = "settled" | "signed_unconfirmed" | "rejected" | "aborted";

export interface LedgerEntry {
    timestamp: string;
    targetUrl: string;
    hostname: string;
    network?: string;
    asset?: string;
    payTo?: string;
    amountAtomic?: string;
    status: LedgerStatus;
    reason?: string;
    txHash?: string;
}

const DAY_MS = 24 * 60 * 60 * 1000;
const ATOMIC_RE = /^\d+$/;

export class LedgerStore {
    constructor(private readonly filePath: string) { }

    append(entry: LedgerEntry): void {
        mkdirSync(dirname(this.filePath), { recursive: true, mode: 0o700 });
        appendFileSync(this.filePath, `${JSON.stringify(entry)}\n`, {
            encoding: "utf8",
            mode: 0o600,
        });
    }

    readAll(): LedgerEntry[] {
        if (!existsSync(this.filePath)) return [];
        const content = readFileSync(this.filePath, "utf8");
        const lines = content.split("\n").filter((line) => line.trim().length > 0);
        return lines.map((line, idx) => {
            try {
                return JSON.parse(line) as LedgerEntry;
            } catch {
                throw new Error(
                    `Corrupted ledger entry at line ${idx + 1} in ${this.filePath}. Refusing to sign (fail-closed).`,
                );
            }
        });
    }

    /** Son 24 saatteki settled ve ağ hatası nedeniyle durumu belirsiz (signed_unconfirmed) harcamaları toplar. */
    getRollingDailySpend(nowMs = Date.now()): bigint {
        const cutoff = nowMs - DAY_MS;
        let total = 0n;

        for (const entry of this.readAll()) {
            if (entry.status !== "settled" && entry.status !== "signed_unconfirmed") {
                continue;
            }
            const ts = Date.parse(entry.timestamp);
            if (Number.isNaN(ts)) {
                throw new Error(`Invalid timestamp in ledger entry: ${entry.timestamp}`);
            }
            if (ts < cutoff) continue;

            if (!entry.amountAtomic || !ATOMIC_RE.test(entry.amountAtomic)) {
                throw new Error(`Invalid atomic amount in ledger entry: ${String(entry.amountAtomic)}`);
            }
            total += BigInt(entry.amountAtomic);
        }

        return total;
    }
}