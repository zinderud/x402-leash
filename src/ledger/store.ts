import { createHash } from "node:crypto";
import {
    appendFileSync,
    closeSync,
    existsSync,
    mkdirSync,
    openSync,
    readSync,
    renameSync,
    statSync,
    writeFileSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";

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

/** Diskte saklanan, SHA-256 hash zinciriyle bağlanmış kayıt. */
export interface ChainedLedgerEntry extends LedgerEntry {
    seq: number;
    prevHash: string;
    hash: string;
}

export interface LedgerVerifyResult {
    ok: boolean;
    entries: number;
    /** İlk kaydın prevHash değeri (rotasyon sonrası arşive bağlanan çapa). */
    anchor: string | null;
    brokenAtLine?: number;
    reason?: string;
}

export type LedgerFilter = (entry: LedgerEntry) => boolean;

export const GENESIS_HASH = "0".repeat(64);
const DAY_MS = 24 * 60 * 60 * 1000;
const ATOMIC_RE = /^\d+$/;
const HASH_RE = /^[0-9a-f]{64}$/;
const SPENT_STATUSES: ReadonlySet<LedgerStatus> = new Set(["settled", "signed_unconfirmed"]);

const ENTRY_KEYS: Array<keyof LedgerEntry> = [
    "timestamp",
    "targetUrl",
    "hostname",
    "network",
    "asset",
    "payTo",
    "amountAtomic",
    "status",
    "reason",
    "txHash",
];

/** Hash girdisi için alan sırası sabit, deterministik JSON. */
function canonicalPayload(entry: LedgerEntry, seq: number, prevHash: string): string {
    const ordered: Record<string, unknown> = { seq, prevHash };
    for (const key of ENTRY_KEYS) {
        if (entry[key] !== undefined) ordered[key] = entry[key];
    }
    return JSON.stringify(ordered);
}

export function computeEntryHash(entry: LedgerEntry, seq: number, prevHash: string): string {
    return createHash("sha256")
        .update(canonicalPayload(entry, seq, prevHash))
        .digest("hex");
}

function stripChain(entry: ChainedLedgerEntry | LedgerEntry): LedgerEntry {
    const out: Partial<LedgerEntry> = {};
    for (const key of ENTRY_KEYS) {
        const value = entry[key];
        if (value !== undefined) (out as Record<string, unknown>)[key] = value;
    }
    return out as LedgerEntry;
}

function parseLine(line: string, lineNo: number, filePath: string): ChainedLedgerEntry {
    try {
        const parsed = JSON.parse(line) as unknown;
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
            throw new Error("not an object");
        }
        return parsed as ChainedLedgerEntry;
    } catch {
        throw new Error(`Corrupted ledger entry at line ${lineNo} in ${filePath}. Refusing to sign (fail-closed).`);
    }
}

/**
 * Append-only, SHA-256 hash zincirli JSONL denetim kaydı.
 * Dosya artımlı okunur (yalnızca yeni baytlar); rotasyon veya inode değişimi algılanınca baştan yüklenir.
 */
export class LedgerStore {
    private cache: ChainedLedgerEntry[] = [];
    private offset = 0;
    private inode: number | null = null;
    private mtimeMs: number | null = null;

    constructor(private readonly filePath: string) {}

    get path(): string {
        return this.filePath;
    }

    private resetCache(): void {
        this.cache = [];
        this.offset = 0;
        this.inode = null;
        this.mtimeMs = null;
    }

    /** Diskteki yeni baytları artımlı olarak önbelleğe alır. */
    private sync(): void {
        if (!existsSync(this.filePath)) {
            this.resetCache();
            return;
        }
        const st = statSync(this.filePath);
        const fileReplaced =
            this.inode !== null &&
            (st.ino !== this.inode ||
                st.size < this.offset ||
                (st.size === this.offset && st.mtimeMs !== this.mtimeMs));
        if (fileReplaced) {
            this.resetCache();
        }
        if (this.inode !== null && st.size === this.offset && st.mtimeMs === this.mtimeMs) {
            return;
        }

        const startOffset = this.offset;
        const length = st.size - startOffset;
        if (length <= 0) {
            this.inode = st.ino;
            this.mtimeMs = st.mtimeMs;
            return;
        }

        const buf = Buffer.alloc(length);
        const fd = openSync(this.filePath, "r");
        try {
            let read = 0;
            while (read < length) {
                const n = readSync(fd, buf, read, length - read, startOffset + read);
                if (n === 0) break;
                read += n;
            }
        } finally {
            closeSync(fd);
        }

        const text = buf.toString("utf8");
        const rawLines = text.split("\n");
        const parsedBatch: ChainedLedgerEntry[] = [];
        let lineNo = this.cache.length;
        for (const line of rawLines) {
            if (line.trim().length === 0) continue;
            lineNo += 1;
            parsedBatch.push(parseLine(line, lineNo, this.filePath));
        }

        this.cache.push(...parsedBatch);
        this.offset = st.size;
        this.inode = st.ino;
        this.mtimeMs = st.mtimeMs;
    }

    append(entry: LedgerEntry): ChainedLedgerEntry {
        this.sync();
        const last = this.cache[this.cache.length - 1];
        const prevHash = last && typeof last.hash === "string" && HASH_RE.test(last.hash) ? last.hash : GENESIS_HASH;
        const seq = last && typeof last.seq === "number" ? last.seq + 1 : this.cache.length + 1;
        const clean = stripChain(entry);
        const chained: ChainedLedgerEntry = { ...clean, seq, prevHash, hash: computeEntryHash(clean, seq, prevHash) };

        mkdirSync(dirname(this.filePath), { recursive: true, mode: 0o700 });
        appendFileSync(this.filePath, `${JSON.stringify(chained)}\n`, { encoding: "utf8", mode: 0o600 });
        this.sync();
        return chained;
    }

    readAll(): ChainedLedgerEntry[] {
        this.sync();
        return [...this.cache];
    }

    /** Son 24 saatteki settled ve durumu belirsiz (signed_unconfirmed) harcamaları toplar; filtre opsiyoneldir. */
    getRollingDailySpend(nowMs = Date.now(), filter?: LedgerFilter): bigint {
        this.sync();
        const cutoff = nowMs - DAY_MS;
        let total = 0n;

        for (let i = this.cache.length - 1; i >= 0; i--) {
            const entry = this.cache[i]!;
            if (!SPENT_STATUSES.has(entry.status)) continue;
            const ts = Date.parse(entry.timestamp);
            if (Number.isNaN(ts)) {
                throw new Error(`Invalid timestamp in ledger entry: ${entry.timestamp}`);
            }
            if (ts < cutoff) continue;
            if (filter && !filter(entry)) continue;
            if (!entry.amountAtomic || !ATOMIC_RE.test(entry.amountAtomic)) {
                throw new Error(`Invalid atomic amount in ledger entry: ${String(entry.amountAtomic)}`);
            }
            total += BigInt(entry.amountAtomic);
        }
        return total;
    }

    /** Hash zincirinin bütünlüğünü doğrular (değiştirilmiş, silinmiş veya araya eklenmiş kayıtları yakalar). */
    verify(): LedgerVerifyResult {
        let entries: ChainedLedgerEntry[];
        try {
            this.resetCache();
            entries = this.readAll();
        } catch (err) {
            return { ok: false, entries: 0, anchor: null, reason: err instanceof Error ? err.message : String(err) };
        }
        if (entries.length === 0) return { ok: true, entries: 0, anchor: null };

        const first = entries[0]!;
        const anchor = typeof first.prevHash === "string" && HASH_RE.test(first.prevHash) ? first.prevHash : null;
        if (!anchor) {
            return {
                ok: false,
                entries: entries.length,
                anchor: null,
                brokenAtLine: 1,
                reason: "Entry is missing valid hash chain fields",
            };
        }

        let prevHash = anchor;
        let prevSeq: number | null = null;

        for (let i = 0; i < entries.length; i++) {
            const e = entries[i]!;
            const line = i + 1;
            if (typeof e.hash !== "string" || typeof e.prevHash !== "string" || typeof e.seq !== "number") {
                return {
                    ok: false,
                    entries: entries.length,
                    anchor,
                    brokenAtLine: line,
                    reason: "Entry is missing hash chain fields",
                };
            }
            if (e.prevHash !== prevHash) {
                return {
                    ok: false,
                    entries: entries.length,
                    anchor,
                    brokenAtLine: line,
                    reason: "prevHash does not match previous entry hash",
                };
            }
            if (prevSeq !== null && e.seq !== prevSeq + 1) {
                return {
                    ok: false,
                    entries: entries.length,
                    anchor,
                    brokenAtLine: line,
                    reason: `Sequence gap (${prevSeq} -> ${e.seq})`,
                };
            }
            if (computeEntryHash(stripChain(e), e.seq, e.prevHash) !== e.hash) {
                return {
                    ok: false,
                    entries: entries.length,
                    anchor,
                    brokenAtLine: line,
                    reason: "Entry content does not match its hash (tampered)",
                };
            }
            prevHash = e.hash;
            prevSeq = e.seq;
        }
        return { ok: true, entries: entries.length, anchor };
    }

    /**
     * Son 24 saatten eski kayıtları arşiv dosyasına taşır; günlük limit hesabı için gereken kayıtlar kalır.
     * Kayıtlar değiştirilmeden bölünür, böylece hem arşiv hem aktif dosya zinciri doğrulanabilir kalır.
     */
    rotate(nowMs = Date.now()): { archived: number; kept: number; archivePath: string | null } {
        const entries = this.readAll();
        const cutoff = nowMs - DAY_MS;
        let splitIdx = 0;
        while (splitIdx < entries.length && Date.parse(entries[splitIdx]!.timestamp) < cutoff) splitIdx++;
        if (splitIdx === 0) return { archived: 0, kept: entries.length, archivePath: null };

        const stamp = new Date(nowMs).toISOString().replace(/[:.]/g, "-");
        const base = basename(this.filePath, ".jsonl");
        const archivePath = join(dirname(this.filePath), `${base}.${stamp}.jsonl`);
        const toLines = (list: ChainedLedgerEntry[]) => list.map((e) => `${JSON.stringify(e)}\n`).join("");

        writeFileSync(archivePath, toLines(entries.slice(0, splitIdx)), { encoding: "utf8", mode: 0o600, flag: "wx" });
        const tmpPath = `${this.filePath}.tmp-${process.pid}`;
        writeFileSync(tmpPath, toLines(entries.slice(splitIdx)), { encoding: "utf8", mode: 0o600 });
        renameSync(tmpPath, this.filePath);
        this.resetCache();
        return { archived: splitIdx, kept: entries.length - splitIdx, archivePath };
    }
}
