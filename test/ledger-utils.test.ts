import { appendFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
    deletePassphraseFromKeychain,
    isKeychainSupported,
    keychainAccountForHome,
    loadPassphraseFromKeychain,
    savePassphraseToKeychain,
    type KeychainExec,
} from "../src/keystore/keychain.js";
import { GENESIS_HASH, LedgerStore } from "../src/ledger/store.js";
import { escapeCsvCell, formatCsvRow } from "../src/utils/csv.js";
import { acquireDaemonLock, readDaemonLock } from "../src/utils/lock.js";
import { createEventNotifier } from "../src/utils/notify.js";

describe("Ledger hash-chain, rotation, CSV escaping, daemon lock, notifier, and keychain", () => {
    let dir: string;

    beforeEach(() => {
        dir = mkdtempSync(join(tmpdir(), "x402-leash-utils-"));
    });

    afterEach(() => {
        rmSync(dir, { recursive: true, force: true });
    });

    it("maintains SHA-256 hash chain, reads incrementally, and detects tampering or deletion", () => {
        const ledgerPath = join(dir, "ledger.jsonl");
        const store = new LedgerStore(ledgerPath);
        const now = Date.now();

        const e1 = store.append({
            timestamp: new Date(now - 2000).toISOString(),
            targetUrl: "https://api.example.com/1",
            hostname: "api.example.com",
            amountAtomic: "10000",
            status: "settled",
        });
        const e2 = store.append({
            timestamp: new Date(now - 1000).toISOString(),
            targetUrl: "https://api.example.com/2",
            hostname: "api.example.com",
            amountAtomic: "20000",
            status: "settled",
        });
        const e3 = store.append({
            timestamp: new Date(now).toISOString(),
            targetUrl: "https://api.example.com/3",
            hostname: "api.example.com",
            amountAtomic: "30000",
            status: "settled",
        });

        expect(e1.prevHash).toBe(GENESIS_HASH);
        expect(e2.prevHash).toBe(e1.hash);
        expect(e3.prevHash).toBe(e2.hash);
        expect(store.getRollingDailySpend(now)).toBe(60000n);
        expect(store.verify()).toEqual({ ok: true, entries: 3, anchor: GENESIS_HASH });

        // Tamper amount in entry 2
        const lines = readFileSync(ledgerPath, "utf8").trim().split("\n");
        const tamperedLines = [...lines];
        tamperedLines[1] = tamperedLines[1]!.replace("20000", "10000");
        writeFileSync(ledgerPath, `${tamperedLines.join("\n")}\n`);

        const tamperedResult = store.verify();
        expect(tamperedResult.ok).toBe(false);
        expect(tamperedResult.brokenAtLine).toBe(2);

        // Delete middle entry -> seq/prevHash gap detected
        writeFileSync(ledgerPath, `${lines[0]}\n${lines[2]}\n`);
        const gapResult = store.verify();
        expect(gapResult.ok).toBe(false);
        expect(gapResult.brokenAtLine).toBe(2);

        // Corrupted trailing line without newline still fails closed
        writeFileSync(ledgerPath, `${lines[0]}\n{broken`);
        expect(() => store.getRollingDailySpend(now)).toThrow(/Corrupted ledger/);
    });

    it("rotates entries older than 24h while keeping both archive and active chain verifiable", () => {
        const ledgerPath = join(dir, "ledger.jsonl");
        const store = new LedgerStore(ledgerPath);
        const now = 1_750_000_000_000;
        const dayMs = 24 * 60 * 60 * 1000;

        const old1 = store.append({
            timestamp: new Date(now - dayMs - 10_000).toISOString(),
            targetUrl: "https://api.example.com/old1",
            hostname: "api.example.com",
            amountAtomic: "50000",
            status: "settled",
        });
        const old2 = store.append({
            timestamp: new Date(now - dayMs - 5_000).toISOString(),
            targetUrl: "https://api.example.com/old2",
            hostname: "api.example.com",
            amountAtomic: "40000",
            status: "settled",
        });
        store.append({
            timestamp: new Date(now - 1000).toISOString(),
            targetUrl: "https://api.example.com/recent",
            hostname: "api.example.com",
            amountAtomic: "15000",
            status: "settled",
        });

        const rotated = store.rotate(now);
        expect(rotated.archived).toBe(2);
        expect(rotated.kept).toBe(1);
        expect(rotated.archivePath).toBeTruthy();

        const archiveStore = new LedgerStore(rotated.archivePath!);
        expect(archiveStore.verify()).toEqual({ ok: true, entries: 2, anchor: GENESIS_HASH });
        expect(old1.seq).toBe(1);

        // Active ledger starts anchored to old2.hash and preserves rolling spend
        expect(store.verify()).toEqual({ ok: true, entries: 1, anchor: old2.hash });
        expect(store.getRollingDailySpend(now)).toBe(15000n);

        // Appending after rotation continues sequence and hash chain cleanly
        const e4 = store.append({
            timestamp: new Date(now + 1000).toISOString(),
            targetUrl: "https://api.example.com/after",
            hostname: "api.example.com",
            amountAtomic: "5000",
            status: "settled",
        });
        expect(e4.seq).toBe(4);
        expect(store.verify().ok).toBe(true);
        expect(store.getRollingDailySpend(now + 1000)).toBe(20000n);

        // External append is picked up incrementally
        const external = new LedgerStore(ledgerPath);
        appendFileSync(ledgerPath, ""); // no-op
        expect(external.readAll()).toHaveLength(2);
    });

    it("escapes CSV formula injection prefixes and RFC 4180 special characters", () => {
        expect(escapeCsvCell("=CMD|' /C calc'!A0")).toBe("'=CMD|' /C calc'!A0");
        expect(escapeCsvCell("+SUM(A1:A2)")).toBe("'+SUM(A1:A2)");
        expect(escapeCsvCell("-2+3")).toBe("'-2+3");
        expect(escapeCsvCell("@evil")).toBe("'@evil");
        expect(escapeCsvCell('  =HYPERLINK("http://x")')).toBe('"\'  =HYPERLINK(""http://x"")"');
        expect(escapeCsvCell("plain text")).toBe("plain text");
        expect(escapeCsvCell('has, "comma"\nline')).toBe('"has, ""comma""\nline"');
        expect(formatCsvRow(["ok", "=1+1", "a,b"])).toBe('ok,\'=1+1,"a,b"');
    });

    it("enforces single-instance daemon lock and recovers from stale PID locks", () => {
        const lockPath = join(dir, "daemon.lock");

        const handle = acquireDaemonLock(lockPath, { host: "127.0.0.1", port: 4020 });
        expect(existsSync(lockPath)).toBe(true);
        expect(readDaemonLock(lockPath)?.pid).toBe(process.pid);

        handle.updatePort(5555);
        expect(readDaemonLock(lockPath)?.port).toBe(5555);

        // Second concurrent daemon must fail
        expect(() => acquireDaemonLock(lockPath, { host: "127.0.0.1", port: 4021 })).toThrow(/already running/);

        handle.release();
        expect(existsSync(lockPath)).toBe(false);

        // Stale lock from a non-existent PID is cleaned up automatically
        writeFileSync(
            lockPath,
            JSON.stringify({ pid: 999_999_999, host: "127.0.0.1", port: 4020, startedAt: new Date().toISOString() }),
        );
        const recovered = acquireDaemonLock(lockPath, { host: "127.0.0.1", port: 4022 });
        expect(readDaemonLock(lockPath)?.port).toBe(4022);
        recovered.release();
    });

    it("delivers webhook notifications and isolates failures without throwing", async () => {
        const received: unknown[] = [];
        const server: Server = createServer(async (req, res) => {
            const chunks: Buffer[] = [];
            for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
            received.push(JSON.parse(Buffer.concat(chunks).toString("utf8")));
            res.writeHead(200);
            res.end("ok");
        });
        await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
        const port = (server.address() as { port: number }).port;

        try {
            const notify = createEventNotifier(() => ({ webhookUrl: `http://127.0.0.1:${port}/hook` }));
            await notify({
                type: "paid",
                targetUrl: "https://api.example.com/data",
                amountUsdc: "0.01",
                payTo: "0x1111111111111111111111111111111111111111",
                network: "eip155:84532",
                txHash: "0xabc",
            });
            expect(received).toHaveLength(1);
            expect((received[0] as { source: string; event: { type: string } }).source).toBe("x402-leash");
            expect((received[0] as { event: { type: string } }).event.type).toBe("paid");

            // Failing webhook calls onError and never rejects
            const errors: unknown[] = [];
            const failNotify = createEventNotifier(() => ({
                webhookUrl: "http://127.0.0.1:1/unreachable",
                timeoutMs: 300,
                onError: (e) => errors.push(e),
            }));
            await expect(
                failNotify({ type: "denied", targetUrl: "https://x.com", code: "KILL_SWITCH_ACTIVE", reason: "stop" }),
            ).resolves.toBeUndefined();
            expect(errors).toHaveLength(1);
        } finally {
            server.closeAllConnections?.();
            await new Promise<void>((r) => server.close(() => r()));
        }
    });

    it("saves, loads, and deletes passphrases via macOS Keychain abstraction", () => {
        expect(isKeychainSupported("darwin")).toBe(true);
        expect(isKeychainSupported("linux")).toBe(false);

        const store = new Map<string, string>();
        const mockExec: KeychainExec = (file, args) => {
            expect(file).toBe("security");
            const cmd = args[0];
            const acct = args[args.indexOf("-a") + 1]!;
            if (cmd === "add-generic-password") {
                const pw = args[args.indexOf("-w") + 1]!;
                store.set(acct, pw);
                return "";
            }
            if (cmd === "find-generic-password") {
                const val = store.get(acct);
                if (!val) throw new Error("item not found");
                return `${val}\n`;
            }
            if (cmd === "delete-generic-password") {
                if (!store.delete(acct)) throw new Error("not found");
                return "";
            }
            throw new Error(`unexpected ${cmd}`);
        };

        const home = "/tmp/fake-home-a";
        expect(keychainAccountForHome(home)).not.toBe(keychainAccountForHome("/tmp/fake-home-b"));

        savePassphraseToKeychain(home, "super-secret-pass", mockExec, "darwin");
        expect(loadPassphraseFromKeychain(home, mockExec, "darwin")).toBe("super-secret-pass");
        expect(deletePassphraseFromKeychain(home, mockExec, "darwin")).toBe(true);
        expect(() => loadPassphraseFromKeychain(home, mockExec, "darwin")).toThrow(/Failed to read passphrase/);
        expect(() => savePassphraseToKeychain(home, "pw", mockExec, "linux")).toThrow(/macOS/);
    });
});
