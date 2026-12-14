import { existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

export interface DaemonLockInfo {
    pid: number;
    host: string;
    port: number;
    startedAt: string;
}

export interface DaemonLockHandle {
    filePath: string;
    info: DaemonLockInfo;
    updatePort: (port: number) => void;
    release: () => void;
}

export function isProcessAlive(pid: number): boolean {
    if (!Number.isInteger(pid) || pid <= 0) return false;
    try {
        process.kill(pid, 0);
        return true;
    } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        // EPERM means process exists under another user/permission boundary.
        return code === "EPERM";
    }
}

export function readDaemonLock(lockFilePath: string): DaemonLockInfo | null {
    if (!existsSync(lockFilePath)) return null;
    try {
        const parsed = JSON.parse(readFileSync(lockFilePath, "utf8")) as Partial<DaemonLockInfo>;
        if (
            typeof parsed.pid === "number" &&
            typeof parsed.host === "string" &&
            typeof parsed.port === "number" &&
            typeof parsed.startedAt === "string"
        ) {
            return {
                pid: parsed.pid,
                host: parsed.host,
                port: parsed.port,
                startedAt: parsed.startedAt,
            };
        }
        return null;
    } catch {
        return null;
    }
}

/**
 * Aynı state dizini (ledger.jsonl) üzerinde tek bir daemon çalışmasını garanti eder.
 * Ölü süreçten kalan bayat kilit dosyalarını otomatik temizler.
 */
export function acquireDaemonLock(
    lockFilePath: string,
    info: Omit<DaemonLockInfo, "pid" | "startedAt"> & { pid?: number; startedAt?: string },
): DaemonLockHandle {
    mkdirSync(dirname(lockFilePath), { recursive: true, mode: 0o700 });

    const lockData: DaemonLockInfo = {
        pid: info.pid ?? process.pid,
        host: info.host,
        port: info.port,
        startedAt: info.startedAt ?? new Date().toISOString(),
    };
    const serialized = `${JSON.stringify(lockData, null, 2)}\n`;

    for (let attempt = 0; attempt < 2; attempt++) {
        try {
            writeFileSync(lockFilePath, serialized, { encoding: "utf8", mode: 0o600, flag: "wx" });
            let released = false;
            return {
                filePath: lockFilePath,
                info: lockData,
                updatePort: (port: number) => {
                    if (released) return;
                    lockData.port = port;
                    writeFileSync(lockFilePath, `${JSON.stringify(lockData, null, 2)}\n`, {
                        encoding: "utf8",
                        mode: 0o600,
                    });
                },
                release: () => {
                    if (released) return;
                    released = true;
                    try {
                        const current = readDaemonLock(lockFilePath);
                        if (current && current.pid === lockData.pid && current.startedAt === lockData.startedAt) {
                            unlinkSync(lockFilePath);
                        }
                    } catch {
                        // Kapanış temizliği hata verirse sessizce geç
                    }
                },
            };
        } catch (err) {
            const code = (err as NodeJS.ErrnoException).code;
            if (code !== "EEXIST") throw err;

            const existing = readDaemonLock(lockFilePath);
            if (existing && isProcessAlive(existing.pid)) {
                throw new Error(
                    `Another x402-leash daemon is already running (PID ${existing.pid} on http://${existing.host}:${existing.port}). Stop it first or set a different X402_LEASH_HOME.`,
                );
            }

            // Bayat veya bozuk kilit dosyasını kaldırıp tekrar dene
            try {
                unlinkSync(lockFilePath);
            } catch (unlinkErr) {
                if ((unlinkErr as NodeJS.ErrnoException).code !== "ENOENT") throw unlinkErr;
            }
        }
    }

    throw new Error(`Failed to acquire daemon lock at ${lockFilePath}.`);
}
