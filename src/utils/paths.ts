import { homedir } from "node:os";
import { join } from "node:path";
import { formatUnits, parseUnits } from "viem";

export const USDC_DECIMALS = 6;

export interface LeashPaths {
    homeDir: string;
    keystoreFile: string;
    policyFile: string;
    ledgerFile: string;
    killFile: string;
    tokenFile: string;
    lockFile: string;
}

export function resolveLeashPaths(baseDir?: string): LeashPaths {
    const homeDir = baseDir ?? process.env.X402_LEASH_HOME ?? join(homedir(), ".x402-leash");
    return {
        homeDir,
        keystoreFile: join(homeDir, "keystore.json"),
        policyFile: join(homeDir, "policy.json"),
        ledgerFile: join(homeDir, "ledger.jsonl"),
        killFile: join(homeDir, "KILL"),
        tokenFile: join(homeDir, "session.token"),
        lockFile: join(homeDir, "daemon.lock"),
    };
}

/** "0.05" -> 50000n */
export function usdcToAtomic(amount: string): bigint {
    const trimmed = amount.trim();
    if (!/^\d+(\.\d{1,6})?$/.test(trimmed)) {
        throw new Error(`Invalid USDC decimal string: "${amount}"`);
    }
    return parseUnits(trimmed, USDC_DECIMALS);
}

/** 50000n -> "0.05" */
export function atomicToUsdc(amount: bigint): string {
    return formatUnits(amount, USDC_DECIMALS);
}
