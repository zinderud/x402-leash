import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";

const SERVICE_NAME = "x402-leash";

export type KeychainExec = (file: string, args: string[]) => string;

const defaultExec: KeychainExec = (file, args) =>
    execFileSync(file, args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

export function isKeychainSupported(platform: NodeJS.Platform = process.platform): boolean {
    return platform === "darwin";
}

/** Farklı X402_LEASH_HOME dizinlerinin Keychain kayıtlarının çakışmaması için deterministik hesap adı. */
export function keychainAccountForHome(homeDir: string): string {
    const hash = createHash("sha256").update(homeDir).digest("hex").slice(0, 12);
    return `keystore-${hash}`;
}

export function savePassphraseToKeychain(
    homeDir: string,
    passphrase: string,
    exec: KeychainExec = defaultExec,
    platform: NodeJS.Platform = process.platform,
): void {
    if (!isKeychainSupported(platform)) {
        throw new Error("Keychain integration is currently supported only on macOS (darwin).");
    }
    const account = keychainAccountForHome(homeDir);
    exec("security", ["add-generic-password", "-U", "-a", account, "-s", SERVICE_NAME, "-w", passphrase]);
}

export function loadPassphraseFromKeychain(
    homeDir: string,
    exec: KeychainExec = defaultExec,
    platform: NodeJS.Platform = process.platform,
): string {
    if (!isKeychainSupported(platform)) {
        throw new Error("Keychain integration is currently supported only on macOS (darwin).");
    }
    const account = keychainAccountForHome(homeDir);
    try {
        const raw = exec("security", ["find-generic-password", "-a", account, "-s", SERVICE_NAME, "-w"]);
        const value = raw.replace(/[\r\n]+$/, "");
        if (!value) throw new Error("Empty passphrase returned from macOS Keychain.");
        return value;
    } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throw new Error(`Failed to read passphrase from macOS Keychain (account "${account}"): ${msg}`);
    }
}

export function deletePassphraseFromKeychain(
    homeDir: string,
    exec: KeychainExec = defaultExec,
    platform: NodeJS.Platform = process.platform,
): boolean {
    if (!isKeychainSupported(platform)) return false;
    const account = keychainAccountForHome(homeDir);
    try {
        exec("security", ["delete-generic-password", "-a", account, "-s", SERVICE_NAME]);
        return true;
    } catch {
        return false;
    }
}
