import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { type Hex, isHex } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";

export interface EncryptedKeystore {
    version: 1;
    address: `0x${string}`;
    createdAt: string;
    crypto: {
        cipher: "aes-256-gcm";
        kdf: "scrypt";
        kdfparams: {
            n: number;
            r: number;
            p: number;
            dklen: number;
            salt: string;
        };
        iv: string;
        ciphertext: string;
        tag: string;
    };
}

const SCRYPT_N = 32768;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_DKLEN = 32;
const SCRYPT_MAXMEM = 64 * 1024 * 1024;
const PRIVATE_KEY_RE = /^0x[0-9a-fA-F]{64}$/;

const SENSITIVE_ENV_KEYS = [
    "PRIVATE_KEY",
    "WALLET_PRIVATE_KEY",
    "EVM_PRIVATE_KEY",
    "X402_PRIVATE_KEY",
    "MNEMONIC",
    "SEED_PHRASE",
] as const;

export function saveEncryptedKeystore(
    filePath: string,
    passphrase: string,
    existingPrivateKey?: string,
    overwrite = false,
): { address: `0x${string}`; filePath: string } {
    if (existsSync(filePath) && !overwrite) {
        throw new Error(`Keystore already exists at ${filePath}. Pass --force to overwrite.`);
    }
    if (passphrase.length < 10) {
        throw new Error("Passphrase must be at least 10 characters long.");
    }

    const rawKey = (existingPrivateKey?.trim() ?? generatePrivateKey()) as Hex;
    if (!PRIVATE_KEY_RE.test(rawKey)) {
        throw new Error("Private key must be a 32-byte hex string starting with 0x.");
    }

    const account = privateKeyToAccount(rawKey);
    const salt = randomBytes(32);
    const iv = randomBytes(12);
    const derivedKey = scryptSync(passphrase, salt, SCRYPT_DKLEN, {
        N: SCRYPT_N,
        r: SCRYPT_R,
        p: SCRYPT_P,
        maxmem: SCRYPT_MAXMEM,
    });

    try {
        const cipher = createCipheriv("aes-256-gcm", derivedKey, iv);
        const ciphertext = Buffer.concat([cipher.update(rawKey, "utf8"), cipher.final()]);
        const tag = cipher.getAuthTag();

        const payload: EncryptedKeystore = {
            version: 1,
            address: account.address,
            createdAt: new Date().toISOString(),
            crypto: {
                cipher: "aes-256-gcm",
                kdf: "scrypt",
                kdfparams: {
                    n: SCRYPT_N,
                    r: SCRYPT_R,
                    p: SCRYPT_P,
                    dklen: SCRYPT_DKLEN,
                    salt: salt.toString("hex"),
                },
                iv: iv.toString("hex"),
                ciphertext: ciphertext.toString("hex"),
                tag: tag.toString("hex"),
            },
        };

        mkdirSync(dirname(filePath), { recursive: true, mode: 0o700 });
        writeFileSync(filePath, `${JSON.stringify(payload, null, 2)}\n`, {
            encoding: "utf8",
            mode: 0o600,
        });

        return { address: account.address, filePath };
    } finally {
        derivedKey.fill(0);
    }
}

export function unlockKeystore(filePath: string, passphrase: string): Hex {
    if (!existsSync(filePath)) {
        throw new Error(`Keystore not found at ${filePath}. Run "x402-leash init" first.`);
    }

    const parsed = JSON.parse(readFileSync(filePath, "utf8")) as EncryptedKeystore;
    if (parsed.version !== 1 || parsed.crypto.cipher !== "aes-256-gcm" || parsed.crypto.kdf !== "scrypt") {
        throw new Error("Unsupported keystore format.");
    }

    const { n, r, p, dklen, salt } = parsed.crypto.kdfparams;
    if (n > 131072 || r > 16 || p > 4 || dklen !== 32) {
        throw new Error("Keystore KDF parameters exceed safe bounds.");
    }

    const derivedKey = scryptSync(passphrase, Buffer.from(salt, "hex"), dklen, {
        N: n,
        r,
        p,
        maxmem: SCRYPT_MAXMEM * 2,
    });

    try {
        const decipher = createDecipheriv(
            "aes-256-gcm",
            derivedKey,
            Buffer.from(parsed.crypto.iv, "hex"),
        );
        decipher.setAuthTag(Buffer.from(parsed.crypto.tag, "hex"));
        const plaintext = Buffer.concat([
            decipher.update(Buffer.from(parsed.crypto.ciphertext, "hex")),
            decipher.final(),
        ]).toString("utf8");

        if (!isHex(plaintext) || !PRIVATE_KEY_RE.test(plaintext)) {
            throw new Error("Decrypted keystore payload is not a valid private key.");
        }
        return plaintext;
    } catch {
        throw new Error("Failed to unlock keystore: wrong passphrase or corrupted file.");
    } finally {
        derivedKey.fill(0);
    }
}

/** Alt süreçler (örn. MCP wrapper) başlatılırken ortam değişkenlerinden gizli anahtarları temizler. */
export function buildSanitizedEnv(base: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
    const clean: NodeJS.ProcessEnv = { ...base };
    for (const key of SENSITIVE_ENV_KEYS) {
        delete clean[key];
    }
    return clean;
}