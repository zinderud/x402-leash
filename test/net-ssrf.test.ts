import type { LookupAddress } from "node:dns";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { LedgerStore } from "../src/ledger/store.js";
import { PolicyEngine, type PaymentRequiredLike } from "../src/policy/engine.js";
import { BASE_SEPOLIA, DEFAULT_ALLOWED_ASSETS, PolicySchema } from "../src/policy/schema.js";
import { validateOutboundUrl } from "../src/proxy/http-proxy.js";
import {
    BlockedAddressError,
    createGuardedLookup,
    isLocalHostname,
    isPrivateOrReservedIp,
    stripIpv6Brackets,
} from "../src/utils/net.js";

const PAYEE = "0x1111111111111111111111111111111111111111";
const SEPOLIA_USDC = DEFAULT_ALLOWED_ASSETS[BASE_SEPOLIA]![0]!;

function challenge(): PaymentRequiredLike {
    return {
        x402Version: 2,
        accepts: [{ scheme: "exact", network: BASE_SEPOLIA, asset: SEPOLIA_USDC, amount: "10000", payTo: PAYEE }],
    };
}

describe("SSRF, reserved IP ranges, and localhost protection", () => {
    let dir: string;

    beforeEach(() => {
        dir = mkdtempSync(join(tmpdir(), "x402-leash-ssrf-"));
    });

    afterEach(() => {
        rmSync(dir, { recursive: true, force: true });
    });

    it("blocks https://localhost, https://127.0.0.1, and https://[::1] when allowLocalhost is false", async () => {
        const policy = PolicySchema.parse({
            allowedDomains: ["localhost", "127.0.0.1", "::1"],
            allowLocalhost: false,
        });
        const ledger = new LedgerStore(join(dir, "ledger.jsonl"));
        const engine = new PolicyEngine(policy, ledger, join(dir, "KILL"));

        for (const target of [
            "https://localhost/api",
            "http://localhost/api",
            "https://127.0.0.1/api",
            "https://[::1]/api",
        ]) {
            const urlCheck = await validateOutboundUrl(target, policy);
            expect(urlCheck.ok, `validateOutboundUrl should reject ${target}`).toBe(false);

            const decision = await engine.evaluateAndReserve(target, challenge());
            expect(decision.allowed, `PolicyEngine should reject ${target}`).toBe(false);
            if (!decision.allowed) expect(decision.code).toBe("INVALID_OR_INSECURE_URL");
        }
    });

    it("allows localhost/127.0.0.1/[::1] over http and https when allowLocalhost is true and domain is allowed", async () => {
        const policy = PolicySchema.parse({
            allowedDomains: ["localhost", "127.0.0.1", "::1"],
            allowLocalhost: true,
        });
        const ledger = new LedgerStore(join(dir, "ledger.jsonl"));
        const engine = new PolicyEngine(policy, ledger, join(dir, "KILL"));

        for (const target of [
            "http://localhost:8080/api",
            "https://localhost:8443/api",
            "http://127.0.0.1:8080/api",
            "http://[::1]:8080/api",
        ]) {
            const urlCheck = await validateOutboundUrl(target, policy);
            expect(urlCheck.ok, `validateOutboundUrl should allow ${target}`).toBe(true);

            const decision = await engine.evaluateAndReserve(target, challenge());
            expect(decision.allowed, `PolicyEngine should allow ${target}`).toBe(true);
            if (decision.allowed) await decision.reservation.release();
        }
    });

    it("classifies all private, reserved, multicast, broadcast, and IPv6 transition IPs as blocked", () => {
        const blocked = [
            "0.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.250",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "[::1]",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:7f00:1",
            "::ffff:a9fe:a9fe",
            "64:ff9b::127.0.0.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b:1::1",
            "100::1",
            "2001::1",
            "2001:db8::1",
            "2002:7f00:1::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fe80::1%en0",
            "ff02::1",
            "not-an-ip",
        ];

        for (const ip of blocked) {
            expect(isPrivateOrReservedIp(ip), `expected ${ip} to be blocked`).toBe(true);
        }

        const publicIps = ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111", "::ffff:1.1.1.1"];
        for (const ip of publicIps) {
            expect(isPrivateOrReservedIp(ip), `expected ${ip} to be public`).toBe(false);
        }

        expect(stripIpv6Brackets("[::1]")).toBe("::1");
        expect(isLocalHostname("[::1]")).toBe(true);
        expect(isLocalHostname("localhost.")).toBe(true);
        expect(isLocalHostname("example.com")).toBe(false);
    });

    it("blocks DNS rebinding at connect time via createGuardedLookup", async () => {
        const fakeResolver = (records: LookupAddress[]) =>
            ((_host: string, _opts: unknown, cb: (err: NodeJS.ErrnoException | null, res: LookupAddress[]) => void) => {
                cb(null, records);
            }) as never;

        // Public IP passes
        const okLookup = createGuardedLookup(false, fakeResolver([{ address: "93.184.216.34", family: 4 }]));
        const okRes = await new Promise<{ address: string; family?: number }>((resolve, reject) => {
            okLookup("api.example.com", undefined, (err, address, family) => {
                if (err) reject(err);
                else resolve({ address: address as string, family });
            });
        });
        expect(okRes).toEqual({ address: "93.184.216.34", family: 4 });

        // Rebound to cloud metadata IP fails with BlockedAddressError
        const rebindLookup = createGuardedLookup(false, fakeResolver([{ address: "169.254.169.254", family: 4 }]));
        await expect(
            new Promise((resolve, reject) => {
                rebindLookup("api.example.com", undefined, (err, addr) => (err ? reject(err) : resolve(addr)));
            }),
        ).rejects.toBeInstanceOf(BlockedAddressError);

        // Mixed public + private records must fail closed
        const mixedLookup = createGuardedLookup(
            false,
            fakeResolver([
                { address: "93.184.216.34", family: 4 },
                { address: "10.0.0.5", family: 4 },
            ]),
        );
        await expect(
            new Promise((resolve, reject) => {
                mixedLookup("api.example.com", { all: true }, (err, addr) => (err ? reject(err) : resolve(addr)));
            }),
        ).rejects.toBeInstanceOf(BlockedAddressError);

        // Loopback permitted only when allowLoopback=true AND hostname is local
        const localAllowed = createGuardedLookup(true, fakeResolver([{ address: "127.0.0.1", family: 4 }]));
        const localRes = await new Promise<string>((resolve, reject) => {
            localAllowed("localhost", undefined, (err, addr) => (err ? reject(err) : resolve(addr as string)));
        });
        expect(localRes).toBe("127.0.0.1");

        // Non-local hostname resolving to 127.0.0.1 is STILL blocked even if allowLoopback=true
        await expect(
            new Promise((resolve, reject) => {
                localAllowed("rebind.attacker.com", undefined, (err, addr) => (err ? reject(err) : resolve(addr)));
            }),
        ).rejects.toBeInstanceOf(BlockedAddressError);
    });
});
