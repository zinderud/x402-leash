import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { LedgerStore } from "../src/ledger/store.js";
import { PolicyEngine, type PaymentRequiredLike } from "../src/policy/engine.js";
import { BASE_MAINNET, BASE_SEPOLIA, DEFAULT_ALLOWED_ASSETS, PolicySchema } from "../src/policy/schema.js";

const PAYEE_A = "0x1111111111111111111111111111111111111111";
const PAYEE_B = "0x2222222222222222222222222222222222222222";
const SEPOLIA_USDC = DEFAULT_ALLOWED_ASSETS[BASE_SEPOLIA]![0]!;

function makeChallenge(amount: string, payTo = PAYEE_A): PaymentRequiredLike {
    return {
        x402Version: 2,
        accepts: [
            {
                scheme: "exact",
                network: BASE_SEPOLIA,
                asset: SEPOLIA_USDC,
                amount,
                payTo,
            },
        ],
    };
}

describe("Policy schema alignment, rate limiting, loop detection, scoped caps, and hot-reload", () => {
    let dir: string;
    let ledger: LedgerStore;
    let killFile: string;

    beforeEach(() => {
        dir = mkdtempSync(join(tmpdir(), "x402-leash-poladv-"));
        ledger = new LedgerStore(join(dir, "ledger.jsonl"));
        killFile = join(dir, "KILL");
    });

    afterEach(() => {
        rmSync(dir, { recursive: true, force: true });
    });

    it("rejects unsupported EVM networks and networks missing configured assets in PolicySchema", () => {
        expect(() => PolicySchema.parse({ allowedNetworks: ["eip155:1"] })).toThrow();
        expect(() => PolicySchema.parse({ allowedNetworks: ["eip155:137"] })).toThrow();
        expect(() =>
            PolicySchema.parse({
                allowedNetworks: [BASE_MAINNET],
                allowedAssets: { [BASE_SEPOLIA]: [SEPOLIA_USDC] },
            }),
        ).toThrow();
        expect(() => PolicySchema.parse({ allowedNetworks: [BASE_MAINNET, BASE_SEPOLIA] })).not.toThrow();
    });

    it("enforces maxPaymentsPerMinute and excludes released reservations", async () => {
        const policy = PolicySchema.parse({
            allowedDomains: ["api.example.com"],
            maxPerRequestUsdc: "0.05",
            maxPerSessionUsdc: "1.00",
            maxPerDayUsdc: "2.00",
            maxPaymentsPerMinute: 2,
        });
        const engine = new PolicyEngine(policy, ledger, killFile);
        const t0 = 1_700_000_000_000;

        const r1 = await engine.evaluateAndReserve("https://api.example.com/a", makeChallenge("10000"), t0);
        const r2 = await engine.evaluateAndReserve("https://api.example.com/b", makeChallenge("10000"), t0 + 1000);
        const r3 = await engine.evaluateAndReserve("https://api.example.com/c", makeChallenge("10000"), t0 + 2000);

        expect(r1.allowed).toBe(true);
        expect(r2.allowed).toBe(true);
        expect(r3.allowed).toBe(false);
        if (!r3.allowed) expect(r3.code).toBe("RATE_LIMIT_EXCEEDED");

        // Releasing r2 frees its rate-limit slot
        if (r2.allowed) await r2.reservation.release("aborted");
        const r4 = await engine.evaluateAndReserve("https://api.example.com/c", makeChallenge("10000"), t0 + 3000);
        expect(r4.allowed).toBe(true);

        // Committing r1 & r4 fills window; after 61s, window clears
        if (r1.allowed) await r1.reservation.commit("settled", "0x1");
        if (r4.allowed) await r4.reservation.commit("settled", "0x2");

        const rBlocked = await engine.evaluateAndReserve(
            "https://api.example.com/d",
            makeChallenge("10000"),
            t0 + 4000,
        );
        expect(rBlocked.allowed).toBe(false);

        const rAfterWindow = await engine.evaluateAndReserve(
            "https://api.example.com/d",
            makeChallenge("10000"),
            t0 + 65_000,
        );
        expect(rAfterWindow.allowed).toBe(true);
    });

    it("detects repeated payments to the same URL and triggers autoKill", async () => {
        const policy = PolicySchema.parse({
            allowedDomains: ["api.example.com"],
            maxPerRequestUsdc: "0.05",
            maxPerSessionUsdc: "1.00",
            maxPerDayUsdc: "2.00",
            loopDetection: { maxRepeats: 2, windowSeconds: 30, autoKill: true },
        });
        const engine = new PolicyEngine(policy, ledger, killFile);
        const t0 = 1_700_000_000_000;

        const r1 = await engine.evaluateAndReserve("https://api.example.com/loop", makeChallenge("10000"), t0);
        const r2 = await engine.evaluateAndReserve("https://api.example.com/loop", makeChallenge("10000"), t0 + 1000);
        expect(r1.allowed).toBe(true);
        expect(r2.allowed).toBe(true);
        if (r1.allowed) await r1.reservation.commit("settled", "0x1");
        if (r2.allowed) await r2.reservation.commit("settled", "0x2");

        const r3 = await engine.evaluateAndReserve("https://api.example.com/loop", makeChallenge("10000"), t0 + 2000);
        expect(r3.allowed).toBe(false);
        if (!r3.allowed) expect(r3.code).toBe("LOOP_DETECTED");
        expect(existsSync(killFile)).toBe(true);

        // Even a completely different URL is now blocked by the auto-created KILL file
        const rOther = await engine.evaluateAndReserve(
            "https://api.example.com/other",
            makeChallenge("10000"),
            t0 + 3000,
        );
        expect(rOther.allowed).toBe(false);
        if (!rOther.allowed) expect(rOther.code).toBe("KILL_SWITCH_ACTIVE");
    });

    it("enforces per-domain and per-payee caps including concurrent reservations", async () => {
        const policy = PolicySchema.parse({
            allowedDomains: ["a.example.com", "b.example.com"],
            maxPerRequestUsdc: "0.10",
            maxPerSessionUsdc: "1.00",
            maxPerDayUsdc: "2.00",
            perDomainCaps: {
                "a.example.com": { maxPerRequestUsdc: "0.02", maxPerDayUsdc: "0.04" },
            },
            perPayeeCaps: {
                [PAYEE_B]: { maxPerRequestUsdc: "0.03", maxPerDayUsdc: "0.05" },
            },
        });
        const engine = new PolicyEngine(policy, ledger, killFile);

        // Domain per-request cap blocks $0.03 on a.example.com
        const domReqDenied = await engine.evaluateAndReserve(
            "https://a.example.com/x",
            makeChallenge("30000", PAYEE_A),
        );
        expect(domReqDenied.allowed).toBe(false);
        if (!domReqDenied.allowed) expect(domReqDenied.code).toBe("EXCEEDS_DOMAIN_CAP");

        // Domain daily cap ($0.04): 5 concurrent $0.02 calls -> only 2 allowed
        const domConcurrent = await Promise.all(
            Array.from({ length: 5 }, () =>
                engine.evaluateAndReserve("https://a.example.com/x", makeChallenge("20000", PAYEE_A)),
            ),
        );
        expect(domConcurrent.filter((r) => r.allowed)).toHaveLength(2);
        expect(domConcurrent.filter((r) => !r.allowed)).toHaveLength(3);
        for (const r of domConcurrent) {
            if (r.allowed) await r.reservation.commit("settled", "0xdom");
        }

        // Payee per-request cap blocks $0.04 to PAYEE_B on b.example.com
        const payeeReqDenied = await engine.evaluateAndReserve(
            "https://b.example.com/y",
            makeChallenge("40000", PAYEE_B),
        );
        expect(payeeReqDenied.allowed).toBe(false);
        if (!payeeReqDenied.allowed) expect(payeeReqDenied.code).toBe("EXCEEDS_PAYEE_CAP");

        // Payee daily cap ($0.05): two $0.025 calls succeed, third fails with EXCEEDS_PAYEE_CAP
        const p1 = await engine.evaluateAndReserve("https://b.example.com/y", makeChallenge("25000", PAYEE_B));
        const p2 = await engine.evaluateAndReserve("https://b.example.com/y", makeChallenge("25000", PAYEE_B));
        const p3 = await engine.evaluateAndReserve("https://b.example.com/y", makeChallenge("10000", PAYEE_B));
        expect(p1.allowed).toBe(true);
        expect(p2.allowed).toBe(true);
        expect(p3.allowed).toBe(false);
        if (!p3.allowed) expect(p3.code).toBe("EXCEEDS_PAYEE_CAP");
    });

    it("atomically updates rules via updatePolicy", async () => {
        const policy = PolicySchema.parse({ allowedDomains: ["old.example.com"], maxPerRequestUsdc: "0.01" });
        const engine = new PolicyEngine(policy, ledger, killFile);

        const before = await engine.evaluateAndReserve("https://new.example.com/data", makeChallenge("20000"));
        expect(before.allowed).toBe(false);

        await engine.updatePolicy(
            PolicySchema.parse({ allowedDomains: ["new.example.com"], maxPerRequestUsdc: "0.05" }),
        );
        const after = await engine.evaluateAndReserve("https://new.example.com/data", makeChallenge("20000"));
        expect(after.allowed).toBe(true);
    });
});
