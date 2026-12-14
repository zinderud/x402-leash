import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { LedgerStore } from "../src/ledger/store.js";
import { PolicyEngine, type PaymentRequiredLike } from "../src/policy/engine.js";
import { BASE_MAINNET, BASE_SEPOLIA, DEFAULT_ALLOWED_ASSETS, PolicySchema } from "../src/policy/schema.js";

const PAYEE = "0x1111111111111111111111111111111111111111";
const SEPOLIA_USDC = DEFAULT_ALLOWED_ASSETS[BASE_SEPOLIA]![0]!;

function makeChallenge(
    amount: string,
    overrides: Partial<PaymentRequiredLike["accepts"][0]> = {},
): PaymentRequiredLike {
    return {
        x402Version: 2,
        accepts: [
            {
                scheme: "exact",
                network: BASE_SEPOLIA,
                asset: SEPOLIA_USDC,
                amount,
                payTo: PAYEE,
                ...overrides,
            },
        ],
    };
}

describe("PolicyEngine", () => {
    let dir: string;
    let ledger: LedgerStore;
    let killFile: string;

    beforeEach(() => {
        dir = mkdtempSync(join(tmpdir(), "x402-leash-"));
        ledger = new LedgerStore(join(dir, "ledger.jsonl"));
        killFile = join(dir, "KILL");
    });

    afterEach(() => {
        rmSync(dir, { recursive: true, force: true });
    });

    it("blocks unknown and spoofed domains by default", async () => {
        const policy = PolicySchema.parse({ allowedDomains: ["api.example.com", "*.trusted.io"] });
        const engine = new PolicyEngine(policy, ledger, killFile);

        const r1 = await engine.evaluateAndReserve("https://evil-api.example.com/pay", makeChallenge("10000"));
        const r2 = await engine.evaluateAndReserve("https://trusted.io/pay", makeChallenge("10000"));
        const r3 = await engine.evaluateAndReserve("https://data.trusted.io/pay", makeChallenge("10000"));

        expect(r1.allowed).toBe(false);
        expect(r2.allowed).toBe(false);
        expect(r3.allowed).toBe(true);
    });

    it("blocks immediately when kill-switch file exists", async () => {
        const policy = PolicySchema.parse({ allowedDomains: ["api.example.com"] });
        const engine = new PolicyEngine(policy, ledger, killFile);
        writeFileSync(killFile, "stop");

        const res = await engine.evaluateAndReserve("https://api.example.com/pay", makeChallenge("10000"));
        expect(res.allowed).toBe(false);
        if (!res.allowed) expect(res.code).toBe("KILL_SWITCH_ACTIVE");
    });

    it("rejects wrong network, wrong token, and malformed amounts", async () => {
        const policy = PolicySchema.parse({ allowedDomains: ["api.example.com"] });
        const engine = new PolicyEngine(policy, ledger, killFile);

        const wrongNet = await engine.evaluateAndReserve(
            "https://api.example.com/pay",
            makeChallenge("10000", { network: BASE_MAINNET }),
        );
        const wrongAsset = await engine.evaluateAndReserve(
            "https://api.example.com/pay",
            makeChallenge("10000", { asset: "0x2222222222222222222222222222222222222222" }),
        );
        const badAmount = await engine.evaluateAndReserve("https://api.example.com/pay", makeChallenge("-5"));
        const sciAmount = await engine.evaluateAndReserve("https://api.example.com/pay", makeChallenge("1e6"));

        expect(wrongNet.allowed).toBe(false);
        expect(wrongAsset.allowed).toBe(false);
        expect(badAmount.allowed).toBe(false);
        expect(sciAmount.allowed).toBe(false);
    });

    it("prevents race-condition overspend under 20 concurrent requests", async () => {
        const policy = PolicySchema.parse({
            allowedDomains: ["api.example.com"],
            maxPerRequestUsdc: "0.02",
            maxPerSessionUsdc: "0.10",
            maxPerDayUsdc: "1.00",
        });
        const engine = new PolicyEngine(policy, ledger, killFile);

        const results = await Promise.all(
            Array.from({ length: 20 }, () =>
                engine.evaluateAndReserve("https://api.example.com/pay", makeChallenge("20000")),
            ),
        );

        const approved = results.filter((r) => r.allowed);
        const denied = results.filter((r) => !r.allowed);

        expect(approved).toHaveLength(5);
        expect(denied).toHaveLength(15);

        for (const item of approved) {
            if (item.allowed) await item.reservation.commit("settled", "0xabc");
        }
        expect(ledger.getRollingDailySpend()).toBe(100000n);
    });

    it("fails closed if ledger.jsonl is corrupted", async () => {
        writeFileSync(join(dir, "ledger.jsonl"), "{broken-json\n");
        const policy = PolicySchema.parse({ allowedDomains: ["api.example.com"] });
        const engine = new PolicyEngine(policy, ledger, killFile);

        const res = await engine.evaluateAndReserve("https://api.example.com/pay", makeChallenge("10000"));
        expect(res.allowed).toBe(false);
        if (!res.allowed) expect(res.code).toBe("LEDGER_ERROR");
    });
});
