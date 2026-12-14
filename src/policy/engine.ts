import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { LedgerStore } from "../ledger/store.js";
import { isLocalHostname, stripIpv6Brackets } from "../utils/net.js";
import { atomicToUsdc, usdcToAtomic } from "../utils/paths.js";
import type { LeashPolicy, LoopDetectionConfig } from "./schema.js";

export interface PaymentRequirementLike {
    scheme: string;
    network: string;
    asset: string;
    amount: string;
    payTo: string;
    maxTimeoutSeconds?: number;
    extra?: Record<string, unknown>;
}

export interface PaymentResourceLike {
    url?: string;
    description?: string;
    mimeType?: string;
}

export interface PaymentRequiredLike {
    x402Version: number;
    resource?: PaymentResourceLike;
    accepts: PaymentRequirementLike[];
}

export type DenialCode =
    | "KILL_SWITCH_ACTIVE"
    | "INVALID_OR_INSECURE_URL"
    | "DOMAIN_NOT_ALLOWED"
    | "UNSUPPORTED_X402_VERSION"
    | "RESOURCE_MISMATCH"
    | "NO_ACCEPTABLE_REQUIREMENT"
    | "EXCEEDS_PER_REQUEST_CAP"
    | "EXCEEDS_SESSION_CAP"
    | "EXCEEDS_DAILY_CAP"
    | "EXCEEDS_DOMAIN_CAP"
    | "EXCEEDS_PAYEE_CAP"
    | "RATE_LIMIT_EXCEEDED"
    | "LOOP_DETECTED"
    | "LEDGER_ERROR";

export interface PaymentReservation {
    requirement: PaymentRequirementLike;
    amountAtomic: bigint;
    hostname: string;
    requiresApproval: boolean;
    commit: (status: "settled" | "signed_unconfirmed", txHash?: string, reason?: string) => Promise<void>;
    release: (reason?: string) => Promise<void>;
}

export type PolicyDecision =
    { allowed: true; reservation: PaymentReservation } | { allowed: false; code: DenialCode; reason: string };

interface ActiveReservation {
    id: number;
    hostname: string;
    payToLower: string;
    amount: bigint;
}

interface PaymentWindowEntry {
    id: number;
    timestampMs: number;
    targetUrl: string;
}

interface CompiledScopedCap {
    pattern: string;
    maxPerRequest: bigint | null;
    maxPerDay: bigint | null;
}

interface CompiledPolicy {
    raw: LeashPolicy;
    maxPerRequest: bigint;
    maxPerSession: bigint;
    maxPerDay: bigint;
    askAbove: bigint | null;
    allowedNetworks: Set<string>;
    allowedPayees: Set<string>;
    allowedAssets: Map<string, Set<string>>;
    maxPaymentsPerMinute: number | null;
    loopDetection: LoopDetectionConfig | null;
    domainCaps: CompiledScopedCap[];
    payeeCaps: Map<string, CompiledScopedCap>;
}

class AsyncMutex {
    private chain: Promise<void> = Promise.resolve();

    async runExclusive<T>(fn: () => Promise<T> | T): Promise<T> {
        let releaseNext!: () => void;
        const next = new Promise<void>((resolve) => {
            releaseNext = resolve;
        });
        const prev = this.chain;
        this.chain = prev.then(() => next);
        await prev;
        try {
            return await fn();
        } finally {
            releaseNext();
        }
    }
}

function normalizeHost(host: string): string {
    return stripIpv6Brackets(host.trim().toLowerCase()).replace(/\.$/, "");
}

export function matchesDomain(hostname: string, pattern: string): boolean {
    const host = normalizeHost(hostname);
    const pat = normalizeHost(pattern);
    if (!host || !pat) return false;

    if (pat.startsWith("*.")) {
        const suffix = pat.slice(1); // ".example.com"
        return host.endsWith(suffix) && host.length > suffix.length;
    }
    return host === pat;
}

function parseStrictPositiveAtomic(raw: unknown): bigint | null {
    if (typeof raw !== "string" || !/^\d+$/.test(raw)) return null;
    const val = BigInt(raw);
    return val > 0n ? val : null;
}

function compilePolicy(policy: LeashPolicy): CompiledPolicy {
    const domainCaps: CompiledScopedCap[] = Object.entries(policy.perDomainCaps).map(([pattern, cap]) => ({
        pattern,
        maxPerRequest: cap.maxPerRequestUsdc ? usdcToAtomic(cap.maxPerRequestUsdc) : null,
        maxPerDay: cap.maxPerDayUsdc ? usdcToAtomic(cap.maxPerDayUsdc) : null,
    }));

    const payeeCaps = new Map<string, CompiledScopedCap>();
    for (const [payee, cap] of Object.entries(policy.perPayeeCaps)) {
        const key = payee.toLowerCase();
        payeeCaps.set(key, {
            pattern: key,
            maxPerRequest: cap.maxPerRequestUsdc ? usdcToAtomic(cap.maxPerRequestUsdc) : null,
            maxPerDay: cap.maxPerDayUsdc ? usdcToAtomic(cap.maxPerDayUsdc) : null,
        });
    }

    return {
        raw: policy,
        maxPerRequest: usdcToAtomic(policy.maxPerRequestUsdc),
        maxPerSession: usdcToAtomic(policy.maxPerSessionUsdc),
        maxPerDay: usdcToAtomic(policy.maxPerDayUsdc),
        askAbove: policy.askAboveUsdc ? usdcToAtomic(policy.askAboveUsdc) : null,
        allowedNetworks: new Set(policy.allowedNetworks),
        allowedPayees: new Set(policy.allowedPayees.map((a) => a.toLowerCase())),
        allowedAssets: new Map(
            Object.entries(policy.allowedAssets).map(([net, addrs]) => [
                net,
                new Set(addrs.map((a) => a.toLowerCase())),
            ]),
        ),
        maxPaymentsPerMinute: policy.maxPaymentsPerMinute ?? null,
        loopDetection: policy.loopDetection ?? null,
        domainCaps,
        payeeCaps,
    };
}

export class PolicyEngine {
    private readonly mutex = new AsyncMutex();
    private compiled: CompiledPolicy;

    private sessionSpent = 0n;
    private inFlightReserved = 0n;
    private nextReservationId = 1;
    private readonly activeReservations = new Map<number, ActiveReservation>();
    private readonly recentPayments: PaymentWindowEntry[] = [];

    constructor(
        policy: LeashPolicy,
        private readonly ledger: LedgerStore,
        private readonly killFilePath: string,
    ) {
        this.compiled = compilePolicy(policy);
    }

    getPolicy(): LeashPolicy {
        return this.compiled.raw;
    }

    async updatePolicy(newPolicy: LeashPolicy): Promise<void> {
        await this.mutex.runExclusive(() => {
            this.compiled = compilePolicy(newPolicy);
        });
    }

    getStats(): { sessionSpentAtomic: bigint; reservedAtomic: bigint; killActive: boolean } {
        return {
            sessionSpentAtomic: this.sessionSpent,
            reservedAtomic: this.inFlightReserved,
            killActive: existsSync(this.killFilePath),
        };
    }

    private pruneWindow(nowMs: number): void {
        const maxWindowMs = Math.max(60_000, (this.compiled.loopDetection?.windowSeconds ?? 0) * 1000);
        const cutoff = nowMs - maxWindowMs;
        let drop = 0;
        while (drop < this.recentPayments.length && this.recentPayments[drop]!.timestampMs < cutoff) {
            drop += 1;
        }
        if (drop > 0) this.recentPayments.splice(0, drop);
    }

    private reservedMatchingDomain(pattern: string): bigint {
        let total = 0n;
        for (const r of this.activeReservations.values()) {
            if (matchesDomain(r.hostname, pattern)) total += r.amount;
        }
        return total;
    }

    private reservedMatchingPayee(payeeLower: string): bigint {
        let total = 0n;
        for (const r of this.activeReservations.values()) {
            if (r.payToLower === payeeLower) total += r.amount;
        }
        return total;
    }

    async evaluateAndReserve(
        targetUrl: string,
        paymentRequired: PaymentRequiredLike,
        nowMs = Date.now(),
        isMcp = false,
    ): Promise<PolicyDecision> {
        return this.mutex.runExclusive(() => {
            const cfg = this.compiled;
            const policy = cfg.raw;

            const deny = (
                code: DenialCode,
                reason: string,
                hostname = "invalid",
                req?: PaymentRequirementLike,
            ): PolicyDecision => {
                try {
                    this.ledger.append({
                        timestamp: new Date(nowMs).toISOString(),
                        targetUrl,
                        hostname,
                        network: req?.network,
                        asset: req?.asset,
                        payTo: req?.payTo,
                        amountAtomic: typeof req?.amount === "string" ? req.amount : undefined,
                        status: "rejected",
                        reason: `${code}: ${reason}`,
                    });
                } catch {
                    // Ledger yazma hatası red kararını asla bozamaz.
                }
                return { allowed: false, code, reason };
            };

            if (existsSync(this.killFilePath)) {
                return deny("KILL_SWITCH_ACTIVE", `Kill-switch file exists at ${this.killFilePath}`);
            }

            let parsedUrl: URL;
            try {
                parsedUrl = new URL(targetUrl);
            } catch {
                return deny("INVALID_OR_INSECURE_URL", "Malformed target URL");
            }

            const hostname = normalizeHost(parsedUrl.hostname);
            const isLocal = isLocalHostname(hostname);
            const protocolOk = isLocal
                ? policy.allowLocalhost && (parsedUrl.protocol === "http:" || parsedUrl.protocol === "https:")
                : parsedUrl.protocol === "https:";
            if (!protocolOk) {
                return deny(
                    "INVALID_OR_INSECURE_URL",
                    `Disallowed protocol/host: ${parsedUrl.protocol}//${hostname}`,
                    hostname,
                );
            }

            const domainAllowed = policy.allowedDomains.some((pat) => matchesDomain(hostname, pat));
            if (!domainAllowed) {
                return deny("DOMAIN_NOT_ALLOWED", `Domain "${hostname}" is not in allowedDomains`, hostname);
            }

            if (
                paymentRequired.x402Version !== 2 ||
                !Array.isArray(paymentRequired.accepts) ||
                paymentRequired.accepts.length === 0
            ) {
                return deny("UNSUPPORTED_X402_VERSION", "Only x402 v2 with non-empty accepts[] is supported", hostname);
            }

            if (paymentRequired.resource?.url !== undefined) {
                const rawResUrl = paymentRequired.resource.url;
                if (typeof rawResUrl !== "string" || rawResUrl.trim().length === 0) {
                    return deny("RESOURCE_MISMATCH", "Malformed payment resource.url", hostname);
                }
                let parsedResUrl: URL;
                try {
                    parsedResUrl = new URL(rawResUrl);
                } catch {
                    return deny("RESOURCE_MISMATCH", `Invalid payment resource.url "${rawResUrl}"`, hostname);
                }
                if (parsedResUrl.protocol === "http:" || parsedResUrl.protocol === "https:") {
                    if (parsedResUrl.origin !== parsedUrl.origin) {
                        return deny(
                            "RESOURCE_MISMATCH",
                            `Challenge resource origin "${parsedResUrl.origin}" does not match target origin "${parsedUrl.origin}"`,
                            hostname,
                        );
                    }
                } else if (!(isMcp && parsedResUrl.protocol === "mcp:")) {
                    return deny(
                        "RESOURCE_MISMATCH",
                        `Disallowed payment resource.url scheme "${parsedResUrl.protocol}"`,
                        hostname,
                    );
                }
            }

            const candidates: Array<{ req: PaymentRequirementLike; amount: bigint }> = [];
            const rejectReasons: string[] = [];

            for (const req of paymentRequired.accepts) {
                if (req.scheme !== "exact") {
                    rejectReasons.push(`unsupported scheme "${req.scheme}"`);
                    continue;
                }
                if (!cfg.allowedNetworks.has(req.network)) {
                    rejectReasons.push(`disallowed network "${req.network}"`);
                    continue;
                }
                const netAssets = cfg.allowedAssets.get(req.network);
                if (!netAssets || !netAssets.has(req.asset.toLowerCase())) {
                    rejectReasons.push(`disallowed asset "${req.asset}" on ${req.network}`);
                    continue;
                }
                if (cfg.allowedPayees.size > 0 && !cfg.allowedPayees.has(req.payTo.toLowerCase())) {
                    rejectReasons.push(`disallowed payTo "${req.payTo}"`);
                    continue;
                }
                const amount = parseStrictPositiveAtomic(req.amount);
                if (amount === null) {
                    rejectReasons.push(`invalid atomic amount "${String(req.amount)}"`);
                    continue;
                }
                if (req.maxTimeoutSeconds !== undefined) {
                    if (
                        typeof req.maxTimeoutSeconds !== "number" ||
                        !Number.isFinite(req.maxTimeoutSeconds) ||
                        req.maxTimeoutSeconds <= 0 ||
                        req.maxTimeoutSeconds > policy.maxTimeoutSeconds
                    ) {
                        rejectReasons.push(
                            `maxTimeoutSeconds "${String(req.maxTimeoutSeconds)}" outside 1..${policy.maxTimeoutSeconds}`,
                        );
                        continue;
                    }
                }
                candidates.push({ req, amount });
            }

            if (candidates.length === 0) {
                return deny(
                    "NO_ACCEPTABLE_REQUIREMENT",
                    rejectReasons.join("; ") || "No matching payment option",
                    hostname,
                );
            }

            // Politika filtresinden geçen en ucuz seçeneği al
            candidates.sort((a, b) => (a.amount < b.amount ? -1 : a.amount > b.amount ? 1 : 0));
            const chosen = candidates[0]!;
            const payeeLower = chosen.req.payTo.toLowerCase();

            // 1) Hız sınırı ve döngü tespiti
            this.pruneWindow(nowMs);
            if (cfg.maxPaymentsPerMinute !== null) {
                const oneMinuteAgo = nowMs - 60_000;
                let countLastMin = 0;
                for (const p of this.recentPayments) {
                    if (p.timestampMs >= oneMinuteAgo) countLastMin += 1;
                }
                if (countLastMin >= cfg.maxPaymentsPerMinute) {
                    return deny(
                        "RATE_LIMIT_EXCEEDED",
                        `Reached maxPaymentsPerMinute (${cfg.maxPaymentsPerMinute})`,
                        hostname,
                        chosen.req,
                    );
                }
            }

            if (cfg.loopDetection !== null) {
                const loopCutoff = nowMs - cfg.loopDetection.windowSeconds * 1000;
                let sameUrlCount = 0;
                for (const p of this.recentPayments) {
                    if (p.timestampMs >= loopCutoff && p.targetUrl === targetUrl) sameUrlCount += 1;
                }
                if (sameUrlCount >= cfg.loopDetection.maxRepeats) {
                    const reason = `Detected ${sameUrlCount} payments to "${targetUrl}" within ${cfg.loopDetection.windowSeconds}s (limit: ${cfg.loopDetection.maxRepeats})`;
                    if (cfg.loopDetection.autoKill) {
                        try {
                            mkdirSync(dirname(this.killFilePath), { recursive: true, mode: 0o700 });
                            writeFileSync(
                                this.killFilePath,
                                `${new Date(nowMs).toISOString()} AUTO-KILL LOOP_DETECTED: ${reason}\n`,
                                { encoding: "utf8", mode: 0o600 },
                            );
                        } catch {
                            // Kill dosyası yazılamasa da bu ödeme yine reddedilir.
                        }
                    }
                    return deny(
                        "LOOP_DETECTED",
                        cfg.loopDetection.autoKill ? `${reason}; kill-switch activated` : reason,
                        hostname,
                        chosen.req,
                    );
                }
            }

            // 2) Global istek ve oturum tavanları
            if (chosen.amount > cfg.maxPerRequest) {
                return deny(
                    "EXCEEDS_PER_REQUEST_CAP",
                    `Requested $${atomicToUsdc(chosen.amount)} exceeds maxPerRequest $${policy.maxPerRequestUsdc}`,
                    hostname,
                    chosen.req,
                );
            }

            const projectedSession = this.sessionSpent + this.inFlightReserved + chosen.amount;
            if (projectedSession > cfg.maxPerSession) {
                return deny(
                    "EXCEEDS_SESSION_CAP",
                    `Projected session spend $${atomicToUsdc(projectedSession)} exceeds maxPerSession $${policy.maxPerSessionUsdc}`,
                    hostname,
                    chosen.req,
                );
            }

            // 3) Global 24 saatlik tavan
            let dailyBase: bigint;
            try {
                dailyBase = this.ledger.getRollingDailySpend(nowMs);
            } catch (err) {
                return deny(
                    "LEDGER_ERROR",
                    err instanceof Error ? err.message : "Failed to read ledger",
                    hostname,
                    chosen.req,
                );
            }

            const projectedDay = dailyBase + this.inFlightReserved + chosen.amount;
            if (projectedDay > cfg.maxPerDay) {
                return deny(
                    "EXCEEDS_DAILY_CAP",
                    `Projected 24h spend $${atomicToUsdc(projectedDay)} exceeds maxPerDay $${policy.maxPerDayUsdc}`,
                    hostname,
                    chosen.req,
                );
            }

            // 4) Domain bazlı tavanlar
            for (const cap of cfg.domainCaps) {
                if (!matchesDomain(hostname, cap.pattern)) continue;
                if (cap.maxPerRequest !== null && chosen.amount > cap.maxPerRequest) {
                    return deny(
                        "EXCEEDS_DOMAIN_CAP",
                        `Requested $${atomicToUsdc(chosen.amount)} exceeds domain "${cap.pattern}" per-request cap $${atomicToUsdc(cap.maxPerRequest)}`,
                        hostname,
                        chosen.req,
                    );
                }
                if (cap.maxPerDay !== null) {
                    let domainDaily: bigint;
                    try {
                        domainDaily = this.ledger.getRollingDailySpend(nowMs, (e) =>
                            matchesDomain(e.hostname, cap.pattern),
                        );
                    } catch (err) {
                        return deny(
                            "LEDGER_ERROR",
                            err instanceof Error ? err.message : "Failed to read ledger",
                            hostname,
                            chosen.req,
                        );
                    }
                    const projectedDomainDay = domainDaily + this.reservedMatchingDomain(cap.pattern) + chosen.amount;
                    if (projectedDomainDay > cap.maxPerDay) {
                        return deny(
                            "EXCEEDS_DOMAIN_CAP",
                            `Projected 24h spend $${atomicToUsdc(projectedDomainDay)} for "${cap.pattern}" exceeds domain daily cap $${atomicToUsdc(cap.maxPerDay)}`,
                            hostname,
                            chosen.req,
                        );
                    }
                }
            }

            // 5) Alıcı (payee) bazlı tavanlar
            const payeeCap = cfg.payeeCaps.get(payeeLower);
            if (payeeCap) {
                if (payeeCap.maxPerRequest !== null && chosen.amount > payeeCap.maxPerRequest) {
                    return deny(
                        "EXCEEDS_PAYEE_CAP",
                        `Requested $${atomicToUsdc(chosen.amount)} exceeds payee ${chosen.req.payTo} per-request cap $${atomicToUsdc(payeeCap.maxPerRequest)}`,
                        hostname,
                        chosen.req,
                    );
                }
                if (payeeCap.maxPerDay !== null) {
                    let payeeDaily: bigint;
                    try {
                        payeeDaily = this.ledger.getRollingDailySpend(
                            nowMs,
                            (e) => e.payTo?.toLowerCase() === payeeLower,
                        );
                    } catch (err) {
                        return deny(
                            "LEDGER_ERROR",
                            err instanceof Error ? err.message : "Failed to read ledger",
                            hostname,
                            chosen.req,
                        );
                    }
                    const projectedPayeeDay = payeeDaily + this.reservedMatchingPayee(payeeLower) + chosen.amount;
                    if (projectedPayeeDay > payeeCap.maxPerDay) {
                        return deny(
                            "EXCEEDS_PAYEE_CAP",
                            `Projected 24h spend $${atomicToUsdc(projectedPayeeDay)} for payee ${chosen.req.payTo} exceeds daily cap $${atomicToUsdc(payeeCap.maxPerDay)}`,
                            hostname,
                            chosen.req,
                        );
                    }
                }
            }

            // Atomik rezervasyon
            const resId = this.nextReservationId++;
            this.inFlightReserved += chosen.amount;
            this.activeReservations.set(resId, {
                id: resId,
                hostname,
                payToLower: payeeLower,
                amount: chosen.amount,
            });
            this.recentPayments.push({ id: resId, timestampMs: nowMs, targetUrl });
            let finalized = false;

            const reservation: PaymentReservation = {
                requirement: chosen.req,
                amountAtomic: chosen.amount,
                hostname,
                requiresApproval: cfg.askAbove !== null && chosen.amount > cfg.askAbove,
                commit: async (status, txHash, reason) => {
                    await this.mutex.runExclusive(() => {
                        if (finalized) return;
                        finalized = true;
                        this.inFlightReserved -= chosen.amount;
                        this.activeReservations.delete(resId);
                        this.sessionSpent += chosen.amount;
                        this.ledger.append({
                            timestamp: new Date().toISOString(),
                            targetUrl,
                            hostname,
                            network: chosen.req.network,
                            asset: chosen.req.asset,
                            payTo: chosen.req.payTo,
                            amountAtomic: chosen.amount.toString(),
                            status,
                            txHash,
                            reason,
                        });
                    });
                },
                release: async (reason) => {
                    await this.mutex.runExclusive(() => {
                        if (finalized) return;
                        finalized = true;
                        this.inFlightReserved -= chosen.amount;
                        this.activeReservations.delete(resId);
                        const idx = this.recentPayments.findIndex((p) => p.id === resId);
                        if (idx !== -1) this.recentPayments.splice(idx, 1);
                        if (reason) {
                            this.ledger.append({
                                timestamp: new Date().toISOString(),
                                targetUrl,
                                hostname,
                                network: chosen.req.network,
                                asset: chosen.req.asset,
                                payTo: chosen.req.payTo,
                                amountAtomic: chosen.amount.toString(),
                                status: "aborted",
                                reason,
                            });
                        }
                    });
                },
            };

            return { allowed: true, reservation };
        });
    }
}
