import { existsSync } from "node:fs";
import type { LedgerStore } from "../ledger/store.js";
import { atomicToUsdc, usdcToAtomic } from "../utils/paths.js";
import type { LeashPolicy } from "./schema.js";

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
    | { allowed: true; reservation: PaymentReservation }
    | { allowed: false; code: DenialCode; reason: string };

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
    return host.trim().toLowerCase().replace(/\.$/, "");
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

export class PolicyEngine {
    private readonly mutex = new AsyncMutex();
    private readonly maxPerRequest: bigint;
    private readonly maxPerSession: bigint;
    private readonly maxPerDay: bigint;
    private readonly askAbove: bigint | null;
    private readonly allowedNetworks: Set<string>;
    private readonly allowedPayees: Set<string>;
    private readonly allowedAssets: Map<string, Set<string>>;

    private sessionSpent = 0n;
    private inFlightReserved = 0n;

    constructor(
        private readonly policy: LeashPolicy,
        private readonly ledger: LedgerStore,
        private readonly killFilePath: string,
    ) {
        this.maxPerRequest = usdcToAtomic(policy.maxPerRequestUsdc);
        this.maxPerSession = usdcToAtomic(policy.maxPerSessionUsdc);
        this.maxPerDay = usdcToAtomic(policy.maxPerDayUsdc);
        this.askAbove = policy.askAboveUsdc ? usdcToAtomic(policy.askAboveUsdc) : null;
        this.allowedNetworks = new Set(policy.allowedNetworks);
        this.allowedPayees = new Set(policy.allowedPayees.map((a) => a.toLowerCase()));
        this.allowedAssets = new Map(
            Object.entries(policy.allowedAssets).map(([net, addrs]) => [
                net,
                new Set(addrs.map((a) => a.toLowerCase())),
            ]),
        );
    }

    getStats(): { sessionSpentAtomic: bigint; reservedAtomic: bigint; killActive: boolean } {
        return {
            sessionSpentAtomic: this.sessionSpent,
            reservedAtomic: this.inFlightReserved,
            killActive: existsSync(this.killFilePath),
        };
    }

    async evaluateAndReserve(
        targetUrl: string,
        paymentRequired: PaymentRequiredLike,
        nowMs = Date.now(),
        isMcp = false,
    ): Promise<PolicyDecision> {
        return this.mutex.runExclusive(() => {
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
            const isLocal = hostname === "localhost" || hostname === "127.0.0.1";
            const protocolOk = parsedUrl.protocol === "https:" || (this.policy.allowLocalhost && isLocal && parsedUrl.protocol === "http:");
            if (!protocolOk) {
                return deny("INVALID_OR_INSECURE_URL", `Disallowed protocol/host: ${parsedUrl.protocol}//${hostname}`, hostname);
            }

            const domainAllowed = this.policy.allowedDomains.some((pat) => matchesDomain(hostname, pat));
            if (!domainAllowed) {
                return deny("DOMAIN_NOT_ALLOWED", `Domain "${hostname}" is not in allowedDomains`, hostname);
            }

            if (paymentRequired.x402Version !== 2 || !Array.isArray(paymentRequired.accepts) || paymentRequired.accepts.length === 0) {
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
                if (!this.allowedNetworks.has(req.network)) {
                    rejectReasons.push(`disallowed network "${req.network}"`);
                    continue;
                }
                const netAssets = this.allowedAssets.get(req.network);
                if (!netAssets || !netAssets.has(req.asset.toLowerCase())) {
                    rejectReasons.push(`disallowed asset "${req.asset}" on ${req.network}`);
                    continue;
                }
                if (this.allowedPayees.size > 0 && !this.allowedPayees.has(req.payTo.toLowerCase())) {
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
                        req.maxTimeoutSeconds > this.policy.maxTimeoutSeconds
                    ) {
                        rejectReasons.push(
                            `maxTimeoutSeconds "${String(req.maxTimeoutSeconds)}" outside 1..${this.policy.maxTimeoutSeconds}`,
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

            if (chosen.amount > this.maxPerRequest) {
                return deny(
                    "EXCEEDS_PER_REQUEST_CAP",
                    `Requested $${atomicToUsdc(chosen.amount)} exceeds maxPerRequest $${this.policy.maxPerRequestUsdc}`,
                    hostname,
                    chosen.req,
                );
            }

            const projectedSession = this.sessionSpent + this.inFlightReserved + chosen.amount;
            if (projectedSession > this.maxPerSession) {
                return deny(
                    "EXCEEDS_SESSION_CAP",
                    `Projected session spend $${atomicToUsdc(projectedSession)} exceeds maxPerSession $${this.policy.maxPerSessionUsdc}`,
                    hostname,
                    chosen.req,
                );
            }

            let dailyBase: bigint;
            try {
                dailyBase = this.ledger.getRollingDailySpend(nowMs);
            } catch (err) {
                return deny("LEDGER_ERROR", err instanceof Error ? err.message : "Failed to read ledger", hostname, chosen.req);
            }

            const projectedDay = dailyBase + this.inFlightReserved + chosen.amount;
            if (projectedDay > this.maxPerDay) {
                return deny(
                    "EXCEEDS_DAILY_CAP",
                    `Projected 24h spend $${atomicToUsdc(projectedDay)} exceeds maxPerDay $${this.policy.maxPerDayUsdc}`,
                    hostname,
                    chosen.req,
                );
            }

            // Atomik rezervasyon
            this.inFlightReserved += chosen.amount;
            let finalized = false;

            const reservation: PaymentReservation = {
                requirement: chosen.req,
                amountAtomic: chosen.amount,
                hostname,
                requiresApproval: this.askAbove !== null && chosen.amount > this.askAbove,
                commit: async (status, txHash, reason) => {
                    await this.mutex.runExclusive(() => {
                        if (finalized) return;
                        finalized = true;
                        this.inFlightReserved -= chosen.amount;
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