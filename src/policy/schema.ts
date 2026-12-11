import { z } from "zod";
import { usdcToAtomic } from "../utils/paths.js";

export const BASE_MAINNET = "eip155:8453" as const;
export const BASE_SEPOLIA = "eip155:84532" as const;

export const DEFAULT_ALLOWED_ASSETS: Record<string, string[]> = {
    [BASE_MAINNET]: ["0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"], // Base USDC
    [BASE_SEPOLIA]: ["0x036CbD53842c5426634e7929541eC2318f3dCF7e"], // Base Sepolia USDC
};

const usdcAmountString = z
    .string()
    .regex(/^\d+(\.\d{1,6})?$/, "Expected non-negative USDC amount with up to 6 decimals")
    .refine((v) => usdcToAtomic(v) > 0n, "Amount must be greater than 0");

const evmAddress = z.string().regex(/^0x[0-9a-fA-F]{40}$/, "Invalid EVM address");
const caip2Network = z.string().regex(/^eip155:\d+$/, "Expected CAIP-2 EVM network (e.g. eip155:8453)");

export const PolicySchema = z
    .object({
        version: z.literal(1).default(1),
        maxPerRequestUsdc: usdcAmountString.default("0.05"),
        maxPerSessionUsdc: usdcAmountString.default("0.50"),
        maxPerDayUsdc: usdcAmountString.default("2.00"),
        askAboveUsdc: usdcAmountString.optional(),
        allowedDomains: z.array(z.string().min(1)).default([]),
        allowedPayees: z.array(evmAddress).default([]),
        allowedNetworks: z.array(caip2Network).min(1).default([BASE_SEPOLIA]),
        allowedAssets: z.record(caip2Network, z.array(evmAddress).min(1)).default(DEFAULT_ALLOWED_ASSETS),
        allowLocalhost: z.boolean().default(false),
        maxTimeoutSeconds: z.number().int().min(5).max(3600).default(300),
    })
    .refine(
        (p) => usdcToAtomic(p.maxPerRequestUsdc) <= usdcToAtomic(p.maxPerSessionUsdc),
        "maxPerRequestUsdc cannot exceed maxPerSessionUsdc",
    )
    .refine(
        (p) => usdcToAtomic(p.maxPerSessionUsdc) <= usdcToAtomic(p.maxPerDayUsdc),
        "maxPerSessionUsdc cannot exceed maxPerDayUsdc",
    );

export type LeashPolicy = z.infer<typeof PolicySchema>;