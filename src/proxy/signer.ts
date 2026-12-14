import { x402Client } from "@x402/core/client";
import { x402HTTPClient } from "@x402/core/http";
import type { Network, PaymentPayload, PaymentRequired, PaymentRequirements } from "@x402/core/types";
import { toClientEvmSigner } from "@x402/evm";
import { ExactEvmScheme } from "@x402/evm/exact/client";
import { createPublicClient, http, type Chain, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { base, baseSepolia } from "viem/chains";
import type { PaymentRequiredLike, PaymentRequirementLike } from "../policy/engine.js";
import { BASE_MAINNET, BASE_SEPOLIA, type LeashPolicy, type SupportedNetwork } from "../policy/schema.js";
import { usdcToAtomic } from "../utils/paths.js";

export interface HeadersLike {
    get(name: string): string | null;
}

export interface SettleReceipt {
    success?: boolean;
    transaction?: string;
    network?: string;
    payer?: string;
}

export interface PaymentSigner {
    address: `0x${string}`;
    signPayload(
        paymentRequired: PaymentRequiredLike & Record<string, unknown>,
        chosen: PaymentRequirementLike,
    ): Promise<Record<string, unknown>>;
    sign(
        paymentRequired: PaymentRequiredLike & Record<string, unknown>,
        chosen: PaymentRequirementLike,
    ): Promise<Record<string, string>>;
    decodeReceipt(headers: HeadersLike): SettleReceipt | null;
}

export const KNOWN_CHAINS: Record<SupportedNetwork, Chain> = {
    [BASE_MAINNET]: base,
    [BASE_SEPOLIA]: baseSepolia,
};

export function resolveRpcUrl(network: string): string | undefined {
    if (network === BASE_MAINNET) return process.env.BASE_RPC_URL;
    if (network === BASE_SEPOLIA) return process.env.BASE_SEPOLIA_RPC_URL;
    return undefined;
}

export function createX402Signer(privateKey: Hex, policy: LeashPolicy): PaymentSigner {
    const account = privateKeyToAccount(privateKey);

    const schemes = policy.allowedNetworks.map((network) => {
        const chain = KNOWN_CHAINS[network];
        if (!chain) {
            throw new Error(
                `Unsupported EVM network "${network}". Supported networks: ${Object.keys(KNOWN_CHAINS).join(", ")}`,
            );
        }
        const publicClient = createPublicClient({
            chain,
            transport: http(resolveRpcUrl(network)),
        });
        const evmSigner = toClientEvmSigner(account, publicClient);
        return {
            network: network as Network,
            client: new ExactEvmScheme(evmSigner),
        };
    });

    const maxAtomic = usdcToAtomic(policy.maxPerRequestUsdc).toString();
    const allowedAssets = policy.allowedNetworks.flatMap((network) =>
        (policy.allowedAssets[network] ?? []).map((asset) => ({
            network: network as Network,
            asset,
            maxAmountPerPayment: maxAtomic,
        })),
    );

    // İkinci güvenlik duvarı: SDK'nın yerleşik spendControls sınırlarını politika ile eşitle
    const coreClient = x402Client.fromConfig({
        schemes,
        spendControls: {
            maxAmountPerPayment: `$${policy.maxPerRequestUsdc}`,
            allowedAssets,
        },
    });

    const httpClient = new x402HTTPClient(coreClient);

    async function buildPayload(
        paymentRequired: PaymentRequiredLike & Record<string, unknown>,
        chosen: PaymentRequirementLike,
    ): Promise<PaymentPayload> {
        // PolicyEngine'in onayladığı TEK seçeneği vererek selector uyumsuzluğunu (TOCTOU) önle
        const narrowed: PaymentRequired = {
            ...(paymentRequired as unknown as PaymentRequired),
            x402Version: 2,
            accepts: [chosen as unknown as PaymentRequirements],
        };
        return httpClient.createPaymentPayload(narrowed);
    }

    return {
        address: account.address,
        async signPayload(paymentRequired, chosen) {
            const payload = await buildPayload(paymentRequired, chosen);
            return payload as unknown as Record<string, unknown>;
        },
        async sign(paymentRequired, chosen) {
            const payload = await buildPayload(paymentRequired, chosen);
            return httpClient.encodePaymentSignatureHeader(payload);
        },
        decodeReceipt(headers) {
            const raw = headers.get("payment-response");
            if (!raw) return null;
            try {
                const parsed = httpClient.getPaymentSettleResponse((name) => headers.get(name));
                return {
                    success: parsed.success,
                    transaction: parsed.transaction,
                    network: parsed.network,
                    payer: parsed.payer,
                };
            } catch {
                return null;
            }
        },
    };
}
