import { randomBytes } from "node:crypto";
import { createServer, type IncomingMessage, type Server } from "node:http";
import { getAddress, isAddress, isHex, verifyTypedData, type Hex } from "viem";
import { BASE_SEPOLIA, DEFAULT_ALLOWED_ASSETS } from "../policy/schema.js";

export interface RunningMockServer {
    server: Server;
    port: number;
    url: string;
    payTo: `0x${string}`;
    close: () => Promise<void>;
}

interface RouteQuote {
    network: string;
    asset: string;
    amount: string;
    description: string;
}

const DEFAULT_PAY_TO = "0x1111111111111111111111111111111111111111" as const;
const SEPOLIA_USDC = DEFAULT_ALLOWED_ASSETS[BASE_SEPOLIA]![0]!;

const EIP3009_TYPES = {
    TransferWithAuthorization: [
        { name: "from", type: "address" },
        { name: "to", type: "address" },
        { name: "value", type: "uint256" },
        { name: "validAfter", type: "uint256" },
        { name: "validBefore", type: "uint256" },
        { name: "nonce", type: "bytes32" },
    ],
} as const;

export interface ExpectedEip3009Payment {
    network: string;
    asset: string;
    amount: string;
    payTo: string;
    domainName?: string;
    domainVersion?: string;
    nowSeconds?: number;
}

/**
 * x402 v2 exact EVM (EIP-3009 TransferWithAuthorization) ödeme yükünü
 * kriptografik olarak doğrular (imza, tutar, alıcı, sözleşme, zincir ve geçerlilik penceresi).
 */
export async function verifyEip3009PaymentPayload(
    decoded: Record<string, unknown> | null,
    expected: ExpectedEip3009Payment,
): Promise<{ valid: true; payer: `0x${string}` } | { valid: false; reason: string }> {
    if (!decoded || decoded.x402Version !== 2) {
        return { valid: false, reason: "Invalid or missing x402 v2 payload" };
    }

    const accepted = decoded.accepted as Record<string, unknown> | undefined;
    const payload = decoded.payload as Record<string, unknown> | undefined;
    const auth = payload?.authorization as Record<string, unknown> | undefined;
    const signature = payload?.signature;

    if (
        !accepted ||
        accepted.scheme !== "exact" ||
        accepted.network !== expected.network ||
        typeof accepted.asset !== "string" ||
        accepted.asset.toLowerCase() !== expected.asset.toLowerCase() ||
        accepted.amount !== expected.amount ||
        typeof accepted.payTo !== "string" ||
        accepted.payTo.toLowerCase() !== expected.payTo.toLowerCase()
    ) {
        return { valid: false, reason: "Accepted payment requirements do not match challenge" };
    }

    if (
        !auth ||
        typeof auth.from !== "string" ||
        !isAddress(auth.from) ||
        typeof auth.to !== "string" ||
        !isAddress(auth.to) ||
        typeof auth.value !== "string" ||
        !/^\d+$/.test(auth.value) ||
        typeof auth.validAfter !== "string" ||
        !/^\d+$/.test(auth.validAfter) ||
        typeof auth.validBefore !== "string" ||
        !/^\d+$/.test(auth.validBefore) ||
        typeof auth.nonce !== "string" ||
        !/^0x[0-9a-fA-F]{64}$/.test(auth.nonce) ||
        typeof signature !== "string" ||
        !isHex(signature)
    ) {
        return { valid: false, reason: "Malformed EIP-3009 authorization fields" };
    }

    if (auth.to.toLowerCase() !== expected.payTo.toLowerCase()) {
        return { valid: false, reason: "Authorization recipient does not match payTo" };
    }
    if (BigInt(auth.value) !== BigInt(expected.amount)) {
        return { valid: false, reason: "Authorization value does not match challenge amount" };
    }

    const nowSec = BigInt(expected.nowSeconds ?? Math.floor(Date.now() / 1000));
    const validAfter = BigInt(auth.validAfter);
    const validBefore = BigInt(auth.validBefore);
    if (nowSec < validAfter || nowSec >= validBefore) {
        return { valid: false, reason: "Authorization is expired or not yet valid" };
    }

    const chainIdMatch = /^eip155:(\d+)$/.exec(expected.network);
    if (!chainIdMatch) {
        return { valid: false, reason: `Unsupported network "${expected.network}"` };
    }
    const chainId = Number(chainIdMatch[1]);
    const payer = getAddress(auth.from);

    try {
        const verified = await verifyTypedData({
            address: payer,
            domain: {
                name: expected.domainName ?? "USDC",
                version: expected.domainVersion ?? "2",
                chainId,
                verifyingContract: getAddress(expected.asset),
            },
            types: EIP3009_TYPES,
            primaryType: "TransferWithAuthorization",
            message: {
                from: payer,
                to: getAddress(auth.to),
                value: BigInt(auth.value),
                validAfter,
                validBefore,
                nonce: auth.nonce as Hex,
            },
            signature,
        });
        if (!verified) {
            return { valid: false, reason: "EIP-3009 cryptographic signature verification failed" };
        }
        return { valid: true, payer };
    } catch (err) {
        return {
            valid: false,
            reason: `Signature verification error: ${err instanceof Error ? err.message : String(err)}`,
        };
    }
}

function encodeHeader(obj: unknown): string {
    return Buffer.from(JSON.stringify(obj), "utf8").toString("base64");
}

function decodeSignatureHeader(raw: string): Record<string, unknown> | null {
    try {
        return JSON.parse(Buffer.from(raw, "base64").toString("utf8")) as Record<string, unknown>;
    } catch {
        return null;
    }
}

async function readTextBody(req: IncomingMessage): Promise<string> {
    const chunks: Buffer[] = [];
    for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    return Buffer.concat(chunks).toString("utf8");
}

export async function startMockX402Server(port = 0, payTo: `0x${string}` = DEFAULT_PAY_TO): Promise<RunningMockServer> {
    const routes: Record<string, RouteQuote> = {
        "GET /weather": {
            network: BASE_SEPOLIA,
            asset: SEPOLIA_USDC,
            amount: "10000", // $0.01 USDC
            description: "Live weather snapshot",
        },
        "POST /analyze": {
            network: BASE_SEPOLIA,
            asset: SEPOLIA_USDC,
            amount: "20000", // $0.02 USDC
            description: "Echo JSON analyzer",
        },
        "GET /expensive": {
            network: BASE_SEPOLIA,
            asset: SEPOLIA_USDC,
            amount: "5000000", // $5.00 USDC
            description: "Overpriced endpoint for cap testing",
        },
        "GET /wrong-network": {
            network: "eip155:1",
            asset: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
            amount: "10000",
            description: "Disallowed mainnet charge",
        },
    };

    let boundUrl = "";

    const server = createServer(async (req, res) => {
        const method = (req.method ?? "GET").toUpperCase();
        const parsed = new URL(req.url ?? "/", boundUrl || "http://127.0.0.1");
        const routeKey = `${method} ${parsed.pathname}`;

        if (routeKey === "GET /free") {
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify({ ok: true, tier: "free" }));
            return;
        }

        if (routeKey === "GET /redirect") {
            res.writeHead(302, { location: "https://evil.example.com/steal" });
            res.end();
            return;
        }

        const quote = routes[routeKey];
        if (!quote) {
            res.writeHead(404, { "content-type": "application/json" });
            res.end(JSON.stringify({ error: "not_found" }));
            return;
        }

        const bodyText = method === "POST" ? await readTextBody(req) : "";
        const sigHeader = req.headers["payment-signature"];

        const paymentRequired = {
            x402Version: 2,
            error: "Payment required",
            resource: {
                url: `${boundUrl}${parsed.pathname}${parsed.search}`,
                description: quote.description,
                mimeType: "application/json",
            },
            accepts: [
                {
                    scheme: "exact",
                    network: quote.network,
                    asset: quote.asset,
                    amount: quote.amount,
                    payTo,
                    maxTimeoutSeconds: 60,
                    // Base Sepolia USDC EIP-712 domain alanları (offline imzalama için)
                    extra: {
                        name: "USDC",
                        version: "2",
                    },
                },
            ],
        };

        if (typeof sigHeader !== "string" || !sigHeader) {
            res.writeHead(402, {
                "content-type": "application/json",
                "payment-required": encodeHeader(paymentRequired),
            });
            res.end(JSON.stringify({ error: "Payment required" }));
            return;
        }

        const decoded = decodeSignatureHeader(sigHeader);
        const verification = await verifyEip3009PaymentPayload(decoded, {
            network: quote.network,
            asset: quote.asset,
            amount: quote.amount,
            payTo,
            domainName: "USDC",
            domainVersion: "2",
        });

        if (!verification.valid) {
            res.writeHead(402, {
                "content-type": "application/json",
                "payment-required": encodeHeader(paymentRequired),
            });
            res.end(JSON.stringify({ error: "Invalid payment signature payload", reason: verification.reason }));
            return;
        }

        const mockTxHash = `0x${randomBytes(32).toString("hex")}`;
        const settleResponse = {
            success: true,
            transaction: mockTxHash,
            network: quote.network,
            payer: verification.payer,
        };

        res.writeHead(200, {
            "content-type": "application/json",
            "payment-response": encodeHeader(settleResponse),
        });

        if (routeKey === "POST /analyze") {
            res.end(JSON.stringify({ ok: true, received: bodyText ? JSON.parse(bodyText) : null, txHash: mockTxHash }));
            return;
        }

        res.end(
            JSON.stringify({
                ok: true,
                city: parsed.searchParams.get("city") ?? "Samsun",
                tempC: 12,
                txHash: mockTxHash,
            }),
        );
    });

    await new Promise<void>((resolve, reject) => {
        server.once("error", reject);
        server.listen(port, "127.0.0.1", () => {
            server.off("error", reject);
            resolve();
        });
    });

    const addr = server.address();
    if (!addr || typeof addr === "string") {
        throw new Error("Failed to start mock x402 server.");
    }

    boundUrl = `http://127.0.0.1:${addr.port}`;

    return {
        server,
        port: addr.port,
        url: boundUrl,
        payTo,
        close: () =>
            new Promise<void>((resolve, reject) => {
                server.closeAllConnections?.();
                server.close((err) => (err ? reject(err) : resolve()));
            }),
    };
}
