import { lookup as dnsLookup, type LookupAddress, type LookupAllOptions } from "node:dns";
import { BlockList, isIP } from "node:net";

/**
 * IANA özel / ayrılmış / yönlendirilemez adres blokları.
 * Fail-closed: IPv4 gömebilen IPv6 geçiş blokları (NAT64, 6to4, Teredo) tamamen engellenir.
 */
const RESERVED_V4: Array<[string, number]> = [
    ["0.0.0.0", 8], // "this" network
    ["10.0.0.0", 8], // RFC1918
    ["100.64.0.0", 10], // CGNAT
    ["127.0.0.0", 8], // loopback
    ["169.254.0.0", 16], // link-local / cloud metadata
    ["172.16.0.0", 12], // RFC1918
    ["192.0.0.0", 24], // IETF protocol assignments
    ["192.0.2.0", 24], // TEST-NET-1
    ["192.88.99.0", 24], // 6to4 relay anycast
    ["192.168.0.0", 16], // RFC1918
    ["198.18.0.0", 15], // benchmarking
    ["198.51.100.0", 24], // TEST-NET-2
    ["203.0.113.0", 24], // TEST-NET-3
    ["224.0.0.0", 4], // multicast
    ["240.0.0.0", 4], // reserved + 255.255.255.255 broadcast
];

const RESERVED_V6: Array<[string, number]> = [
    ["::", 128], // unspecified
    ["::1", 128], // loopback
    ["::", 96], // deprecated IPv4-compatible
    ["64:ff9b::", 96], // NAT64 well-known
    ["64:ff9b:1::", 48], // NAT64 local-use
    ["100::", 64], // discard-only
    ["2001::", 32], // Teredo
    ["2001:db8::", 32], // documentation
    ["2002::", 16], // 6to4
    ["fc00::", 7], // ULA
    ["fe80::", 10], // link-local
    ["fec0::", 10], // deprecated site-local
    ["ff00::", 8], // multicast
];

const reservedList = new BlockList();
for (const [net, prefix] of RESERVED_V4) reservedList.addSubnet(net, prefix, "ipv4");
for (const [net, prefix] of RESERVED_V6) reservedList.addSubnet(net, prefix, "ipv6");

const MAPPED_V4_DOTTED_RE = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i;
const MAPPED_V4_HEX_RE = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i;

/** Köşeli parantezli IPv6 hostname'leri ("[::1]") çıplak adrese çevirir. */
export function stripIpv6Brackets(host: string): string {
    return host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
}

function unmapIpv4(ip: string): string | null {
    const dotted = MAPPED_V4_DOTTED_RE.exec(ip);
    if (dotted) return dotted[1]!;
    const hex = MAPPED_V4_HEX_RE.exec(ip);
    if (hex) {
        const hi = parseInt(hex[1]!, 16);
        const lo = parseInt(hex[2]!, 16);
        return `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
    }
    return null;
}

/** Özel, ayrılmış veya geçersiz IP ise true döner (geçersiz girdi = fail-closed true). */
export function isPrivateOrReservedIp(rawIp: string): boolean {
    const ip = stripIpv6Brackets(rawIp.trim().toLowerCase()).replace(/%.*$/, "");
    const version = isIP(ip);
    if (version === 4) return reservedList.check(ip, "ipv4");
    if (version === 6) {
        const mapped = unmapIpv4(ip);
        if (mapped !== null) return isIP(mapped) !== 4 || reservedList.check(mapped, "ipv4");
        return reservedList.check(ip, "ipv6");
    }
    return true;
}

export function isLoopbackIp(rawIp: string): boolean {
    const ip = stripIpv6Brackets(rawIp.trim().toLowerCase());
    if (ip === "::1") return true;
    const mapped = unmapIpv4(ip) ?? ip;
    return isIP(mapped) === 4 && mapped.startsWith("127.");
}

/** allowLocalhost ile izin verilebilen yerel hostname'ler. */
export function isLocalHostname(hostname: string): boolean {
    const h = stripIpv6Brackets(hostname.trim().toLowerCase().replace(/\.$/, ""));
    return h === "localhost" || h === "127.0.0.1" || h === "::1";
}

export class BlockedAddressError extends Error {
    readonly code = "ERR_X402_LEASH_BLOCKED_ADDRESS";
    constructor(hostname: string, address: string) {
        super(`Host "${hostname}" resolved to private or reserved IP ${address} at connect time`);
    }
}

type LookupCallback = (err: NodeJS.ErrnoException | null, address: string | LookupAddress[], family?: number) => void;

export type GuardedLookup = (
    hostname: string,
    options: { all?: boolean; family?: number | string } | undefined,
    callback: LookupCallback,
) => void;

/**
 * net/tls.connect için doğrulayan DNS lookup.
 * Kontrol edilen IP ile bağlanılan IP'nin aynı olmasını garanti ederek DNS rebinding TOCTOU açığını kapatır.
 */
export function createGuardedLookup(allowLoopback: boolean, resolver: typeof dnsLookup = dnsLookup): GuardedLookup {
    return (hostname, options, callback) => {
        const opts: LookupAllOptions = { all: true };
        if (options?.family === 4 || options?.family === 6) opts.family = options.family;
        resolver(hostname, opts, (err, addresses) => {
            if (err) {
                callback(err, options?.all ? [] : "");
                return;
            }
            const list = addresses as LookupAddress[];
            if (list.length === 0) {
                callback(new BlockedAddressError(hostname, "(none)"), options?.all ? [] : "");
                return;
            }
            const localOk = allowLoopback && isLocalHostname(hostname);
            for (const entry of list) {
                const permitted = localOk ? isLoopbackIp(entry.address) : !isPrivateOrReservedIp(entry.address);
                if (!permitted) {
                    callback(new BlockedAddressError(hostname, entry.address), options?.all ? [] : "");
                    return;
                }
            }
            if (options?.all) {
                callback(null, list);
            } else {
                callback(null, list[0]!.address, list[0]!.family);
            }
        });
    };
}
