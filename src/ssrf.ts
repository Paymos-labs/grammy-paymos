/**
 * Full IPv4 (32-bit BigInt) & IPv6 (128-bit BigInt) SSRF CIDR denylist and
 * DNS-pinning host resolver for `grammy-paymos`.
 *
 * Blocks all non-public IPv4/IPv6 ranges including loopback, RFC 1918 private,
 * CGNAT (`100.64.0.0/10`), link-local & cloud metadata (`169.254.0.0/16`),
 * 6to4 relay (`192.88.99.0/24`), multicast/reserved, IPv6 ULA (`fc00::/7`),
 * link-local (`fe80::/10`), site-local (`fec0::/10`), IPv4-mapped (`::ffff:0:0/96`),
 * IPv4-compatible (`::/96`), IPv4-translated (`::ffff:0:0:0/96`), NAT64
 * (`64:ff9b::/96`, `64:ff9b:1::/48`), Teredo (`2001::/32`), 6to4 (`2002::/16`),
 * documentation (`2001:db8::/32`), discard (`100::/64`), benchmarking, and ORCHID ranges.
 *
 * Resolves all DNS records via `node:dns/promises`, validates EVERY address, and
 * pins the verified IP directly into the socket connect lookup callback to eliminate
 * DNS-rebinding TOCTOU windows.
 */

import { lookup as dnsLookupPromises } from "node:dns/promises";
import type { LookupAddress } from "node:dns";
import { isIP } from "node:net";

interface BigIntCidr {
  readonly base: bigint;
  readonly mask: bigint;
}

function makeIpv4Cidr(octets: readonly [number, number, number, number], prefix: number): BigIntCidr {
  const ip =
    (BigInt(octets[0]) << 24n) |
    (BigInt(octets[1]) << 16n) |
    (BigInt(octets[2]) << 8n) |
    BigInt(octets[3]);
  const shift = BigInt(32 - prefix);
  const mask = prefix === 0 ? 0n : (0xffffffffn << shift) & 0xffffffffn;
  return Object.freeze({ base: ip & mask, mask });
}

function makeIpv6Cidr(rawIpv6: string, prefix: number): BigIntCidr {
  const ip = parseIpv6ToBigInt(rawIpv6);
  if (ip === null) {
    throw new RangeError(`Invalid static IPv6 CIDR base: ${rawIpv6}`);
  }
  const shift = BigInt(128 - prefix);
  const fullMask = (1n << 128n) - 1n;
  const mask = prefix === 0 ? 0n : (fullMask << shift) & fullMask;
  return Object.freeze({ base: ip & mask, mask });
}

const IPV4_DENY_CIDRS: readonly BigIntCidr[] = Object.freeze([
  makeIpv4Cidr([0, 0, 0, 0], 8), // "This host" / unspecified
  makeIpv4Cidr([10, 0, 0, 0], 8), // RFC 1918 private
  makeIpv4Cidr([100, 64, 0, 0], 10), // RFC 6598 CGNAT
  makeIpv4Cidr([127, 0, 0, 0], 8), // Loopback
  makeIpv4Cidr([169, 254, 0, 0], 16), // Link-local & cloud metadata
  makeIpv4Cidr([172, 16, 0, 0], 12), // RFC 1918 private
  makeIpv4Cidr([192, 0, 0, 0], 24), // IETF Protocol Assignments
  makeIpv4Cidr([192, 0, 2, 0], 24), // TEST-NET-1
  makeIpv4Cidr([192, 88, 99, 0], 24), // 6to4 Relay Anycast (deprecated)
  makeIpv4Cidr([192, 168, 0, 0], 16), // RFC 1918 private
  makeIpv4Cidr([198, 18, 0, 0], 15), // Benchmarking
  makeIpv4Cidr([198, 51, 100, 0], 24), // TEST-NET-2
  makeIpv4Cidr([203, 0, 113, 0], 24), // TEST-NET-3
  makeIpv4Cidr([224, 0, 0, 0], 4), // Multicast (224.0.0.0 - 239.255.255.255)
  makeIpv4Cidr([240, 0, 0, 0], 4), // Reserved & broadcast (240.0.0.0 - 255.255.255.255)
]);

const IPV4_OCTET_RE = /^(?:0|[1-9][0-9]{0,2})$/;
const IPV6_HEXTET_RE = /^[0-9a-fA-F]{1,4}$/;

/** Parses a strict dotted-quad IPv4 string into an unsigned 32-bit BigInt. */
export function parseIpv4ToBigInt(ip: string): bigint | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    if (!IPV4_OCTET_RE.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    value = (value << 8n) | BigInt(n);
  }
  return value;
}

/** Parses an RFC 4291 IPv6 string (including compressed `::` and dotted-quad tail) into a 128-bit BigInt. Rejects `%` zone IDs. */
export function parseIpv6ToBigInt(rawIp: string): bigint | null {
  if (typeof rawIp !== "string" || rawIp.length === 0 || rawIp.length > 64) return null;
  let ip = rawIp.trim();
  if (ip.includes("%")) return null;
  if (ip.startsWith("[") && ip.endsWith("]")) {
    ip = ip.slice(1, -1);
  }
  if (ip.includes("[") || ip.includes("]") || ip.length === 0) return null;

  const doubleColonCount = ip.split("::").length - 1;
  if (doubleColonCount > 1) return null;

  const expandSide = (side: string): number[] | null => {
    if (side === "") return [];
    const tokens = side.split(":");
    const hextets: number[] = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i]!;
      if (tok.includes(".")) {
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4ToBigInt(tok);
        if (v4 === null) return null;
        hextets.push(Number((v4 >> 16n) & 0xffffn));
        hextets.push(Number(v4 & 0xffffn));
      } else {
        if (!IPV6_HEXTET_RE.test(tok)) return null;
        hextets.push(Number.parseInt(tok, 16));
      }
    }
    return hextets;
  };

  let groups: number[];
  if (doubleColonCount === 1) {
    const [leftRaw, rightRaw] = ip.split("::");
    const left = expandSide(leftRaw ?? "");
    const right = expandSide(rightRaw ?? "");
    if (left === null || right === null) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...new Array<number>(missing).fill(0), ...right];
  } else {
    const parsed = expandSide(ip);
    if (parsed === null || parsed.length !== 8) return null;
    groups = parsed;
  }

  let out = 0n;
  for (const g of groups) {
    out = (out << 16n) | BigInt(g);
  }
  return out;
}

/**
 * Allowlist-first IPv6 Global Unicast range (`2000::/3`, RFC 4291 / IANA).
 * Anything outside `2000::/3` (unspecified, loopback, IPv4-mapped/compatible/translated,
 * NAT64, discard, ULA, link-local, site-local, multicast, unallocated `1000::/4`, `4000::/2`,
 * `5f00::/16`, `e000::/3`, etc.) is unconditionally disallowed.
 */
const IPV6_GLOBAL_UNICAST_CIDR: BigIntCidr = makeIpv6Cidr("2000::", 3);

/** Special-purpose non-routable / tunneling / documentation subranges inside `2000::/3`. */
const IPV6_SPECIAL_DENY_CIDRS: readonly BigIntCidr[] = Object.freeze([
  makeIpv6Cidr("2001::", 32), // Teredo tunneling (RFC 4380)
  makeIpv6Cidr("2001:2::", 48), // Benchmarking (RFC 5180)
  makeIpv6Cidr("2001:3::", 32), // AMT (RFC 7450)
  makeIpv6Cidr("2001:10::", 28), // ORCHID (deprecated, RFC 4843)
  makeIpv6Cidr("2001:20::", 28), // ORCHIDv2 (RFC 7343)
  makeIpv6Cidr("2001:30::", 28), // Drone Remote ID Protocol (RFC 9374)
  makeIpv6Cidr("2001:db8::", 32), // Documentation (RFC 3849)
  makeIpv6Cidr("2002::", 16), // 6to4 tunneling (RFC 3056)
  makeIpv6Cidr("3fff::", 20), // Documentation (RFC 9637)
]);

/** Returns `true` if a 32-bit BigInt IPv4 address falls within any non-public SSRF CIDR. */
export function isDisallowedIpv4BigInt(ip: bigint): boolean {
  for (const cidr of IPV4_DENY_CIDRS) {
    if ((ip & cidr.mask) === cidr.base) {
      return true;
    }
  }
  return false;
}

/**
 * Allowlist-first IPv6 classifier: returns `true` for ANY address outside Global Unicast
 * `2000::/3` or within special-purpose `2000::/3` subranges (Teredo, Benchmarking, AMT,
 * ORCHID/ORCHIDv2, DRIP, Documentation `2001:db8::/32` & `3fff::/20`, 6to4).
 */
export function isDisallowedIpv6BigInt(ip: bigint): boolean {
  if ((ip & IPV6_GLOBAL_UNICAST_CIDR.mask) !== IPV6_GLOBAL_UNICAST_CIDR.base) {
    return true;
  }
  for (const cidr of IPV6_SPECIAL_DENY_CIDRS) {
    if ((ip & cidr.mask) === cidr.base) {
      return true;
    }
  }
  return false;
}

/**
 * Fail-closed SSRF IP address classifier.
 * Returns `true` for ANY non-public IPv4/IPv6 address, `%` zone ID, bracketed IPv4 (`[1.1.1.1]`),
 * or unparseable input.
 */
export function isPrivateOrDisallowedIp(address: string): boolean {
  if (typeof address !== "string" || address.length === 0) return true;
  const trimmed = address.trim().toLowerCase();
  if (trimmed.length === 0 || trimmed.includes("%")) return true;

  let clean = trimmed;
  let bracketed = false;
  if (clean.startsWith("[") && clean.endsWith("]")) {
    bracketed = true;
    clean = clean.slice(1, -1);
  }
  if (clean.includes("[") || clean.includes("]")) return true;

  const family = isIP(clean);
  if (family === 4) {
    if (bracketed) return true;
    const v4 = parseIpv4ToBigInt(clean);
    return v4 === null ? true : isDisallowedIpv4BigInt(v4);
  }
  if (family === 6) {
    const v6 = parseIpv6ToBigInt(clean);
    return v6 === null ? true : isDisallowedIpv6BigInt(v6);
  }
  return true;
}

/** Returns `true` only for canonical loopback addresses (`127.0.0.1`, `::1`, or `[::1]`; never `[127.0.0.1]` or `%` zones). */
export function isCanonicalLoopbackIp(address: string): boolean {
  if (typeof address !== "string") return false;
  const trimmed = address.trim().toLowerCase();
  if (trimmed.includes("%")) return false;
  return trimmed === "127.0.0.1" || trimmed === "::1" || trimmed === "[::1]";
}

export type AsyncDnsResolver = (hostname: string) => Promise<readonly LookupAddress[]>;

export interface PinnedHostResolution {
  readonly address: string;
  readonly family: 4 | 6;
}

/**
 * Resolves `hostname` via `node:dns/promises` (or custom test resolver), checks EVERY
 * returned IP against the BigInt SSRF allowlist/denylist (or canonical loopback when `allowLoopbackHttp`),
 * rejects `%` zone IDs and bracketed IPv4 literals, and returns a single pinned `{ address, family }`
 * so socket connect never performs a second DNS lookup (eliminating DNS-rebinding TOCTOU windows).
 */
export async function resolveAndPinHost(
  hostname: string,
  options: {
    readonly allowLoopbackHttp: boolean;
    readonly resolveAll?: AsyncDnsResolver | undefined;
  },
): Promise<PinnedHostResolution> {
  const trimmed = hostname.trim();
  if (trimmed.length === 0 || trimmed.includes("%")) {
    throw new Error("SSRF guard blocked empty host or IPv6 zone identifier.");
  }
  let cleanHost = trimmed;
  let bracketed = false;
  if (cleanHost.startsWith("[") && cleanHost.endsWith("]")) {
    bracketed = true;
    cleanHost = cleanHost.slice(1, -1);
  }
  if (cleanHost.includes("[") || cleanHost.includes("]")) {
    throw new Error("SSRF guard blocked malformed bracketed hostname.");
  }
  const ipFamily = isIP(cleanHost);
  if (bracketed && ipFamily !== 6) {
    throw new Error("SSRF guard blocked bracketed non-IPv6 address.");
  }
  if (ipFamily === 4 || ipFamily === 6) {
    assertResolvedIpAllowed(cleanHost, options.allowLoopbackHttp);
    return Object.freeze({ address: cleanHost, family: ipFamily });
  }

  const records = options.resolveAll
    ? await options.resolveAll(cleanHost)
    : await dnsLookupPromises(cleanHost, { all: true, verbatim: true });

  if (!Array.isArray(records) || records.length === 0) {
    throw new Error("SSRF guard blocked empty DNS lookup response.");
  }

  let selected: PinnedHostResolution | undefined;
  for (const entry of records) {
    if (!entry || typeof entry.address !== "string") {
      throw new Error("SSRF guard blocked malformed DNS lookup record.");
    }
    assertResolvedIpAllowed(entry.address, options.allowLoopbackHttp);
    const fam = isIP(entry.address);
    if (fam !== 4 && fam !== 6) {
      throw new Error("SSRF guard blocked unparseable DNS IP address.");
    }
    if (selected === undefined) {
      selected = Object.freeze({ address: entry.address, family: fam });
    }
  }

  if (selected === undefined) {
    throw new Error("SSRF guard blocked empty DNS lookup response.");
  }
  return selected;
}

export function assertResolvedIpAllowed(address: string, allowLoopbackHttp: boolean): void {
  if (allowLoopbackHttp) {
    if (!isCanonicalLoopbackIp(address)) {
      throw new Error("SSRF guard blocked non-loopback IP address in loopback test mode.");
    }
    return;
  }
  if (isPrivateOrDisallowedIp(address)) {
    throw new Error("SSRF guard blocked connection to non-public IP address.");
  }
}
