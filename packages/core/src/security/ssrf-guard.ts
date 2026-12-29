import dns from "node:dns/promises";
import https from "node:https";
import net from "node:net";
import type { LookupFunction } from "node:net";

export const SSRF_DEFAULT_TIMEOUT_MS = 10_000;
export const SSRF_MAX_URL_LENGTH = 2048;
export const SSRF_DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024; // 1 MiB
export const NOTIFICATION_DEFAULT_ALLOWED_PORTS: readonly number[] = [443];

export class SsrfBlockedError extends Error {
  public readonly code = "SSRF_BLOCKED";

  constructor(message: string) {
    super(message);
    this.name = "SsrfBlockedError";
  }
}

export type DnsLookupFn = (
  hostname: string
) => Promise<Array<{ address: string; family: number }>>;

export type HttpsRequestFn = typeof https.request;

export interface SsrfPolicyOptions {
  /**
   * Explicitly allows loopback targets (localhost / 127.0.0.1 / ::1) ONLY for
   * self-hosted local upstream MCP servers.
   * Notification channels MUST NEVER enable this option (enforced by safeNotificationRequest).
   */
  allowLocalhostLoopback?: boolean;
  /**
   * Optional explicit port allowlist (e.g. [443] for notification channels).
   * When provided, any target port not in this list is rejected.
   */
  allowedPorts?: readonly number[];
}

export interface PinnedHttpsRequestOptions extends SsrfPolicyOptions {
  lookupFn?: DnsLookupFn;
  httpsRequestFn?: HttpsRequestFn;
  timeoutMs?: number;
  maxResponseBytes?: number;
  discardResponseBody?: boolean;
}

export interface PinnedHttpsRequestInit {
  method?: string;
  headers?: Record<string, string>;
  body?: string | Buffer | Uint8Array;
}

export interface PinnedHttpsResponse {
  ok: boolean;
  status: number;
  statusText: string;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}

const LOOPBACK_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
]);

const ALWAYS_BLOCKED_HOSTNAMES = new Set([
  "metadata",
  "metadata.goog",
  "metadata.google.internal",
  "instance-data",
  "169.254.169.254",
  "169.254.170.2",
  "100.100.100.200",
  "fd00:ec2::254",
]);

const FORBIDDEN_CALLER_HEADERS = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
]);

const NUMERIC_OR_OBFUSCATED_IPV4_RE =
  /^(?:(?:\d+|0x[0-9a-f]+)\.)*(?:\d+|0x[0-9a-f]+)$/i;
const VALID_HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$/;

function parseIpv4Bytes(ip: string): [number, number, number, number] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!];
}

function isBlockedIpv4Bytes(
  bytes: [number, number, number, number],
  allowLoopback = false
): boolean {
  const [a, b, c] = bytes;
  if (a === 0) return true; // 0.0.0.0/8 unspecified
  if (a === 10) return true; // 10.0.0.0/8 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT + Alibaba metadata 100.100.100.200
  if (a === 127) return !allowLoopback; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & AWS/GCP/Azure/ECS metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 192.88.99.0/24 deprecated 6to4 relay anycast (RFC 7526)
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // 224.0.0.0/4 multicast & 240.0.0.0/4 reserved & broadcast
  return false;
}

function parseIpv6Groups(rawIp: string): number[] | null {
  const zoneIdx = rawIp.indexOf("%");
  const ip = (zoneIdx >= 0 ? rawIp.slice(0, zoneIdx) : rawIp).toLowerCase();
  if (!net.isIPv6(ip)) return null;

  const halves = ip.split("::");
  if (halves.length > 2) return null;

  const expandPart = (part: string): number[] | null => {
    if (!part) return [];
    const tokens = part.split(":");
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i]!;
      if (token.includes(".")) {
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4Bytes(token);
        if (!v4) return null;
        out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(token)) return null;
        out.push(Number.parseInt(token, 16));
      }
    }
    return out;
  };

  const left = expandPart(halves[0] ?? "");
  if (!left) return null;

  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }

  const right = expandPart(halves[1] ?? "");
  if (!right) return null;

  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;

  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function extractEmbeddedIpv4FromIpv6(
  groups: number[]
): [number, number, number, number] | null {
  const g0 = groups[0]!;
  const g1 = groups[1]!;

  // IPv4-mapped (::ffff:0:0/96), IPv4-translated SIIT (::ffff:0:0:0/96),
  // and IPv4-compatible (::/96 excluding :: and ::1)
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    ((groups[4] === 0 &&
      (groups[5] === 0xffff ||
        (groups[5] === 0 &&
          (groups[6] !== 0 || (groups[7] !== 0 && groups[7] !== 1))))) ||
      (groups[4] === 0xffff && groups[5] === 0))
  ) {
    return [
      (groups[6]! >> 8) & 0xff,
      groups[6]! & 0xff,
      (groups[7]! >> 8) & 0xff,
      groups[7]! & 0xff,
    ];
  }

  // NAT64 well-known prefix (64:ff9b::/96, RFC 6052)
  if (
    g0 === 0x0064 &&
    g1 === 0xff9b &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0
  ) {
    return [
      (groups[6]! >> 8) & 0xff,
      groups[6]! & 0xff,
      (groups[7]! >> 8) & 0xff,
      groups[7]! & 0xff,
    ];
  }

  // 6to4 (2002::/16)
  if (g0 === 0x2002) {
    return [
      (groups[1]! >> 8) & 0xff,
      groups[1]! & 0xff,
      (groups[2]! >> 8) & 0xff,
      groups[2]! & 0xff,
    ];
  }

  return null;
}

/**
 * Strict IPv6 allowlist policy:
 * - Only permits ::1 when allowLoopback is explicitly true.
 * - Otherwise ONLY permits Global Unicast 2000::/3, excluding all IANA
 *   special-purpose / documentation / benchmarking / tunneling / deprecated ranges.
 * Automatically blocks ::/8, 64:ff9b::/96, 64:ff9b:1::/48, 100::/64, 5f00::/16,
 * fc00::/7 (incl. fd00:ec2::254), fe80::/10, fec0::/10, ff00::/8, etc.
 */
function isBlockedIpv6Groups(
  groups: number[],
  allowLoopback = false
): boolean {
  // ::1 loopback (explicitly allowed only for local MCP when opted in)
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0 &&
    groups[6] === 0 &&
    groups[7] === 1
  ) {
    return !allowLoopback;
  }

  // Embedded IPv4 (IPv4-mapped, SIIT, IPv4-compatible, NAT64 RFC 6052, 6to4)
  // Never allow loopback bypass via embedded/translated IPv6 forms
  const embeddedV4 = extractEmbeddedIpv4FromIpv6(groups);
  if (embeddedV4 && isBlockedIpv4Bytes(embeddedV4, false)) {
    return true;
  }

  const g0 = groups[0]!;
  const g1 = groups[1]!;
  const g2 = groups[2]!;

  // Allowlist: MUST be inside Global Unicast 2000::/3 (0x2000 - 0x3fff)
  if ((g0 & 0xe000) !== 0x2000) {
    return true;
  }

  // Exclude special-purpose sub-ranges inside 2000::/3
  if (g0 === 0x2001 && g1 === 0x0000) return true; // 2001::/32 Teredo
  if (g0 === 0x2001 && g1 === 0x0002 && g2 === 0x0000) return true; // 2001:2::/48 BMWG benchmarking (RFC 5180)
  if (g0 === 0x2001 && (g1 & 0xfff0) === 0x0010) return true; // 2001:10::/28 ORCHID (RFC 4843)
  if (g0 === 0x2001 && (g1 & 0xfff0) === 0x0020) return true; // 2001:20::/28 ORCHIDv2 (RFC 7343)
  if (g0 === 0x2001 && g1 === 0x0db8) return true; // 2001:db8::/32 Documentation (RFC 3849)
  if (g0 === 0x3fff && (g1 & 0xf000) === 0x0000) return true; // 3fff::/20 Documentation (RFC 9637)

  return false;
}

/**
 * Determines whether an IP literal is blocked by SSRF policy.
 */
export function isBlockedIp(
  ip: string,
  options: SsrfPolicyOptions = {}
): boolean {
  const allowLoopback = options.allowLocalhostLoopback === true;
  const clean = ip.trim().replace(/^\[|\]$/g, "");
  if (!clean) return true;

  const v4 = parseIpv4Bytes(clean);
  if (v4) return isBlockedIpv4Bytes(v4, allowLoopback);

  const v6 = parseIpv6Groups(clean);
  if (v6) return isBlockedIpv6Groups(v6, allowLoopback);

  return true;
}

function extractRawAuthorityHost(rawUrl: string): string | null {
  const match = /^https:\/\/([^/?#]+)/i.exec(rawUrl.trim());
  if (!match?.[1]) return null;
  let authority = match[1];
  const atIdx = authority.lastIndexOf("@");
  if (atIdx >= 0) {
    authority = authority.slice(atIdx + 1);
  }
  if (authority.startsWith("[")) {
    const closeIdx = authority.indexOf("]");
    if (closeIdx < 0) return null;
    return authority.slice(1, closeIdx).toLowerCase();
  }
  const colonIdx = authority.indexOf(":");
  return (colonIdx >= 0 ? authority.slice(0, colonIdx) : authority).toLowerCase();
}

/**
 * Synchronously validates an HTTPS-only URL against SSRF and optional port allowlist rules.
 */
export function assertSafeHttpsUrl(
  rawUrl: string,
  options: SsrfPolicyOptions = {}
): URL {
  const allowLoopback = options.allowLocalhostLoopback === true;

  if (typeof rawUrl !== "string") {
    throw new SsrfBlockedError("Target URL must be a string.");
  }
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > SSRF_MAX_URL_LENGTH) {
    throw new SsrfBlockedError("Target URL is empty or exceeds max length.");
  }
  if (/[\r\n\0\t]/.test(trimmed)) {
    throw new SsrfBlockedError("Target URL contains forbidden control characters.");
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new SsrfBlockedError("Target URL is malformed.");
  }

  if (parsed.protocol !== "https:") {
    throw new SsrfBlockedError(
      "Only HTTPS URLs are permitted (non-HTTPS scheme rejected)."
    );
  }

  if (parsed.username || parsed.password) {
    throw new SsrfBlockedError(
      "Embedded credentials in target URL are forbidden."
    );
  }

  const effectivePort = parsed.port ? Number(parsed.port) : 443;
  if (!Number.isInteger(effectivePort) || effectivePort < 1 || effectivePort > 65535) {
    throw new SsrfBlockedError("Target URL port is invalid.");
  }

  if (options.allowedPorts !== undefined) {
    if (!options.allowedPorts.includes(effectivePort)) {
      throw new SsrfBlockedError(
        `Target port ${effectivePort} is not permitted by SSRF port allowlist.`
      );
    }
  }

  // Reject obfuscated IPv4 forms (octal, hex, short integer) prior to URL canonicalization
  const rawHost = extractRawAuthorityHost(trimmed);
  if (
    rawHost &&
    NUMERIC_OR_OBFUSCATED_IPV4_RE.test(rawHost) &&
    (!net.isIPv4(rawHost) ||
      /(^|\.)0[0-9]+/i.test(rawHost) ||
      /0x/i.test(rawHost))
  ) {
    throw new SsrfBlockedError(
      "Obfuscated, octal, hexadecimal, or short-form IPv4 hostnames are forbidden."
    );
  }

  const host = parsed.hostname
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "");

  if (!host) {
    throw new SsrfBlockedError("Target URL hostname cannot be empty.");
  }

  if (ALWAYS_BLOCKED_HOSTNAMES.has(host)) {
    throw new SsrfBlockedError(
      "Restricted metadata or forbidden hostname blocked by SSRF guard."
    );
  }

  if (LOOPBACK_HOSTNAMES.has(host)) {
    if (allowLoopback && host === "localhost") {
      return parsed;
    }
    throw new SsrfBlockedError("Loopback hostname blocked by SSRF guard.");
  }

  if (
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".localhost") ||
    host.endsWith(".home.arpa")
  ) {
    throw new SsrfBlockedError("Reserved internal domain suffix blocked.");
  }

  if (net.isIP(host)) {
    if (isBlockedIp(host, { allowLocalhostLoopback: allowLoopback })) {
      throw new SsrfBlockedError(
        "Private, loopback, link-local, metadata, or reserved IP blocked by SSRF guard."
      );
    }
    return parsed;
  }

  if (!VALID_HOSTNAME_RE.test(host) || !host.includes(".")) {
    throw new SsrfBlockedError("Target hostname must be a valid FQDN.");
  }

  return parsed;
}

/**
 * Validates URL and resolves DNS records, asserting EVERY resolved address satisfies SSRF policy.
 */
export async function resolveAndValidateHttpsUrl(
  rawUrl: string,
  options: SsrfPolicyOptions & { lookupFn?: DnsLookupFn } = {}
): Promise<{ url: URL; addresses: Array<{ address: string; family: 4 | 6 }> }> {
  const allowLoopback = options.allowLocalhostLoopback === true;
  const url = assertSafeHttpsUrl(rawUrl, {
    allowLocalhostLoopback: allowLoopback,
    allowedPorts: options.allowedPorts,
  });
  const host = url.hostname
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "");

  if (net.isIP(host)) {
    if (isBlockedIp(host, { allowLocalhostLoopback: allowLoopback })) {
      throw new SsrfBlockedError("Target IP address blocked by SSRF guard.");
    }
    return {
      url,
      addresses: [{ address: host, family: net.isIPv6(host) ? 6 : 4 }],
    };
  }

  const resolver: DnsLookupFn =
    options.lookupFn ??
    ((hostname) => dns.lookup(hostname, { all: true, verbatim: true }));

  let records: Array<{ address: string; family: number }>;
  try {
    records = await resolver(host);
  } catch {
    throw new SsrfBlockedError("Failed to resolve target hostname.");
  }

  if (!Array.isArray(records) || records.length === 0) {
    throw new SsrfBlockedError("Target hostname resolved to no IP addresses.");
  }

  const allowResolvedLoopback = allowLoopback && host === "localhost";
  const validated: Array<{ address: string; family: 4 | 6 }> = [];
  for (const record of records) {
    if (
      !record ||
      typeof record.address !== "string" ||
      isBlockedIp(record.address, {
        allowLocalhostLoopback: allowResolvedLoopback,
      })
    ) {
      throw new SsrfBlockedError(
        "Resolved IP address is private, loopback, metadata, or reserved (blocked by SSRF guard)."
      );
    }
    validated.push({
      address: record.address,
      family: record.family === 6 ? 6 : 4,
    });
  }

  return { url, addresses: validated };
}

function toBuffer(
  body: PinnedHttpsRequestInit["body"] | undefined
): Buffer | null {
  if (body === undefined) return null;
  if (typeof body === "string") return Buffer.from(body, "utf8");
  if (Buffer.isBuffer(body)) return body;
  return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
}

/**
 * Performs an HTTPS-only DNS-pinned request using node:https custom `lookup`
 * to eliminate DNS Rebinding TOCTOU races, strips caller Host/Content-Length/
 * Transfer-Encoding/Connection overrides, and forbids all 3xx redirects.
 */
export async function pinnedHttpsRequest(
  rawUrl: string,
  init: PinnedHttpsRequestInit = {},
  options: PinnedHttpsRequestOptions = {}
): Promise<PinnedHttpsResponse> {
  const { url, addresses } = await resolveAndValidateHttpsUrl(rawUrl, options);

  const timeoutMs = Math.min(
    Math.max(100, options.timeoutMs ?? SSRF_DEFAULT_TIMEOUT_MS),
    60_000
  );
  const maxResponseBytes = Math.max(
    1024,
    options.maxResponseBytes ?? SSRF_DEFAULT_MAX_RESPONSE_BYTES
  );
  const discardResponseBody = options.discardResponseBody === true;

  const expectedHost = url.hostname
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "");
  const primary = addresses[0]!;

  const pinnedLookup: LookupFunction = (requestedHost, opts, cb) => {
    const normalized = requestedHost
      .trim()
      .toLowerCase()
      .replace(/^\[|\]$/g, "")
      .replace(/\.+$/, "");
    if (normalized !== expectedHost) {
      cb(
        new SsrfBlockedError(
          "Unexpected hostname resolution requested during pinned HTTPS call."
        ),
        "",
        4
      );
      return;
    }
    if (opts && opts.all) {
      cb(null, addresses);
      return;
    }
    if (opts && (opts.family === 4 || opts.family === 6)) {
      const matched = addresses.find((a) => a.family === opts.family);
      if (matched) {
        cb(null, matched.address, matched.family);
        return;
      }
    }
    cb(null, primary.address, primary.family);
  };

  const bodyBuffer = toBuffer(init.body);
  // Strip caller-supplied framing/routing headers (anti-domain-fronting & anti-smuggling)
  const headers: Record<string, string> = {};
  if (init.headers) {
    for (const [key, value] of Object.entries(init.headers)) {
      if (!FORBIDDEN_CALLER_HEADERS.has(key.toLowerCase())) {
        headers[key] = value;
      }
    }
  }
  headers.Host = url.host;
  if (bodyBuffer !== null) {
    headers["Content-Length"] = String(bodyBuffer.byteLength);
  }

  const requestImpl = options.httpsRequestFn ?? https.request;
  const signal = AbortSignal.timeout(timeoutMs);

  return new Promise<PinnedHttpsResponse>((resolve, reject) => {
    let settled = false;
    const finishResolve = (res: PinnedHttpsResponse) => {
      if (settled) return;
      settled = true;
      resolve(res);
    };
    const finishReject = (err: Error) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    const req = requestImpl(
      {
        protocol: "https:",
        hostname: expectedHost,
        port: url.port ? Number(url.port) : 443,
        path: `${url.pathname}${url.search}`,
        method: (init.method ?? "GET").toUpperCase(),
        headers,
        lookup: pinnedLookup,
        servername: net.isIP(expectedHost) ? undefined : expectedHost,
        rejectUnauthorized: true,
        agent: false,
        signal,
      },
      (res) => {
        const status = res.statusCode ?? 0;
        const statusText = res.statusMessage ?? "";
        const resHeaders = res.headers as Record<
          string,
          string | string[] | undefined
        >;

        if (status >= 300 && status < 400) {
          res.on("error", () => {});
          res.destroy();
          finishReject(
            new SsrfBlockedError(
              "HTTP redirects (3xx) are forbidden by SSRF policy (redirect: error)."
            )
          );
          return;
        }

        if (discardResponseBody) {
          res.on("error", () => {});
          res.destroy();
          finishResolve({
            ok: status >= 200 && status < 300,
            status,
            statusText,
            headers: resHeaders,
            body: "",
          });
          return;
        }

        const chunks: Buffer[] = [];
        let totalBytes = 0;

        res.on("data", (chunk: Buffer | string) => {
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          totalBytes += buf.byteLength;
          if (totalBytes > maxResponseBytes) {
            res.destroy();
            finishReject(
              new SsrfBlockedError(
                `Upstream response exceeded maximum allowed size (${maxResponseBytes} bytes).`
              )
            );
            return;
          }
          chunks.push(buf);
        });

        res.on("end", () => {
          finishResolve({
            ok: status >= 200 && status < 300,
            status,
            statusText,
            headers: resHeaders,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });

        res.on("error", (err) => {
          finishReject(err);
        });
      }
    );

    req.on("error", (err) => {
      finishReject(err);
    });

    if (bodyBuffer !== null && bodyBuffer.byteLength > 0) {
      req.write(bodyBuffer);
    }
    req.end();
  });
}

/**
 * Notification-channel wrapper that permanently disables loopback access and
 * restricts outbound ports to 443 by default (unless an explicit allowlist is supplied).
 */
export async function safeNotificationRequest(
  rawUrl: string,
  init: PinnedHttpsRequestInit = {},
  options: Omit<PinnedHttpsRequestOptions, "allowLocalhostLoopback"> = {}
): Promise<PinnedHttpsResponse> {
  return pinnedHttpsRequest(rawUrl, init, {
    ...options,
    allowLocalhostLoopback: false,
    allowedPorts: options.allowedPorts ?? NOTIFICATION_DEFAULT_ALLOWED_PORTS,
  });
}
