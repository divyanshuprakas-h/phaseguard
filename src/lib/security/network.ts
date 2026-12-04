import { lookup } from "node:dns/promises";
import net from "node:net";

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
  "169.254.169.254",
  "100.100.100.200",
]);

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    num = (num << 8) | octet;
  }
  return num >>> 0;
}

export function isPrivateOrReservedIp(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, "");
  const withoutZone = ip.split("%")[0];

  // Unwrap IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1)
  if (withoutZone.startsWith("::ffff:")) {
    const tail = withoutZone.slice(7);
    if (net.isIPv4(tail)) {
      return isPrivateOrReservedIp(tail);
    }
    const hexMatch = tail.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (hexMatch) {
      const hi = parseInt(hexMatch[1], 16);
      const lo = parseInt(hexMatch[2], 16);
      const mapped = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
      return isPrivateOrReservedIp(mapped);
    }
    return true;
  }

  if (net.isIPv4(withoutZone)) {
    const n = ipv4ToInt(withoutZone);
    if (n === null) return true;
    const inRange = (cidrBase: string, maskBits: number) => {
      const base = ipv4ToInt(cidrBase)!;
      const mask = maskBits === 0 ? 0 : (~0 << (32 - maskBits)) >>> 0;
      return (n & mask) === (base & mask);
    };
    return (
      inRange("0.0.0.0", 8) || // Current network
      inRange("10.0.0.0", 8) || // RFC1918
      inRange("100.64.0.0", 10) || // CGNAT / Alibaba metadata 100.100.100.200
      inRange("127.0.0.0", 8) || // Loopback
      inRange("169.254.0.0", 16) || // Link-local & AWS/GCP/Azure metadata
      inRange("172.16.0.0", 12) || // RFC1918
      inRange("192.0.0.0", 24) || // IETF protocol
      inRange("192.0.2.0", 24) || // TEST-NET-1
      inRange("192.88.99.0", 24) || // 6to4 relay
      inRange("192.168.0.0", 16) || // RFC1918
      inRange("198.18.0.0", 15) || // Benchmarking
      inRange("198.51.100.0", 24) || // TEST-NET-2
      inRange("203.0.113.0", 24) || // TEST-NET-3
      inRange("224.0.0.0", 4) || // Multicast
      inRange("240.0.0.0", 4) // Reserved / broadcast
    );
  }

  if (net.isIPv6(withoutZone)) {
    if (withoutZone === "::" || withoutZone === "::1") return true;
    const firstHextet = parseInt(withoutZone.split(":")[0] || "0", 16);
    if (Number.isNaN(firstHextet)) return true;
    if ((firstHextet & 0xfe00) === 0xfc00) return true; // fc00::/7 Unique local
    if ((firstHextet & 0xffc0) === 0xfe80) return true; // fe80::/10 Link-local
    if ((firstHextet & 0xff00) === 0xff00) return true; // ff00::/8 Multicast
    if (withoutZone.startsWith("2001:db8:")) return true; // Documentation
    return false;
  }

  return true;
}

export interface UrlValidationResult {
  valid: boolean;
  reason?: string;
  normalizedUrl?: string;
  hostname?: string;
}

export function validateOutboundWebhookUrlStatic(
  rawUrl: string,
  options?: { allowedHostSuffixes?: string[] }
): UrlValidationResult {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { valid: false, reason: "Webhook URL is empty." };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, reason: "Malformed URL." };
  }

  if (parsed.protocol !== "https:") {
    return { valid: false, reason: "Outbound webhook URLs must use HTTPS." };
  }

  if (parsed.username || parsed.password) {
    return {
      valid: false,
      reason: "Webhook URLs must not contain embedded credentials.",
    };
  }

  const host = parsed.hostname.toLowerCase();
  if (!host) {
    return { valid: false, reason: "Webhook URL must include a hostname." };
  }

  if (
    BLOCKED_HOSTNAMES.has(host) ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".arpa")
  ) {
    return {
      valid: false,
      reason: "Blocked internal, localhost, or metadata hostname.",
    };
  }

  const unbracketed = host.replace(/^\[|\]$/g, "");
  if (net.isIP(unbracketed) !== 0 && isPrivateOrReservedIp(unbracketed)) {
    return {
      valid: false,
      reason: "Blocked private, loopback, or reserved IP address.",
    };
  }

  if (options?.allowedHostSuffixes && options.allowedHostSuffixes.length > 0) {
    const matchesAllowed = options.allowedHostSuffixes.some(
      (suffix) => host === suffix || host.endsWith(`.${suffix}`)
    );
    if (!matchesAllowed) {
      return {
        valid: false,
        reason: `Host must match an allowed domain (${options.allowedHostSuffixes.join(", ")}).`,
      };
    }
  }

  return {
    valid: true,
    normalizedUrl: parsed.toString(),
    hostname: host,
  };
}

export async function validateOutboundWebhookUrl(
  rawUrl: string,
  options?: { allowedHostSuffixes?: string[] }
): Promise<UrlValidationResult> {
  const staticCheck = validateOutboundWebhookUrlStatic(rawUrl, options);
  if (!staticCheck.valid || !staticCheck.hostname) {
    return staticCheck;
  }

  const host = staticCheck.hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(host) === 0) {
    try {
      const addresses = await lookup(host, { all: true });
      if (addresses.length === 0) {
        return { valid: false, reason: "Webhook hostname did not resolve." };
      }
      for (const addr of addresses) {
        if (isPrivateOrReservedIp(addr.address)) {
          return {
            valid: false,
            reason: "Webhook hostname resolved to a private or reserved IP.",
          };
        }
      }
    } catch {
      return {
        valid: false,
        reason: "Failed to resolve webhook hostname safely.",
      };
    }
  }

  return staticCheck;
}

export async function safeFetchOutbound(
  url: string,
  init: RequestInit,
  options?: { timeoutMs?: number; allowedHostSuffixes?: string[] }
): Promise<Response> {
  const check = await validateOutboundWebhookUrl(url, {
    allowedHostSuffixes: options?.allowedHostSuffixes,
  });
  if (!check.valid || !check.normalizedUrl) {
    throw new Error(check.reason ?? "Blocked outbound webhook URL.");
  }

  const controller = new AbortController();
  const timeout = setTimeout(
    () => controller.abort(),
    options?.timeoutMs ?? 8000
  );

  try {
    const res = await fetch(check.normalizedUrl, {
      ...init,
      redirect: "manual",
      signal: controller.signal,
    });

    if (res.status >= 300 && res.status < 400) {
      throw new Error(
        `Unsafe HTTP redirect (${res.status}) blocked for outbound webhook.`
      );
    }
    return res;
  } finally {
    clearTimeout(timeout);
  }
}

export function validateImapConfig(params: {
  host: string;
  port: number;
  secure: boolean;
  mailbox: string;
}): { valid: boolean; reason?: string } {
  const host = params.host.trim().toLowerCase();
  if (!host) return { valid: true }; // Unconfigured IMAP is allowed until enabled

  if (
    BLOCKED_HOSTNAMES.has(host) ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    return { valid: false, reason: "IMAP host cannot target localhost or internal networks." };
  }

  const unbracketed = host.replace(/^\[|\]$/g, "");
  if (net.isIP(unbracketed) !== 0 && isPrivateOrReservedIp(unbracketed)) {
    return { valid: false, reason: "IMAP host cannot target a private or reserved IP." };
  }

  if (!/^[a-z0-9.-]+$/.test(host) || host.length > 253) {
    return { valid: false, reason: "Invalid IMAP hostname format." };
  }

  if (!Number.isInteger(params.port) || params.port < 1 || params.port > 65535) {
    return { valid: false, reason: "IMAP port must be between 1 and 65535." };
  }

  if (!params.secure) {
    return {
      valid: false,
      reason: "Insecure plaintext IMAP (TLS disabled) is not permitted.",
    };
  }

  const mailbox = params.mailbox.trim();
  if (!mailbox || /[\r\n\0]/.test(mailbox) || mailbox.length > 128) {
    return { valid: false, reason: "Invalid IMAP mailbox name." };
  }

  return { valid: true };
}
