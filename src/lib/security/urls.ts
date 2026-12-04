import net from "node:net";
import type {
  RiskLevel,
  UrlInspectionItem,
  UrlInspectionResult,
  VendorRecord,
} from "../types";
import {
  findClosestApprovedDomain,
  hasNonAsciiHomoglyph,
  isApprovedDomainMatch,
} from "./domains";

const URL_SHORTENERS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "goo.gl",
  "ow.ly",
  "is.gd",
  "cutt.ly",
  "rb.gy",
  "shorturl.at",
]);

const URL_REGEX = /\b((?:https?:\/\/|www\.)[^\s<>"')\]\}]+)/gi;
const HREF_REGEX = /<a\b[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;

export function inspectEmailUrlsStatic(
  subject: string,
  bodyText: string,
  htmlBody: string | undefined,
  vendors: VendorRecord[]
): UrlInspectionResult {
  const seen = new Map<string, { url: string; anchorText?: string }>();

  const combined = `${subject}\n${bodyText}`;
  let m: RegExpExecArray | null;
  while ((m = URL_REGEX.exec(combined)) !== null) {
    const raw = m[1].replace(/[.,;:!?]+$/, "");
    const normalized = raw.startsWith("http") ? raw : `https://${raw}`;
    if (!seen.has(normalized)) {
      seen.set(normalized, { url: normalized });
    }
  }

  if (htmlBody) {
    while ((m = HREF_REGEX.exec(htmlBody)) !== null) {
      const href = m[1].trim();
      const anchorText = m[2].replace(/<[^>]+>/g, "").trim();
      if (href && !seen.has(href)) {
        seen.set(href, { url: href, anchorText });
      }
    }
  }

  const items: UrlInspectionItem[] = [];
  for (const { url, anchorText } of seen.values()) {
    if (items.length >= 25) break;
    const flags: string[] = [];
    let domain = "";

    const lower = url.toLowerCase();
    if (lower.startsWith("javascript:") || lower.startsWith("data:")) {
      flags.push("DANGEROUS_URI_SCHEME");
      items.push({
        url: url.slice(0, 120),
        domain: "inline-uri",
        flags,
        risk: "critical",
        matched_vendor_domain: null,
      });
      continue;
    }

    let parsed: URL;
    try {
      parsed = new URL(url);
      domain = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    } catch {
      continue;
    }

    if (parsed.protocol === "http:") {
      flags.push("INSECURE_HTTP_LINK");
    }
    if (parsed.username || parsed.password) {
      flags.push("URL_EMBEDDED_CREDENTIALS");
    }
    if (net.isIP(domain) !== 0) {
      flags.push("IP_LITERAL_HOST");
    }
    if (URL_SHORTENERS.has(domain)) {
      flags.push("URL_SHORTENER");
    }
    if (hasNonAsciiHomoglyph(domain)) {
      flags.push("PUNYCODE_OR_HOMOGLYPH_URL");
    }

    let matchedVendorDomain: string | null = null;
    const isVendorDomain = vendors.some((v) =>
      isApprovedDomainMatch(domain, v.approved_domains)
    );
    if (!isVendorDomain) {
      const closest = findClosestApprovedDomain(domain, vendors);
      if (
        closest.homoglyphMatch ||
        (closest.editDistance !== null && closest.editDistance <= 2)
      ) {
        flags.push("LOOKALIKE_VENDOR_URL");
        matchedVendorDomain = closest.approvedDomain;
      }
    }

    if (anchorText && /^https?:\/\//i.test(anchorText)) {
      try {
        const anchorHost = new URL(anchorText).hostname.toLowerCase();
        if (anchorHost && anchorHost !== domain) {
          flags.push("MISMATCHED_HREF_ANCHOR_DOMAIN");
        }
      } catch {
        // ignore non-URL anchor text
      }
    }

    let risk: RiskLevel = "low";
    if (
      flags.includes("DANGEROUS_URI_SCHEME") ||
      flags.includes("LOOKALIKE_VENDOR_URL") ||
      flags.includes("URL_EMBEDDED_CREDENTIALS") ||
      flags.includes("MISMATCHED_HREF_ANCHOR_DOMAIN")
    ) {
      risk = "high";
    } else if (
      flags.includes("IP_LITERAL_HOST") ||
      flags.includes("PUNYCODE_OR_HOMOGLYPH_URL") ||
      flags.includes("URL_SHORTENER")
    ) {
      risk = "medium";
    } else if (flags.length > 0) {
      risk = "medium";
    }

    items.push({
      url: url.slice(0, 220),
      domain,
      flags,
      risk,
      matched_vendor_domain: matchedVendorDomain,
    });
  }

  const highRiskCount = items.filter(
    (i) => i.risk === "high" || i.risk === "critical"
  ).length;

  return {
    total_urls: items.length,
    urls: items,
    high_risk_count: highRiskCount,
    external_reputation_status: "unavailable_not_configured",
    summary:
      items.length === 0
        ? "No links extracted from message content."
        : highRiskCount > 0
        ? `${highRiskCount} high-risk link(s) flagged out of ${items.length} extracted URL(s) via static inspection (external URL reputation service not configured).`
        : `${items.length} link(s) inspected statically with no high-risk indicators (external URL reputation service not configured).`,
  };
}
