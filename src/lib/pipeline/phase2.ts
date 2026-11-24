import { listExecutives, listVendors } from "../db";
import {
  FREE_WEBMAIL_DOMAINS,
  computeNameSimilarity,
  findClosestApprovedDomain,
  hasNonAsciiHomoglyph,
  isApprovedDomainMatch,
} from "../security/domains";
import { normalizeIban, validateIbanChecksum } from "../security/iban";
import type {
  DomainMismatchResult,
  ExecutiveRecord,
  IbanMismatchResult,
  VendorRecord,
  VendorVerificationResult,
} from "../types";
import type { Phase1Result } from "./phase1";

export interface Phase2Result {
  matched_vendor: VendorRecord | null;
  vendor_verification: VendorVerificationResult;
  domain_mismatch: DomainMismatchResult;
  iban_mismatch: IbanMismatchResult;
  deterministic_flags: string[];
}

function matchVendorDeterministically(
  phase1: Phase1Result,
  vendors: VendorRecord[]
): {
  vendor: VendorRecord | null;
  matchType: VendorVerificationResult["match_type"];
  confidence: number;
} {
  // 1. Exact approved domain match wins immediately
  for (const v of vendors) {
    if (isApprovedDomainMatch(phase1.sender_domain, v.approved_domains)) {
      return { vendor: v, matchType: "exact_domain", confidence: 1.0 };
    }
  }

  // 2. Claimed vendor name, display name, primary contact, or subject/body alias match
  const candidates = [
    phase1.claimed_vendor,
    phase1.sender_name,
  ].filter((s) => s && s.trim().length > 1);

  let bestVendor: VendorRecord | null = null;
  let bestScore = 0;
  let bestType: VendorVerificationResult["match_type"] = "unmatched";

  for (const v of vendors) {
    if (
      phase1.sender_name &&
      v.primary_contact_name &&
      computeNameSimilarity(phase1.sender_name, v.primary_contact_name) >= 0.9
    ) {
      bestScore = Math.max(bestScore, 0.86);
      bestVendor = v;
      bestType = "fuzzy_name";
    }
    for (const candidate of candidates) {
      const nameSim = computeNameSimilarity(candidate, v.name);
      if (nameSim > bestScore) {
        bestScore = nameSim;
        bestVendor = v;
        bestType = nameSim >= 0.95 ? "exact_name" : "fuzzy_name";
      }
      for (const alias of v.aliases) {
        const aliasSim = computeNameSimilarity(candidate, alias);
        if (aliasSim > bestScore) {
          bestScore = aliasSim;
          bestVendor = v;
          bestType = "alias";
        }
      }
    }
  }

  if (bestVendor && bestScore >= 0.62) {
    return {
      vendor: bestVendor,
      matchType: bestType,
      confidence: Number(bestScore.toFixed(2)),
    };
  }

  // 3. Lookalike domain similarity fallback (even if sender omitted company name)
  const closest = findClosestApprovedDomain(phase1.sender_domain, vendors);
  if (
    closest.vendor &&
    (closest.homoglyphMatch ||
      (closest.editDistance !== null && closest.editDistance <= 2))
  ) {
    return {
      vendor: closest.vendor,
      matchType: "fuzzy_name",
      confidence: 0.84,
    };
  }

  return { vendor: null, matchType: "unmatched", confidence: 0 };
}

function detectExecutiveImpersonation(
  phase1: Phase1Result,
  executives: ExecutiveRecord[]
): VendorVerificationResult["executive_impersonation"] {
  const senderNameLower = phase1.sender_name.toLowerCase();
  const claimedExecLower = (
    phase1.model_a_analysis.claimed_executive ?? ""
  ).toLowerCase();

  for (const exec of executives) {
    const execNameLower = exec.name.toLowerCase();
    const execOfficialLower = exec.official_email.toLowerCase();
    const execDomain = execOfficialLower.split("@")[1] ?? "";

    const mentionsExecutive =
      (senderNameLower && senderNameLower.includes(execNameLower)) ||
      (claimedExecLower && claimedExecLower.includes(execNameLower)) ||
      phase1.model_a_analysis.claimed_executive?.toLowerCase() === "ceo" ||
      /\b(ceo|cfo)\b/i.test(phase1.sender_name);

    const exactNameMatch =
      senderNameLower.includes(execNameLower) ||
      claimedExecLower.includes(execNameLower);

    if (exactNameMatch && phase1.sender_email !== execOfficialLower) {
      return {
        detected: true,
        matched_executive_name: exec.name,
        matched_executive_title: exec.title,
        official_email: exec.official_email,
        reason: `Display/claimed identity matches ${exec.name} (${exec.title}), but actual sender ${phase1.sender_email} differs from official address ${exec.official_email}.`,
      };
    }

    const hasUrgencyOrFinancial =
      phase1.extracted_financials.amount !== null ||
      phase1.extracted_financials.is_bank_change_request ||
      phase1.extracted_financials.urgency_tactics.length > 0;

    if (
      mentionsExecutive &&
      execDomain &&
      phase1.sender_domain !== execDomain &&
      (FREE_WEBMAIL_DOMAINS.has(phase1.sender_domain) ||
        phase1.sender_domain.includes(execDomain.split(".")[0]) ||
        hasUrgencyOrFinancial)
    ) {
      return {
        detected: true,
        matched_executive_name: exec.name,
        matched_executive_title: exec.title,
        official_email: exec.official_email,
        reason: `Executive role or name invoked from unauthorized external domain ${phase1.sender_domain}.`,
      };
    }
  }

  return {
    detected: false,
    matched_executive_name: null,
    matched_executive_title: null,
    official_email: null,
    reason: null,
  };
}

export async function runPhase2EntityDisambiguation(
  phase1: Phase1Result
): Promise<Phase2Result> {
  const [vendors, executives] = await Promise.all([
    listVendors(),
    listExecutives(),
  ]);

  const { vendor, matchType, confidence } = matchVendorDeterministically(
    phase1,
    vendors
  );
  const execImpersonation = detectExecutiveImpersonation(phase1, executives);

  const authFailures: string[] = [];
  if (phase1.auth_results.spf === "fail" || phase1.auth_results.spf === "softfail") {
    authFailures.push(`SPF:${phase1.auth_results.spf}`);
  }
  if (phase1.auth_results.dkim === "fail") {
    authFailures.push("DKIM:fail");
  }
  if (phase1.auth_results.dmarc === "fail") {
    authFailures.push("DMARC:fail");
  }

  const replyToMismatch = Boolean(
    phase1.reply_to_domain &&
      phase1.reply_to_domain !== phase1.sender_domain
  );

  // Domain mismatch evaluation
  let domainMismatch: DomainMismatchResult;
  if (vendor) {
    const domainVerified = isApprovedDomainMatch(
      phase1.sender_domain,
      vendor.approved_domains
    );
    const closest = findClosestApprovedDomain(phase1.sender_domain, [vendor]);

    if (domainVerified && !replyToMismatch) {
      domainMismatch = {
        status: "verified_match",
        sender_domain: phase1.sender_domain,
        reply_to_domain: phase1.reply_to_domain || null,
