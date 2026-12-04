import { listExecutives, listVendors } from "../db";
import { inspectAttachmentMetadata } from "../security/attachments";
import {
  FREE_WEBMAIL_DOMAINS,
  computeNameSimilarity,
  findClosestApprovedDomain,
  hasNonAsciiHomoglyph,
  isApprovedDomainMatch,
} from "../security/domains";
import { maskIban, normalizeIban, validateIbanChecksum } from "../security/iban";
import { inspectEmailUrlsStatic } from "../security/urls";
import type {
  AttachmentInspectionResult,
  DomainMismatchResult,
  ExecutiveRecord,
  IbanMismatchResult,
  IncomingEmailInput,
  UrlInspectionResult,
  VendorRecord,
  VendorVerificationResult,
} from "../types";
import type { Phase1Result } from "./phase1";

export interface Phase2Result {
  matched_vendor: VendorRecord | null;
  vendor_verification: VendorVerificationResult;
  domain_mismatch: DomainMismatchResult;
  iban_mismatch: IbanMismatchResult;
  urls_inspected: UrlInspectionResult;
  attachments_metadata: AttachmentInspectionResult;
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
  for (const v of vendors) {
    if (isApprovedDomainMatch(phase1.sender_domain, v.approved_domains)) {
      return { vendor: v, matchType: "exact_domain", confidence: 1.0 };
    }
  }

  const candidates = [phase1.claimed_vendor, phase1.sender_name].filter(
    (s) => s && s.trim().length > 1
  );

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
  phase1: Phase1Result,
  input?: Pick<IncomingEmailInput, "subject" | "body_text" | "html_body" | "attachments">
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
        closest_approved_domain: closest.approvedDomain ?? vendor.approved_domains[0] ?? null,
        edit_distance: 0,
        homoglyph_normalized_match: false,
        reply_to_mismatch: false,
        auth_failures: authFailures,
        details: `Sender domain ${phase1.sender_domain} matches approved domain registry for ${vendor.name}.`,
      };
    } else if (domainVerified && replyToMismatch) {
      domainMismatch = {
        status: "reply_to_mismatch",
        sender_domain: phase1.sender_domain,
        reply_to_domain: phase1.reply_to_domain || null,
        closest_approved_domain: vendor.approved_domains[0] ?? null,
        edit_distance: 0,
        homoglyph_normalized_match: false,
        reply_to_mismatch: true,
        auth_failures: authFailures,
        details: `Sender domain ${phase1.sender_domain} is approved, but Reply-To routes to external domain ${phase1.reply_to_domain}.`,
      };
    } else if (
      closest.homoglyphMatch ||
      hasNonAsciiHomoglyph(phase1.sender_domain)
    ) {
      domainMismatch = {
        status: "homoglyph_attack",
        sender_domain: phase1.sender_domain,
        reply_to_domain: phase1.reply_to_domain || null,
        closest_approved_domain: closest.approvedDomain,
        edit_distance: closest.editDistance,
        homoglyph_normalized_match: true,
        reply_to_mismatch: replyToMismatch,
        auth_failures: authFailures,
        details: `Confusable / homoglyph domain ${phase1.sender_domain} mimics ${vendor.name}'s approved domain ${closest.approvedDomain}.`,
      };
    } else if (closest.editDistance !== null && closest.editDistance <= 2) {
      domainMismatch = {
        status: "lookalike_typosquat",
        sender_domain: phase1.sender_domain,
        reply_to_domain: phase1.reply_to_domain || null,
        closest_approved_domain: closest.approvedDomain,
        edit_distance: closest.editDistance,
        homoglyph_normalized_match: false,
        reply_to_mismatch: replyToMismatch,
        auth_failures: authFailures,
        details: `Typosquatted domain ${phase1.sender_domain} is within edit distance ${closest.editDistance} of approved domain ${closest.approvedDomain}.`,
      };
    } else if (FREE_WEBMAIL_DOMAINS.has(phase1.sender_domain)) {
      domainMismatch = {
        status: "free_webmail_impersonation",
        sender_domain: phase1.sender_domain,
        reply_to_domain: phase1.reply_to_domain || null,
        closest_approved_domain: vendor.approved_domains[0] ?? null,
        edit_distance: closest.editDistance,
        homoglyph_normalized_match: false,
        reply_to_mismatch: replyToMismatch,
        auth_failures: authFailures,
        details: `Sender claims to represent ${vendor.name} using free webmail provider ${phase1.sender_domain}.`,
      };
    } else {
      domainMismatch = {
        status: "unauthorized_domain",
        sender_domain: phase1.sender_domain,
        reply_to_domain: phase1.reply_to_domain || null,
        closest_approved_domain: closest.approvedDomain,
        edit_distance: closest.editDistance,
        homoglyph_normalized_match: false,
        reply_to_mismatch: replyToMismatch,
        auth_failures: authFailures,
        details: `Domain ${phase1.sender_domain} is not in ${vendor.name}'s approved domains (${vendor.approved_domains.join(", ")}).`,
      };
    }
  } else {
    const closestAny = findClosestApprovedDomain(phase1.sender_domain, vendors);
    const isCloseToKnown =
      closestAny.homoglyphMatch ||
      (closestAny.editDistance !== null && closestAny.editDistance <= 2);

    domainMismatch = {
      status: isCloseToKnown
        ? closestAny.homoglyphMatch
          ? "homoglyph_attack"
          : "lookalike_typosquat"
        : replyToMismatch
        ? "reply_to_mismatch"
        : "unknown_vendor_domain",
      sender_domain: phase1.sender_domain,
      reply_to_domain: phase1.reply_to_domain || null,
      closest_approved_domain: closestAny.approvedDomain,
      edit_distance: closestAny.editDistance,
      homoglyph_normalized_match: closestAny.homoglyphMatch,
      reply_to_mismatch: replyToMismatch,
      auth_failures: authFailures,
      details: isCloseToKnown
        ? `Domain ${phase1.sender_domain} closely mimics known vendor domain ${closestAny.approvedDomain}.`
        : `Sender domain ${phase1.sender_domain} does not belong to any registered vendor in the database.`,
    };
  }

  // IBAN verification (mask full IBANs in detail strings for privacy)
  const rawIban = phase1.extracted_financials.iban;
  let ibanMismatch: IbanMismatchResult;
  if (!rawIban) {
    ibanMismatch = {
      status: "no_iban_present",
      extracted_iban: null,
      checksum_valid: null,
      verified_ibans: vendor?.verified_ibans.map(maskIban) ?? [],
      details: "No IBAN account identifier extracted from email body or subject.",
    };
  } else {
    const normIban = normalizeIban(rawIban);
    const maskedExtracted = maskIban(normIban);
    const checksumValid = validateIbanChecksum(normIban);
    const verifiedList = (vendor?.verified_ibans ?? []).map(normalizeIban);

    if (!checksumValid) {
      ibanMismatch = {
        status: "invalid_iban_checksum",
        extracted_iban: normIban,
        checksum_valid: false,
        verified_ibans: vendor?.verified_ibans.map(maskIban) ?? [],
        details: `Extracted IBAN ${maskedExtracted} fails ISO 7064 Mod-97 checksum validation.`,
      };
    } else if (vendor && verifiedList.length > 0 && verifiedList.includes(normIban)) {
      ibanMismatch = {
        status: "verified_iban_match",
        extracted_iban: normIban,
        checksum_valid: true,
        verified_ibans: vendor.verified_ibans.map(maskIban),
        details: `Extracted IBAN ${maskedExtracted} passes Mod-97 checksum and matches ${vendor.name}'s verified IBAN on file.`,
      };
    } else if (vendor && verifiedList.length > 0) {
      ibanMismatch = {
        status: "iban_mismatch",
        extracted_iban: normIban,
        checksum_valid: true,
        verified_ibans: vendor.verified_ibans.map(maskIban),
        details: `CRITICAL: Extracted IBAN ${maskedExtracted} does NOT match ${vendor.name}'s verified IBAN(s) on file.`,
      };
    } else if (vendor) {
      ibanMismatch = {
        status: "unverified_vendor_iban",
        extracted_iban: normIban,
        checksum_valid: true,
        verified_ibans: [],
        details: `Valid IBAN ${maskedExtracted} supplied for ${vendor.name}, which has no verified IBANs registered yet. Escalating for manual verification.`,
      };
    } else {
      ibanMismatch = {
        status: "unverified_vendor_iban",
        extracted_iban: normIban,
        checksum_valid: true,
        verified_ibans: [],
        details: `Valid IBAN ${maskedExtracted} supplied by an unregistered or unverified sender.`,
      };
    }
  }

  const urlsInspected = inspectEmailUrlsStatic(
    input?.subject ?? "",
    input?.body_text ?? "",
    input?.html_body,
    vendors
  );
  const attachmentsMetadata = inspectAttachmentMetadata(input?.attachments);

  const amountExceedsAutoLimit = Boolean(
    vendor &&
      phase1.extracted_financials.amount !== null &&
      phase1.extracted_financials.amount > vendor.max_auto_approve_amount
  );

  const deterministicFlags: string[] = [];
  if (execImpersonation.detected) {
    deterministicFlags.push("EXECUTIVE_IMPERSONATION");
  }
  if (
    domainMismatch.status === "lookalike_typosquat" ||
    domainMismatch.status === "homoglyph_attack"
  ) {
    deterministicFlags.push("LOOKALIKE_DOMAIN");
  } else if (domainMismatch.status === "free_webmail_impersonation") {
    deterministicFlags.push("FREE_WEBMAIL_IMPERSONATION");
  } else if (domainMismatch.status === "unauthorized_domain") {
    deterministicFlags.push("UNAUTHORIZED_VENDOR_DOMAIN");
  }
  if (replyToMismatch) {
    deterministicFlags.push("REPLY_TO_MISMATCH");
  }
  if (authFailures.length > 0) {
    deterministicFlags.push(`AUTH_FAILURE:${authFailures.join(",")}`);
  }
  if (
    phase1.auth_results.verification_source !== "gateway_verified"
  ) {
    deterministicFlags.push("AUTH_NOT_GATEWAY_VERIFIED");
  }
  if (ibanMismatch.status === "iban_mismatch") {
    deterministicFlags.push("IBAN_MISMATCH");
  } else if (ibanMismatch.status === "invalid_iban_checksum") {
    deterministicFlags.push("INVALID_IBAN_CHECKSUM");
  }
  if (amountExceedsAutoLimit) {
    deterministicFlags.push("EXCEEDS_VENDOR_AUTO_APPROVAL_LIMIT");
  }
  if (urlsInspected.high_risk_count > 0) {
    deterministicFlags.push("HIGH_RISK_LINK_DETECTED");
  }
  if (attachmentsMetadata.high_risk_count > 0) {
    deterministicFlags.push("HIGH_RISK_ATTACHMENT_METADATA");
  }

  const vendorVerification: VendorVerificationResult = {
    matched: Boolean(vendor),
    match_type: matchType,
    matched_vendor_id: vendor?.id ?? null,
    matched_vendor_name: vendor?.name ?? null,
    confidence,
    approved_domains: vendor?.approved_domains ?? [],
    verified_ibans: vendor?.verified_ibans.map(maskIban) ?? [],
    amount_exceeds_auto_limit: amountExceedsAutoLimit,
    max_auto_approve_amount: vendor?.max_auto_approve_amount ?? null,
    executive_impersonation: execImpersonation,
  };

  return {
    matched_vendor: vendor,
    vendor_verification: vendorVerification,
    domain_mismatch: domainMismatch,
    iban_mismatch: ibanMismatch,
    urls_inspected: urlsInspected,
    attachments_metadata: attachmentsMetadata,
    deterministic_flags: deterministicFlags,
  };
}
