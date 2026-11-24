import { createHash } from "crypto";
import { findDuplicateEmail } from "../db";
import { invokeSecurityModel } from "../ai/providers";
import { extractFinancialSignalsDeterministic, validateIbanChecksum } from "../security/iban";
import { extractDomain } from "../security/domains";
import type {
  AuthResults,
  EmailRecord,
  ExtractedFinancials,
  IncomingEmailInput,
  ModelAAnalysis,
  ThreatClassification,
} from "../types";

export interface Phase1Result {
  is_duplicate: boolean;
  existing_email: EmailRecord | null;
  message_id: string;
  content_hash: string;
  sender_name: string;
  sender_email: string;
  sender_domain: string;
  reply_to_email: string;
  reply_to_domain: string;
  auth_results: AuthResults;
  claimed_vendor: string;
  extracted_financials: ExtractedFinancials;
  model_a_analysis: ModelAAnalysis;
}

function buildContentHash(senderEmail: string, subject: string, bodyText: string): string {
  const normalized = [
    senderEmail.trim().toLowerCase(),
    subject.trim().toLowerCase().replace(/\s+/g, " "),
    bodyText.trim().toLowerCase().replace(/\s+/g, " "),
  ].join("|");
  return createHash("sha256").update(normalized).digest("hex");
}

function heuristicModelAExtraction(
  input: IncomingEmailInput,
  deterministicFin: ReturnType<typeof extractFinancialSignalsDeterministic>,
  fallbackReason?: string,
  provider = "Deterministic Security Engine",
  model = "heuristic-extractor-v1"
): {
  claimed_vendor: string | null;
  claimed_executive: string | null;
  financials: ExtractedFinancials;
  analysis: ModelAAnalysis;
} {
  const combined = `${input.subject}\n${input.body_text}`;

  // Attempt to extract claimed company from signature, subject, or body
  const companyPatterns = [
    /(?:from|on behalf of|team at|regards,?\s*\n[^\n]*\n)\s*([A-Z][A-Za-z0-9&\s.-]{2,45}(?:GmbH|Inc\.?|Ltd\.?|LLP|LLC|Corp\.?|Systems|Logistics|Legal|Cloud|Partners))/i,
    /([A-Z][A-Za-z0-9&\s]{2,35}(?:GmbH|Inc\.?|Ltd\.?|LLP|LLC|Corp\.?))/,
  ];
  let claimedVendor: string | null = null;
  for (const re of companyPatterns) {
    const m = combined.match(re);
    if (m?.[1]) {
      claimedVendor = m[1].trim();
      break;
    }
  }

  // Attempt to extract executive reference
  const execMatch = combined.match(
    /\b(CEO|CFO|Chief Executive|Chief Financial|Sarah Jenkins|Marcus Vance|Priya Nair)\b/i
  );
  const claimedExec = execMatch ? execMatch[1] : null;

  const isFinancialAsk =
    Boolean(deterministicFin.amount) ||
    Boolean(deterministicFin.iban) ||
    Boolean(deterministicFin.invoice_number) ||
    /\b(invoice|payment|wire|remit|iban|bank account|transfer)\b/i.test(combined);

  let initialScore = 12;
  const indicators: string[] = [];

  if (deterministicFin.is_bank_change_request) {
    initialScore += 32;
    indicators.push("Bank account / IBAN modification request detected");
  }
  if (deterministicFin.urgency_tactics.length > 0) {
    initialScore += deterministicFin.urgency_tactics.length * 14;
    indicators.push(
      `Social engineering urgency cues: ${deterministicFin.urgency_tactics.join(", ")}`
    );
  }
  if (claimedExec && /\b(wire|gift|confidential|urgent|transfer|payment)\b/i.test(combined)) {
    initialScore += 28;
    indicators.push("Executive authority combined with urgent financial instruction");
  }
  if (isFinancialAsk && !deterministicFin.invoice_number && deterministicFin.amount) {
    initialScore += 12;
    indicators.push("Payment amount requested without formal invoice reference");
  }

  initialScore = Math.min(98, initialScore);

  let classification: ThreatClassification = "verified_legitimate";
  if (claimedExec && initialScore >= 45) {
    classification = "ceo_impersonation";
  } else if (deterministicFin.is_bank_change_request) {
    classification = "iban_fraud";
  } else if (deterministicFin.urgency_tactics.length >= 2) {
    classification = "urgent_social_engineering";
  } else if (initialScore >= 40) {
    classification = "suspicious_anomaly";
  }

  return {
    claimed_vendor: claimedVendor,
    claimed_executive: claimedExec,
    financials: {
      invoice_number: deterministicFin.invoice_number,
      amount: deterministicFin.amount,
      currency: deterministicFin.currency,
      due_date: null,
      iban: deterministicFin.iban,
      iban_valid_checksum: deterministicFin.iban_valid_checksum,
      swift_bic: deterministicFin.swift_bic,
      bank_name: null,
      is_bank_change_request: deterministicFin.is_bank_change_request,
      urgency_tactics: deterministicFin.urgency_tactics,
      requested_action: isFinancialAsk
        ? deterministicFin.is_bank_change_request
          ? "Update vendor banking details / remit payment"
          : "Process invoice or wire payment"
        : "Informational / general correspondence",
    },
    analysis: {
      provider,
      model,
      mode: "deterministic_fallback",
      fallback_reason: fallbackReason,
      claimed_vendor: claimedVendor,
      claimed_executive: claimedExec,
      intent: isFinancialAsk ? "financial_payment_or_bank_change" : "general_business",
      summary: isFinancialAsk
        ? `Extracted financial request${
            deterministicFin.amount
              ? ` (${deterministicFin.currency ?? ""} ${deterministicFin.amount.toLocaleString()})`
              : ""
          }${deterministicFin.iban ? ` referencing IBAN ${deterministicFin.iban}` : ""}.`
        : "General non-financial correspondence with no bank modification or wire transfer demand.",
      initial_risk_score: initialScore,
      initial_classification: classification,
      indicators:
        indicators.length > 0
          ? indicators
          : ["No overt social engineering urgency or bank-change triggers detected in text"],
      confidence: 0.78,
    },
  };
}

export async function runPhase1DeduplicationAndExtraction(
  input: IncomingEmailInput,
  preferredModelA: string,
  options?: { allowDuplicate?: boolean }
): Promise<Phase1Result> {
  const senderEmail = input.sender_email.trim().toLowerCase();
  const senderDomain = extractDomain(senderEmail);
  const replyToEmail = (input.reply_to_email ?? "").trim().toLowerCase();
  const replyToDomain = replyToEmail ? extractDomain(replyToEmail) : "";
  const contentHash = buildContentHash(senderEmail, input.subject, input.body_text);
  const messageId =
    input.message_id?.trim() ||
    `pg-${contentHash.slice(0, 20)}`;

  // Phase 1A: Deduplication lookup
  if (!options?.allowDuplicate) {
    const existing = await findDuplicateEmail(messageId, contentHash);
    if (existing) {
      return {
        is_duplicate: true,
        existing_email: existing,
