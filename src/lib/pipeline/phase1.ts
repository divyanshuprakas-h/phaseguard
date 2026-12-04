import { createHash } from "crypto";
import { z } from "zod";
import { findDuplicateEmail } from "../db";
import { invokeSecurityModel } from "../ai/providers";
import { extractFinancialSignalsDeterministic, validateIbanChecksum } from "../security/iban";
import { extractDomain } from "../security/domains";
import { redactSensitiveTextForAi } from "../security/privacy";
import type {
  AuthEvidenceSource,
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

const THREAT_CLASSIFICATIONS = [
  "verified_legitimate",
  "vendor_impersonation",
  "ceo_impersonation",
  "lookalike_domain",
  "iban_fraud",
  "fake_invoice",
  "urgent_social_engineering",
  "suspicious_anomaly",
] as const;

export const ModelAResponseSchema = z.object({
  claimed_vendor: z.string().nullable().optional(),
  claimed_executive: z.string().nullable().optional(),
  invoice_number: z.string().nullable().optional(),
  amount: z.number().finite().nonnegative().nullable().optional(),
  currency: z.string().max(10).nullable().optional(),
  due_date: z.string().nullable().optional(),
  iban: z.string().nullable().optional(),
  swift_bic: z.string().nullable().optional(),
  bank_name: z.string().nullable().optional(),
  is_bank_change_request: z.boolean().optional(),
  urgency_tactics: z.array(z.string()).max(20).optional(),
  requested_action: z.string().max(300).optional(),
  intent: z.string().max(200).optional(),
  summary: z.string().max(1000).optional(),
  initial_risk_score: z.number().finite(),
  initial_classification: z.enum(THREAT_CLASSIFICATIONS),
  indicators: z.array(z.string()).max(25).optional(),
  confidence: z.number().finite().optional(),
});

function buildContentHash(senderEmail: string, subject: string, bodyText: string): string {
  const normalized = [
    senderEmail.trim().toLowerCase(),
    subject.trim().toLowerCase().replace(/\s+/g, " "),
    bodyText.trim().toLowerCase().replace(/\s+/g, " "),
  ].join("|");
  return createHash("sha256").update(normalized).digest("hex");
}

export function normalizeAuthEvidence(input: IncomingEmailInput): AuthResults {
  const mode: AuthEvidenceSource =
    input.auth_evidence_mode ??
    (input.source === "manual_ingest" || input.source === "simulator"
      ? "unverified_manual"
      : "not_available");

  // Manual user submissions can NEVER self-assert "pass" as authoritative evidence.
  if (mode === "unverified_manual") {
    return {
      spf: "unverified",
      dkim: "unverified",
      dmarc: "unverified",
      verification_source: "unverified_manual",
      trusted_gateway_host: null,
      note: "Manual submission: SPF/DKIM/DMARC not verified by a trusted mail gateway.",
    };
  }

  if (mode === "not_available" || !input.auth_results) {
    return {
      spf: "none",
      dkim: "none",
      dmarc: "none",
      verification_source: "not_available",
      trusted_gateway_host: null,
      note: "No mail authentication evidence available.",
    };
  }

  return {
    spf: input.auth_results.spf ?? "none",
    dkim: input.auth_results.dkim ?? "none",
    dmarc: input.auth_results.dmarc ?? "none",
    verification_source: mode,
    trusted_gateway_host: input.auth_results.trusted_gateway_host ?? null,
    note:
      mode === "gateway_verified"
        ? `Verified by trusted mail gateway (${input.auth_results.trusted_gateway_host ?? "configured gateway"}).`
        : "Supplied by upstream scanner/relay without trusted gateway signature boundary.",
  };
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
          }${deterministicFin.iban ? " referencing an IBAN account" : ""}.`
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

export function validateAndNormalizeModelAResponse(
  rawData: unknown,
  deterministicFin: ReturnType<typeof extractFinancialSignalsDeterministic>,
  fallbackInput: IncomingEmailInput,
  provider: string,
  model: string
): {
  valid: boolean;
  claimed_vendor: string;
  extracted_financials: ExtractedFinancials;
  model_a_analysis: ModelAAnalysis;
} {
  const parsed = ModelAResponseSchema.safeParse(rawData);
  if (!parsed.success) {
    const fallback = heuristicModelAExtraction(
      fallbackInput,
      deterministicFin,
      "Model A output failed schema validation; fell back to deterministic extractor",
      "Deterministic Security Engine",
      "heuristic-extractor-v1"
    );
    return {
      valid: false,
      claimed_vendor: fallback.claimed_vendor ?? "",
      extracted_financials: fallback.financials,
      model_a_analysis: fallback.analysis,
    };
  }

  const d = parsed.data;
  // Deterministic IBAN extraction remains authoritative over redacted AI text
  const rawIban =
    deterministicFin.iban ??
    (d.iban && d.iban.trim() && !d.iban.includes("•")
      ? d.iban.replace(/[^a-zA-Z0-9]/g, "").toUpperCase()
      : null);

  const extractedFinancials: ExtractedFinancials = {
    invoice_number: d.invoice_number ?? deterministicFin.invoice_number,
    amount: d.amount ?? deterministicFin.amount,
    currency: d.currency ? d.currency.toUpperCase() : deterministicFin.currency,
    due_date: d.due_date ?? null,
    iban: rawIban,
    iban_valid_checksum: rawIban ? validateIbanChecksum(rawIban) : null,
    swift_bic: d.swift_bic ? d.swift_bic.toUpperCase() : deterministicFin.swift_bic,
    bank_name: d.bank_name ?? null,
    is_bank_change_request: Boolean(
      d.is_bank_change_request || deterministicFin.is_bank_change_request
    ),
    urgency_tactics: Array.from(
      new Set([...(d.urgency_tactics ?? []), ...deterministicFin.urgency_tactics])
    ),
    requested_action: d.requested_action ?? "Review email communication",
  };

  const claimedVendor = d.claimed_vendor?.trim() ?? "";

  return {
    valid: true,
    claimed_vendor: claimedVendor,
    extracted_financials: extractedFinancials,
    model_a_analysis: {
      provider,
      model,
      mode: "live_llm",
      claimed_vendor: claimedVendor || null,
      claimed_executive: d.claimed_executive ?? null,
      intent: d.intent ?? "unknown",
      summary: d.summary ?? "AI Model A completed semantic extraction.",
      initial_risk_score: Math.min(
        100,
        Math.max(0, Math.round(d.initial_risk_score))
      ),
      initial_classification: d.initial_classification,
      indicators: d.indicators ?? [],
      confidence: Math.min(1, Math.max(0, d.confidence ?? 0.85)),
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
  const messageId = input.message_id?.trim() || `pg-${contentHash.slice(0, 20)}`;

  if (!options?.allowDuplicate) {
    const existing = await findDuplicateEmail(messageId, contentHash);
    if (existing) {
      return {
        is_duplicate: true,
        existing_email: existing,
        message_id: messageId,
        content_hash: contentHash,
        sender_name: existing.sender_name,
        sender_email: existing.sender_email,
        sender_domain: existing.sender_domain,
        reply_to_email: existing.reply_to_email,
        reply_to_domain: existing.reply_to_domain,
        auth_results: existing.auth_results,
        claimed_vendor: existing.claimed_vendor,
        extracted_financials: existing.extracted_financials,
        model_a_analysis: existing.model_a_analysis,
      };
    }
  }

  const authResults = normalizeAuthEvidence(input);
  const deterministicFin = extractFinancialSignalsDeterministic(
    input.subject,
    input.body_text
  );

  const systemPrompt = `You are PhaseGuard AI Model A, an expert Business Email Compromise (BEC) entity extractor and threat analyst.
Analyze the incoming email (with sensitive account digits redacted) and return ONLY a JSON object with exact keys:
{
  "claimed_vendor": string | null,
  "claimed_executive": string | null,
  "invoice_number": string | null,
  "amount": number | null,
  "currency": string | null,
  "due_date": string | null,
  "iban": string | null,
  "swift_bic": string | null,
  "bank_name": string | null,
  "is_bank_change_request": boolean,
  "urgency_tactics": string[],
  "requested_action": string,
  "intent": string,
  "summary": string,
  "initial_risk_score": number,
  "initial_classification": "verified_legitimate" | "vendor_impersonation" | "ceo_impersonation" | "lookalike_domain" | "iban_fraud" | "fake_invoice" | "urgent_social_engineering" | "suspicious_anomaly",
  "indicators": string[],
  "confidence": number
}`;

  const userPrompt = JSON.stringify({
    sender_name: input.sender_name ?? "",
    sender_email: senderEmail,
    reply_to_email: replyToEmail || null,
    auth_results: authResults,
    subject: redactSensitiveTextForAi(input.subject, 300),
    body_text: redactSensitiveTextForAi(input.body_text, 6000),
    deterministic_hints: {
      invoice_number: deterministicFin.invoice_number,
      amount: deterministicFin.amount,
      currency: deterministicFin.currency,
      has_iban: Boolean(deterministicFin.iban),
      iban_valid_checksum: deterministicFin.iban_valid_checksum,
      is_bank_change_request: deterministicFin.is_bank_change_request,
      urgency_tactics: deterministicFin.urgency_tactics,
    },
  });

  const llmRes = await invokeSecurityModel({
    role: "model_a",
    preferredModel: preferredModelA,
    systemPrompt,
    userPrompt,
  });

  if (llmRes.ok && llmRes.data) {
    const normalized = validateAndNormalizeModelAResponse(
      llmRes.data,
      deterministicFin,
      input,
      llmRes.provider,
      llmRes.model
    );
    return {
      is_duplicate: false,
      existing_email: null,
      message_id: messageId,
      content_hash: contentHash,
      sender_name: input.sender_name?.trim() ?? "",
      sender_email: senderEmail,
      sender_domain: senderDomain,
      reply_to_email: replyToEmail,
      reply_to_domain: replyToDomain,
      auth_results: authResults,
      claimed_vendor: normalized.claimed_vendor,
      extracted_financials: normalized.extracted_financials,
      model_a_analysis: normalized.model_a_analysis,
    };
  }

  const fallback = heuristicModelAExtraction(
    input,
    deterministicFin,
    llmRes.error,
    llmRes.provider,
    llmRes.model
  );

  return {
    is_duplicate: false,
    existing_email: null,
    message_id: messageId,
    content_hash: contentHash,
    sender_name: input.sender_name?.trim() ?? "",
    sender_email: senderEmail,
    sender_domain: senderDomain,
    reply_to_email: replyToEmail,
    reply_to_domain: replyToDomain,
    auth_results: authResults,
    claimed_vendor: fallback.claimed_vendor ?? "",
    extracted_financials: fallback.financials,
    model_a_analysis: fallback.analysis,
  };
}
