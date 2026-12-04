import { z } from "zod";
import { invokeSecurityModel } from "../ai/providers";
import { redactSensitiveTextForAi } from "../security/privacy";
import type {
  CrossModelStatus,
  FinalDecision,
  IncomingEmailInput,
  ModelBAudit,
  ThreatClassification,
} from "../types";
import type { Phase1Result } from "./phase1";
import type { Phase2Result } from "./phase2";

const AUDIT_VERDICTS = [
  "verified",
  "suspicious",
  "quarantined",
  "pending_review",
] as const;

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

export const ModelBResponseSchema = z.object({
  agrees_with_model_a: z.boolean().optional(),
  audit_verdict: z.enum(AUDIT_VERDICTS),
  calibrated_risk_score: z.number().finite(),
  calibrated_classification: z.enum(THREAT_CLASSIFICATIONS),
  discrepancies: z.array(z.string()).max(25).optional(),
  social_engineering_tactics: z.array(z.string()).max(25).optional(),
  reasoning: z.string().max(1500).optional(),
  confidence: z.number().finite().optional(),
});

function getModelFamily(model: string): string {
  const lower = model.trim().toLowerCase();
  if (lower.startsWith("claude")) return "anthropic";
  if (lower.startsWith("gemini")) return "google";
  if (/^(gpt|o1|o3|o4)/.test(lower)) return "openai";
  return lower;
}

export function determineCrossModelStatus(
  phase1: Phase1Result,
  modelBMode: "live_llm" | "deterministic_fallback",
  modelBProvider: string,
  modelBModel: string
): CrossModelStatus {
  if (
    phase1.model_a_analysis.mode !== "live_llm" ||
    modelBMode !== "live_llm"
  ) {
    return "deterministic_fallback";
  }

  const famA = getModelFamily(phase1.model_a_analysis.model);
  const famB = getModelFamily(modelBModel);
  // True cross-model independence requires distinct direct API providers AND distinct model families.
  // Routing multiple models through one single gateway broker counts as single_provider_or_same_family.
  if (
    phase1.model_a_analysis.provider !== modelBProvider &&
    phase1.model_a_analysis.provider !== "Neon AI Gateway" &&
    modelBProvider !== "Neon AI Gateway" &&
    famA !== famB
  ) {
    return "independent_live";
  }
  return "single_provider_or_same_family";
}

function deterministicModelBAudit(
  phase1: Phase1Result,
  phase2: Phase2Result,
  fallbackReason: string | undefined,
  provider: string,
  model: string
): ModelBAudit {
  let score = phase1.model_a_analysis.initial_risk_score;
  const discrepancies: string[] = [];
  const tactics = [...phase1.extracted_financials.urgency_tactics];

  if (phase2.vendor_verification.executive_impersonation.detected) {
    score = Math.max(score, 94);
    if (phase1.model_a_analysis.initial_classification !== "ceo_impersonation") {
      discrepancies.push(
        "Escalated to CEO/Executive Impersonation after verifying internal executive directory mismatch."
      );
    }
  }

  if (
    phase2.domain_mismatch.status === "lookalike_typosquat" ||
    phase2.domain_mismatch.status === "homoglyph_attack"
  ) {
    score = Math.max(score, 92);
    if (phase1.model_a_analysis.initial_risk_score < 70) {
      discrepancies.push(
        `Deterministic domain forensics detected ${phase2.domain_mismatch.status} against ${phase2.domain_mismatch.closest_approved_domain}.`
      );
    }
  }

  if (phase2.iban_mismatch.status === "iban_mismatch") {
    score = Math.max(score, 90);
    if (phase1.model_a_analysis.initial_risk_score < 70) {
      discrepancies.push(
        "Flagged unauthorized IBAN modification differing from verified vendor bank record."
      );
    }
  } else if (phase2.iban_mismatch.status === "invalid_iban_checksum") {
    score = Math.max(score, 78);
    discrepancies.push("Extracted IBAN fails ISO 7064 Mod-97 checksum validation.");
  }

  if (phase2.domain_mismatch.status === "free_webmail_impersonation") {
    score = Math.max(score, 84);
  } else if (phase2.domain_mismatch.status === "unauthorized_domain") {
    const hasFinancial =
      phase1.extracted_financials.amount !== null ||
      phase1.extracted_financials.iban !== null ||
      phase1.extracted_financials.is_bank_change_request;
    score = Math.max(score, hasFinancial ? 64 : 34);
  }

  if (phase2.domain_mismatch.reply_to_mismatch) {
    score = Math.max(score, 68);
    tactics.push("reply_to_redirection");
  }

  if (phase2.urls_inspected.high_risk_count > 0) {
    score = Math.max(score, 76);
    discrepancies.push(phase2.urls_inspected.summary);
  }

  if (phase2.attachments_metadata.high_risk_count > 0) {
    score = Math.max(score, 85);
    discrepancies.push(phase2.attachments_metadata.summary);
  }

  if (phase2.domain_mismatch.auth_failures.length > 0) {
    const hasFinancial =
      phase1.extracted_financials.amount !== null ||
      phase1.extracted_financials.iban !== null ||
      phase1.extracted_financials.is_bank_change_request;
    score = hasFinancial
      ? Math.min(100, score + 15)
      : Math.max(34, Math.min(39, score + 8));
  }

  // Only mitigate false positives when domain, IBAN, AND gateway-verified auth all verify cleanly
  const hasGatewayVerifiedPass =
    phase1.auth_results.verification_source === "gateway_verified" &&
    phase1.auth_results.spf === "pass" &&
    phase1.auth_results.dkim === "pass" &&
    phase1.auth_results.dmarc === "pass";

  if (
    phase2.domain_mismatch.status === "verified_match" &&
    (phase2.iban_mismatch.status === "verified_iban_match" ||
      phase2.iban_mismatch.status === "no_iban_present") &&
    phase2.domain_mismatch.auth_failures.length === 0 &&
    phase2.urls_inspected.high_risk_count === 0 &&
    phase2.attachments_metadata.high_risk_count === 0 &&
    !phase2.vendor_verification.executive_impersonation.detected &&
    !phase1.extracted_financials.is_bank_change_request
  ) {
    if (hasGatewayVerifiedPass && phase1.model_a_analysis.initial_risk_score >= 45) {
      discrepancies.push(
        "Calibrated risk downward: sender domain, gateway-verified auth headers, and vendor IBAN match verified records."
      );
      score = Math.min(
        score,
        phase2.vendor_verification.amount_exceeds_auto_limit ? 48 : 16
      );
    } else if (!hasGatewayVerifiedPass) {
      // Without gateway-verified auth, keep score below quarantine when vendor + IBAN match,
      // but do not claim gateway-verified calibration.
      score = Math.min(
        score,
        phase2.vendor_verification.amount_exceeds_auto_limit ? 52 : 24
      );
    } else {
      score = Math.min(
        score,
        phase2.vendor_verification.amount_exceeds_auto_limit ? 48 : 16
      );
    }
  } else if (
    phase2.vendor_verification.amount_exceeds_auto_limit &&
    phase2.domain_mismatch.status === "verified_match"
  ) {
    score = Math.max(score, 48);
    discrepancies.push(
      `Invoice amount (${phase1.extracted_financials.amount}) exceeds vendor auto-approval threshold (${phase2.vendor_verification.max_auto_approve_amount}).`
    );
  } else if (
    !phase2.vendor_verification.matched &&
    (phase1.extracted_financials.amount !== null || phase1.extracted_financials.iban !== null)
  ) {
    score = Math.max(score, 58);
  }

  let classification: ThreatClassification = "verified_legitimate";
  if (phase2.vendor_verification.executive_impersonation.detected) {
    classification = "ceo_impersonation";
  } else if (
    phase2.domain_mismatch.status === "lookalike_typosquat" ||
    phase2.domain_mismatch.status === "homoglyph_attack"
  ) {
    classification = "lookalike_domain";
  } else if (
    phase2.iban_mismatch.status === "iban_mismatch" ||
    phase2.iban_mismatch.status === "invalid_iban_checksum" ||
    (phase1.extracted_financials.is_bank_change_request && score >= 50)
  ) {
    classification = "iban_fraud";
  } else if (
    phase2.domain_mismatch.status === "free_webmail_impersonation" ||
    phase2.domain_mismatch.status === "unauthorized_domain"
  ) {
    classification = "vendor_impersonation";
  } else if (tactics.length >= 2 && score >= 60) {
    classification = "urgent_social_engineering";
  } else if (
    !phase2.vendor_verification.matched &&
    phase1.extracted_financials.invoice_number &&
    score >= 55 &&
    (tactics.length > 0 ||
      phase2.domain_mismatch.reply_to_mismatch ||
      phase2.domain_mismatch.auth_failures.length > 0 ||
      phase2.urls_inspected.high_risk_count > 0 ||
      phase1.model_a_analysis.initial_classification === "fake_invoice")
  ) {
    classification = "fake_invoice";
  } else if (score >= 40) {
    classification = "suspicious_anomaly";
  }

  let verdict: FinalDecision = "verified";
  if (score >= 75) {
    verdict = "quarantined";
  } else if (score >= 42) {
    verdict = "pending_review";
  } else if (score >= 28) {
    verdict = "suspicious";
  }

  const agrees =
    Math.abs(score - phase1.model_a_analysis.initial_risk_score) <= 20 &&
    classification === phase1.model_a_analysis.initial_classification;

  const reasoningParts: string[] = [];
  if (phase2.vendor_verification.executive_impersonation.detected) {
    reasoningParts.push(
      phase2.vendor_verification.executive_impersonation.reason ??
        "Executive identity spoofed."
    );
  }
  reasoningParts.push(phase2.domain_mismatch.details);
  if (phase2.iban_mismatch.status !== "no_iban_present") {
    reasoningParts.push(phase2.iban_mismatch.details);
  }
  if (phase2.urls_inspected.high_risk_count > 0) {
    reasoningParts.push(phase2.urls_inspected.summary);
  }
  if (phase2.attachments_metadata.high_risk_count > 0) {
    reasoningParts.push(phase2.attachments_metadata.summary);
  }
  if (phase2.vendor_verification.amount_exceeds_auto_limit) {
    reasoningParts.push(
      `Requested amount exceeds vendor auto-approval ceiling (${phase2.vendor_verification.max_auto_approve_amount}).`
    );
  }

  return {
    provider,
    model,
    mode: "deterministic_fallback",
    cross_model_status: "deterministic_fallback",
    fallback_reason: fallbackReason,
    agrees_with_model_a: agrees,
    audit_verdict: verdict,
    calibrated_risk_score: Math.min(100, Math.max(0, Math.round(score))),
    calibrated_classification: classification,
    discrepancies,
    social_engineering_tactics: Array.from(new Set(tactics)),
    reasoning: reasoningParts.join(" "),
    confidence: 0.91,
  };
}

const CONFIRMED_HIGH_RISK_FLAGS = new Set([
  "EXECUTIVE_IMPERSONATION",
  "LOOKALIKE_DOMAIN",
  "FREE_WEBMAIL_IMPERSONATION",
  "IBAN_MISMATCH",
  "INVALID_IBAN_CHECKSUM",
  "HIGH_RISK_ATTACHMENT_METADATA",
]);

export function validateAndMergeModelBAudit(
  rawData: unknown,
  phase1: Phase1Result,
  phase2: Phase2Result,
  provider: string,
  model: string
): ModelBAudit {
  const baseDeterministic = deterministicModelBAudit(
    phase1,
    phase2,
    undefined,
    provider,
    model
  );

  const parsed = ModelBResponseSchema.safeParse(rawData);
  if (!parsed.success) {
    return {
      ...baseDeterministic,
      provider: "Deterministic Security Engine",
      model: "audit-validator-fallback-v1",
      mode: "deterministic_fallback",
      cross_model_status: "deterministic_fallback",
      fallback_reason: "Model B output failed strict schema validation; fell back safely.",
    };
  }

  const d = parsed.data;
  const llmScore = Math.min(100, Math.max(0, Math.round(d.calibrated_risk_score)));

  const hasConfirmedDeterministicThreat = phase2.deterministic_flags.some((f) =>
    CONFIRMED_HIGH_RISK_FLAGS.has(f)
  );
  const hasModerateDeterministicEscalation =
    phase2.vendor_verification.amount_exceeds_auto_limit ||
    phase2.urls_inspected.high_risk_count > 0 ||
    phase2.domain_mismatch.reply_to_mismatch ||
    phase2.domain_mismatch.auth_failures.length > 0;

  // Deterministic hard guardrails prevent any AI hallucinated leniency on confirmed threats
  const enforcedScore = hasConfirmedDeterministicThreat
    ? Math.max(llmScore, baseDeterministic.calibrated_risk_score, 75)
    : hasModerateDeterministicEscalation
    ? Math.max(llmScore, baseDeterministic.calibrated_risk_score)
    : llmScore;

  let auditVerdict: FinalDecision = d.audit_verdict;
  if (hasConfirmedDeterministicThreat || enforcedScore >= 75) {
    auditVerdict = "quarantined";
  } else if (
    hasModerateDeterministicEscalation &&
    auditVerdict === "verified" &&
    baseDeterministic.audit_verdict !== "verified"
  ) {
    auditVerdict = baseDeterministic.audit_verdict;
  }

  const crossModelStatus = determineCrossModelStatus(
    phase1,
    "live_llm",
    provider,
    model
  );

  const calibratedClassification = hasConfirmedDeterministicThreat
    ? baseDeterministic.calibrated_classification
    : auditVerdict === "verified" && d.calibrated_classification !== "verified_legitimate"
    ? "verified_legitimate"
    : d.calibrated_classification;

  return {
    provider,
    model,
    mode: "live_llm",
    cross_model_status: crossModelStatus,
    agrees_with_model_a:
      d.agrees_with_model_a ?? baseDeterministic.agrees_with_model_a,
    audit_verdict: auditVerdict,
    calibrated_risk_score: Math.round(enforcedScore),
    calibrated_classification: calibratedClassification,
    discrepancies: d.discrepancies ?? baseDeterministic.discrepancies,
    social_engineering_tactics:
      d.social_engineering_tactics ?? baseDeterministic.social_engineering_tactics,
    reasoning:
      d.reasoning && d.reasoning.trim()
        ? d.reasoning.trim()
        : baseDeterministic.reasoning,
    confidence: Math.min(1, Math.max(0, d.confidence ?? 0.9)),
  };
}

export async function runPhase3CrossModelReflection(
  input: IncomingEmailInput,
  phase1: Phase1Result,
  phase2: Phase2Result,
  preferredModelB: string
): Promise<ModelBAudit> {
  const systemPrompt = `You are PhaseGuard AI Model B, an independent adversarial security auditor performing a Cross-Model Reflection Loop.
Your role is to critically audit AI Model A's assessment against deterministic vendor database evidence, domain forensics, IBAN checksum results, URL inspection, and attachment metadata.
Never ignore deterministic flags (executive impersonation, lookalike domains, IBAN mismatches, unverified auth).
Respond ONLY with a single JSON object with exact keys:
{
  "agrees_with_model_a": boolean,
  "audit_verdict": "verified" | "suspicious" | "quarantined" | "pending_review",
  "calibrated_risk_score": number,
  "calibrated_classification": "verified_legitimate" | "vendor_impersonation" | "ceo_impersonation" | "lookalike_domain" | "iban_fraud" | "fake_invoice" | "urgent_social_engineering" | "suspicious_anomaly",
  "discrepancies": string[],
  "social_engineering_tactics": string[],
  "reasoning": string,
  "confidence": number
}`;

  const userPrompt = JSON.stringify({
    email: {
      sender_name: input.sender_name ?? "",
      sender_email: phase1.sender_email,
      reply_to_email: phase1.reply_to_email || null,
      auth_results: phase1.auth_results,
      subject: redactSensitiveTextForAi(input.subject, 300),
      body_text: redactSensitiveTextForAi(input.body_text, 6000),
    },
    extracted_financials: {
      ...phase1.extracted_financials,
      iban: phase1.extracted_financials.iban ? "[REDACTED_IBAN]" : null,
    },
    model_a_analysis: phase1.model_a_analysis,
    deterministic_db_verification: {
      vendor_verification: phase2.vendor_verification,
      domain_mismatch: phase2.domain_mismatch,
      iban_mismatch: {
        ...phase2.iban_mismatch,
        extracted_iban: phase2.iban_mismatch.extracted_iban ? "[REDACTED_IBAN]" : null,
      },
      urls_inspected: phase2.urls_inspected,
      attachments_metadata: phase2.attachments_metadata,
      deterministic_flags: phase2.deterministic_flags,
    },
  });

  const llmRes = await invokeSecurityModel({
    role: "model_b",
    preferredModel: preferredModelB,
    systemPrompt,
    userPrompt,
  });

  if (llmRes.ok && llmRes.data) {
    return validateAndMergeModelBAudit(
      llmRes.data,
      phase1,
      phase2,
      llmRes.provider,
      llmRes.model
    );
  }

  return deterministicModelBAudit(
    phase1,
    phase2,
    llmRes.error,
    llmRes.provider,
    llmRes.model
  );
}
