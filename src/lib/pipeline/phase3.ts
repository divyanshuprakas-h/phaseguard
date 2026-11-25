import { invokeSecurityModel } from "../ai/providers";
import type {
  FinalDecision,
  IncomingEmailInput,
  ModelBAudit,
  ThreatClassification,
} from "../types";
import type { Phase1Result } from "./phase1";
import type { Phase2Result } from "./phase2";

function deterministicModelBAudit(
  input: IncomingEmailInput,
  phase1: Phase1Result,
  phase2: Phase2Result,
  fallbackReason: string | undefined,
  provider: string,
  model: string
): ModelBAudit {
  let score = phase1.model_a_analysis.initial_risk_score;
  const discrepancies: string[] = [];
  const tactics = [...phase1.extracted_financials.urgency_tactics];

  // Cross-check Phase 2 deterministic findings against Model A's initial view
  if (phase2.vendor_verification.executive_impersonation.detected) {
    score = Math.max(score, 94);
    if (phase1.model_a_analysis.initial_classification !== "ceo_impersonation") {
      discrepancies.push(
        "Model B escalated to CEO/Executive Impersonation after verifying internal executive directory mismatch."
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
        `Model A scored ${phase1.model_a_analysis.initial_risk_score}, but deterministic domain forensics detected ${phase2.domain_mismatch.status} against ${phase2.domain_mismatch.closest_approved_domain}.`
      );
    }
  }

  if (phase2.iban_mismatch.status === "iban_mismatch") {
    score = Math.max(score, 90);
    if (phase1.model_a_analysis.initial_risk_score < 70) {
      discrepancies.push(
        "Model B flagged unauthorized IBAN modification differing from verified vendor bank record."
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

  if (phase2.domain_mismatch.auth_failures.length > 0) {
    const hasFinancial =
      phase1.extracted_financials.amount !== null ||
      phase1.extracted_financials.iban !== null ||
      phase1.extracted_financials.is_bank_change_request;
    score = hasFinancial
      ? Math.min(100, score + 15)
      : Math.max(34, Math.min(39, score + 8));
  }

  // Mitigate false positives when BOTH domain and IBAN strictly verify
  if (
    phase2.domain_mismatch.status === "verified_match" &&
    (phase2.iban_mismatch.status === "verified_iban_match" ||
      phase2.iban_mismatch.status === "no_iban_present") &&
    phase2.domain_mismatch.auth_failures.length === 0 &&
    !phase2.vendor_verification.executive_impersonation.detected &&
    !phase1.extracted_financials.is_bank_change_request
  ) {
    if (phase1.model_a_analysis.initial_risk_score >= 45) {
      discrepancies.push(
        "Model B calibrated risk downward: sender domain, auth headers, and vendor IBAN match verified records despite brisk language."
      );
    }
    score = Math.min(score, phase2.vendor_verification.amount_exceeds_auto_limit ? 48 : 16);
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
  } else if (phase2.domain_mismatch.status === "free_webmail_impersonation" || phase2.domain_mismatch.status === "unauthorized_domain") {
    classification = "vendor_impersonation";
  } else if (tactics.length >= 2 && score >= 60) {
    classification = "urgent_social_engineering";
  } else if (
    !phase2.vendor_verification.matched &&
    phase1.extracted_financials.invoice_number &&
    score >= 55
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
    reasoningParts.push(phase2.vendor_verification.executive_impersonation.reason ?? "Executive identity spoofed.");
  }
  reasoningParts.push(phase2.domain_mismatch.details);
  if (phase2.iban_mismatch.status !== "no_iban_present") {
    reasoningParts.push(phase2.iban_mismatch.details);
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

export async function runPhase3CrossModelReflection(
  input: IncomingEmailInput,
  phase1: Phase1Result,
  phase2: Phase2Result,
  preferredModelB: string
): Promise<ModelBAudit> {
  const systemPrompt = `You are PhaseGuard AI Model B, an independent adversarial security auditor performing a Cross-Model Reflection Loop.
Your role is to critically audit AI Model A's assessment against deterministic vendor database evidence, domain forensics, and IBAN checksum results.
Challenge Model A if it missed social engineering, typosquatting, or IBAN changes, OR correct Model A if it over-flagged a fully verified vendor communication.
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
      subject: input.subject,
      body_text: input.body_text,
    },
    extracted_financials: phase1.extracted_financials,
    model_a_analysis: phase1.model_a_analysis,
    deterministic_db_verification: {
      vendor_verification: phase2.vendor_verification,
      domain_mismatch: phase2.domain_mismatch,
      iban_mismatch: phase2.iban_mismatch,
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
    const d = llmRes.data;
    const baseDeterministic = deterministicModelBAudit(
      input,
      phase1,
      phase2,
      undefined,
      llmRes.provider,
      llmRes.model
    );

    // Deterministic hard guardrails override any LLM hallucinated leniency
    const llmScore = Math.min(
      100,
      Math.max(0, Number(d.calibrated_risk_score ?? baseDeterministic.calibrated_risk_score))
    );
    const enforcedScore =
      phase2.deterministic_flags.some((f) =>
        [
          "EXECUTIVE_IMPERSONATION",
          "LOOKALIKE_DOMAIN",
          "IBAN_MISMATCH",
          "INVALID_IBAN_CHECKSUM",
        ].includes(f)
      )
        ? Math.max(llmScore, baseDeterministic.calibrated_risk_score)
        : llmScore;

    return {
      provider: llmRes.provider,
      model: llmRes.model,
      mode: "live_llm",
      agrees_with_model_a:
        typeof d.agrees_with_model_a === "boolean"
          ? d.agrees_with_model_a
          : baseDeterministic.agrees_with_model_a,
      audit_verdict:
        enforcedScore >= 75
          ? "quarantined"
          : ((d.audit_verdict as FinalDecision) ?? baseDeterministic.audit_verdict),
      calibrated_risk_score: Math.round(enforcedScore),
      calibrated_classification:
        (d.calibrated_classification as ThreatClassification) ??
        baseDeterministic.calibrated_classification,
      discrepancies: Array.isArray(d.discrepancies)
        ? d.discrepancies.map(String)
        : baseDeterministic.discrepancies,
      social_engineering_tactics: Array.isArray(d.social_engineering_tactics)
        ? d.social_engineering_tactics.map(String)
        : baseDeterministic.social_engineering_tactics,
      reasoning:
        typeof d.reasoning === "string" && d.reasoning.trim()
          ? d.reasoning.trim()
          : baseDeterministic.reasoning,
      confidence: Math.min(1, Math.max(0, Number(d.confidence ?? 0.9))),
    };
  }

  return deterministicModelBAudit(
    input,
    phase1,
    phase2,
    llmRes.error,
    llmRes.provider,
    llmRes.model
  );
}
