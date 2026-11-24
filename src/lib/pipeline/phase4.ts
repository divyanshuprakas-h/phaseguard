import { insertAuditLog, queryRows } from "../db";
import { dispatchToN8n } from "../integrations/n8n";
import { sendSlackAlert } from "../integrations/slack";
import type {
  EmailRecord,
  FinalDecision,
  HumanReviewStatus,
  IncomingEmailInput,
  IntegrationConfig,
  ModelBAudit,
  PolicyActionsResult,
  ProcessingStatus,
  RiskLevel,
} from "../types";
import type { Phase1Result } from "./phase1";
import type { Phase2Result } from "./phase2";

function deriveRiskLevel(score: number): RiskLevel {
  if (score >= 85) return "critical";
  if (score >= 65) return "high";
  if (score >= 35) return "medium";
  return "low";
}

function evaluateAutonomousPolicy(
  phase1: Phase1Result,
  phase2: Phase2Result,
  modelB: ModelBAudit,
  config: IntegrationConfig
): {
  final_decision: FinalDecision;
  processing_status: ProcessingStatus;
  human_review_status: HumanReviewStatus;
  risk_score: number;
  risk_level: RiskLevel;
  decision_reason: string;
  rules_triggered: string[];
} {
  const rules: string[] = [...phase2.deterministic_flags];
  const score = modelB.calibrated_risk_score;
  const threshold = config.auto_quarantine_threshold || 75;

  const hardQuarantine =
    phase2.vendor_verification.executive_impersonation.detected ||
    phase2.domain_mismatch.status === "lookalike_typosquat" ||
    phase2.domain_mismatch.status === "homoglyph_attack" ||
    phase2.iban_mismatch.status === "iban_mismatch" ||
    phase2.iban_mismatch.status === "invalid_iban_checksum" ||
    phase2.domain_mismatch.status === "free_webmail_impersonation" ||
    score >= threshold;

  if (hardQuarantine) {
    if (score >= threshold) rules.push(`RISK_SCORE_ABOVE_${threshold}`);
    return {
      final_decision: "quarantined",
      processing_status: "completed",
      human_review_status: "not_required",
      risk_score: score,
      risk_level: deriveRiskLevel(score),
      decision_reason: modelB.reasoning,
      rules_triggered: Array.from(new Set(rules)),
    };
  }

  const hasFinancialSignal =
    phase1.extracted_financials.amount !== null ||
    phase1.extracted_financials.iban !== null ||
    phase1.extracted_financials.is_bank_change_request;

  const requiresReview =
    modelB.audit_verdict === "pending_review" ||
    (!modelB.agrees_with_model_a && (hasFinancialSignal || score >= 40)) ||
    phase2.vendor_verification.amount_exceeds_auto_limit ||
    (phase2.domain_mismatch.status === "reply_to_mismatch" && hasFinancialSignal) ||
    (phase2.domain_mismatch.status === "unauthorized_domain" && hasFinancialSignal) ||
    phase2.iban_mismatch.status === "unverified_vendor_iban" ||
    phase1.extracted_financials.is_bank_change_request ||
    (score >= 40 && score < threshold);

  if (requiresReview) {
    if (!modelB.agrees_with_model_a) rules.push("CROSS_MODEL_DISAGREEMENT");
    if (phase1.extracted_financials.is_bank_change_request) {
      rules.push("BANK_CHANGE_REQUIRES_APPROVAL");
    }
    return {
      final_decision: "pending_review",
      processing_status: "pending_review",
      human_review_status: "pending",
      risk_score: score,
      risk_level: deriveRiskLevel(score),
      decision_reason: `Escalated for manual review: ${modelB.reasoning}`,
      rules_triggered: Array.from(new Set(rules)),
    };
  }

  if (modelB.audit_verdict === "suspicious" || score >= 28) {
    rules.push("MODERATE_ANOMALY_MONITORING");
    return {
      final_decision: "suspicious",
      processing_status: "completed",
      human_review_status: "not_required",
      risk_score: score,
      risk_level: deriveRiskLevel(score),
      decision_reason: modelB.reasoning,
      rules_triggered: Array.from(new Set(rules)),
    };
  }

  rules.push("VERIFIED_VENDOR_POLICY_PASS");
  return {
    final_decision: "verified",
    processing_status: "completed",
    human_review_status: "not_required",
    risk_score: score,
    risk_level: deriveRiskLevel(score),
    decision_reason: modelB.reasoning,
    rules_triggered: Array.from(new Set(rules)),
  };
}

export async function runPhase4PolicyAndAction(params: {
  input: IncomingEmailInput;
  phase1: Phase1Result;
  phase2: Phase2Result;
  modelB: ModelBAudit;
  config: IntegrationConfig;
  startedAtMs: number;
}): Promise<EmailRecord> {
  const { input, phase1, phase2, modelB, config, startedAtMs } = params;
  const policy = evaluateAutonomousPolicy(phase1, phase2, modelB, config);
  const processingTimeMs = Math.max(12, Date.now() - startedAtMs);

  const initialPolicyActions: PolicyActionsResult = {
    rules_triggered: policy.rules_triggered,
    quarantined: policy.final_decision === "quarantined",
    requires_human_review: policy.final_decision === "pending_review",
    slack_notification: {
      attempted: false,
      delivered: false,
      status: "skipped_not_configured",
    },
    n8n_dispatch: {
      attempted: false,
      delivered: false,
      status: "skipped_not_configured",
    },
  };

  const receivedAt = input.received_at
    ? new Date(input.received_at).toISOString()
