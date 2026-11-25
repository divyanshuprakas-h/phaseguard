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
    : new Date().toISOString();

  const [inserted] = await queryRows<{ id: string }>(
    `INSERT INTO emails (
      message_id, content_hash, sender_name, sender_email, sender_domain,
      reply_to_email, reply_to_domain, auth_results, claimed_vendor, matched_vendor_id,
      subject, body_text, received_at, source, processing_status,
      threat_classification, risk_level, risk_score, final_decision, decision_reason,
      extracted_financials, model_a_analysis, vendor_verification,
      domain_mismatch, iban_mismatch, model_b_audit, policy_actions,
      human_review_status, ground_truth_label, processing_time_ms
    ) VALUES (
      $1, $2, $3, $4, $5,
      $6, $7, $8::jsonb, $9, $10,
      $11, $12, $13, $14, $15,
      $16, $17, $18, $19, $20,
      $21::jsonb, $22::jsonb, $23::jsonb,
      $24::jsonb, $25::jsonb, $26::jsonb, $27::jsonb,
      $28, $29, $30
    )
    ON CONFLICT (message_id) DO UPDATE SET
      claimed_vendor = EXCLUDED.claimed_vendor,
      matched_vendor_id = EXCLUDED.matched_vendor_id,
      processing_status = EXCLUDED.processing_status,
      threat_classification = EXCLUDED.threat_classification,
      risk_level = EXCLUDED.risk_level,
      risk_score = EXCLUDED.risk_score,
      final_decision = EXCLUDED.final_decision,
      decision_reason = EXCLUDED.decision_reason,
      extracted_financials = EXCLUDED.extracted_financials,
      model_a_analysis = EXCLUDED.model_a_analysis,
      vendor_verification = EXCLUDED.vendor_verification,
      domain_mismatch = EXCLUDED.domain_mismatch,
      iban_mismatch = EXCLUDED.iban_mismatch,
      model_b_audit = EXCLUDED.model_b_audit,
      policy_actions = EXCLUDED.policy_actions,
      human_review_status = EXCLUDED.human_review_status,
      processing_time_ms = EXCLUDED.processing_time_ms,
      updated_at = NOW()
    RETURNING id`,
    [
      phase1.message_id,
      phase1.content_hash,
      phase1.sender_name,
      phase1.sender_email,
      phase1.sender_domain,
      phase1.reply_to_email,
      phase1.reply_to_domain,
      JSON.stringify(phase1.auth_results),
      phase1.claimed_vendor || phase2.matched_vendor?.name || "",
      phase2.matched_vendor?.id ?? null,
      input.subject,
      input.body_text,
      receivedAt,
      input.source ?? "webhook",
      policy.processing_status,
      modelB.calibrated_classification,
      policy.risk_level,
      policy.risk_score,
      policy.final_decision,
      policy.decision_reason,
      JSON.stringify(phase1.extracted_financials),
      JSON.stringify(phase1.model_a_analysis),
      JSON.stringify(phase2.vendor_verification),
      JSON.stringify(phase2.domain_mismatch),
      JSON.stringify(phase2.iban_mismatch),
      JSON.stringify(modelB),
      JSON.stringify(initialPolicyActions),
      policy.human_review_status,
      input.ground_truth_label ?? null,
      processingTimeMs,
    ]
  );

  const emailId = inserted.id;

  const tempRecord: EmailRecord = {
    id: emailId,
    message_id: phase1.message_id,
    content_hash: phase1.content_hash,
    sender_name: phase1.sender_name,
    sender_email: phase1.sender_email,
    sender_domain: phase1.sender_domain,
    reply_to_email: phase1.reply_to_email,
    reply_to_domain: phase1.reply_to_domain,
    auth_results: phase1.auth_results,
    claimed_vendor: phase1.claimed_vendor || phase2.matched_vendor?.name || "",
    matched_vendor_id: phase2.matched_vendor?.id ?? null,
    subject: input.subject,
    body_text: input.body_text,
    received_at: receivedAt,
    source: input.source ?? "webhook",
    processing_status: policy.processing_status,
    threat_classification: modelB.calibrated_classification,
    risk_level: policy.risk_level,
    risk_score: policy.risk_score,
    final_decision: policy.final_decision,
    decision_reason: policy.decision_reason,
    extracted_financials: phase1.extracted_financials,
    model_a_analysis: phase1.model_a_analysis,
    vendor_verification: phase2.vendor_verification,
    domain_mismatch: phase2.domain_mismatch,
    iban_mismatch: phase2.iban_mismatch,
    model_b_audit: modelB,
    policy_actions: initialPolicyActions,
    human_review_status: policy.human_review_status,
    human_reviewer: "",
    human_review_note: "",
    human_reviewed_at: null,
    ground_truth_label: input.ground_truth_label ?? null,
    processing_time_ms: processingTimeMs,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };

  // Trigger Slack for threats, suspicious anomalies, or pending human approvals
  const shouldNotifySlack = policy.final_decision !== "verified";
  const [slackResult, n8nResult] = await Promise.all([
    shouldNotifySlack
      ? sendSlackAlert(tempRecord, config)
      : Promise.resolve(initialPolicyActions.slack_notification),
    dispatchToN8n("email_analyzed", tempRecord, config),
  ]);

  const finalPolicyActions: PolicyActionsResult = {
    ...initialPolicyActions,
    slack_notification: slackResult,
    n8n_dispatch: n8nResult,
  };

  await queryRows(
    `UPDATE emails SET policy_actions = $1::jsonb, updated_at = NOW() WHERE id = $2`,
    [JSON.stringify(finalPolicyActions), emailId]
  );

  await insertAuditLog(emailId, "phaseguard-autonomous-engine", "pipeline_completed", {
    final_decision: policy.final_decision,
    risk_score: policy.risk_score,
    rules_triggered: policy.rules_triggered,
    model_a_mode: phase1.model_a_analysis.mode,
    model_b_mode: modelB.mode,
    slack_status: slackResult.status,
    n8n_status: n8nResult.status,
    processing_time_ms: processingTimeMs,
  });

  return {
    ...tempRecord,
    policy_actions: finalPolicyActions,
  };
}
