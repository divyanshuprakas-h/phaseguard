import { DEFAULT_TENANT_ID, findDuplicateEmail, insertAuditLog, queryRows } from "../db";
import { dispatchToN8n } from "../integrations/n8n";
import { sendSlackAlert } from "../integrations/slack";
import { redactIbansInMessage } from "../security/privacy";
import type {
  EmailRecord,
  FinalDecision,
  HumanReviewStatus,
  IncomingEmailInput,
  InspectionCoverage,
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
  const threshold = Math.min(99, Math.max(50, config.auto_quarantine_threshold || 75));

  const hardQuarantine =
    phase2.vendor_verification.executive_impersonation.detected ||
    phase2.domain_mismatch.status === "lookalike_typosquat" ||
    phase2.domain_mismatch.status === "homoglyph_attack" ||
    phase2.iban_mismatch.status === "iban_mismatch" ||
    phase2.iban_mismatch.status === "invalid_iban_checksum" ||
    phase2.domain_mismatch.status === "free_webmail_impersonation" ||
    phase2.attachments_metadata.high_risk_count > 0 ||
    score >= threshold;

  const safeReasoning = redactIbansInMessage(modelB.reasoning);

  if (hardQuarantine) {
    if (score >= threshold) rules.push(`RISK_SCORE_ABOVE_${threshold}`);
    return {
      final_decision: "quarantined",
      processing_status: "completed",
      human_review_status: "not_required",
      risk_score: score,
      risk_level: deriveRiskLevel(score),
      decision_reason: safeReasoning,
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
    phase2.urls_inspected.high_risk_count > 0 ||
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
      decision_reason: `Escalated for manual review: ${safeReasoning}`,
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
      decision_reason: safeReasoning,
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
    decision_reason: safeReasoning,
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
  allowGroundTruthOverride?: boolean;
}): Promise<{ email: EmailRecord; deduplicatedOnInsert: boolean }> {
  const { input, phase1, phase2, modelB, config, startedAtMs } = params;
  const policy = evaluateAutonomousPolicy(phase1, phase2, modelB, config);
  const processingTimeMs = Math.max(12, Date.now() - startedAtMs);

  const inspectionCoverage: InspectionCoverage = {
    body_text_inspected: true,
    headers_inspected: phase1.auth_results.verification_source !== "not_available",
    auth_evidence_status: phase1.auth_results.verification_source ?? "not_available",
    links_extracted_count: phase2.urls_inspected.total_urls,
    attachments_checked_count: phase2.attachments_metadata.total_attachments,
    external_url_reputation: "unavailable_not_configured",
    malware_engine: "unavailable_not_configured",
  };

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

  // Only privileged internal seeding paths can set initial ground truth; never user/webhook ingestion
  const groundTruthLabel = params.allowGroundTruthOverride
    ? (input.ground_truth_label ?? null)
    : null;

  // Idempotent insert: ON CONFLICT (message_id) DO NOTHING prevents concurrent duplicate retries
  // from overwriting an existing email, its human review state, or ground truth.
  const inserted = await queryRows<{ id: string }>(
    `INSERT INTO emails (
      tenant_id, message_id, content_hash, sender_name, sender_email, sender_domain,
      reply_to_email, reply_to_domain, auth_results, claimed_vendor, matched_vendor_id,
      subject, body_text, received_at, source, processing_status,
      threat_classification, risk_level, risk_score, final_decision, decision_reason,
      extracted_financials, model_a_analysis, vendor_verification,
      domain_mismatch, iban_mismatch, model_b_audit, policy_actions,
      urls_inspected, attachments_metadata, inspection_coverage,
      human_review_status, ground_truth_label, processing_time_ms
    ) VALUES (
      $1, $2, $3, $4, $5, $6,
      $7, $8, $9::jsonb, $10, $11,
      $12, $13, $14, $15, $16,
      $17, $18, $19, $20, $21,
      $22::jsonb, $23::jsonb, $24::jsonb,
      $25::jsonb, $26::jsonb, $27::jsonb, $28::jsonb,
      $29::jsonb, $30::jsonb, $31::jsonb,
      $32, $33, $34
    )
    ON CONFLICT (message_id) DO NOTHING
    RETURNING id`,
    [
      DEFAULT_TENANT_ID,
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
      JSON.stringify(phase2.urls_inspected),
      JSON.stringify(phase2.attachments_metadata),
      JSON.stringify(inspectionCoverage),
      policy.human_review_status,
      groundTruthLabel,
      processingTimeMs,
    ]
  );

  if (!inserted[0]) {
    const existing = await findDuplicateEmail(phase1.message_id, phase1.content_hash);
    if (existing) {
      return { email: existing, deduplicatedOnInsert: true };
    }
    throw new Error("Email persistence conflicted without a retrievable existing record.");
  }

  const emailId = inserted[0].id;

  const tempRecord: EmailRecord = {
    id: emailId,
    tenant_id: DEFAULT_TENANT_ID,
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
    urls_inspected: phase2.urls_inspected,
    attachments_metadata: phase2.attachments_metadata,
    inspection_coverage: inspectionCoverage,
    human_review_status: policy.human_review_status,
    human_reviewer: "",
    human_reviewer_id: null,
    human_review_note: "",
    human_reviewed_at: null,
    ground_truth_label: groundTruthLabel,
    processing_time_ms: processingTimeMs,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };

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
    cross_model_status: modelB.cross_model_status,
    auth_evidence_source: phase1.auth_results.verification_source,
    slack_status: slackResult.status,
    n8n_status: n8nResult.status,
    processing_time_ms: processingTimeMs,
  });

  return {
    email: {
      ...tempRecord,
      policy_actions: finalPolicyActions,
    },
    deduplicatedOnInsert: false,
  };
}
