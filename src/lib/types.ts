export type RiskLevel = "low" | "medium" | "high" | "critical";

export type ProcessingStatus =
  | "queued"
  | "processing"
  | "completed"
  | "pending_review"
  | "failed";

export type FinalDecision =
  | "verified"
  | "suspicious"
  | "quarantined"
  | "pending_review";

export type ThreatClassification =
  | "verified_legitimate"
  | "vendor_impersonation"
  | "ceo_impersonation"
  | "lookalike_domain"
  | "iban_fraud"
  | "fake_invoice"
  | "urgent_social_engineering"
  | "suspicious_anomaly";

export type HumanReviewStatus =
  | "not_required"
  | "pending"
  | "approved"
  | "rejected";

export interface AuthResults {
  spf: "pass" | "fail" | "softfail" | "neutral" | "none";
  dkim: "pass" | "fail" | "none";
  dmarc: "pass" | "fail" | "none";
}

export interface VendorRecord {
  id: string;
  name: string;
  aliases: string[];
  approved_domains: string[];
  verified_ibans: string[];
  bank_details: {
    bankName?: string;
    swift?: string;
    country?: string;
  };
  primary_contact_name: string;
  primary_contact_email: string;
  primary_contact_phone: string;
  risk_tier: RiskLevel;
  max_auto_approve_amount: number;
  notes: string;
  created_at: string;
  updated_at: string;
}

export interface ExecutiveRecord {
  id: string;
  name: string;
  title: string;
  official_email: string;
  department: string;
  created_at: string;
}

export interface ExtractedFinancials {
  invoice_number: string | null;
  amount: number | null;
  currency: string | null;
  due_date: string | null;
  iban: string | null;
  iban_valid_checksum: boolean | null;
  swift_bic: string | null;
  bank_name: string | null;
  is_bank_change_request: boolean;
  urgency_tactics: string[];
  requested_action: string | null;
}

export interface ModelAAnalysis {
  provider: string;
  model: string;
  mode: "live_llm" | "deterministic_fallback";
  fallback_reason?: string;
  claimed_vendor: string | null;
  claimed_executive: string | null;
  intent: string;
  summary: string;
  initial_risk_score: number;
  initial_classification: ThreatClassification;
  indicators: string[];
  confidence: number;
}

export interface VendorVerificationResult {
  matched: boolean;
  match_type: "exact_domain" | "exact_name" | "fuzzy_name" | "alias" | "unmatched";
  matched_vendor_id: string | null;
  matched_vendor_name: string | null;
  confidence: number;
  approved_domains: string[];
  verified_ibans: string[];
  amount_exceeds_auto_limit: boolean;
  max_auto_approve_amount: number | null;
  executive_impersonation: {
    detected: boolean;
    matched_executive_name: string | null;
    matched_executive_title: string | null;
    official_email: string | null;
    reason: string | null;
  };
}

export interface DomainMismatchResult {
  status:
    | "verified_match"
    | "lookalike_typosquat"
    | "homoglyph_attack"
    | "free_webmail_impersonation"
    | "unauthorized_domain"
    | "reply_to_mismatch"
    | "unknown_vendor_domain";
  sender_domain: string;
  reply_to_domain: string | null;
  closest_approved_domain: string | null;
  edit_distance: number | null;
  homoglyph_normalized_match: boolean;
  reply_to_mismatch: boolean;
  auth_failures: string[];
  details: string;
}

export interface IbanMismatchResult {
  status:
    | "no_iban_present"
    | "verified_iban_match"
    | "iban_mismatch"
    | "invalid_iban_checksum"
    | "unverified_vendor_iban";
  extracted_iban: string | null;
  checksum_valid: boolean | null;
  verified_ibans: string[];
  details: string;
}

export interface ModelBAudit {
  provider: string;
  model: string;
  mode: "live_llm" | "deterministic_fallback";
  fallback_reason?: string;
  agrees_with_model_a: boolean;
  audit_verdict: FinalDecision;
  calibrated_risk_score: number;
  calibrated_classification: ThreatClassification;
  discrepancies: string[];
  social_engineering_tactics: string[];
  reasoning: string;
  confidence: number;
}

export interface PolicyActionsResult {
  rules_triggered: string[];
  quarantined: boolean;
  requires_human_review: boolean;
  slack_notification: {
    attempted: boolean;
    delivered: boolean;
    channel?: string;
    status: "sent" | "skipped_not_configured" | "error";
    error?: string;
    timestamp?: string;
  };
  n8n_dispatch: {
    attempted: boolean;
    delivered: boolean;
    status: "sent" | "skipped_not_configured" | "error";
    error?: string;
    timestamp?: string;
  };
}

export interface EmailRecord {
  id: string;
  message_id: string;
  content_hash: string;
  sender_name: string;
  sender_email: string;
  sender_domain: string;
  reply_to_email: string;
  reply_to_domain: string;
  auth_results: AuthResults;
  claimed_vendor: string;
  matched_vendor_id: string | null;
  subject: string;
  body_text: string;
  received_at: string;
  source: string;
  processing_status: ProcessingStatus;
  threat_classification: ThreatClassification;
  risk_level: RiskLevel;
  risk_score: number;
  final_decision: FinalDecision;
  decision_reason: string;
  extracted_financials: ExtractedFinancials;
  model_a_analysis: ModelAAnalysis;
  vendor_verification: VendorVerificationResult;
  domain_mismatch: DomainMismatchResult;
  iban_mismatch: IbanMismatchResult;
  model_b_audit: ModelBAudit;
  policy_actions: PolicyActionsResult;
  human_review_status: HumanReviewStatus;
  human_reviewer: string;
  human_review_note: string;
  human_reviewed_at: string | null;
  ground_truth_label: "legitimate" | "threat" | null;
  processing_time_ms: number;
  created_at: string;
  updated_at: string;
}

export interface OverviewMetrics {
  total_emails: number;
  verified_emails: number;
  suspicious_emails: number;
  quarantined_emails: number;
  pending_approvals: number;
  detection_accuracy: number;
  false_positive_rate: number;
  avg_processing_time_ms: number;
  labeled_sample_count: number;
}

export interface IncomingEmailInput {
  message_id?: string;
  sender_name?: string;
  sender_email: string;
  reply_to_email?: string;
  auth_results?: Partial<AuthResults>;
  subject: string;
  body_text: string;
  received_at?: string;
  source?: string;
  ground_truth_label?: "legitimate" | "threat" | null;
}

export interface IntegrationConfig {
  slack_webhook_url: string;
  slack_channel: string;
  n8n_webhook_url: string;
  n8n_webhook_secret: string;
  imap_host: string;
  imap_port: number;
  imap_secure: boolean;
  imap_user: string;
  imap_pass: string;
  imap_mailbox: string;
  model_a: string;
  model_b: string;
  auto_quarantine_threshold: number;
}
