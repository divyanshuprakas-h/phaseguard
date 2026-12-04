export type RiskLevel = "low" | "medium" | "high" | "critical";

export type UserRole = "security_admin" | "security_analyst" | "approver";

export interface AuthUser {
  id: string;
  tenant_id: string;
  email: string;
  name: string;
  role: UserRole;
  is_approved: boolean;
  is_active: boolean;
  created_at: string;
}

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

export type AuthEvidenceSource =
  | "gateway_verified"
  | "scanner_supplied"
  | "unverified_manual"
  | "not_available";

export interface AuthResults {
  spf: "pass" | "fail" | "softfail" | "neutral" | "none" | "unverified";
  dkim: "pass" | "fail" | "none" | "unverified";
  dmarc: "pass" | "fail" | "none" | "unverified";
  verification_source?: AuthEvidenceSource;
  trusted_gateway_host?: string | null;
  note?: string;
}

export interface UrlInspectionItem {
  url: string;
  domain: string;
  flags: string[];
  risk: RiskLevel;
  matched_vendor_domain: string | null;
}

export interface UrlInspectionResult {
  total_urls: number;
  urls: UrlInspectionItem[];
  high_risk_count: number;
  external_reputation_status: "unavailable_not_configured";
  summary: string;
}

export interface AttachmentInput {
  filename: string;
  content_type?: string;
  size_bytes?: number;
}

export interface AttachmentInspectionItem {
  filename: string;
  content_type: string;
  size_bytes: number;
  extension: string;
  flags: string[];
  risk: RiskLevel;
}

export interface AttachmentInspectionResult {
  total_attachments: number;
  attachments: AttachmentInspectionItem[];
  high_risk_count: number;
  malware_scan_status: "unavailable_not_configured";
  summary: string;
}

export interface InspectionCoverage {
  body_text_inspected: boolean;
  headers_inspected: boolean;
  auth_evidence_status: AuthEvidenceSource;
  links_extracted_count: number;
  attachments_checked_count: number;
  external_url_reputation: "unavailable_not_configured";
  malware_engine: "unavailable_not_configured";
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

export type CrossModelStatus =
  | "independent_live"
  | "single_provider_or_same_family"
  | "deterministic_fallback";

export interface ModelBAudit {
  provider: string;
  model: string;
  mode: "live_llm" | "deterministic_fallback";
  cross_model_status?: CrossModelStatus;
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
  tenant_id?: string;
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
  urls_inspected?: UrlInspectionResult;
  attachments_metadata?: AttachmentInspectionResult;
  inspection_coverage?: InspectionCoverage;
  human_review_status: HumanReviewStatus;
  human_reviewer: string;
  human_reviewer_id?: string | null;
  human_review_note: string;
  human_reviewed_at: string | null;
  ground_truth_label: "legitimate" | "threat" | null;
  processing_time_ms: number;
  created_at: string;
  updated_at: string;
}

export interface ConfusionMatrixCounts {
  true_positives: number;
  false_positives: number;
  true_negatives: number;
  false_negatives: number;
}

export interface OverviewMetrics {
  total_emails: number;
  verified_emails: number;
  suspicious_emails: number;
  quarantined_emails: number;
  pending_approvals: number;
  detection_accuracy: number | null;
  false_positive_rate: number | null;
  false_negative_rate: number | null;
  precision: number | null;
  recall: number | null;
  confusion_matrix: ConfusionMatrixCounts;
  pending_labeled_excluded: number;
  review_coverage: number;
  avg_processing_time_ms: number;
  labeled_sample_count: number;
}

export interface IncomingEmailInput {
  message_id?: string;
  sender_name?: string;
  sender_email: string;
  reply_to_email?: string;
  auth_results?: Partial<AuthResults>;
  auth_evidence_mode?: AuthEvidenceSource;
  raw_headers?: Record<string, string>;
  subject: string;
  body_text: string;
  html_body?: string;
  attachments?: AttachmentInput[];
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
  include_raw_content_in_alerts: boolean;
  retention_days: number;
  trusted_auth_gateway_hosts: string[];
  n8n_trust_gateway_auth: boolean;
}
