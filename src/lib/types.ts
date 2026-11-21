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
