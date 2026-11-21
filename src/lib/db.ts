import { Pool } from "@neondatabase/serverless";
import type {
  EmailRecord,
  ExecutiveRecord,
  IntegrationConfig,
  OverviewMetrics,
  VendorRecord,
} from "./types";

let globalPool: Pool | null = null;

export function getPool(): Pool {
  if (!globalPool) {
    const connectionString = process.env.DATABASE_URL;
    if (!connectionString) {
      throw new Error("DATABASE_URL is not configured");
    }
    globalPool = new Pool({ connectionString });
  }
  return globalPool;
}

export async function queryRows<T = Record<string, unknown>>(
  text: string,
  params: unknown[] = []
): Promise<T[]> {
  const pool = getPool();
  const result = await pool.query(text, params);
  return result.rows as T[];
}

function mapVendor(row: Record<string, unknown>): VendorRecord {
  return {
    id: String(row.id),
    name: String(row.name),
    aliases: Array.isArray(row.aliases) ? row.aliases.map(String) : [],
    approved_domains: Array.isArray(row.approved_domains)
      ? row.approved_domains.map(String)
      : [],
    verified_ibans: Array.isArray(row.verified_ibans)
      ? row.verified_ibans.map(String)
      : [],
    bank_details: (row.bank_details as VendorRecord["bank_details"]) ?? {},
    primary_contact_name: String(row.primary_contact_name ?? ""),
    primary_contact_email: String(row.primary_contact_email ?? ""),
    primary_contact_phone: String(row.primary_contact_phone ?? ""),
    risk_tier: (row.risk_tier as VendorRecord["risk_tier"]) ?? "medium",
    max_auto_approve_amount: Number(row.max_auto_approve_amount ?? 25000),
    notes: String(row.notes ?? ""),
    created_at: new Date(String(row.created_at)).toISOString(),
    updated_at: new Date(String(row.updated_at)).toISOString(),
  };
}

function mapExecutive(row: Record<string, unknown>): ExecutiveRecord {
  return {
    id: String(row.id),
    name: String(row.name),
    title: String(row.title),
    official_email: String(row.official_email),
    department: String(row.department ?? "Executive"),
    created_at: new Date(String(row.created_at)).toISOString(),
  };
}

function mapEmail(row: Record<string, unknown>): EmailRecord {
  return {
    id: String(row.id),
    message_id: String(row.message_id),
    content_hash: String(row.content_hash),
    sender_name: String(row.sender_name ?? ""),
    sender_email: String(row.sender_email),
    sender_domain: String(row.sender_domain),
    reply_to_email: String(row.reply_to_email ?? ""),
    reply_to_domain: String(row.reply_to_domain ?? ""),
    auth_results:
      (row.auth_results as EmailRecord["auth_results"]) ?? {
        spf: "none",
        dkim: "none",
        dmarc: "none",
      },
    claimed_vendor: String(row.claimed_vendor ?? ""),
    matched_vendor_id: row.matched_vendor_id
      ? String(row.matched_vendor_id)
      : null,
    subject: String(row.subject),
    body_text: String(row.body_text),
    received_at: new Date(String(row.received_at)).toISOString(),
    source: String(row.source ?? "webhook"),
    processing_status:
      row.processing_status as EmailRecord["processing_status"],
    threat_classification:
      row.threat_classification as EmailRecord["threat_classification"],
    risk_level: row.risk_level as EmailRecord["risk_level"],
    risk_score: Number(row.risk_score ?? 0),
    final_decision: row.final_decision as EmailRecord["final_decision"],
    decision_reason: String(row.decision_reason ?? ""),
    extracted_financials:
      row.extracted_financials as EmailRecord["extracted_financials"],
    model_a_analysis: row.model_a_analysis as EmailRecord["model_a_analysis"],
    vendor_verification:
      row.vendor_verification as EmailRecord["vendor_verification"],
    domain_mismatch: row.domain_mismatch as EmailRecord["domain_mismatch"],
    iban_mismatch: row.iban_mismatch as EmailRecord["iban_mismatch"],
    model_b_audit: row.model_b_audit as EmailRecord["model_b_audit"],
    policy_actions: row.policy_actions as EmailRecord["policy_actions"],
    human_review_status:
      row.human_review_status as EmailRecord["human_review_status"],
    human_reviewer: String(row.human_reviewer ?? ""),
    human_review_note: String(row.human_review_note ?? ""),
    human_reviewed_at: row.human_reviewed_at
      ? new Date(String(row.human_reviewed_at)).toISOString()
      : null,
    ground_truth_label:
      (row.ground_truth_label as EmailRecord["ground_truth_label"]) ?? null,
    processing_time_ms: Number(row.processing_time_ms ?? 0),
    created_at: new Date(String(row.created_at)).toISOString(),
    updated_at: new Date(String(row.updated_at)).toISOString(),
  };
}

export async function listVendors(): Promise<VendorRecord[]> {
  const rows = await queryRows(
    `SELECT * FROM vendors ORDER BY name ASC`
  );
  return rows.map(mapVendor);
}

export async function listExecutives(): Promise<ExecutiveRecord[]> {
  const rows = await queryRows(
    `SELECT * FROM executives ORDER BY name ASC`
  );
  return rows.map(mapExecutive);
}

export async function listEmails(filters?: {
  decision?: string;
  search?: string;
  limit?: number;
}): Promise<EmailRecord[]> {
  const conditions: string[] = [];
  const params: unknown[] = [];

  if (
    filters?.decision &&
    filters.decision !== "all" &&
    ["verified", "suspicious", "quarantined", "pending_review"].includes(
      filters.decision
    )
  ) {
    params.push(filters.decision);
    conditions.push(`final_decision = $${params.length}`);
  }

  if (filters?.search && filters.search.trim().length > 0) {
    params.push(`%${filters.search.trim()}%`);
    const idx = params.length;
    conditions.push(
      `(sender_email ILIKE $${idx} OR claimed_vendor ILIKE $${idx} OR subject ILIKE $${idx} OR sender_domain ILIKE $${idx})`
    );
  }

  const whereClause =
