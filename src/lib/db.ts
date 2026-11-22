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
    conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
  const limit = Math.min(Math.max(filters?.limit ?? 100, 1), 250);
  params.push(limit);

  const rows = await queryRows(
    `SELECT * FROM emails ${whereClause} ORDER BY received_at DESC LIMIT $${params.length}`,
    params
  );
  return rows.map(mapEmail);
}

export async function getEmailById(id: string): Promise<EmailRecord | null> {
  const rows = await queryRows(`SELECT * FROM emails WHERE id = $1 LIMIT 1`, [
    id,
  ]);
  return rows[0] ? mapEmail(rows[0]) : null;
}

export async function findDuplicateEmail(
  messageId: string,
  contentHash: string
): Promise<EmailRecord | null> {
  const rows = await queryRows(
    `SELECT * FROM emails WHERE message_id = $1 OR content_hash = $2 ORDER BY created_at DESC LIMIT 1`,
    [messageId, contentHash]
  );
  return rows[0] ? mapEmail(rows[0]) : null;
}

export async function getOverviewMetrics(): Promise<OverviewMetrics> {
  const [agg] = await queryRows<{
    total_emails: string;
    verified_emails: string;
    suspicious_emails: string;
    quarantined_emails: string;
    pending_approvals: string;
    avg_processing_time_ms: string | null;
    labeled_count: string;
    correct_count: string;
    fp_denominator: string;
    fp_numerator: string;
  }>(`
    SELECT
      COUNT(*)::text AS total_emails,
      COUNT(*) FILTER (WHERE final_decision = 'verified')::text AS verified_emails,
      COUNT(*) FILTER (WHERE final_decision = 'suspicious')::text AS suspicious_emails,
      COUNT(*) FILTER (WHERE final_decision = 'quarantined')::text AS quarantined_emails,
      COUNT(*) FILTER (WHERE final_decision = 'pending_review' OR human_review_status = 'pending')::text AS pending_approvals,
      ROUND(AVG(processing_time_ms))::text AS avg_processing_time_ms,
      COUNT(*) FILTER (WHERE ground_truth_label IS NOT NULL AND final_decision != 'pending_review')::text AS labeled_count,
      COUNT(*) FILTER (
        WHERE (ground_truth_label = 'threat' AND final_decision IN ('quarantined', 'suspicious'))
           OR (ground_truth_label = 'legitimate' AND final_decision = 'verified')
      )::text AS correct_count,
      COUNT(*) FILTER (WHERE ground_truth_label = 'legitimate' AND final_decision != 'pending_review')::text AS fp_denominator,
      COUNT(*) FILTER (WHERE ground_truth_label = 'legitimate' AND final_decision IN ('quarantined', 'suspicious'))::text AS fp_numerator
    FROM emails
  `);

  const total = Number(agg?.total_emails ?? 0);
  const labeled = Number(agg?.labeled_count ?? 0);
  const correct = Number(agg?.correct_count ?? 0);
  const fpDenom = Number(agg?.fp_denominator ?? 0);
  const fpNum = Number(agg?.fp_numerator ?? 0);

  return {
    total_emails: total,
    verified_emails: Number(agg?.verified_emails ?? 0),
    suspicious_emails: Number(agg?.suspicious_emails ?? 0),
    quarantined_emails: Number(agg?.quarantined_emails ?? 0),
    pending_approvals: Number(agg?.pending_approvals ?? 0),
    detection_accuracy:
      labeled > 0 ? Number(((correct / labeled) * 100).toFixed(1)) : 100,
    false_positive_rate:
      fpDenom > 0 ? Number(((fpNum / fpDenom) * 100).toFixed(1)) : 0,
    avg_processing_time_ms: Number(agg?.avg_processing_time_ms ?? 0),
    labeled_sample_count: labeled,
  };
}

export async function insertAuditLog(
  emailId: string | null,
  actor: string,
  action: string,
  details: Record<string, unknown>
): Promise<void> {
  await queryRows(
    `INSERT INTO audit_logs (email_id, actor, action, details) VALUES ($1, $2, $3, $4::jsonb)`,
    [emailId, actor, action, JSON.stringify(details)]
  );
}

export async function listAuditLogs(emailId?: string, limit = 40) {
  if (emailId) {
    return queryRows(
      `SELECT * FROM audit_logs WHERE email_id = $1 ORDER BY created_at DESC LIMIT $2`,
      [emailId, limit]
    );
  }
  return queryRows(
    `SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT $1`,
    [limit]
  );
}

export async function getIntegrationConfig(): Promise<IntegrationConfig> {
  const rows = await queryRows<{ key: string; value: Record<string, unknown> }>(
    `SELECT key, value FROM integration_settings WHERE key = 'runtime_config' LIMIT 1`
  );
  const stored = rows[0]?.value ?? {};

  return {
    slack_webhook_url: String(
      stored.slack_webhook_url ?? process.env.SLACK_WEBHOOK_URL ?? ""
    ),
    slack_channel: String(
      stored.slack_channel ?? process.env.SLACK_CHANNEL ?? "#security-alerts"
    ),
    n8n_webhook_url: String(
      stored.n8n_webhook_url ?? process.env.N8N_WEBHOOK_URL ?? ""
    ),
    n8n_webhook_secret: String(
      stored.n8n_webhook_secret ??
        process.env.N8N_WEBHOOK_SECRET ??
        "phaseguard-n8n-secret"
    ),
    imap_host: String(stored.imap_host ?? process.env.IMAP_HOST ?? ""),
    imap_port: Number(stored.imap_port ?? process.env.IMAP_PORT ?? 993),
    imap_secure:
      stored.imap_secure !== undefined
        ? Boolean(stored.imap_secure)
        : (process.env.IMAP_SECURE ?? "true") !== "false",
    imap_user: String(stored.imap_user ?? process.env.IMAP_USER ?? ""),
    imap_pass: String(stored.imap_pass ?? process.env.IMAP_PASS ?? ""),
    imap_mailbox: String(
      stored.imap_mailbox ?? process.env.IMAP_MAILBOX ?? "INBOX"
    ),
    model_a: String(
      stored.model_a ?? process.env.PHASEGUARD_MODEL_A ?? "gpt-4o-mini"
    ),
    model_b: String(
      stored.model_b ?? process.env.PHASEGUARD_MODEL_B ?? "claude-sonnet-4-6"
    ),
    auto_quarantine_threshold: Number(stored.auto_quarantine_threshold ?? 75),
  };
}

export async function saveIntegrationConfig(
  patch: Partial<IntegrationConfig>
): Promise<IntegrationConfig> {
  const current = await getIntegrationConfig();
  const merged: IntegrationConfig = {
    ...current,
    ...patch,
  };
  await queryRows(
    `INSERT INTO integration_settings (key, value, updated_at)
     VALUES ('runtime_config', $1::jsonb, NOW())
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`,
    [JSON.stringify(merged)]
  );
  return merged;
}
