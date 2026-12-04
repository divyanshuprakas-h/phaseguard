import { Pool } from "@neondatabase/serverless";
import { checkInMemoryRateLimit } from "./security/http";
import type {
  AuthUser,
  EmailRecord,
  ExecutiveRecord,
  IntegrationConfig,
  OverviewMetrics,
  UserRole,
  VendorRecord,
} from "./types";

export const DEFAULT_TENANT_ID = "default";

let globalPool: Pool | null = null;
let schemaInitPromise: Promise<void> | null = null;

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

export async function ensureSchema(): Promise<void> {
  if (!schemaInitPromise) {
    schemaInitPromise = (async () => {
      const pool = getPool();
      await pool.query(`
        CREATE TABLE IF NOT EXISTS users (
          id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
          tenant_id TEXT NOT NULL DEFAULT 'default',
          email TEXT NOT NULL UNIQUE,
          name TEXT NOT NULL,
          role TEXT NOT NULL CHECK (role IN ('security_admin', 'security_analyst', 'approver')),
          password_hash TEXT NOT NULL,
          is_approved BOOLEAN NOT NULL DEFAULT FALSE,
          is_active BOOLEAN NOT NULL DEFAULT TRUE,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );

        CREATE TABLE IF NOT EXISTS sessions (
          id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
          user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          tenant_id TEXT NOT NULL DEFAULT 'default',
          token_hash TEXT NOT NULL UNIQUE,
          expires_at TIMESTAMPTZ NOT NULL,
          revoked_at TIMESTAMPTZ,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );

        CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions (token_hash);
        CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions (user_id);

        CREATE TABLE IF NOT EXISTS rate_limits (
          key TEXT PRIMARY KEY,
          window_start TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          count INTEGER NOT NULL DEFAULT 1
        );

        ALTER TABLE emails ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default';
        ALTER TABLE emails ADD COLUMN IF NOT EXISTS human_reviewer_id UUID;
        ALTER TABLE emails ADD COLUMN IF NOT EXISTS urls_inspected JSONB;
        ALTER TABLE emails ADD COLUMN IF NOT EXISTS attachments_metadata JSONB;
        ALTER TABLE emails ADD COLUMN IF NOT EXISTS inspection_coverage JSONB;

        ALTER TABLE vendors ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default';
        ALTER TABLE executives ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default';
        ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default';
      `);
    })().catch((err) => {
      schemaInitPromise = null;
      throw err;
    });
  }
  return schemaInitPromise;
}

export async function queryRows<T = Record<string, unknown>>(
  text: string,
  params: unknown[] = []
): Promise<T[]> {
  await ensureSchema();
  const pool = getPool();
  const result = await pool.query(text, params);
  return result.rows as T[];
}

export async function enforceRateLimit(
  key: string,
  limit: number,
  windowSeconds: number
): Promise<{ allowed: boolean; remaining: number; retryAfterSeconds: number }> {
  if (!process.env.DATABASE_URL) {
    return checkInMemoryRateLimit(key, limit, windowSeconds);
  }
  try {
    const rows = await queryRows<{ count: number; seconds_elapsed: number }>(
      `INSERT INTO rate_limits (key, window_start, count)
       VALUES ($1, NOW(), 1)
       ON CONFLICT (key) DO UPDATE SET
         count = CASE
           WHEN EXTRACT(EPOCH FROM (NOW() - rate_limits.window_start)) >= $2 THEN 1
           ELSE rate_limits.count + 1
         END,
         window_start = CASE
           WHEN EXTRACT(EPOCH FROM (NOW() - rate_limits.window_start)) >= $2 THEN NOW()
           ELSE rate_limits.window_start
         END
       RETURNING count, EXTRACT(EPOCH FROM (NOW() - window_start))::float AS seconds_elapsed`,
      [key, windowSeconds]
    );
    const row = rows[0];
    if (!row) return { allowed: true, remaining: limit - 1, retryAfterSeconds: 0 };
    if (row.count > limit) {
      return {
        allowed: false,
        remaining: 0,
        retryAfterSeconds: Math.max(1, Math.ceil(windowSeconds - row.seconds_elapsed)),
      };
    }
    return {
      allowed: true,
      remaining: Math.max(0, limit - row.count),
      retryAfterSeconds: 0,
    };
  } catch {
    return checkInMemoryRateLimit(key, limit, windowSeconds);
  }
}

function mapUser(row: Record<string, unknown>): AuthUser {
  return {
    id: String(row.id),
    tenant_id: String(row.tenant_id ?? DEFAULT_TENANT_ID),
    email: String(row.email),
    name: String(row.name),
    role: row.role as UserRole,
    is_approved: Boolean(row.is_approved),
    is_active: Boolean(row.is_active),
    created_at: new Date(String(row.created_at)).toISOString(),
  };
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
    tenant_id: String(row.tenant_id ?? DEFAULT_TENANT_ID),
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
        verification_source: "not_available",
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
    urls_inspected:
      (row.urls_inspected as EmailRecord["urls_inspected"]) ?? undefined,
    attachments_metadata:
      (row.attachments_metadata as EmailRecord["attachments_metadata"]) ?? undefined,
    inspection_coverage:
      (row.inspection_coverage as EmailRecord["inspection_coverage"]) ?? undefined,
    human_review_status:
      row.human_review_status as EmailRecord["human_review_status"],
    human_reviewer: String(row.human_reviewer ?? ""),
    human_reviewer_id: row.human_reviewer_id
      ? String(row.human_reviewer_id)
      : null,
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

export async function listUsers(tenantId = DEFAULT_TENANT_ID): Promise<AuthUser[]> {
  const rows = await queryRows(
    `SELECT id, tenant_id, email, name, role, is_approved, is_active, created_at
     FROM users WHERE tenant_id = $1 ORDER BY created_at ASC`,
    [tenantId]
  );
  return rows.map(mapUser);
}

export async function countUsers(): Promise<number> {
  const rows = await queryRows<{ cnt: string }>(`SELECT COUNT(*)::text AS cnt FROM users`);
  return Number(rows[0]?.cnt ?? 0);
}

export async function listVendors(tenantId = DEFAULT_TENANT_ID): Promise<VendorRecord[]> {
  const rows = await queryRows(
    `SELECT * FROM vendors WHERE tenant_id = $1 ORDER BY name ASC`,
    [tenantId]
  );
  return rows.map(mapVendor);
}

export async function listExecutives(tenantId = DEFAULT_TENANT_ID): Promise<ExecutiveRecord[]> {
  const rows = await queryRows(
    `SELECT * FROM executives WHERE tenant_id = $1 ORDER BY name ASC`,
    [tenantId]
  );
  return rows.map(mapExecutive);
}

export async function listEmails(filters?: {
  decision?: string;
  search?: string;
  limit?: number;
  tenantId?: string;
}): Promise<EmailRecord[]> {
  const tenantId = filters?.tenantId ?? DEFAULT_TENANT_ID;
  const conditions: string[] = [`tenant_id = $1`];
  const params: unknown[] = [tenantId];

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

  const whereClause = `WHERE ${conditions.join(" AND ")}`;
  const limit = Math.min(Math.max(filters?.limit ?? 100, 1), 250);
  params.push(limit);

  const rows = await queryRows(
    `SELECT * FROM emails ${whereClause} ORDER BY received_at DESC LIMIT $${params.length}`,
    params
  );
  return rows.map(mapEmail);
}

export async function listPendingApprovals(
  tenantId = DEFAULT_TENANT_ID,
  limit = 100
): Promise<EmailRecord[]> {
  const safeLimit = Math.min(Math.max(limit, 1), 250);
  const rows = await queryRows(
    `SELECT * FROM emails
     WHERE tenant_id = $1
       AND (final_decision = 'pending_review' OR human_review_status = 'pending')
     ORDER BY received_at DESC
     LIMIT $2`,
    [tenantId, safeLimit]
  );
  return rows.map(mapEmail);
}

export async function getEmailById(
  id: string,
  tenantId = DEFAULT_TENANT_ID
): Promise<EmailRecord | null> {
  const rows = await queryRows(
    `SELECT * FROM emails WHERE id = $1 AND tenant_id = $2 LIMIT 1`,
    [id, tenantId]
  );
  return rows[0] ? mapEmail(rows[0]) : null;
}

export async function findDuplicateEmail(
  messageId: string,
  contentHash: string,
  tenantId = DEFAULT_TENANT_ID
): Promise<EmailRecord | null> {
  const rows = await queryRows(
    `SELECT * FROM emails
     WHERE tenant_id = $1 AND (message_id = $2 OR content_hash = $3)
     ORDER BY created_at DESC LIMIT 1`,
    [tenantId, messageId, contentHash]
  );
  return rows[0] ? mapEmail(rows[0]) : null;
}

export interface MetricCalculationInput {
  final_decision: string;
  ground_truth_label: "legitimate" | "threat" | null;
  processing_time_ms: number;
  human_review_status: string;
}

/**
 * Pure metrics calculator used both by DB aggregation and unit tests.
 * Explicitly excludes pending_review emails from accuracy/confusion metrics,
 * accounts for false negatives, and returns null instead of 100% when unlabeled.
 */
export function computeOverviewMetricsFromRows(
  rows: MetricCalculationInput[]
): OverviewMetrics {
  let verified = 0;
  let suspicious = 0;
  let quarantined = 0;
  let pendingApprovals = 0;
  let totalTimeMs = 0;

  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  let pendingLabeledExcluded = 0;

  for (const r of rows) {
    totalTimeMs += Number(r.processing_time_ms ?? 0);
    if (r.final_decision === "verified") verified++;
    else if (r.final_decision === "suspicious") suspicious++;
    else if (r.final_decision === "quarantined") quarantined++;

    if (r.final_decision === "pending_review" || r.human_review_status === "pending") {
      pendingApprovals++;
    }

    if (r.ground_truth_label !== null) {
      if (r.final_decision === "pending_review") {
        pendingLabeledExcluded++;
      } else if (r.ground_truth_label === "threat") {
        if (r.final_decision === "quarantined" || r.final_decision === "suspicious") {
          tp++;
        } else if (r.final_decision === "verified") {
          fn++;
        }
      } else if (r.ground_truth_label === "legitimate") {
        if (r.final_decision === "verified") {
          tn++;
        } else if (
          r.final_decision === "quarantined" ||
          r.final_decision === "suspicious"
        ) {
          fp++;
        }
      }
    }
  }

  const total = rows.length;
  const labeled = tp + fp + tn + fn;
  const correct = tp + tn;
  const fpDenom = fp + tn;
  const fnDenom = tp + fn;
  const precDenom = tp + fp;

  return {
    total_emails: total,
    verified_emails: verified,
    suspicious_emails: suspicious,
    quarantined_emails: quarantined,
    pending_approvals: pendingApprovals,
    detection_accuracy:
      labeled > 0 ? Number(((correct / labeled) * 100).toFixed(1)) : null,
    false_positive_rate:
      fpDenom > 0 ? Number(((fp / fpDenom) * 100).toFixed(1)) : null,
    false_negative_rate:
      fnDenom > 0 ? Number(((fn / fnDenom) * 100).toFixed(1)) : null,
    precision:
      precDenom > 0 ? Number(((tp / precDenom) * 100).toFixed(1)) : null,
    recall: fnDenom > 0 ? Number(((tp / fnDenom) * 100).toFixed(1)) : null,
    confusion_matrix: {
      true_positives: tp,
      false_positives: fp,
      true_negatives: tn,
      false_negatives: fn,
    },
    pending_labeled_excluded: pendingLabeledExcluded,
    review_coverage:
      total > 0 ? Number(((labeled / total) * 100).toFixed(1)) : 0,
    avg_processing_time_ms: total > 0 ? Math.round(totalTimeMs / total) : 0,
    labeled_sample_count: labeled,
  };
}

export async function getOverviewMetrics(
  tenantId = DEFAULT_TENANT_ID
): Promise<OverviewMetrics> {
  const rows = await queryRows<MetricCalculationInput>(
    `SELECT final_decision, ground_truth_label, processing_time_ms, human_review_status
     FROM emails WHERE tenant_id = $1`,
    [tenantId]
  );
  return computeOverviewMetricsFromRows(rows);
}

export async function atomicApplyApprovalDecision(params: {
  emailId: string;
  tenantId?: string;
  nextDecision: "verified" | "quarantined";
  nextHumanStatus: "approved" | "rejected";
  reviewerLabel: string;
  reviewerId: string;
  note: string;
  updatedReason: string;
}): Promise<EmailRecord | null> {
  const tenantId = params.tenantId ?? DEFAULT_TENANT_ID;
  const rows = await queryRows(
    `UPDATE emails SET
      final_decision = $1,
      processing_status = 'completed',
      threat_classification = CASE
        WHEN $1 = 'verified' THEN 'verified_legitimate'
        ELSE threat_classification
      END,
      human_review_status = $2,
      human_reviewer = $3,
      human_reviewer_id = $4,
      human_review_note = $5,
      human_reviewed_at = NOW(),
      decision_reason = $6,
      updated_at = NOW()
    WHERE id = $7
      AND tenant_id = $8
      AND (human_review_status = 'pending' OR final_decision = 'pending_review')
    RETURNING *`,
    [
      params.nextDecision,
      params.nextHumanStatus,
      params.reviewerLabel,
      params.reviewerId,
      params.note,
      params.updatedReason,
      params.emailId,
      tenantId,
    ]
  );
  return rows[0] ? mapEmail(rows[0]) : null;
}

export async function insertAuditLog(
  emailId: string | null,
  actor: string,
  action: string,
  details: Record<string, unknown>,
  tenantId = DEFAULT_TENANT_ID
): Promise<void> {
  await queryRows(
    `INSERT INTO audit_logs (email_id, actor, action, details, tenant_id)
     VALUES ($1, $2, $3, $4::jsonb, $5)`,
    [emailId, actor, action, JSON.stringify(details), tenantId]
  );
}

export async function listAuditLogs(
  emailId?: string,
  limit = 40,
  tenantId = DEFAULT_TENANT_ID
) {
  if (emailId) {
    return queryRows(
      `SELECT * FROM audit_logs WHERE tenant_id = $1 AND email_id = $2 ORDER BY created_at DESC LIMIT $3`,
      [tenantId, emailId, limit]
    );
  }
  return queryRows(
    `SELECT * FROM audit_logs WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2`,
    [tenantId, limit]
  );
}

export async function purgeExpiredRecords(
  retentionDays: number,
  tenantId = DEFAULT_TENANT_ID
): Promise<{ deleted_emails: number; deleted_audit_logs: number }> {
  const days = Math.min(Math.max(Math.round(retentionDays), 1), 3650);
  const deletedEmails = await queryRows<{ id: string }>(
    `DELETE FROM emails
     WHERE tenant_id = $1
       AND final_decision != 'pending_review'
       AND human_review_status != 'pending'
       AND created_at < NOW() - ($2 || ' days')::interval
     RETURNING id`,
    [tenantId, String(days)]
  );
  const deletedLogs = await queryRows<{ id: string }>(
    `DELETE FROM audit_logs
     WHERE tenant_id = $1
       AND created_at < NOW() - ($2 || ' days')::interval
     RETURNING id`,
    [tenantId, String(days)]
  );
  return {
    deleted_emails: deletedEmails.length,
    deleted_audit_logs: deletedLogs.length,
  };
}

export async function getIntegrationConfig(): Promise<IntegrationConfig> {
  const rows = await queryRows<{ key: string; value: Record<string, unknown> }>(
    `SELECT key, value FROM integration_settings WHERE key = 'runtime_config' LIMIT 1`
  );
  const stored = rows[0]?.value ?? {};
  const envTrustedHosts = (process.env.TRUSTED_AUTH_GATEWAY_HOSTS ?? "")
    .split(",")
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);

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
    // Never fall back to a hard-coded default webhook secret
    n8n_webhook_secret: String(
      stored.n8n_webhook_secret ?? process.env.N8N_WEBHOOK_SECRET ?? ""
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
    include_raw_content_in_alerts: Boolean(
      stored.include_raw_content_in_alerts ?? false
    ),
    retention_days: Number(stored.retention_days ?? 90),
    trusted_auth_gateway_hosts: Array.isArray(stored.trusted_auth_gateway_hosts)
      ? stored.trusted_auth_gateway_hosts.map((h) => String(h).trim().toLowerCase()).filter(Boolean)
      : envTrustedHosts,
    n8n_trust_gateway_auth:
      stored.n8n_trust_gateway_auth !== undefined
        ? Boolean(stored.n8n_trust_gateway_auth)
        : process.env.N8N_TRUST_GATEWAY_AUTH === "true",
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
