import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { enforceRateLimit, getIntegrationConfig, insertAuditLog } from "@/lib/db";
import { processEmailThroughPhaseGuard } from "@/lib/pipeline/orchestrator";
import {
  InvalidJsonError,
  PayloadTooLargeError,
  getClientIp,
  readJsonBodyWithLimit,
  safeCompareSecret,
  validateWebhookSecretStrength,
} from "@/lib/security/http";
import { sanitizeSafeErrorMessage } from "@/lib/security/privacy";
import type { AuthEvidenceSource } from "@/lib/types";

const N8nWebhookSchema = z.object({
  message_id: z.string().max(255).optional(),
  sender_name: z.string().max(200).optional(),
  sender_email: z.string().email().max(255),
  reply_to_email: z.string().max(255).optional(),
  auth_results: z
    .object({
      spf: z.enum(["pass", "fail", "softfail", "neutral", "none"]).optional(),
      dkim: z.enum(["pass", "fail", "none"]).optional(),
      dmarc: z.enum(["pass", "fail", "none"]).optional(),
      trusted_gateway_host: z.string().max(253).optional(),
    })
    .optional(),
  subject: z.string().min(1).max(500),
  body_text: z.string().min(1).max(150_000),
  attachments: z
    .array(
      z.object({
        filename: z.string().min(1).max(200),
        content_type: z.string().max(120).optional(),
        size_bytes: z.number().nonnegative().optional(),
      })
    )
    .max(25)
    .optional(),
  received_at: z.string().optional(),
});

export async function POST(req: NextRequest) {
  try {
    const ip = getClientIp(req);
    const rl = await enforceRateLimit(`n8n_ingest:${ip}`, 60, 60);
    if (!rl.allowed) {
      return NextResponse.json(
        { error: "Rate limit exceeded for webhook ingestion." },
        { status: 429, headers: { "Retry-After": String(rl.retryAfterSeconds) } }
      );
    }

    const config = await getIntegrationConfig();

    // Fail closed if webhook secret is missing or weak/default
    const secretStrength = validateWebhookSecretStrength(config.n8n_webhook_secret);
    if (!secretStrength.valid) {
      return NextResponse.json(
        { error: "Webhook ingestion disabled: " + secretStrength.reason },
        { status: 503 }
      );
    }

    const providedSecret = req.headers.get("x-phaseguard-secret");
    if (!providedSecret) {
      return NextResponse.json(
        { error: "Missing x-phaseguard-secret header" },
        { status: 401 }
      );
    }
    if (!safeCompareSecret(config.n8n_webhook_secret, providedSecret)) {
      await insertAuditLog(null, `webhook:${ip}`, "n8n_ingest_auth_failed", {});
      return NextResponse.json({ error: "Invalid webhook secret" }, { status: 401 });
    }

    const body = await readJsonBodyWithLimit(req, 256 * 1024);
    const parsed = N8nWebhookSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Invalid n8n email payload", details: parsed.error.flatten() },
        { status: 400 }
      );
    }

    let authMode: AuthEvidenceSource = "not_available";
    if (parsed.data.auth_results) {
      const gatewayHost = parsed.data.auth_results.trusted_gateway_host
        ?.trim()
        .toLowerCase();
      const trustedMatch =
        config.n8n_trust_gateway_auth &&
        (config.trusted_auth_gateway_hosts.length === 0 ||
          (Boolean(gatewayHost) &&
            config.trusted_auth_gateway_hosts.some(
              (h) => gatewayHost === h || gatewayHost?.endsWith(`.${h}`)
            )));
      authMode = trustedMatch ? "gateway_verified" : "scanner_supplied";
    }

    const result = await processEmailThroughPhaseGuard(
      {
        message_id: parsed.data.message_id,
        sender_name: parsed.data.sender_name,
        sender_email: parsed.data.sender_email,
        reply_to_email: parsed.data.reply_to_email,
        auth_results: parsed.data.auth_results,
        auth_evidence_mode: authMode,
        subject: parsed.data.subject,
        body_text: parsed.data.body_text,
        attachments: parsed.data.attachments,
        received_at: parsed.data.received_at,
        source: "n8n",
        ground_truth_label: null,
      },
      { allowGroundTruthOverride: false }
    );

    return NextResponse.json({
      ok: true,
      deduplicated: result.deduplicated,
      email_id: result.email.id,
      final_decision: result.email.final_decision,
      threat_classification: result.email.threat_classification,
      risk_level: result.email.risk_level,
      risk_score: result.email.risk_score,
      decision_reason: result.email.decision_reason,
      requires_human_review: result.email.human_review_status === "pending",
    });
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return NextResponse.json({ error: err.message }, { status: 413 });
    }
    if (err instanceof InvalidJsonError) {
      return NextResponse.json({ error: err.message }, { status: 400 });
    }
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "n8n ingestion failed") },
      { status: 500 }
    );
  }
}
