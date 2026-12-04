import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { requireAuth } from "@/lib/auth";
import {
  getIntegrationConfig,
  insertAuditLog,
  saveIntegrationConfig,
} from "@/lib/db";
import {
  InvalidJsonError,
  PayloadTooLargeError,
  readJsonBodyWithLimit,
  validateWebhookSecretStrength,
} from "@/lib/security/http";
import {
  validateImapConfig,
  validateOutboundWebhookUrl,
} from "@/lib/security/network";
import {
  sanitizeSafeErrorMessage,
  sanitizeWebhookUrlDisplay,
} from "@/lib/security/privacy";

const UpdateIntegrationsSchema = z.object({
  slack_webhook_url: z.string().max(500).optional(),
  slack_channel: z.string().max(80).optional(),
  n8n_webhook_url: z.string().max(500).optional(),
  n8n_webhook_secret: z.string().max(256).optional(),
  imap_host: z.string().max(253).optional(),
  imap_port: z.number().int().min(1).max(65535).optional(),
  imap_secure: z.boolean().optional(),
  imap_user: z.string().max(200).optional(),
  imap_pass: z.string().max(256).optional(),
  imap_mailbox: z.string().max(128).optional(),
  model_a: z.string().max(100).optional(),
  model_b: z.string().max(100).optional(),
  auto_quarantine_threshold: z.number().min(50).max(99).optional(),
  include_raw_content_in_alerts: z.boolean().optional(),
  retention_days: z.number().int().min(1).max(3650).optional(),
  trusted_auth_gateway_hosts: z.array(z.string().max(253)).max(20).optional(),
  n8n_trust_gateway_auth: z.boolean().optional(),
});

export async function GET(req: NextRequest) {
  const auth = await requireAuth(req, ["security_admin"]);
  if (!auth.ok) return auth.response;

  try {
    const config = await getIntegrationConfig();
    const webhookSecretCheck = validateWebhookSecretStrength(config.n8n_webhook_secret);

    return NextResponse.json({
      config: {
        slack_webhook_configured: Boolean(config.slack_webhook_url),
        slack_webhook_preview: sanitizeWebhookUrlDisplay(config.slack_webhook_url),
        slack_channel: config.slack_channel,
        n8n_webhook_configured: Boolean(config.n8n_webhook_url),
        n8n_webhook_preview: sanitizeWebhookUrlDisplay(config.n8n_webhook_url),
        n8n_webhook_secret_configured: Boolean(config.n8n_webhook_secret),
        n8n_webhook_secret_strong: webhookSecretCheck.valid,
        imap_host: config.imap_host,
        imap_port: config.imap_port,
        imap_secure: config.imap_secure,
        imap_user: config.imap_user,
        imap_pass_configured: Boolean(config.imap_pass),
        imap_mailbox: config.imap_mailbox,
        model_a: config.model_a,
        model_b: config.model_b,
        auto_quarantine_threshold: config.auto_quarantine_threshold,
        include_raw_content_in_alerts: config.include_raw_content_in_alerts,
        retention_days: config.retention_days,
        trusted_auth_gateway_hosts: config.trusted_auth_gateway_hosts,
        n8n_trust_gateway_auth: config.n8n_trust_gateway_auth,
      },
      environment_capabilities: {
        neon_postgres: Boolean(process.env.DATABASE_URL),
        neon_ai_gateway: Boolean(
          process.env.NEON_AI_GATEWAY_BASE_URL &&
            process.env.NEON_AI_GATEWAY_TOKEN
        ),
        openai: Boolean(process.env.OPENAI_API_KEY),
        anthropic: Boolean(process.env.ANTHROPIC_API_KEY),
        gemini: Boolean(process.env.GEMINI_API_KEY),
        slack_bot_token: Boolean(process.env.SLACK_BOT_TOKEN),
      },
    });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "Failed to fetch settings") },
      { status: 500 }
    );
  }
}

export async function PUT(req: NextRequest) {
  const auth = await requireAuth(req, ["security_admin"]);
  if (!auth.ok) return auth.response;

  try {
    const body = await readJsonBodyWithLimit(req, 64 * 1024);
    const parsed = UpdateIntegrationsSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Invalid settings payload", details: parsed.error.flatten() },
        { status: 400 }
      );
    }

    const current = await getIntegrationConfig();
    const patch: Record<string, unknown> = {};

    for (const [k, v] of Object.entries(parsed.data)) {
      if (v !== undefined) {
        if (typeof v === "string" && v.includes("••••")) continue;
        patch[k] = v;
      }
    }

    if (typeof patch.slack_webhook_url === "string" && patch.slack_webhook_url.trim()) {
      const check = await validateOutboundWebhookUrl(patch.slack_webhook_url, {
        allowedHostSuffixes: ["hooks.slack.com", "hooks.slack-gov.com"],
      });
      if (!check.valid) {
        return NextResponse.json(
          { error: `Invalid Slack webhook URL: ${check.reason}` },
          { status: 400 }
        );
      }
      patch.slack_webhook_url = check.normalizedUrl;
    }

    if (typeof patch.n8n_webhook_url === "string" && patch.n8n_webhook_url.trim()) {
      const check = await validateOutboundWebhookUrl(patch.n8n_webhook_url);
      if (!check.valid) {
        return NextResponse.json(
          { error: `Invalid n8n webhook URL: ${check.reason}` },
          { status: 400 }
        );
      }
      patch.n8n_webhook_url = check.normalizedUrl;
    }

    if (typeof patch.n8n_webhook_secret === "string" && patch.n8n_webhook_secret.trim()) {
      const strength = validateWebhookSecretStrength(patch.n8n_webhook_secret);
      if (!strength.valid) {
        return NextResponse.json(
          { error: strength.reason },
          { status: 400 }
        );
      }
    }

    const nextImapHost =
      typeof patch.imap_host === "string" ? patch.imap_host : current.imap_host;
    const nextImapPort =
      typeof patch.imap_port === "number" ? patch.imap_port : current.imap_port;
    const nextImapSecure =
      typeof patch.imap_secure === "boolean"
        ? patch.imap_secure
        : current.imap_secure;
    const nextImapMailbox =
      typeof patch.imap_mailbox === "string"
        ? patch.imap_mailbox
        : current.imap_mailbox;

    const imapValidation = validateImapConfig({
      host: nextImapHost,
      port: nextImapPort,
      secure: nextImapSecure,
      mailbox: nextImapMailbox,
    });
    if (!imapValidation.valid) {
      return NextResponse.json(
        { error: imapValidation.reason },
        { status: 400 }
      );
    }

    if (Array.isArray(patch.trusted_auth_gateway_hosts)) {
      patch.trusted_auth_gateway_hosts = patch.trusted_auth_gateway_hosts
        .map((h) => String(h).trim().toLowerCase())
        .filter(Boolean);
    }

    const saved = await saveIntegrationConfig(patch);

    await insertAuditLog(null, auth.user.id, "integration_settings_updated", {
      actor_email: auth.user.email,
      updated_keys: Object.keys(patch),
    });

    return NextResponse.json({
      saved: true,
      slack_webhook_configured: Boolean(saved.slack_webhook_url),
      imap_configured: Boolean(saved.imap_host && saved.imap_user && saved.imap_pass),
      n8n_configured: Boolean(saved.n8n_webhook_url),
    });
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return NextResponse.json({ error: err.message }, { status: 413 });
    }
    if (err instanceof InvalidJsonError) {
      return NextResponse.json({ error: err.message }, { status: 400 });
    }
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "Failed to save settings") },
      { status: 500 }
    );
  }
}
