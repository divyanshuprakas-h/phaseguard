import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getIntegrationConfig, saveIntegrationConfig } from "@/lib/db";

const UpdateIntegrationsSchema = z.object({
  slack_webhook_url: z.string().optional(),
  slack_channel: z.string().optional(),
  n8n_webhook_url: z.string().optional(),
  n8n_webhook_secret: z.string().optional(),
  imap_host: z.string().optional(),
  imap_port: z.number().int().positive().optional(),
  imap_secure: z.boolean().optional(),
  imap_user: z.string().optional(),
  imap_pass: z.string().optional(),
  imap_mailbox: z.string().optional(),
  model_a: z.string().optional(),
  model_b: z.string().optional(),
  auto_quarantine_threshold: z.number().min(50).max(99).optional(),
});

function maskSecret(val: string): string {
  if (!val) return "";
  if (val.length <= 10) return "••••••••";
  return `${val.slice(0, 8)}••••${val.slice(-4)}`;
}

export async function GET() {
  try {
    const config = await getIntegrationConfig();
    return NextResponse.json({
      config: {
        slack_webhook_configured: Boolean(config.slack_webhook_url),
        slack_webhook_preview: maskSecret(config.slack_webhook_url),
        slack_channel: config.slack_channel,
        n8n_webhook_url: config.n8n_webhook_url,
        n8n_webhook_secret_configured: Boolean(config.n8n_webhook_secret),
        imap_host: config.imap_host,
        imap_port: config.imap_port,
        imap_secure: config.imap_secure,
        imap_user: config.imap_user,
        imap_pass_configured: Boolean(config.imap_pass),
        imap_mailbox: config.imap_mailbox,
        model_a: config.model_a,
        model_b: config.model_b,
        auto_quarantine_threshold: config.auto_quarantine_threshold,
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
      { error: err instanceof Error ? err.message : "Failed to fetch settings" },
      { status: 500 }
    );
  }
}

export async function PUT(req: NextRequest) {
  try {
    const body = await req.json();
    const parsed = UpdateIntegrationsSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: parsed.error.flatten() },
        { status: 400 }
      );
    }

    const patch: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(parsed.data)) {
      if (v !== undefined) {
        // Ignore masked placeholders so existing secrets aren't overwritten
        if (typeof v === "string" && v.includes("••••")) continue;
        patch[k] = v;
      }
    }

    const saved = await saveIntegrationConfig(patch);
    return NextResponse.json({
      saved: true,
      slack_webhook_configured: Boolean(saved.slack_webhook_url),
      imap_configured: Boolean(saved.imap_host && saved.imap_user && saved.imap_pass),
      n8n_configured: Boolean(saved.n8n_webhook_url),
    });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to save settings" },
      { status: 500 }
    );
  }
}
