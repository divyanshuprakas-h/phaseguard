import { NextResponse } from "next/server";
import { countUsers, getIntegrationConfig, queryRows } from "@/lib/db";
import { validateWebhookSecretStrength } from "@/lib/security/http";

export async function GET() {
  try {
    const [rows, totalUsers, cfg] = await Promise.all([
      queryRows<{ now: string }>(`SELECT NOW()::text AS now`),
      countUsers(),
      getIntegrationConfig(),
    ]);

    const webhookCheck = validateWebhookSecretStrength(cfg.n8n_webhook_secret);
    const envAdminConfigured = Boolean(
      process.env.PHASEGUARD_ADMIN_EMAIL?.trim() &&
        (process.env.PHASEGUARD_ADMIN_PASSWORD?.length ?? 0) >= 12
    );

    return NextResponse.json({
      status: "healthy",
      database: "neon_postgres",
      timestamp: rows[0]?.now,
      auth_ready: totalUsers > 0 || envAdminConfigured,
      webhook_secret_strong: webhookCheck.valid,
      ai_gateway_configured: Boolean(
        process.env.NEON_AI_GATEWAY_BASE_URL && process.env.NEON_AI_GATEWAY_TOKEN
      ),
      providers: {
        openai: Boolean(process.env.OPENAI_API_KEY),
        anthropic: Boolean(process.env.ANTHROPIC_API_KEY),
        gemini: Boolean(process.env.GEMINI_API_KEY),
        neon_ai_gateway: Boolean(
          process.env.NEON_AI_GATEWAY_BASE_URL && process.env.NEON_AI_GATEWAY_TOKEN
        ),
      },
    });
  } catch {
    return NextResponse.json(
      {
        status: "error",
        database: "unavailable",
      },
      { status: 503 }
    );
  }
}
