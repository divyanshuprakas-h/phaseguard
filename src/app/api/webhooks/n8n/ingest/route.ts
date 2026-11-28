import { timingSafeEqual } from "crypto";
import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getIntegrationConfig } from "@/lib/db";
import { processEmailThroughPhaseGuard } from "@/lib/pipeline/orchestrator";

function safeCompareSecret(expected: string, actual: string): boolean {
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(actual, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

const N8nWebhookSchema = z.object({
  message_id: z.string().optional(),
  sender_name: z.string().optional(),
  sender_email: z.string().email(),
  reply_to_email: z.string().optional(),
  auth_results: z
    .object({
      spf: z.enum(["pass", "fail", "softfail", "neutral", "none"]).optional(),
      dkim: z.enum(["pass", "fail", "none"]).optional(),
      dmarc: z.enum(["pass", "fail", "none"]).optional(),
    })
    .optional(),
  subject: z.string().min(1),
  body_text: z.string().min(1),
  received_at: z.string().optional(),
});

export async function POST(req: NextRequest) {
  try {
    const config = await getIntegrationConfig();
    const providedSecret = req.headers.get("x-phaseguard-secret");
    if (config.n8n_webhook_secret) {
      if (!providedSecret) {
        return NextResponse.json(
          { error: "Missing x-phaseguard-secret header" },
          { status: 401 }
        );
      }
      if (!safeCompareSecret(config.n8n_webhook_secret, providedSecret)) {
        return NextResponse.json({ error: "Invalid webhook secret" }, { status: 401 });
      }
    }

    const body = await req.json();
    const parsed = N8nWebhookSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Invalid n8n email payload", details: parsed.error.flatten() },
        { status: 400 }
      );
    }

    const result = await processEmailThroughPhaseGuard({
      ...parsed.data,
      source: "n8n",
    });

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
      email: result.email,
    });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "n8n ingestion failed" },
      { status: 500 }
    );
  }
}
