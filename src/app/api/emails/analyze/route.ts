import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { requireAuth } from "@/lib/auth";
import { enforceRateLimit, insertAuditLog } from "@/lib/db";
import { processEmailThroughPhaseGuard } from "@/lib/pipeline/orchestrator";
import {
  InvalidJsonError,
  PayloadTooLargeError,
  readJsonBodyWithLimit,
} from "@/lib/security/http";
import { sanitizeSafeErrorMessage } from "@/lib/security/privacy";

const AnalyzeSchema = z.object({
  message_id: z.string().max(255).optional(),
  sender_name: z.string().max(200).optional(),
  sender_email: z.string().email().max(255),
  reply_to_email: z.string().max(255).optional(),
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
  allow_duplicate: z.boolean().optional(),
});

export async function POST(req: NextRequest) {
  const auth = await requireAuth(req, ["security_analyst", "security_admin"]);
  if (!auth.ok) return auth.response;

  try {
    const rl = await enforceRateLimit(`analyze:${auth.user.id}`, 30, 60);
    if (!rl.allowed) {
      return NextResponse.json(
        { error: "Rate limit exceeded for email analysis." },
        { status: 429, headers: { "Retry-After": String(rl.retryAfterSeconds) } }
      );
    }

    const body = await readJsonBodyWithLimit(req, 256 * 1024);
    const parsed = AnalyzeSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Invalid email payload", details: parsed.error.flatten() },
        { status: 400 }
      );
    }

    // Manual analysis never accepts caller-supplied ground truth or trusted SPF/DKIM/DMARC passes
    const result = await processEmailThroughPhaseGuard(
      {
        message_id: parsed.data.message_id,
        sender_name: parsed.data.sender_name,
        sender_email: parsed.data.sender_email,
        reply_to_email: parsed.data.reply_to_email,
        subject: parsed.data.subject,
        body_text: parsed.data.body_text,
        attachments: parsed.data.attachments,
        received_at: parsed.data.received_at,
        source: "manual_ingest",
        auth_evidence_mode: "unverified_manual",
        ground_truth_label: null,
      },
      {
        allowDuplicate: parsed.data.allow_duplicate,
        allowGroundTruthOverride: false,
      }
    );

    await insertAuditLog(result.email.id, auth.user.id, "manual_analysis_submitted", {
      actor_email: auth.user.email,
      actor_role: auth.user.role,
      deduplicated: result.deduplicated,
    });

    return NextResponse.json(result, {
      status: result.deduplicated ? 200 : 201,
    });
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return NextResponse.json({ error: err.message }, { status: 413 });
    }
    if (err instanceof InvalidJsonError) {
      return NextResponse.json({ error: err.message }, { status: 400 });
    }
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "Analysis failed") },
      { status: 500 }
    );
  }
}
