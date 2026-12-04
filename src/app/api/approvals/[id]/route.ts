import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  getEmailById,
  getIntegrationConfig,
  insertAuditLog,
  queryRows,
} from "@/lib/db";
import { dispatchToN8n } from "@/lib/integrations/n8n";
import { sendSlackAlert } from "@/lib/integrations/slack"; #Samrat

const UuidSchema = z.string().uuid();

const ApprovalActionSchema = z.object({
  action: z.enum(["approve", "reject"]),
  reviewer: z.string().min(1).default("Security Officer"),
  note: z.string().default(""),
  trust_new_iban: z.boolean().optional(),
});

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await context.params;
    if (!UuidSchema.safeParse(id).success) {
      return NextResponse.json({ error: "Invalid email ID format" }, { status: 400 });
    }
    const body = await req.json();
    const parsed = ApprovalActionSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: parsed.error.flatten() },
        { status: 400 }
      );
    }

    const email = await getEmailById(id);
    if (!email) {
      return NextResponse.json({ error: "Email not found" }, { status: 404 });
    }
    if (
      email.human_review_status !== "pending" &&
      email.final_decision !== "pending_review"
    ) {
      return NextResponse.json(
        {
          error: `Email was already resolved as "${email.final_decision}" (${email.human_review_status}).`,
        },
        { status: 409 }
      );
    }

    const isApprove = parsed.data.action === "approve";
    const nextDecision = isApprove ? "verified" : "quarantined";
    const nextHumanStatus = isApprove ? "approved" : "rejected";
    const updatedReason = parsed.data.note.trim()
      ? `${email.decision_reason} | Human ${nextHumanStatus} by ${parsed.data.reviewer}: ${parsed.data.note.trim()}`
      : `${email.decision_reason} | Human ${nextHumanStatus} by ${parsed.data.reviewer}.`;

    await queryRows(
      `UPDATE emails SET
        final_decision = $1,
        processing_status = 'completed',
        human_review_status = $2,
        human_reviewer = $3,
        human_review_note = $4,
        human_reviewed_at = NOW(),
        decision_reason = $5,
        updated_at = NOW()
      WHERE id = $6`,
      [
        nextDecision,
        nextHumanStatus,
        parsed.data.reviewer.trim(),
        parsed.data.note.trim(),
        updatedReason,
        id,
      ]
    );

    // Optionally add verified IBAN to matched vendor when human explicitly trusts it
    if (
      isApprove &&
      parsed.data.trust_new_iban &&
      email.matched_vendor_id &&
      email.extracted_financials.iban &&
      email.extracted_financials.iban_valid_checksum
    ) {
      await queryRows(
        `UPDATE vendors
         SET verified_ibans = ARRAY(SELECT DISTINCT UNNEST(verified_ibans || ARRAY[$1::text])),
             updated_at = NOW()
         WHERE id = $2`,
        [email.extracted_financials.iban, email.matched_vendor_id]
      );
    }

    const updatedEmail = await getEmailById(id);
    const config = await getIntegrationConfig();

    const [slackRes, n8nRes] = updatedEmail
      ? await Promise.all([
          sendSlackAlert(
            updatedEmail,
            config,
            isApprove ? "[APPROVED & RELEASED]" : "[REJECTED & QUARANTINED]"
          ),
          dispatchToN8n("human_decision", updatedEmail, config),
        ])
      : [null, null];

    await insertAuditLog(id, parsed.data.reviewer, `human_${parsed.data.action}`, {
      note: parsed.data.note,
      new_decision: nextDecision,
      slack_status: slackRes?.status,
      n8n_status: n8nRes?.status,
    });

    return NextResponse.json({
      email: updatedEmail,
      slack_notification: slackRes,
      n8n_dispatch: n8nRes,
    });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to apply approval" },
      { status: 500 }
    );
  }
}
