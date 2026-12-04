import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { requireAuth } from "@/lib/auth";
import {
  DEFAULT_TENANT_ID,
  atomicApplyApprovalDecision,
  getEmailById,
  getIntegrationConfig,
  insertAuditLog,
  queryRows,
} from "@/lib/db";
import { dispatchToN8n } from "@/lib/integrations/n8n";
import { sendSlackAlert } from "@/lib/integrations/slack";
import {
  InvalidJsonError,
  PayloadTooLargeError,
  readJsonBodyWithLimit,
} from "@/lib/security/http";
import { redactIbansInMessage, sanitizeSafeErrorMessage } from "@/lib/security/privacy";

const UuidSchema = z.string().uuid();

const ApprovalActionSchema = z.object({
  action: z.enum(["approve", "reject"]),
  note: z.string().max(1000).default(""),
  trust_new_iban: z.boolean().optional(),
});

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const auth = await requireAuth(req, ["approver", "security_admin"]);
  if (!auth.ok) return auth.response;

  try {
    const { id } = await context.params;
    if (!UuidSchema.safeParse(id).success) {
      return NextResponse.json({ error: "Invalid email ID format" }, { status: 400 });
    }
    const body = await readJsonBodyWithLimit(req, 32 * 1024);
    const parsed = ApprovalActionSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: parsed.error.flatten() },
        { status: 400 }
      );
    }

    const existing = await getEmailById(id);
    if (!existing) {
      return NextResponse.json({ error: "Email not found" }, { status: 404 });
    }

    const isApprove = parsed.data.action === "approve";
    const nextDecision = isApprove ? "verified" : "quarantined";
    const nextHumanStatus = isApprove ? "approved" : "rejected";
    // Actor identity comes strictly from verified server session, never caller-supplied reviewer string
    const reviewerLabel = `${auth.user.name} (${auth.user.email})`;
    const cleanNote = redactIbansInMessage(parsed.data.note.trim());
    const preReviewNote = isApprove && existing.threat_classification !== "verified_legitimate"
      ? `Pre-review classification: ${existing.threat_classification.replace(/_/g, " ")}. `
      : "";
    const updatedReason = cleanNote
      ? `${existing.decision_reason} | ${preReviewNote}Human ${nextHumanStatus} by ${reviewerLabel}: ${cleanNote}`
      : `${existing.decision_reason} | ${preReviewNote}Human ${nextHumanStatus} by ${reviewerLabel}.`;

    const updatedEmail = await atomicApplyApprovalDecision({
      emailId: id,
      tenantId: DEFAULT_TENANT_ID,
      nextDecision,
      nextHumanStatus,
      reviewerLabel,
      reviewerId: auth.user.id,
      note: cleanNote,
      updatedReason,
    });

    if (!updatedEmail) {
      return NextResponse.json(
        {
          error:
            "Conflict: this approval item has already been resolved by another reviewer.",
        },
        { status: 409 }
      );
    }

    // Only security_admin or explicit IBAN trust on an already matched vendor may append a verified IBAN
    if (
      isApprove &&
      parsed.data.trust_new_iban &&
      updatedEmail.matched_vendor_id &&
      updatedEmail.extracted_financials.iban &&
      updatedEmail.extracted_financials.iban_valid_checksum
    ) {
      await queryRows(
        `UPDATE vendors
         SET verified_ibans = ARRAY(SELECT DISTINCT UNNEST(verified_ibans || ARRAY[$1::text])),
             updated_at = NOW()
         WHERE id = $2 AND tenant_id = $3`,
        [updatedEmail.extracted_financials.iban, updatedEmail.matched_vendor_id, DEFAULT_TENANT_ID]
      );
    }

    const config = await getIntegrationConfig();
    const [slackRes, n8nRes] = await Promise.all([
      sendSlackAlert(
        updatedEmail,
        config,
        isApprove ? "[APPROVED & RELEASED]" : "[REJECTED & QUARANTINED]"
      ),
      dispatchToN8n("human_decision", updatedEmail, config),
    ]);

    await insertAuditLog(id, auth.user.id, `human_${parsed.data.action}`, {
      actor_id: auth.user.id,
      actor_email: auth.user.email,
      actor_role: auth.user.role,
      reviewed_at: updatedEmail.human_reviewed_at,
      note: cleanNote,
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
    if (err instanceof PayloadTooLargeError) {
      return NextResponse.json({ error: err.message }, { status: 413 });
    }
    if (err instanceof InvalidJsonError) {
      return NextResponse.json({ error: err.message }, { status: 400 });
    }
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "Failed to apply approval") },
      { status: 500 }
    );
  }
}
