import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { requireAuth } from "@/lib/auth";
import {
  DEFAULT_TENANT_ID,
  getEmailById,
  insertAuditLog,
  listAuditLogs,
  queryRows,
} from "@/lib/db";
import {
  InvalidJsonError,
  PayloadTooLargeError,
  readJsonBodyWithLimit,
} from "@/lib/security/http";
import { sanitizeSafeErrorMessage } from "@/lib/security/privacy";

const UuidSchema = z.string().uuid();

const PatchEmailSchema = z.object({
  ground_truth_label: z.enum(["legitimate", "threat"]).nullable(),
});

export async function GET(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const auth = await requireAuth(req, [
    "security_admin",
    "security_analyst",
    "approver",
  ]);
  if (!auth.ok) return auth.response;

  try {
    const { id } = await context.params;
    if (!UuidSchema.safeParse(id).success) {
      return NextResponse.json({ error: "Invalid email ID format" }, { status: 400 });
    }
    const email = await getEmailById(id);
    if (!email) {
      return NextResponse.json({ error: "Email not found" }, { status: 404 });
    }
    const auditLogs = await listAuditLogs(id, 25);
    return NextResponse.json({ email, audit_logs: auditLogs });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "Failed to load email") },
      { status: 500 }
    );
  }
}

export async function PATCH(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const auth = await requireAuth(req, ["security_analyst", "security_admin"]);
  if (!auth.ok) return auth.response;

  try {
    const { id } = await context.params;
    if (!UuidSchema.safeParse(id).success) {
      return NextResponse.json({ error: "Invalid email ID format" }, { status: 400 });
    }
    const body = await readJsonBodyWithLimit(req, 16 * 1024);
    const parsed = PatchEmailSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: parsed.error.flatten() },
        { status: 400 }
      );
    }

    const updated = await queryRows<{ id: string }>(
      `UPDATE emails SET ground_truth_label = $1, updated_at = NOW()
       WHERE id = $2 AND tenant_id = $3
       RETURNING id`,
      [parsed.data.ground_truth_label, id, DEFAULT_TENANT_ID]
    );
    if (!updated[0]) {
      return NextResponse.json({ error: "Email not found" }, { status: 404 });
    }

    await insertAuditLog(id, auth.user.id, "ground_truth_labeled", {
      actor_email: auth.user.email,
      actor_role: auth.user.role,
      ground_truth_label: parsed.data.ground_truth_label,
    });
    const email = await getEmailById(id);
    return NextResponse.json({ email });
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return NextResponse.json({ error: err.message }, { status: 413 });
    }
    if (err instanceof InvalidJsonError) {
      return NextResponse.json({ error: err.message }, { status: 400 });
    }
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "Failed to update email") },
      { status: 500 }
    );
  }
}

export async function DELETE(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const auth = await requireAuth(req, ["security_admin"]);
  if (!auth.ok) return auth.response;

  try {
    const { id } = await context.params;
    if (!UuidSchema.safeParse(id).success) {
      return NextResponse.json({ error: "Invalid email ID format" }, { status: 400 });
    }
    const deleted = await queryRows<{ id: string }>(
      `DELETE FROM emails WHERE id = $1 AND tenant_id = $2 RETURNING id`,
      [id, DEFAULT_TENANT_ID]
    );
    if (!deleted[0]) {
      return NextResponse.json({ error: "Email not found" }, { status: 404 });
    }
    await insertAuditLog(null, auth.user.id, "email_deleted", {
      email_id: id,
      actor_email: auth.user.email,
    });
    return NextResponse.json({ deleted: true, id });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "Failed to delete email") },
      { status: 500 }
    );
  }
}
