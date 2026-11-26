import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  getEmailById,
  insertAuditLog,
  listAuditLogs,
  queryRows,
} from "@/lib/db";

const UuidSchema = z.string().uuid();

const PatchEmailSchema = z.object({
  ground_truth_label: z.enum(["legitimate", "threat"]).nullable(),
});

export async function GET(
  _req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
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
      { error: err instanceof Error ? err.message : "Failed to load email" },
      { status: 500 }
    );
  }
}

export async function PATCH(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await context.params;
    if (!UuidSchema.safeParse(id).success) {
      return NextResponse.json({ error: "Invalid email ID format" }, { status: 400 });
    }
    const body = await req.json();
    const parsed = PatchEmailSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: parsed.error.flatten() },
        { status: 400 }
      );
    }

    await queryRows(
      `UPDATE emails SET ground_truth_label = $1, updated_at = NOW() WHERE id = $2`,
      [parsed.data.ground_truth_label, id]
    );
    await insertAuditLog(id, "security-analyst", "ground_truth_labeled", {
      ground_truth_label: parsed.data.ground_truth_label,
    });
    const email = await getEmailById(id);
    return NextResponse.json({ email });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to update email" },
      { status: 500 }
    );
  }
}
