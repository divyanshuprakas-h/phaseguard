import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { requireAuth } from "@/lib/auth";
import {
  DEFAULT_TENANT_ID,
  insertAuditLog,
  listExecutives,
  queryRows,
} from "@/lib/db";
import {
  InvalidJsonError,
  PayloadTooLargeError,
  readJsonBodyWithLimit,
} from "@/lib/security/http";
import { sanitizeSafeErrorMessage } from "@/lib/security/privacy";

const UuidSchema = z.string().uuid();

const CreateExecutiveSchema = z.object({
  name: z.string().min(2).max(120),
  title: z.string().min(2).max(120),
  official_email: z.string().email().max(200),
  department: z.string().max(100).default("Executive"),
});

export async function GET(req: NextRequest) {
  const auth = await requireAuth(req, [
    "security_admin",
    "security_analyst",
    "approver",
  ]);
  if (!auth.ok) return auth.response;

  try {
    const executives = await listExecutives();
    return NextResponse.json({ executives });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "Failed to fetch executives") },
      { status: 500 }
    );
  }
}

export async function POST(req: NextRequest) {
  const auth = await requireAuth(req, ["security_admin"]);
  if (!auth.ok) return auth.response;

  try {
    const body = await readJsonBodyWithLimit(req, 16 * 1024);
    const parsed = CreateExecutiveSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Invalid executive fields", details: parsed.error.flatten() },
        { status: 400 }
      );
    }

    const [created] = await queryRows<{ id: string }>(
      `INSERT INTO executives (tenant_id, name, title, official_email, department)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING *`,
      [
        DEFAULT_TENANT_ID,
        parsed.data.name.trim(),
        parsed.data.title.trim(),
        parsed.data.official_email.trim().toLowerCase(),
        parsed.data.department.trim(),
      ]
    );
    await insertAuditLog(null, auth.user.id, "executive_added", {
      actor_email: auth.user.email,
      executive_id: created.id,
      official_email: parsed.data.official_email.trim().toLowerCase(),
    });
    return NextResponse.json({ executive: created }, { status: 201 });
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return NextResponse.json({ error: err.message }, { status: 413 });
    }
    if (err instanceof InvalidJsonError) {
      return NextResponse.json({ error: err.message }, { status: 400 });
    }
    const msg = err instanceof Error ? err.message : "";
    if (msg.toLowerCase().includes("duplicate") || msg.includes("23505")) {
      return NextResponse.json(
        { error: "An executive with that email already exists." },
        { status: 409 }
      );
    }
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "Failed to add executive") },
      { status: 500 }
    );
  }
}

export async function DELETE(req: NextRequest) {
  const auth = await requireAuth(req, ["security_admin"]);
  if (!auth.ok) return auth.response;

  try {
    const { searchParams } = new URL(req.url);
    const id = searchParams.get("id");
    if (!id || !UuidSchema.safeParse(id).success) {
      return NextResponse.json({ error: "Invalid or missing executive id" }, { status: 400 });
    }
    const deleted = await queryRows<{ id: string }>(
      `DELETE FROM executives WHERE id = $1 AND tenant_id = $2 RETURNING id`,
      [id, DEFAULT_TENANT_ID]
    );
    if (!deleted[0]) {
      return NextResponse.json({ error: "Executive not found" }, { status: 404 });
    }
    await insertAuditLog(null, auth.user.id, "executive_deleted", {
      actor_email: auth.user.email,
      executive_id: id,
    });
    return NextResponse.json({ deleted: true, id });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "Failed to delete executive") },
      { status: 500 }
    );
  }
}
