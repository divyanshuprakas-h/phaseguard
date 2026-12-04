import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { hashPassword, requireAuth } from "@/lib/auth";
import {
  DEFAULT_TENANT_ID,
  insertAuditLog,
  listUsers,
  queryRows,
} from "@/lib/db";
import {
  InvalidJsonError,
  PayloadTooLargeError,
  readJsonBodyWithLimit,
} from "@/lib/security/http";
import { sanitizeSafeErrorMessage } from "@/lib/security/privacy";

const CreateUserSchema = z.object({
  email: z.string().email().max(200),
  name: z.string().min(2).max(120),
  role: z.enum(["security_admin", "security_analyst", "approver"]),
  password: z.string().min(12).max(200),
  is_approved: z.boolean().default(true),
});

const PatchUserSchema = z.object({
  id: z.string().uuid(),
  role: z.enum(["security_admin", "security_analyst", "approver"]).optional(),
  is_approved: z.boolean().optional(),
  is_active: z.boolean().optional(),
});

export async function GET(req: NextRequest) {
  const auth = await requireAuth(req, ["security_admin"]);
  if (!auth.ok) return auth.response;

  try {
    const users = await listUsers();
    return NextResponse.json({ users });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "Failed to load users") },
      { status: 500 }
    );
  }
}

export async function POST(req: NextRequest) {
  const auth = await requireAuth(req, ["security_admin"]);
  if (!auth.ok) return auth.response;

  try {
    const body = await readJsonBodyWithLimit(req, 32 * 1024);
    const parsed = CreateUserSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Invalid user data (password must be >= 12 characters)", details: parsed.error.flatten() },
        { status: 400 }
      );
    }

    const email = parsed.data.email.trim().toLowerCase();
    const rows = await queryRows<{
      id: string;
      tenant_id: string;
      email: string;
      name: string;
      role: string;
      is_approved: boolean;
      is_active: boolean;
      created_at: string;
    }>(
      `INSERT INTO users (tenant_id, email, name, role, password_hash, is_approved, is_active)
       VALUES ($1, $2, $3, $4, $5, $6, TRUE)
       RETURNING id, tenant_id, email, name, role, is_approved, is_active, created_at`,
      [
        DEFAULT_TENANT_ID,
        email,
        parsed.data.name.trim(),
        parsed.data.role,
        hashPassword(parsed.data.password),
        parsed.data.is_approved,
      ]
    );

    await insertAuditLog(null, auth.user.id, "user_created", {
      target_user_id: rows[0].id,
      role: parsed.data.role,
      is_approved: parsed.data.is_approved,
    });

    return NextResponse.json({ user: rows[0] }, { status: 201 });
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
        { error: "A user with that email already exists." },
        { status: 409 }
      );
    }
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "Failed to create user") },
      { status: 500 }
    );
  }
}

export async function PATCH(req: NextRequest) {
  const auth = await requireAuth(req, ["security_admin"]);
  if (!auth.ok) return auth.response;

  try {
    const body = await readJsonBodyWithLimit(req, 16 * 1024);
    const parsed = PatchUserSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Invalid update payload", details: parsed.error.flatten() },
        { status: 400 }
      );
    }

    if (
      parsed.data.id === auth.user.id &&
      (parsed.data.is_active === false ||
        parsed.data.is_approved === false ||
        (parsed.data.role && parsed.data.role !== "security_admin"))
    ) {
      return NextResponse.json(
        { error: "Cannot disable, unapprove, or demote your own active admin account." },
        { status: 400 }
      );
    }

    const updated = await queryRows<{
      id: string;
      tenant_id: string;
      email: string;
      name: string;
      role: string;
      is_approved: boolean;
      is_active: boolean;
      created_at: string;
    }>(
      `UPDATE users SET
        role = COALESCE($1, role),
        is_approved = COALESCE($2, is_approved),
        is_active = COALESCE($3, is_active),
        updated_at = NOW()
       WHERE id = $4 AND tenant_id = $5
       RETURNING id, tenant_id, email, name, role, is_approved, is_active, created_at`,
      [
        parsed.data.role ?? null,
        parsed.data.is_approved ?? null,
        parsed.data.is_active ?? null,
        parsed.data.id,
        DEFAULT_TENANT_ID,
      ]
    );

    if (!updated[0]) {
      return NextResponse.json({ error: "User not found" }, { status: 404 });
    }

    // Revoke active sessions if user was disabled, unapproved, or role changed
    if (
      parsed.data.is_active === false ||
      parsed.data.is_approved === false ||
      parsed.data.role !== undefined
    ) {
      await queryRows(
        `UPDATE sessions SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`,
        [parsed.data.id]
      );
    }

    await insertAuditLog(null, auth.user.id, "user_updated", {
      target_user_id: parsed.data.id,
      role: updated[0].role,
      is_approved: updated[0].is_approved,
      is_active: updated[0].is_active,
    });

    return NextResponse.json({ user: updated[0] });
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return NextResponse.json({ error: err.message }, { status: 413 });
    }
    if (err instanceof InvalidJsonError) {
      return NextResponse.json({ error: err.message }, { status: 400 });
    }
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "Failed to update user") },
      { status: 500 }
    );
  }
}
