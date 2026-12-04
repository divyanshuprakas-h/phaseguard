import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  checkCsrfOrigin,
  createSessionForUser,
  ensureEnvAdminBootstrapped,
  setSessionCookie,
  verifyPassword,
} from "@/lib/auth";
import {
  DEFAULT_TENANT_ID,
  enforceRateLimit,
  insertAuditLog,
  queryRows,
} from "@/lib/db";
import {
  InvalidJsonError,
  PayloadTooLargeError,
  getClientIp,
  readJsonBodyWithLimit,
} from "@/lib/security/http";
import type { UserRole } from "@/lib/types";

const LoginSchema = z.object({
  email: z.string().email().max(200),
  password: z.string().min(1).max(200),
});

export async function POST(req: NextRequest) {
  try {
    if (!checkCsrfOrigin(req)) {
      return NextResponse.json(
        { error: "Cross-origin request rejected" },
        { status: 403 }
      );
    }
    const ip = getClientIp(req);
    const rl = await enforceRateLimit(`login:${ip}`, 15, 60);
    if (!rl.allowed) {
      return NextResponse.json(
        { error: "Too many login attempts. Please wait and try again." },
        {
          status: 429,
          headers: { "Retry-After": String(rl.retryAfterSeconds) },
        }
      );
    }

    await ensureEnvAdminBootstrapped();

    const body = await readJsonBodyWithLimit(req, 16 * 1024);
    const parsed = LoginSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Valid email and password are required." },
        { status: 400 }
      );
    }

    const email = parsed.data.email.trim().toLowerCase();
    const rows = await queryRows<{
      id: string;
      tenant_id: string;
      email: string;
      name: string;
      role: UserRole;
      password_hash: string;
      is_approved: boolean;
      is_active: boolean;
      created_at: string;
    }>(
      `SELECT id, tenant_id, email, name, role, password_hash, is_approved, is_active, created_at
       FROM users
       WHERE email = $1 AND tenant_id = $2
       LIMIT 1`,
      [email, DEFAULT_TENANT_ID]
    );

    const userRow = rows[0];
    if (!userRow || !verifyPassword(parsed.data.password, userRow.password_hash)) {
      await insertAuditLog(null, `anon:${ip}`, "login_failed", {
        email_domain: email.split("@")[1] ?? "unknown",
      });
      return NextResponse.json(
        { error: "Invalid email or password." },
        { status: 401 }
      );
    }

    if (!userRow.is_active || !userRow.is_approved) {
      await insertAuditLog(null, userRow.id, "login_blocked_unapproved", {
        is_approved: userRow.is_approved,
        is_active: userRow.is_active,
      });
      return NextResponse.json(
        { error: "Account is awaiting administrator approval or is disabled." },
        { status: 403 }
      );
    }

    const { rawToken, expiresAt } = await createSessionForUser(
      userRow.id,
      userRow.tenant_id
    );

    await insertAuditLog(null, userRow.id, "user_logged_in", {
      role: userRow.role,
      tenant_id: userRow.tenant_id,
    });

    const res = NextResponse.json({
      user: {
        id: userRow.id,
        tenant_id: userRow.tenant_id,
        email: userRow.email,
        name: userRow.name,
        role: userRow.role,
        is_approved: userRow.is_approved,
        is_active: userRow.is_active,
        created_at: new Date(String(userRow.created_at)).toISOString(),
      },
    });
    setSessionCookie(res, rawToken, expiresAt);
    return res;
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return NextResponse.json({ error: err.message }, { status: 413 });
    }
    if (err instanceof InvalidJsonError) {
      return NextResponse.json({ error: err.message }, { status: 400 });
    }
    return NextResponse.json(
      { error: "Authentication service error." },
      { status: 500 }
    );
  }
}
