import { createHash, randomBytes, scryptSync, timingSafeEqual } from "crypto";
import { cookies } from "next/headers";
import { NextRequest, NextResponse } from "next/server";
import { DEFAULT_TENANT_ID, countUsers, queryRows } from "./db";
import type { AuthUser, UserRole } from "./types";

export const SESSION_COOKIE_NAME = "pg_session";
const SESSION_TTL_HOURS = 12;

export function hashPassword(password: string): string {
  const salt = randomBytes(16).toString("hex");
  const derived = scryptSync(password, salt, 64).toString("hex");
  return `scrypt:${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(":");
  if (parts.length !== 3 || parts[0] !== "scrypt") return false;
  const [, salt, hexHash] = parts;
  if (!salt || !hexHash) return false;
  const expected = Buffer.from(hexHash, "hex");
  const actual = scryptSync(password, salt, 64);
  if (expected.length !== actual.length) return false;
  return timingSafeEqual(expected, actual);
}

export function hashSessionToken(rawToken: string): string {
  return createHash("sha256").update(rawToken).digest("hex");
}

export function hasRole(user: AuthUser, allowed: UserRole[]): boolean {
  return allowed.includes(user.role);
}

let bootstrapAttempted = false;

/**
 * Bootstraps the initial security_admin ONLY when the users table is empty
 * AND both PHASEGUARD_ADMIN_EMAIL and PHASEGUARD_ADMIN_PASSWORD (>= 12 chars)
 * are explicitly provided via environment variables. Never uses hard-coded defaults.
 */
export async function ensureEnvAdminBootstrapped(): Promise<void> {
  if (bootstrapAttempted) return;
  const adminEmail = process.env.PHASEGUARD_ADMIN_EMAIL?.trim().toLowerCase();
  const adminPassword = process.env.PHASEGUARD_ADMIN_PASSWORD ?? "";
  if (!adminEmail || adminPassword.length < 12) {
    return;
  }
  const total = await countUsers();
  if (total > 0) {
    bootstrapAttempted = true;
    return;
  }
  const adminName = process.env.PHASEGUARD_ADMIN_NAME?.trim() || "Security Administrator";
  await queryRows(
    `INSERT INTO users (tenant_id, email, name, role, password_hash, is_approved, is_active)
     VALUES ($1, $2, $3, 'security_admin', $4, TRUE, TRUE)
     ON CONFLICT (email) DO NOTHING`,
    [DEFAULT_TENANT_ID, adminEmail, adminName, hashPassword(adminPassword)]
  );
  bootstrapAttempted = true;
}

export async function createSessionForUser(userId: string, tenantId = DEFAULT_TENANT_ID) {
  const rawToken = randomBytes(32).toString("hex");
  const tokenHash = hashSessionToken(rawToken);
  const expiresAt = new Date(Date.now() + SESSION_TTL_HOURS * 3600 * 1000);
  await queryRows(
    `INSERT INTO sessions (user_id, tenant_id, token_hash, expires_at)
     VALUES ($1, $2, $3, $4)`,
    [userId, tenantId, tokenHash, expiresAt.toISOString()]
  );
  return { rawToken, expiresAt };
}

export async function revokeSessionToken(rawToken: string): Promise<void> {
  const tokenHash = hashSessionToken(rawToken);
  await queryRows(
    `UPDATE sessions SET revoked_at = NOW() WHERE token_hash = $1 AND revoked_at IS NULL`,
    [tokenHash]
  );
}

export async function getUserFromSessionToken(rawToken: string | undefined): Promise<AuthUser | null> {
  if (!rawToken || rawToken.length < 32) return null;
  const tokenHash = hashSessionToken(rawToken);
  const rows = await queryRows<Record<string, unknown>>(
    `SELECT u.id, u.tenant_id, u.email, u.name, u.role, u.is_approved, u.is_active, u.created_at
     FROM sessions s
     JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = $1
       AND s.revoked_at IS NULL
       AND s.expires_at > NOW()
       AND u.tenant_id = $2
     LIMIT 1`,
    [tokenHash, DEFAULT_TENANT_ID]
  );
  const row = rows[0];
  if (!row) return null;
  return {
    id: String(row.id),
    tenant_id: String(row.tenant_id ?? DEFAULT_TENANT_ID),
    email: String(row.email),
    name: String(row.name),
    role: row.role as UserRole,
    is_approved: Boolean(row.is_approved),
    is_active: Boolean(row.is_active),
    created_at: new Date(String(row.created_at)).toISOString(),
  };
}

export async function getServerSessionUser(): Promise<AuthUser | null> {
  try {
    await ensureEnvAdminBootstrapped();
    const store = await cookies();
    const token = store.get(SESSION_COOKIE_NAME)?.value;
    const user = await getUserFromSessionToken(token);
    if (!user || !user.is_active || !user.is_approved) return null;
    return user;
  } catch {
    return null;
  }
}

export function checkCsrfOrigin(req: NextRequest): boolean {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return true;
  const origin = req.headers.get("origin");
  if (!origin) return true; // Non-browser API clients using cookie/test harness without Origin header
  const host = req.headers.get("host");
  if (!host) return false;
  try {
    const parsedOrigin = new URL(origin);
    return parsedOrigin.host === host;
  } catch {
    return false;
  }
}

export function extractSessionTokenFromRequest(req: NextRequest): string | undefined {
  const cookieToken = req.cookies.get(SESSION_COOKIE_NAME)?.value;
  if (cookieToken) return cookieToken;
  const authHeader = req.headers.get("authorization");
  if (authHeader?.toLowerCase().startsWith("bearer ")) {
    return authHeader.slice(7).trim();
  }
  return undefined;
}

export type AuthCheckOutcome =
  | { ok: true; user: AuthUser }
  | { ok: false; response: NextResponse };

export async function requireAuth(
  req: NextRequest,
  allowedRoles?: UserRole[]
): Promise<AuthCheckOutcome> {
  if (!checkCsrfOrigin(req)) {
    return {
      ok: false,
      response: NextResponse.json({ error: "Cross-origin request rejected" }, { status: 403 }),
    };
  }

  await ensureEnvAdminBootstrapped();
  const token = extractSessionTokenFromRequest(req);
  const user = await getUserFromSessionToken(token);
  if (!user) {
    return {
      ok: false,
      response: NextResponse.json({ error: "Authentication required" }, { status: 401 }),
    };
  }

  if (!user.is_active || !user.is_approved) {
    return {
      ok: false,
      response: NextResponse.json(
        { error: "Account is not approved or has been disabled" },
        { status: 403 }
      ),
    };
  }

  if (user.tenant_id !== DEFAULT_TENANT_ID) {
    return {
      ok: false,
      response: NextResponse.json({ error: "Tenant access denied" }, { status: 403 }),
    };
  }

  if (allowedRoles && !hasRole(user, allowedRoles)) {
    return {
      ok: false,
      response: NextResponse.json(
        { error: `Insufficient permissions. Required role: ${allowedRoles.join(" or ")}` },
        { status: 403 }
      ),
    };
  }

  return { ok: true, user };
}

export function setSessionCookie(
  res: NextResponse,
  rawToken: string,
  expiresAt: Date
): void {
  res.cookies.set({
    name: SESSION_COOKIE_NAME,
    value: rawToken,
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    path: "/",
    expires: expiresAt,
  });
}

export function clearSessionCookie(res: NextResponse): void {
  res.cookies.set({
    name: SESSION_COOKIE_NAME,
    value: "",
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    path: "/",
    maxAge: 0,
  });
}
