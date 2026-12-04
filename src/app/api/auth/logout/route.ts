import { NextRequest, NextResponse } from "next/server";
import {
  clearSessionCookie,
  extractSessionTokenFromRequest,
  revokeSessionToken,
} from "@/lib/auth";

export async function POST(req: NextRequest) {
  const token = extractSessionTokenFromRequest(req);
  if (token) {
    await revokeSessionToken(token).catch(() => {});
  }
  const res = NextResponse.json({ ok: true });
  clearSessionCookie(res);
  return res;
}
