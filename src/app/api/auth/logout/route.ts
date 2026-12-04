import { NextRequest, NextResponse } from "next/server";
import {
  checkCsrfOrigin,
  clearSessionCookie,
  extractSessionTokenFromRequest,
  revokeSessionToken,
} from "@/lib/auth";

export async function POST(req: NextRequest) {
  if (!checkCsrfOrigin(req)) {
    return NextResponse.json(
      { error: "Cross-origin request rejected" },
      { status: 403 }
    );
  }
  const token = extractSessionTokenFromRequest(req);
  if (token) {
    await revokeSessionToken(token).catch(() => {});
  }
  const res = NextResponse.json({ ok: true });
  clearSessionCookie(res);
  return res;
}
