import { NextRequest, NextResponse } from "next/server";
import { requireAuth } from "@/lib/auth";
import { listEmails } from "@/lib/db";
import { sanitizeSafeErrorMessage } from "@/lib/security/privacy";

export async function GET(req: NextRequest) {
  const auth = await requireAuth(req, [
    "approver",
    "security_admin",
    "security_analyst",
  ]);
  if (!auth.ok) return auth.response;

  try {
    const pending = await listEmails({ decision: "pending_review", limit: 100 });
    return NextResponse.json({ approvals: pending });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "Failed to load approvals") },
      { status: 500 }
    );
  }
}
