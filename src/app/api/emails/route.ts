import { NextRequest, NextResponse } from "next/server";
import { requireAuth } from "@/lib/auth";
import { listEmails } from "@/lib/db";
import { sanitizeSafeErrorMessage } from "@/lib/security/privacy";

export async function GET(req: NextRequest) {
  const auth = await requireAuth(req, [
    "security_admin",
    "security_analyst",
    "approver",
  ]);
  if (!auth.ok) return auth.response;

  try {
    const { searchParams } = new URL(req.url);
    const decision = searchParams.get("decision") ?? "all";
    const search = searchParams.get("search") ?? "";
    const limit = Number(searchParams.get("limit") ?? 100);

    const emails = await listEmails({ decision, search, limit });
    return NextResponse.json({ emails });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "Failed to fetch emails") },
      { status: 500 }
    );
  }
}
