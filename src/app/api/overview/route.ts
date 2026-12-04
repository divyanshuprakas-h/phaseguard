import { NextRequest, NextResponse } from "next/server";
import { requireAuth } from "@/lib/auth";
import {
  getOverviewMetrics,
  listAuditLogs,
  listEmails,
} from "@/lib/db";
import { sanitizeSafeErrorMessage } from "@/lib/security/privacy";

export async function GET(req: NextRequest) {
  const auth = await requireAuth(req, [
    "security_admin",
    "security_analyst",
    "approver",
  ]);
  if (!auth.ok) return auth.response;

  try {
    const [metrics, recentEmails, auditLogs] = await Promise.all([
      getOverviewMetrics(),
      listEmails({ limit: 8 }),
      listAuditLogs(undefined, 15),
    ]);

    return NextResponse.json({
      metrics,
      recent_emails: recentEmails,
      audit_logs: auditLogs,
    });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "Failed to load overview") },
      { status: 500 }
    );
  }
}
