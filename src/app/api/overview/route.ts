import { NextResponse } from "next/server";
import {
  getOverviewMetrics,
  listAuditLogs,
  listEmails,
} from "@/lib/db";

export async function GET() {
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
      { error: err instanceof Error ? err.message : "Failed to load overview" },
      { status: 500 }
    );
  }
}
