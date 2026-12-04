import { NextRequest, NextResponse } from "next/server";
import { requireAuth } from "@/lib/auth";
import {
  getIntegrationConfig,
  insertAuditLog,
  purgeExpiredRecords,
} from "@/lib/db";
import { sanitizeSafeErrorMessage } from "@/lib/security/privacy";

export async function POST(req: NextRequest) {
  const auth = await requireAuth(req, ["security_admin"]);
  if (!auth.ok) return auth.response;

  try {
    const config = await getIntegrationConfig();
    const result = await purgeExpiredRecords(config.retention_days);
    await insertAuditLog(null, auth.user.id, "retention_purge_executed", {
      retention_days: config.retention_days,
      ...result,
    });
    return NextResponse.json({
      retention_days: config.retention_days,
      ...result,
    });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "Retention purge failed") },
      { status: 500 }
    );
  }
}
