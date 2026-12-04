import { NextRequest, NextResponse } from "next/server";
import { requireAuth } from "@/lib/auth";
import { getIntegrationConfig, insertAuditLog } from "@/lib/db";
import { sendSlackTestMessage } from "@/lib/integrations/slack";
import { sanitizeSafeErrorMessage } from "@/lib/security/privacy";

export async function POST(req: NextRequest) {
  const auth = await requireAuth(req, ["security_admin"]);
  if (!auth.ok) return auth.response;

  try {
    const config = await getIntegrationConfig();
    const result = await sendSlackTestMessage(config);
    await insertAuditLog(null, auth.user.id, "slack_test", {
      actor_email: auth.user.email,
      delivered: result.delivered,
      status: result.status,
      error: result.error,
    });
    return NextResponse.json(result, { status: result.delivered ? 200 : 400 });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "Slack test failed") },
      { status: 500 }
    );
  }
}
