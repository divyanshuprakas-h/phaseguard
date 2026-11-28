import { NextResponse } from "next/server";
import { getIntegrationConfig, insertAuditLog } from "@/lib/db";
import { sendSlackTestMessage } from "@/lib/integrations/slack";

export async function POST() {
  try {
    const config = await getIntegrationConfig();
    const result = await sendSlackTestMessage(config);
    await insertAuditLog(null, "integration-admin", "slack_test", {
      delivered: result.delivered,
      status: result.status,
      error: result.error,
    });
    return NextResponse.json(result, { status: result.delivered ? 200 : 400 });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Slack test failed" },
      { status: 500 }
    );
  }
}
