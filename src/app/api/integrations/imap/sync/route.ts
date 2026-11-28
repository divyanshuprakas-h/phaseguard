import { NextResponse } from "next/server";
import { getIntegrationConfig, insertAuditLog } from "@/lib/db";
import { syncUnreadImapEmails } from "@/lib/integrations/imap";
import { processEmailThroughPhaseGuard } from "@/lib/pipeline/orchestrator";

export async function POST() {
  try {
    const config = await getIntegrationConfig();
    const processed = await syncUnreadImapEmails(
      config,
      async (emailInput) => {
        const result = await processEmailThroughPhaseGuard(emailInput);
        return {
          id: result.email.id,
          subject: result.email.subject,
          final_decision: result.email.final_decision,
          deduplicated: result.deduplicated,
        };
      },
      10
    );

    await insertAuditLog(null, "imap-sync", "imap_mailbox_synced", {
      fetched_count: processed.length,
      processed_count: processed.length,
    });

    return NextResponse.json({
      fetched: processed.length,
      processed,
    });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "IMAP sync failed" },
      { status: 400 }
    );
  }
}
