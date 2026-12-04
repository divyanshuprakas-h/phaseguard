import { NextRequest, NextResponse } from "next/server";
import { requireAuth } from "@/lib/auth";
import { getIntegrationConfig, insertAuditLog } from "@/lib/db";
import { syncUnreadImapEmails } from "@/lib/integrations/imap";
import { processEmailThroughPhaseGuard } from "@/lib/pipeline/orchestrator";
import { sanitizeSafeErrorMessage } from "@/lib/security/privacy";

export async function POST(req: NextRequest) {
  const auth = await requireAuth(req, ["security_admin"]);
  if (!auth.ok) return auth.response;

  try {
    const config = await getIntegrationConfig();
    const processed = await syncUnreadImapEmails(
      config,
      async (emailInput) => {
        const result = await processEmailThroughPhaseGuard(emailInput, {
          allowGroundTruthOverride: false,
        });
        return {
          id: result.email.id,
          subject: result.email.subject,
          final_decision: result.email.final_decision,
          deduplicated: result.deduplicated,
        };
      },
      10
    );

    await insertAuditLog(null, auth.user.id, "imap_mailbox_synced", {
      actor_email: auth.user.email,
      fetched_count: processed.length,
      processed_count: processed.length,
    });

    return NextResponse.json({
      fetched: processed.length,
      processed,
    });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "IMAP sync failed") },
      { status: 400 }
    );
  }
}
