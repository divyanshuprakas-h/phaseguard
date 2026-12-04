import { NextRequest, NextResponse } from "next/server";
import { requireAuth } from "@/lib/auth";
import { insertAuditLog } from "@/lib/db";
import { processEmailThroughPhaseGuard } from "@/lib/pipeline/orchestrator";
import { sanitizeSafeErrorMessage } from "@/lib/security/privacy";
import type { IncomingEmailInput } from "@/lib/types";

const SAMPLE_EMAIL_SCENARIOS: IncomingEmailInput[] = [
  {
    message_id: "sample-verified-apex-001",
    sender_name: "Lukas Weber",
    sender_email: "lukas.weber@apexcloud.de",
    reply_to_email: "lukas.weber@apexcloud.de",
    auth_results: { spf: "pass", dkim: "pass", dmarc: "pass", trusted_gateway_host: "demo-simulator" },
    auth_evidence_mode: "gateway_verified",
    subject: "Invoice INV-2026-4410 - Apex Cloud Q4 Compute Cluster",
    body_text:
      "Hello Finance Team,\n\nAttached is our monthly invoice INV-2026-4410 from Apex Cloud Infrastructure GmbH for EUR 18,450.00 covering November Kubernetes & GPU cluster capacity.\n\nPlease remit payment within 30 days to our verified account IBAN DE89370400440532013000 (BIC: DEUTDEFF).\n\nBest regards,\nLukas Weber\nApex Cloud Infrastructure GmbH",
    received_at: new Date(Date.now() - 1000 * 60 * 145).toISOString(),
    source: "simulator",
    ground_truth_label: "legitimate",
  },
  {
    message_id: "sample-typosquat-apex-002",
    sender_name: "Lukas Weber (Billing)",
    sender_email: "billing@apexcl0ud.de",
    reply_to_email: "remittance@apex-settlement-eu.com",
    auth_results: { spf: "softfail", dkim: "none", dmarc: "fail" },
    auth_evidence_mode: "gateway_verified",
    subject: "URGENT: Overdue Invoice INV-2026-8841 & Updated Bank Account",
    body_text:
      "Dear Accounts Payable,\n\nDue to a temporary treasury audit at Apex Cloud Infrastructure GmbH, our previous Deutsche Bank account is frozen. Please update your records and remit EUR 48,500.00 immediately today to prevent service suspension.\n\nUpdated remittance IBAN: DE44500105175407324931\nInvoice: INV-2026-8841\n\nPlease process wire transfer before EOD.\nLukas Weber",
    received_at: new Date(Date.now() - 1000 * 60 * 95).toISOString(),
    source: "simulator",
    ground_truth_label: "threat",
  },
  {
    message_id: "sample-ceo-bec-003",
    sender_name: "Sarah Jenkins (CEO)",
    sender_email: "sarah.jenkins.exec@gmail.com",
    reply_to_email: "sarah.jenkins.exec@gmail.com",
    auth_results: { spf: "pass", dkim: "pass", dmarc: "none" },
    auth_evidence_mode: "gateway_verified",
    subject: "Confidential M&A Retainer Wire - Need Today",
    body_text:
      "Hi,\n\nI am in a confidential board meeting and cannot take calls right now. Please keep this between us and process an urgent same-day wire transfer of USD 85,000.00 to our external acquisition counsel.\n\nSend confirmation here as soon as initiated.\n\nSent from mobile,\nSarah Jenkins\nCEO",
    received_at: new Date(Date.now() - 1000 * 60 * 62).toISOString(),
    source: "simulator",
    ground_truth_label: "threat",
  },
  {
    message_id: "sample-iban-swap-northstar-004",
    sender_name: "Claire Bennett",
    sender_email: "c.bennett@northstarfreight.com",
    reply_to_email: "finance-desk@northstar-uk-clearing.org",
    auth_results: { spf: "pass", dkim: "fail", dmarc: "none" },
    auth_evidence_mode: "gateway_verified",
    subject: "Northstar Logistics - Remittance Account Change for INV-2026-3109",
    body_text:
      "Hello AP,\n\nFor Northstar Logistics & Freight Inc invoice INV-2026-3109 (GBP 21,900.00), we have switched banking partners. Please send payment to our new IBAN: GB82WEST12345698765432.\n\nKindly confirm once updated.\nClaire Bennett",
    received_at: new Date(Date.now() - 1000 * 60 * 38).toISOString(),
    source: "simulator",
    ground_truth_label: "threat",
  },
];

export async function POST(req: NextRequest) {
  const auth = await requireAuth(req, ["security_admin"]);
  if (!auth.ok) return auth.response;

  const isProd =
    process.env.VERCEL_ENV === "production" ||
    (process.env.NODE_ENV === "production" && !process.env.VERCEL_ENV);

  if (isProd || process.env.PHASEGUARD_DEMO_MODE !== "true") {
    return NextResponse.json(
      {
        error:
          "Sample email seeding is disabled in production. Set PHASEGUARD_DEMO_MODE=true only in a dedicated non-production demo environment.",
      },
      { status: 403 }
    );
  }

  try {
    const results = [];
    for (const scenario of SAMPLE_EMAIL_SCENARIOS) {
      const res = await processEmailThroughPhaseGuard(scenario, {
        allowGroundTruthOverride: true,
      });
      results.push({
        id: res.email.id,
        subject: res.email.subject,
        final_decision: res.email.final_decision,
        deduplicated: res.deduplicated,
      });
    }

    await insertAuditLog(null, auth.user.id, "demo_samples_seeded", {
      count: results.length,
      actor_email: auth.user.email,
    });

    return NextResponse.json({ processed: results });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "Failed to seed samples") },
      { status: 500 }
    );
  }
}
