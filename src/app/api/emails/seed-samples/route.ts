import { NextResponse } from "next/server";
import { processEmailThroughPhaseGuard } from "@/lib/pipeline/orchestrator";
import type { IncomingEmailInput } from "@/lib/types";

const SAMPLE_EMAIL_SCENARIOS: IncomingEmailInput[] = [
  {
    message_id: "sample-verified-apex-001",
    sender_name: "Lukas Weber",
    sender_email: "lukas.weber@apexcloud.de",
    reply_to_email: "lukas.weber@apexcloud.de",
    auth_results: { spf: "pass", dkim: "pass", dmarc: "pass" },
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
    subject: "Northstar Logistics - Remittance Account Change for INV-2026-3109",
    body_text:
      "Hello AP,\n\nFor Northstar Logistics & Freight Inc invoice INV-2026-3109 (GBP 21,900.00), we have switched banking partners. Please send payment to our new IBAN: GB82WEST12345698765432.\n\nKindly confirm once updated.\nClaire Bennett",
    received_at: new Date(Date.now() - 1000 * 60 * 38).toISOString(),
    source: "simulator",
    ground_truth_label: "threat",
  },
  {
    message_id: "sample-pending-highvalue-vanguard-005",
    sender_name: "Elena Moreau",
    sender_email: "emoreau@vanguardlegal.co.uk",
    reply_to_email: "emoreau@vanguardlegal.co.uk",
    auth_results: { spf: "pass", dkim: "pass", dmarc: "pass" },
    subject: "Vanguard Legal Partners - Q4 Cross-Border Regulatory Retainer INV-2026-9902",
    body_text:
      "Dear Finance,\n\nPlease find invoice INV-2026-9902 from Vanguard Legal Partners LLP for EUR 64,000.00 covering EU AI Act & cross-border compliance advisory.\n\nBank details remain unchanged on IBAN FR1420041010050500013M02606 (BIC: BNPAFRPP).\n\nWarm regards,\nElena Moreau",
    received_at: new Date(Date.now() - 1000 * 60 * 18).toISOString(),
    source: "simulator",
    ground_truth_label: "legitimate",
  },
  {
    message_id: "sample-verified-meridian-006",
    sender_name: "Henrik Lindqvist",
    sender_email: "billing@meridiandata.io",
    reply_to_email: "billing@meridiandata.io",
    auth_results: { spf: "pass", dkim: "pass", dmarc: "pass" },
    subject: "Meridian Data Systems - Annual Telemetry License INV-2026-1120",
    body_text:
      "Hi Team,\n\nThank you for renewing with Meridian Data Systems Ltd. Invoice INV-2026-1120 for EUR 9,200.00 is attached. Remit to verified IBAN NL91ABNA0417164300.\n\nRegards,\nHenrik Lindqvist",
    received_at: new Date(Date.now() - 1000 * 60 * 5).toISOString(),
    source: "simulator",
    ground_truth_label: "legitimate",
  },
  {
    message_id: "sample-pending-newvendor-007",
    sender_name: "Jonas Lindholm",
    sender_email: "accounts@nordic-security-audit.se",
    reply_to_email: "accounts@nordic-security-audit.se",
    auth_results: { spf: "pass", dkim: "pass", dmarc: "pass" },
    subject: "Nordic Security Audit AB - Penetration Testing Deposit INV-2026-071",
    body_text:
      "Hello Procurement,\n\nPlease find our onboarding deposit invoice INV-2026-071 for EUR 14,500.00 from Nordic Security Audit AB. Our corporate bank IBAN is SE4550000000058398257466.\n\nBest,\nJonas Lindholm",
    received_at: new Date(Date.now() - 1000 * 60 * 12).toISOString(),
    source: "simulator",
    ground_truth_label: "legitimate",
  },
  {
    message_id: "sample-suspicious-auth-008",
    sender_name: "Lukas Weber",
    sender_email: "notices@apexcloud-updates.com",
    reply_to_email: "notices@apexcloud-updates.com",
    auth_results: { spf: "softfail", dkim: "none", dmarc: "none" },
    subject: "Apex Cloud Maintenance Window & Portal Notice",
    body_text:
      "Hello,\n\nWe are notifying customers of a scheduled EU-central data center maintenance window this Sunday at 02:00 UTC. No billing changes or action required.\n\nApex Cloud Support",
    received_at: new Date(Date.now() - 1000 * 60 * 28).toISOString(),
    source: "simulator",
    ground_truth_label: "threat",
  },
];

export async function POST() {
  try {
    const results = [];
    for (const scenario of SAMPLE_EMAIL_SCENARIOS) {
      const res = await processEmailThroughPhaseGuard(scenario);
      results.push({
        id: res.email.id,
        subject: res.email.subject,
        final_decision: res.email.final_decision,
        deduplicated: res.deduplicated,
      });
    }
    return NextResponse.json({ processed: results });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to seed samples" },
      { status: 500 }
    );
  }
}
