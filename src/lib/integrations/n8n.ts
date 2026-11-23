import type { EmailRecord, IntegrationConfig } from "../types";

export interface N8nDispatchResult {
  attempted: boolean;
  delivered: boolean;
  status: "sent" | "skipped_not_configured" | "error";
  error?: string;
  timestamp?: string;
}

export async function dispatchToN8n(
  event: "email_analyzed" | "human_decision",
  email: EmailRecord,
  config: IntegrationConfig
): Promise<N8nDispatchResult> {
  const url = config.n8n_webhook_url?.trim();
  if (!url) {
    return {
      attempted: false,
      delivered: false,
      status: "skipped_not_configured",
    };
  }

  try {
    const res = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-phaseguard-secret": config.n8n_webhook_secret || "",
      },
      body: JSON.stringify({
        event,
        timestamp: new Date().toISOString(),
        email_id: email.id,
        sender_email: email.sender_email,
        sender_domain: email.sender_domain,
        claimed_vendor: email.claimed_vendor,
        subject: email.subject,
        final_decision: email.final_decision,
        risk_level: email.risk_level,
        risk_score: email.risk_score,
        threat_classification: email.threat_classification,
        decision_reason: email.decision_reason,
        human_review_status: email.human_review_status,
        extracted_financials: email.extracted_financials,
      }),
    });

    if (!res.ok) {
      return {
        attempted: true,
        delivered: false,
        status: "error",
        error: `n8n webhook HTTP ${res.status}`,
        timestamp: new Date().toISOString(),
      };
    }

    return {
      attempted: true,
      delivered: true,
      status: "sent",
      timestamp: new Date().toISOString(),
    };
  } catch (err) {
    return {
      attempted: true,
      delivered: false,
      status: "error",
      error: err instanceof Error ? err.message : "n8n dispatch failed",
      timestamp: new Date().toISOString(),
    };
  }
}
