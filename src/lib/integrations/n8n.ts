import { validateWebhookSecretStrength } from "../security/http";
import { maskIban } from "../security/iban";
import { safeFetchOutbound } from "../security/network";
import { redactIbansInMessage, sanitizeSafeErrorMessage } from "../security/privacy";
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

  const secretCheck = validateWebhookSecretStrength(config.n8n_webhook_secret);
  if (!secretCheck.valid) {
    return {
      attempted: false,
      delivered: false,
      status: "error",
      error: secretCheck.reason ?? "Strong webhook secret required before dispatching.",
      timestamp: new Date().toISOString(),
    };
  }

  const basePayload: Record<string, unknown> = {
    event,
    timestamp: new Date().toISOString(),
    email_id: email.id,
    sender_domain: email.sender_domain,
    claimed_vendor: email.claimed_vendor,
    final_decision: email.final_decision,
    risk_level: email.risk_level,
    risk_score: email.risk_score,
    threat_classification: email.threat_classification,
    human_review_status: email.human_review_status,
    requires_human_review: email.human_review_status === "pending",
    iban_status: email.iban_mismatch.status,
    masked_iban: email.extracted_financials.iban
      ? maskIban(email.extracted_financials.iban)
      : null,
  };

  if (config.include_raw_content_in_alerts) {
    basePayload.sender_email = email.sender_email;
    basePayload.subject = redactIbansInMessage(email.subject);
    basePayload.decision_reason = redactIbansInMessage(email.decision_reason);
    basePayload.amount = email.extracted_financials.amount;
    basePayload.currency = email.extracted_financials.currency;
  }

  try {
    const res = await safeFetchOutbound(
      url,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-phaseguard-secret": config.n8n_webhook_secret,
        },
        body: JSON.stringify(basePayload),
      },
      { timeoutMs: 8000 }
    );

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
      error: sanitizeSafeErrorMessage(err, "n8n dispatch failed"),
      timestamp: new Date().toISOString(),
    };
  }
}
