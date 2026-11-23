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
