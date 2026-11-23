import type { EmailRecord, IntegrationConfig } from "../types";

export interface SlackDispatchResult {
  attempted: boolean;
  delivered: boolean;
  channel?: string;
  status: "sent" | "skipped_not_configured" | "error";
  error?: string;
  timestamp?: string;
}

function buildSlackBlocks(email: EmailRecord, titlePrefix?: string) {
  const badge =
    email.final_decision === "quarantined"
      ? "[QUARANTINED]"
      : email.final_decision === "pending_review"
      ? "[HUMAN REVIEW REQUIRED]"
      : email.final_decision === "suspicious"
      ? "[SUSPICIOUS]"
      : "[VERIFIED]";

  const amountStr =
    email.extracted_financials.amount !== null
      ? `${email.extracted_financials.currency ?? ""} ${email.extracted_financials.amount.toLocaleString()}`
      : "None extracted";

  const headerText = `${badge} ${email.threat_classification
    .replace(/_/g, " ")
    .toUpperCase()}`.slice(0, 150);

  const sectionBody = `*Subject:* ${email.subject.slice(0, 300)}\n*Decision Reason:* ${email.decision_reason.slice(0, 2400)}`;

  return {
    text: `${titlePrefix ? `${titlePrefix} ` : ""}${badge} PhaseGuard Alert: ${email.subject}`,
    blocks: [
      {
        type: "header",
        text: {
          type: "plain_text",
          text: headerText,
          emoji: false,
        },
      },
      {
        type: "section",
        fields: [
          {
            type: "mrkdwn",
            text: `*Sender:*\n\`${email.sender_email}\``,
          },
          {
            type: "mrkdwn",
            text: `*Claimed Vendor:*\n${email.claimed_vendor || email.vendor_verification.matched_vendor_name || "Unknown"}`,
          },
          {
            type: "mrkdwn",
            text: `*Risk Score:*\n${email.risk_score}/100 (${email.risk_level.toUpperCase()})`,
          },
          {
            type: "mrkdwn",
            text: `*Extracted Amount:*\n${amountStr}`,
          },
        ],
      },
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: sectionBody,
        },
      },
      {
        type: "context",
        elements: [
          {
            type: "mrkdwn",
            text: `Domain Status: \`${email.domain_mismatch.status}\` | IBAN Status: \`${email.iban_mismatch.status}\` | Email ID: \`${email.id}\``,
          },
        ],
      },
    ],
  };
}

export async function sendSlackAlert(
  email: EmailRecord,
  config: IntegrationConfig,
  titlePrefix?: string
): Promise<SlackDispatchResult> {
  const webhookUrl = config.slack_webhook_url?.trim();
  const botToken = process.env.SLACK_BOT_TOKEN?.trim();
  const channel = config.slack_channel || "#security-alerts";

  if (!webhookUrl && !botToken) {
    return {
      attempted: false,
      delivered: false,
      channel,
      status: "skipped_not_configured",
    };
  }

  const payload = buildSlackBlocks(email, titlePrefix);

  try {
    if (webhookUrl) {
      const res = await fetch(webhookUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        const body = await res.text().catch(() => "");
        return {
          attempted: true,
          delivered: false,
          channel,
          status: "error",
          error: `Slack webhook HTTP ${res.status}: ${body.slice(0, 120)}`,
          timestamp: new Date().toISOString(),
        };
      }
      return {
        attempted: true,
        delivered: true,
        channel,
        status: "sent",
        timestamp: new Date().toISOString(),
      };
    }

    const res = await fetch("https://slack.com/api/chat.postMessage", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${botToken}`,
      },
      body: JSON.stringify({
        channel,
        ...payload,
      }),
    });
    const data = (await res.json()) as { ok?: boolean; error?: string };
    if (!data.ok) {
      return {
        attempted: true,
        delivered: false,
        channel,
        status: "error",
        error: data.error ?? "Slack API returned ok:false",
        timestamp: new Date().toISOString(),
      };
    }
    return {
      attempted: true,
      delivered: true,
      channel,
      status: "sent",
      timestamp: new Date().toISOString(),
    };
  } catch (err) {
    return {
      attempted: true,
      delivered: false,
      channel,
      status: "error",
      error: err instanceof Error ? err.message : "Slack request failed",
      timestamp: new Date().toISOString(),
    };
  }
}

export async function sendSlackTestMessage(
  config: IntegrationConfig
): Promise<SlackDispatchResult> {
  const webhookUrl = config.slack_webhook_url?.trim();
  const botToken = process.env.SLACK_BOT_TOKEN?.trim();
  const channel = config.slack_channel || "#security-alerts";

  if (!webhookUrl && !botToken) {
    return {
      attempted: false,
      delivered: false,
      channel,
      status: "skipped_not_configured",
      error: "Configure SLACK_WEBHOOK_URL or SLACK_BOT_TOKEN first.",
    };
  }

  const testPayload = {
    text: "PhaseGuard Connectivity Check: Autonomous BEC & Vendor Defense is connected to Slack.",
  };

  try {
    if (webhookUrl) {
      const res = await fetch(webhookUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(testPayload),
      });
      if (!res.ok) {
        return {
          attempted: true,
          delivered: false,
          channel,
          status: "error",
          error: `HTTP ${res.status}`,
          timestamp: new Date().toISOString(),
        };
      }
      return {
        attempted: true,
        delivered: true,
        channel,
        status: "sent",
        timestamp: new Date().toISOString(),
      };
    }

    const res = await fetch("https://slack.com/api/chat.postMessage", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${botToken}`,
      },
      body: JSON.stringify({ channel, ...testPayload }),
    });
    const data = (await res.json()) as { ok?: boolean; error?: string };
    return {
      attempted: true,
      delivered: Boolean(data.ok),
      channel,
      status: data.ok ? "sent" : "error",
      error: data.ok ? undefined : data.error,
      timestamp: new Date().toISOString(),
    };
  } catch (err) {
    return {
      attempted: true,
      delivered: false,
      channel,
      status: "error",
      error: err instanceof Error ? err.message : "Failed",
      timestamp: new Date().toISOString(),
    };
  }
}
