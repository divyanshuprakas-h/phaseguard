import { maskIban } from "../security/iban";
import { safeFetchOutbound } from "../security/network";
import { redactIbansInMessage, sanitizeSafeErrorMessage } from "../security/privacy";
import type { EmailRecord, IntegrationConfig } from "../types";

export interface SlackDispatchResult {
  attempted: boolean;
  delivered: boolean;
  channel?: string;
  status: "sent" | "skipped_not_configured" | "error";
  error?: string;
  timestamp?: string;
}

function getAppBaseUrl(): string {
  const configured =
    process.env.PHASEGUARD_BASE_URL?.trim() ||
    (process.env.VERCEL_URL ? `https://${process.env.VERCEL_URL}` : "");
  return configured.replace(/\/$/, "");
}

function buildSlackBlocks(
  email: EmailRecord,
  config: IntegrationConfig,
  titlePrefix?: string
) {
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

  const maskedIban = email.extracted_financials.iban
    ? maskIban(email.extracted_financials.iban)
    : "None";

  const headerText = `${badge} ${email.threat_classification
    .replace(/_/g, " ")
    .toUpperCase()}`.slice(0, 150);

  const appUrl = getAppBaseUrl();
  const inspectLink = appUrl
    ? `${appUrl}/?email=${encodeURIComponent(email.id)}`
    : null;

  // By default do not send raw email content or subject to Slack; only minimal alert metadata + link
  const detailLines: string[] = [];
  if (config.include_raw_content_in_alerts) {
    detailLines.push(`*Subject:* ${redactIbansInMessage(email.subject).slice(0, 200)}`);
    detailLines.push(
      `*Decision Reason:* ${redactIbansInMessage(email.decision_reason).slice(0, 1200)}`
    );
  } else {
    detailLines.push(
      `*Summary:* ${email.threat_classification.replace(/_/g, " ")} alert (${email.domain_mismatch.status.replace(/_/g, " ")}, IBAN: ${maskedIban}).`
    );
  }
  if (inspectLink) {
    detailLines.push(`*Review in PhaseGuard (sign-in required):* <${inspectLink}|Open Case ${email.id.slice(0, 8)}>`);
  }

  return {
    text: `${titlePrefix ? `${titlePrefix} ` : ""}${badge} PhaseGuard Alert (Case ${email.id.slice(0, 8)}, Risk ${email.risk_score}/100)`,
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
            text: `*Sender Domain:*\n\`${email.sender_domain}\``,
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
          text: detailLines.join("\n"),
        },
      },
      {
        type: "context",
        elements: [
          {
            type: "mrkdwn",
            text: `Domain: \`${email.domain_mismatch.status}\` | IBAN: \`${email.iban_mismatch.status}\` | Case ID: \`${email.id}\``,
          },
        ],
      },
    ],
  };
}

const SLACK_ALLOWED_HOST_SUFFIXES = ["hooks.slack.com", "hooks.slack-gov.com"];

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

  const payload = buildSlackBlocks(email, config, titlePrefix);

  try {
    if (webhookUrl) {
      const res = await safeFetchOutbound(
        webhookUrl,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        },
        { allowedHostSuffixes: SLACK_ALLOWED_HOST_SUFFIXES, timeoutMs: 8000 }
      );
      if (!res.ok) {
        return {
          attempted: true,
          delivered: false,
          channel,
          status: "error",
          error: `Slack webhook HTTP ${res.status}`,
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

    const res = await safeFetchOutbound(
      "https://slack.com/api/chat.postMessage",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${botToken}`,
        },
        body: JSON.stringify({
          channel,
          ...payload,
        }),
      },
      { allowedHostSuffixes: ["slack.com"], timeoutMs: 8000 }
    );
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
      error: sanitizeSafeErrorMessage(err, "Slack request failed"),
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
      const res = await safeFetchOutbound(
        webhookUrl,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(testPayload),
        },
        { allowedHostSuffixes: SLACK_ALLOWED_HOST_SUFFIXES, timeoutMs: 8000 }
      );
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

    const res = await safeFetchOutbound(
      "https://slack.com/api/chat.postMessage",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${botToken}`,
        },
        body: JSON.stringify({ channel, ...testPayload }),
      },
      { allowedHostSuffixes: ["slack.com"], timeoutMs: 8000 }
    );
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
      error: sanitizeSafeErrorMessage(err, "Slack connectivity test failed"),
      timestamp: new Date().toISOString(),
    };
  }
}
