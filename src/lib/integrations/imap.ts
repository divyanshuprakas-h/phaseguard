import { ImapFlow } from "imapflow";
import { simpleParser } from "mailparser";
import { validateImapConfig } from "../security/network";
import type {
  AttachmentInput,
  AuthEvidenceSource,
  AuthResults,
  IncomingEmailInput,
  IntegrationConfig,
} from "../types";

export function parseTrustedAuthenticationResultsHeader(
  rawHeader: string | string[] | undefined,
  trustedGatewayHosts: string[]
): { auth_results: Partial<AuthResults>; auth_evidence_mode: AuthEvidenceSource } {
  const normalizedList = Array.isArray(rawHeader)
    ? rawHeader.map(String)
    : rawHeader
    ? [String(rawHeader)]
    : [];

  if (normalizedList.length === 0 || !normalizedList[0].trim()) {
    return {
      auth_results: { spf: "none", dkim: "none", dmarc: "none" },
      auth_evidence_mode: "not_available",
    };
  }

  // Only inspect the top-most Authentication-Results header added closest to our MX
  const topHeader = normalizedList[0].trim();
  const authServId = topHeader.split(";")[0]?.trim().toLowerCase() ?? "";

  const lower = topHeader.toLowerCase();
  const extract = (mech: string) => {
    const m = lower.match(new RegExp(`\\b${mech}=(pass|fail|softfail|neutral|none)\\b`));
    return m ? m[1] : "none";
  };

  const trustedSet = new Set(
    trustedGatewayHosts.map((h) => h.trim().toLowerCase()).filter(Boolean)
  );
  const isGatewayTrusted =
    trustedSet.size > 0 &&
    authServId.length > 0 &&
    Array.from(trustedSet).some(
      (trusted) => authServId === trusted || authServId.endsWith(`.${trusted}`)
    );

  return {
    auth_results: {
      spf: extract("spf") as AuthResults["spf"],
      dkim: extract("dkim") as AuthResults["dkim"],
      dmarc: extract("dmarc") as AuthResults["dmarc"],
      trusted_gateway_host: isGatewayTrusted ? authServId : null,
    },
    auth_evidence_mode: isGatewayTrusted ? "gateway_verified" : "scanner_supplied",
  };
}

function htmlToPlainText(html: string): string {
  return html
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

export async function syncUnreadImapEmails<T>(
  config: IntegrationConfig,
  onEmail: (email: IncomingEmailInput) => Promise<T>,
  limit = 10
): Promise<T[]> {
  if (!config.imap_host || !config.imap_user || !config.imap_pass) {
    throw new Error(
      "IMAP credentials are incomplete. Provide host, username, and password/app-password."
    );
  }

  const imapValidation = validateImapConfig({
    host: config.imap_host,
    port: config.imap_port || 993,
    secure: config.imap_secure,
    mailbox: config.imap_mailbox || "INBOX",
  });
  if (!imapValidation.valid) {
    throw new Error(imapValidation.reason ?? "Invalid IMAP configuration.");
  }

  const client = new ImapFlow({
    host: config.imap_host,
    port: config.imap_port || 993,
    secure: config.imap_secure,
    auth: {
      user: config.imap_user,
      pass: config.imap_pass,
    },
    connectionTimeout: 10000,
    greetingTimeout: 10000,
    socketTimeout: 15000,
    logger: false,
  });

  const results: T[] = [];
  await client.connect();

  try {
    const lock = await client.getMailboxLock(config.imap_mailbox || "INBOX");
    try {
      const uids = await client.search({ seen: false }, { uid: true });
      const targetUids = (Array.isArray(uids) ? uids : []).slice(-limit);

      for (const uid of targetUids) {
        const msg = await client.fetchOne(
          String(uid),
          { source: true },
          { uid: true }
        );
        if (!msg || !msg.source) continue;

        const parsed = await simpleParser(msg.source);
        const fromAddr = parsed.from?.value?.[0];
        const replyToAddr = parsed.replyTo?.value?.[0];
        const rawAuthHeader = parsed.headers.get("authentication-results") as
          | string
          | string[]
          | undefined;

        const { auth_results, auth_evidence_mode } =
          parseTrustedAuthenticationResultsHeader(
            rawAuthHeader,
            config.trusted_auth_gateway_hosts
          );

        if (!fromAddr?.address) continue;

        const htmlBody = typeof parsed.html === "string" ? parsed.html : undefined;
        const bodyText =
          parsed.text?.trim() || htmlToPlainText(htmlBody ?? "");
        if (!bodyText) continue;

        const attachments: AttachmentInput[] = (parsed.attachments ?? []).map((a) => ({
          filename: a.filename ?? "attachment",
          content_type: a.contentType,
          size_bytes: a.size,
        }));

        const processed = await onEmail({
          message_id: parsed.messageId ?? undefined,
          sender_name: fromAddr.name ?? "",
          sender_email: fromAddr.address,
          reply_to_email: replyToAddr?.address ?? undefined,
          auth_results,
          auth_evidence_mode,
          subject: parsed.subject ?? "(No Subject)",
          body_text: bodyText,
          html_body: htmlBody,
          attachments,
          received_at: (parsed.date ?? new Date()).toISOString(),
          source: "imap",
        });

        results.push(processed);
        await client.messageFlagsAdd(String(uid), ["\\Seen"], { uid: true });
      }
    } finally {
      lock.release();
    }
  } finally {
    await client.logout().catch(() => {});
  }

  return results;
}
