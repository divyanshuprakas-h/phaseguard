import { ImapFlow } from "imapflow";
import { simpleParser } from "mailparser";
import type { IncomingEmailInput, IntegrationConfig } from "../types";

function parseAuthHeader(authHeader: string): IncomingEmailInput["auth_results"] {
  const lower = authHeader.toLowerCase();
  const extract = (mech: string) => {
    const m = lower.match(new RegExp(`${mech}=(pass|fail|softfail|neutral|none)`));
    return m ? m[1] : "none";
  };
  return {
    spf: extract("spf") as "pass" | "fail" | "softfail" | "neutral" | "none",
    dkim: extract("dkim") as "pass" | "fail" | "none",
    dmarc: extract("dmarc") as "pass" | "fail" | "none",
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

  const client = new ImapFlow({
    host: config.imap_host,
    port: config.imap_port || 993,
    secure: config.imap_secure,
    auth: {
      user: config.imap_user,
      pass: config.imap_pass,
    },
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
        const authHeader = String(
          parsed.headers.get("authentication-results") ?? ""
        );

        if (!fromAddr?.address) continue;

        const bodyText =
          parsed.text?.trim() || htmlToPlainText(String(parsed.html ?? ""));
        if (!bodyText) continue;

        const processed = await onEmail({
          message_id: parsed.messageId ?? undefined,
          sender_name: fromAddr.name ?? "",
          sender_email: fromAddr.address,
          reply_to_email: replyToAddr?.address ?? undefined,
          auth_results: parseAuthHeader(authHeader),
          subject: parsed.subject ?? "(No Subject)",
          body_text: bodyText,
          received_at: (parsed.date ?? new Date()).toISOString(),
          source: "imap",
        });

        results.push(processed);
        // Mark as Seen only after PhaseGuard finishes processing and persists it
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
