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

