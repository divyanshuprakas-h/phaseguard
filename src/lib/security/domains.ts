import type { VendorRecord } from "../types";

export const FREE_WEBMAIL_DOMAINS = new Set([
  "gmail.com",
  "googlemail.com",
  "outlook.com",
  "hotmail.com",
  "live.com",
  "yahoo.com",
  "icloud.com",
  "me.com",
  "proton.me",
  "protonmail.com",
  "aol.com",
  "mail.ru",
  "yandex.com",
  "gmx.com",
  "zoho.com",
]);

const CONFUSABLE_CHAR_MAP: Record<string, string> = {
  "0": "o",
  "1": "l",
  "3": "e",
  "4": "a",
  "5": "s",
  "7": "t",
  // Cyrillic lookalikes
  "а": "a",
  "е": "e",
  "і": "i",
  "о": "o",
  "р": "p",
  "с": "c",
  "у": "y",
  "х": "x",
  "ԁ": "d",
  "ѕ": "s",
  // Greek lookalikes
  "α": "a",
  "ε": "e",
  "ι": "i",
  "ο": "o",
  "ρ": "p",
  "τ": "t",
};

export function extractDomain(email: string): string {
  const angleMatch = email.match(/<([^>]+)>/);
  const raw = angleMatch ? angleMatch[1] : email;
  const parts = raw.trim().toLowerCase().split("@");
  return parts.length === 2 ? parts[1].replace(/[>\s,;]+$/, "") : "";
}

export function normalizeConfusables(domain: string): string {
  let out = "";
  for (const ch of domain.toLowerCase()) {
    out += CONFUSABLE_CHAR_MAP[ch] ?? ch;
  }
  return out.replace(/rn/g, "m").replace(/vv/g, "w");
}

export function hasNonAsciiHomoglyph(domain: string): boolean {
  return /[^\x00-\x7F]/.test(domain) || domain.toLowerCase().startsWith("xn--");
}

/**
 * Optimal string alignment / Damerau-Levenshtein distance for catching
 * single-character typosquats, swaps, insertions, and deletions.
 */
export function damerauLevenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;

  const dp: number[][] = Array.from({ length: m + 1 }, () =>
    Array(n + 1).fill(0)
  );
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;

  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + 1);
      }
    }
  }
  return dp[m][n];
}

export function normalizeOrgName(name: string): string {
  return name
    .toLowerCase()
