import { maskIban } from "./iban";

const IBAN_REGEX = /\b([A-Z]{2}[0-9]{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?)\b/gi;
const CARD_REGEX = /\b(?:\d[ -]*?){13,19}\b/g;
const SSN_REGEX = /\b\d{3}-\d{2}-\d{4}\b/g;

/**
 * Redacts full IBANs, card-like digit sequences, and SSNs before sending
 * email text to external AI model providers, while preserving structure
 * for social engineering & intent analysis.
 */
export function redactSensitiveTextForAi(rawText: string, maxChars = 6000): string {
  const truncated = rawText.slice(0, maxChars);
  return truncated
    .replace(IBAN_REGEX, (match) => {
      const normalized = match.replace(/[^a-zA-Z0-9]/g, "").toUpperCase();
      if (normalized.length < 15 || normalized.length > 34) return match;
      return `[IBAN:${maskIban(normalized)}]`;
    })
    .replace(SSN_REGEX, "[REDACTED_SSN]")
    .replace(CARD_REGEX, (match) => {
      const digits = match.replace(/\D/g, "");
      if (digits.length >= 13 && digits.length <= 19) {
        return `[REDACTED_ACCOUNT_${digits.slice(-4)}]`;
      }
      return match;
    });
}

export function redactIbansInMessage(text: string): string {
  return text.replace(IBAN_REGEX, (match) => {
    const normalized = match.replace(/[^a-zA-Z0-9]/g, "").toUpperCase();
    if (normalized.length < 15 || normalized.length > 34) return match;
    return maskIban(normalized);
  });
}

export function sanitizeWebhookUrlDisplay(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) return "";
  try {
    const parsed = new URL(trimmed);
    return `${parsed.protocol}//${parsed.host}/••••`;
  } catch {
    return "••••";
  }
}

export function sanitizeSafeErrorMessage(err: unknown, fallback = "Operation failed"): string {
  if (!(err instanceof Error)) return fallback;
  const msg = err.message;
  // Never leak connection strings, bearer tokens, or raw SQL internals
  if (
    /postgres(ql)?:\/\//i.test(msg) ||
    /Bearer\s+[A-Za-z0-9._-]+/i.test(msg) ||
    /password|secret|token|key=/i.test(msg)
  ) {
    return fallback;
  }
  return redactIbansInMessage(msg).slice(0, 220);
}
