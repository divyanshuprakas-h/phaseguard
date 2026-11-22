const IBAN_LENGTHS: Record<string, number> = {
  AL: 28, AD: 24, AT: 20, AZ: 28, BH: 22, BY: 28, BE: 16, BA: 20,
  BR: 29, BG: 22, CR: 22, HR: 21, CY: 28, CZ: 24, DK: 18, DO: 28,
  SV: 28, EE: 20, FO: 18, FI: 18, FR: 27, GE: 22, DE: 22, GI: 23,
  GR: 27, GL: 18, GT: 28, HU: 28, IS: 26, IQ: 23, IE: 22, IL: 23,
  IT: 27, JO: 30, KZ: 20, XK: 20, KW: 30, LV: 21, LB: 28, LY: 25,
  LI: 21, LT: 20, LU: 20, MK: 19, MT: 31, MR: 27, MU: 30, MC: 27,
  MD: 24, ME: 22, NL: 18, NO: 15, PK: 24, PS: 29, PL: 28, PT: 25,
  QA: 29, RO: 24, LC: 32, SM: 27, ST: 25, SA: 24, RS: 22, SC: 31,
  SK: 24, SI: 19, ES: 24, SD: 18, SE: 24, CH: 21, TL: 23, TN: 24,
  TR: 26, UA: 29, AE: 23, GB: 22, VA: 22, VG: 24,
};

export function normalizeIban(iban: string): string {
  return iban.replace(/[^a-zA-Z0-9]/g, "").toUpperCase();
}

/**
 * Validates IBAN structure, country length, and ISO 7064 Mod-97-10 checksum.
 */
export function validateIbanChecksum(rawIban: string): boolean {
  const iban = normalizeIban(rawIban);
  if (!/^[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}$/.test(iban)) {
    return false;
  }

  const countryCode = iban.slice(0, 2);
  const expectedLength = IBAN_LENGTHS[countryCode];
  if (expectedLength && iban.length !== expectedLength) {
    return false;
  }

  // Move first 4 chars to end, replace A=10..Z=35, compute mod 97 iteratively
  const rearranged = iban.slice(4) + iban.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i++) {
    const ch = rearranged.charCodeAt(i);
    if (ch >= 48 && ch <= 57) {
      remainder = (remainder * 10 + (ch - 48)) % 97;
    } else if (ch >= 65 && ch <= 90) {
      const val = ch - 55;
      remainder = (remainder * 100 + val) % 97;
    } else {
      return false;
    }
  }
  return remainder === 1;
}

export function maskIban(rawIban: string): string {
  const iban = normalizeIban(rawIban);
  if (iban.length <= 8) return iban;
  return `${iban.slice(0, 4)} •••• •••• ${iban.slice(-4)}`;
}

export function extractIbansFromText(text: string): string[] {
  const regex = /\b([A-Z]{2}[0-9]{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?)\b/gi;
  const matches = new Set<string>();
  let match: RegExpExecArray | null;
  while ((match = regex.exec(text)) !== null) {
    const normalized = normalizeIban(match[1]);
    if (normalized.length >= 15 && normalized.length <= 34) {
      matches.add(normalized);
    }
  }
  return Array.from(matches);
}

export function extractFinancialSignalsDeterministic(subject: string, body: string) {
  const combined = `${subject}\n${body}`;

  const ibans = extractIbansFromText(combined);
  const primaryIban = ibans[0] ?? null;

  // Invoice number patterns like INV-2026-8841, Invoice #44910
  const invoiceMatch = combined.match(
    /(?:invoice|inv|bill|ref)[\s#:.-]*([A-Z]{0,5}-?\d{3,10}(?:-\d{2,6})?)/i
  );

  // Amount + currency patterns like €48,500.00, EUR 48,500, $125,000, USD 19,200.50
  let amount: number | null = null;
  let currency: string | null = null;
  const amountMatch =
    combined.match(/(EUR|USD|GBP|CHF|SGD|AED|\$|€|£)\s*([0-9]{1,3}(?:[,\s][0-9]{3})*(?:\.[0-9]{1,2})?|[0-9]+(?:\.[0-9]{1,2})?)/i) ||
    combined.match(/([0-9]{1,3}(?:,[0-9]{3})+(?:\.[0-9]{1,2})?)\s*(EUR|USD|GBP|CHF)/i);

  if (amountMatch) {
    const symMap: Record<string, string> = { "$": "USD", "€": "EUR", "£": "GBP" };
    const first = amountMatch[1];
    const second = amountMatch[2];
    if (/^[0-9]/.test(first)) {
      amount = Number(first.replace(/[,\s]/g, ""));
      currency = (symMap[second] ?? second).toUpperCase();
    } else {
      currency = (symMap[first] ?? first).toUpperCase();
      amount = Number(second.replace(/[,\s]/g, ""));
    }
    if (Number.isNaN(amount)) amount = null;
  }

  const swiftMatch = combined.match(/\b(?:SWIFT|BIC)[\s:]*([A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)\b/i);

  const bankChangePatterns = [
    /new bank account/i,
    /updated? (?:bank|banking|remittance|wire|payment) details/i,
    /change(?:d)? (?:our )?(?:iban|bank|account)/i,
    /remit (?:to|payment to) (?:our )?new/i,
    /please update your records/i,
    /escrow|audit.*account|temporary.*account/i,
  ];
  const isBankChangeRequest = bankChangePatterns.some((re) => re.test(combined));

  const urgencyPatterns: Array<[RegExp, string]> = [
    [/\b(urgent|immediately|asap|today|within \d+ hours|eod|end of day)\b/i, "artificial_time_pressure"],
    [/\b(confidential|do not mention|keep this between us|discreet|quietly)\b/i, "secrecy_isolation"],
    [/\b(overdue|suspend|penalties|legal action|late fee|account freeze)\b/i, "coercive_consequence"],
    [/\b(i am in a meeting|board meeting|traveling|cannot take calls|text only)\b/i, "callback_avoidance"],
    [/\b(wire transfer|same[- ]day wire|swift transfer|bypass)\b/i, "irreversible_payment_rail"],
  ];

  const urgencyTactics = urgencyPatterns
    .filter(([re]) => re.test(combined))
    .map(([, label]) => label);

  return {
    invoice_number: invoiceMatch ? invoiceMatch[1] : null,
    amount,
    currency,
    iban: primaryIban,
    iban_valid_checksum: primaryIban ? validateIbanChecksum(primaryIban) : null,
    swift_bic: swiftMatch ? swiftMatch[1].toUpperCase() : null,
    is_bank_change_request: isBankChangeRequest,
    urgency_tactics: urgencyTactics,
  };
}
