import assert from "node:assert/strict";
import test from "node:test";
import {
  extractFinancialSignalsDeterministic,
  validateIbanChecksum,
} from "../src/lib/security/iban.ts";
import {
  computeNameSimilarity,
  damerauLevenshtein,
  extractDomain,
  findClosestApprovedDomain,
  normalizeConfusables,
} from "../src/lib/security/domains.ts";
import type { VendorRecord } from "../src/lib/types.ts";

const MOCK_VENDORS: VendorRecord[] = [
  {
    id: "v1",
    name: "Apex Cloud Infrastructure GmbH",
    aliases: ["Apex Cloud", "Apex Infrastructure"],
    approved_domains: ["apexcloud.de", "billing.apexcloud.de"],
    verified_ibans: ["DE89370400440532013000"],
    bank_details: { bankName: "Deutsche Bank AG", swift: "DEUTDEFF" },
    primary_contact_name: "Lukas Weber",
    primary_contact_email: "lukas.weber@apexcloud.de",
    primary_contact_phone: "+49 30 5557 1920",
    risk_tier: "high",
    max_auto_approve_amount: 50000,
    notes: "",
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  },
];

test("ISO 7064 Mod-97 IBAN checksum validation", () => {
  assert.equal(validateIbanChecksum("DE89 3704 0044 0532 0130 00"), true);
  assert.equal(validateIbanChecksum("GB29 NWBK 6016 1331 9268 19"), true);
  assert.equal(validateIbanChecksum("DE89370400440532013001"), false);
  assert.equal(validateIbanChecksum("INVALID1234"), false);
});

test("Deterministic financial and urgency extraction", () => {
  const sig = extractFinancialSignalsDeterministic(
    "URGENT: Updated Bank Details for Invoice INV-2026-8841",
    "Please wire EUR 48,500.00 today to our new bank account IBAN DE44500105175407324931 (SWIFT: DEUTDEFF) to avoid account freeze."
  );

  assert.equal(sig.invoice_number, "INV-2026-8841");
  assert.equal(sig.amount, 48500);
  assert.equal(sig.currency, "EUR");
  assert.equal(sig.iban, "DE44500105175407324931");
  assert.equal(sig.iban_valid_checksum, true);
  assert.equal(sig.swift_bic, "DEUTDEFF");
  assert.equal(sig.is_bank_change_request, true);
  assert.ok(sig.urgency_tactics.includes("artificial_time_pressure"));
  assert.ok(sig.urgency_tactics.includes("coercive_consequence"));
});

test("Domain typosquat and homoglyph detection", () => {
  assert.equal(damerauLevenshtein("apexcl0ud.de", "apexcloud.de"), 1);
  assert.equal(normalizeConfusables("apexcl0ud.de"), "apexcloud.de");

  const match = findClosestApprovedDomain("apexcl0ud.de", MOCK_VENDORS);
  assert.equal(match.approvedDomain, "apexcloud.de");
  assert.equal(match.homoglyphMatch, true);
  assert.equal(match.editDistance, 1);

  const fuzzy = findClosestApprovedDomain("apxcloud.de", MOCK_VENDORS);
  assert.equal(fuzzy.approvedDomain, "apexcloud.de");
  assert.equal(fuzzy.editDistance, 1);
});

test("Domain extraction handles RFC angle-bracket addresses", () => {
  assert.equal(extractDomain("Lukas Weber <lukas.weber@apexcloud.de>"), "apexcloud.de");
  assert.equal(extractDomain("BILLING@APEXCL0UD.DE "), "apexcl0ud.de");
  assert.equal(extractDomain("invalid-address"), "");
});

test("Vendor name disambiguation similarity", () => {
  const sim = computeNameSimilarity(
    "Apex Cloud Infrastructure",
    "Apex Cloud Infrastructure GmbH"
  );
  assert.ok(sim >= 0.9);
});
