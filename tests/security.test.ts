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
