import assert from "node:assert/strict";
import test from "node:test";
import {
  extractFinancialSignalsDeterministic,
  maskIban,
  validateIbanChecksum,
} from "../src/lib/security/iban.ts";
import {
  computeNameSimilarity,
  damerauLevenshtein,
  extractDomain,
  findClosestApprovedDomain,
  normalizeConfusables,
} from "../src/lib/security/domains.ts";
import {
  isPrivateOrReservedIp,
  validateImapConfig,
  validateOutboundWebhookUrlStatic,
} from "../src/lib/security/network.ts";
import {
  safeCompareSecret,
  validateWebhookSecretStrength,
} from "../src/lib/security/http.ts";
import {
  redactSensitiveTextForAi,
  sanitizeSafeErrorMessage,
  sanitizeWebhookUrlDisplay,
} from "../src/lib/security/privacy.ts";
import { inspectEmailUrlsStatic } from "../src/lib/security/urls.ts";
import { inspectAttachmentMetadata } from "../src/lib/security/attachments.ts";
import { computeOverviewMetricsFromRows } from "../src/lib/db.ts";
import { checkCsrfOrigin, hashPassword, hasRole, verifyPassword } from "../src/lib/auth.ts";
import { parseTrustedAuthenticationResultsHeader } from "../src/lib/integrations/imap.ts";
import {
  normalizeAuthEvidence,
  validateAndNormalizeModelAResponse,
} from "../src/lib/pipeline/phase1.ts";
import {
  determineCrossModelStatus,
  validateAndMergeModelBAudit,
} from "../src/lib/pipeline/phase3.ts";
import { redactIbansInMessage } from "../src/lib/security/privacy.ts";
import { checkInMemoryRateLimit } from "../src/lib/security/http.ts";
import { NextRequest } from "next/server";
import { GET as getOverview } from "../src/app/api/overview/route.ts";
import { GET as getEmails } from "../src/app/api/emails/route.ts";
import { POST as postAnalyze } from "../src/app/api/emails/analyze/route.ts";
import { POST as postSeedSamples } from "../src/app/api/emails/seed-samples/route.ts";
import { GET as getApprovals } from "../src/app/api/approvals/route.ts";
import { POST as postApprovalDecision } from "../src/app/api/approvals/[id]/route.ts";
import { GET as getVendors, POST as postVendor } from "../src/app/api/vendors/route.ts";
import { GET as getExecutives, POST as postExecutive } from "../src/app/api/executives/route.ts";
import { GET as getIntegrations, PUT as putIntegrations } from "../src/app/api/integrations/route.ts";
import { POST as postSlackTest } from "../src/app/api/integrations/slack/test/route.ts";
import { POST as postImapSync } from "../src/app/api/integrations/imap/sync/route.ts";
import { GET as getUsers, POST as postUser } from "../src/app/api/admin/users/route.ts";
import { POST as postRetention } from "../src/app/api/admin/retention/route.ts";
import { GET as getAuthMe } from "../src/app/api/auth/me/route.ts";
import { POST as postLogin } from "../src/app/api/auth/login/route.ts";
import { POST as postLogout } from "../src/app/api/auth/logout/route.ts";
import type { Phase1Result } from "../src/lib/pipeline/phase1.ts";
import type { Phase2Result } from "../src/lib/pipeline/phase2.ts";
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

test("SSRF protection blocks localhost, private IPs, metadata endpoints, credentials, and HTTP", () => {
  assert.equal(isPrivateOrReservedIp("127.0.0.1"), true);
  assert.equal(isPrivateOrReservedIp("10.12.34.56"), true);
  assert.equal(isPrivateOrReservedIp("172.16.0.5"), true);
  assert.equal(isPrivateOrReservedIp("192.168.1.10"), true);
  assert.equal(isPrivateOrReservedIp("169.254.169.254"), true);
  assert.equal(isPrivateOrReservedIp("::1"), true);
  assert.equal(isPrivateOrReservedIp("::ffff:127.0.0.1"), true);
  assert.equal(isPrivateOrReservedIp("8.8.8.8"), false);

  const blockedUrls = [
    "http://hooks.slack.com/services/T1/B1/X1",
    "https://localhost/webhook",
    "https://127.0.0.1/webhook",
    "https://169.254.169.254/latest/meta-data/",
    "https://metadata.google.internal/computeMetadata/v1/",
    "https://10.0.0.5/hook",
    "https://192.168.1.1/hook",
    "https://[::1]/hook",
    "https://user:pass@example.com/hook",
    "file:///etc/passwd",
  ];
  for (const url of blockedUrls) {
    const res = validateOutboundWebhookUrlStatic(url);
    assert.equal(res.valid, false, `Expected ${url} to be blocked`);
  }

  const slackHostCheck = validateOutboundWebhookUrlStatic(
    "https://evil.example.com/services/T1/B1/X1",
    { allowedHostSuffixes: ["hooks.slack.com"] }
  );
  assert.equal(slackHostCheck.valid, false);

  const validSlack = validateOutboundWebhookUrlStatic(
    "https://hooks.slack.com/services/T123/B456/secret789",
    { allowedHostSuffixes: ["hooks.slack.com"] }
  );
  assert.equal(validSlack.valid, true);
});

test("IMAP configuration blocks private hosts and plaintext TLS", () => {
  assert.equal(
    validateImapConfig({ host: "localhost", port: 993, secure: true, mailbox: "INBOX" }).valid,
    false
  );
  assert.equal(
    validateImapConfig({ host: "169.254.169.254", port: 993, secure: true, mailbox: "INBOX" }).valid,
    false
  );
  assert.equal(
    validateImapConfig({ host: "imap.gmail.com", port: 143, secure: false, mailbox: "INBOX" }).valid,
    false
  );
  assert.equal(
    validateImapConfig({ host: "imap.gmail.com", port: 993, secure: true, mailbox: "INBOX" }).valid,
    true
  );
});

test("Webhook secret strength rejects missing, short, and known default secrets", () => {
  assert.equal(validateWebhookSecretStrength("").valid, false);
  assert.equal(validateWebhookSecretStrength("phaseguard-n8n-secret").valid, false);
  assert.equal(validateWebhookSecretStrength("change-me").valid, false);
  assert.equal(validateWebhookSecretStrength("too-short-secret").valid, false);
  const strong = "a9f8d7e6c5b4a39281706f5e4d3c2b1a0987654321fedcba";
  assert.equal(validateWebhookSecretStrength(strong).valid, true);
  assert.equal(safeCompareSecret(strong, strong), true);
  assert.equal(safeCompareSecret(strong, strong.slice(0, -1) + "z"), false);
});

test("Manual and untrusted auth headers cannot be treated as gateway-verified", () => {
  const manual = normalizeAuthEvidence({
    sender_email: "billing@apexcloud.de",
    subject: "Invoice",
    body_text: "Hello",
    source: "manual_ingest",
    auth_evidence_mode: "unverified_manual",
    auth_results: { spf: "pass", dkim: "pass", dmarc: "pass" },
  });
  assert.equal(manual.verification_source, "unverified_manual");
  assert.equal(manual.spf, "unverified");
  assert.equal(manual.dkim, "unverified");
  assert.equal(manual.dmarc, "unverified");

  const untrustedHeader = parseTrustedAuthenticationResultsHeader(
    "forged-relay.attacker.com; spf=pass dkim=pass dmarc=pass",
    ["mx.google.com"]
  );
  assert.equal(untrustedHeader.auth_evidence_mode, "scanner_supplied");

  const trustedHeader = parseTrustedAuthenticationResultsHeader(
    "mx.google.com; spf=pass dkim=pass dmarc=pass",
    ["mx.google.com"]
  );
  assert.equal(trustedHeader.auth_evidence_mode, "gateway_verified");
  assert.equal(trustedHeader.auth_results?.spf, "pass");

  const missingHeader = parseTrustedAuthenticationResultsHeader(undefined, ["mx.google.com"]);
  assert.equal(missingHeader.auth_evidence_mode, "not_available");
  assert.equal(missingHeader.auth_results?.spf, "none");
});

test("Metrics handle empty datasets, pending exclusions, and false negatives accurately", () => {
  const empty = computeOverviewMetricsFromRows([]);
  assert.equal(empty.labeled_sample_count, 0);
  assert.equal(empty.detection_accuracy, null);
  assert.equal(empty.false_positive_rate, null);
  assert.equal(empty.false_negative_rate, null);
  assert.equal(empty.precision, null);
  assert.equal(empty.recall, null);

  const populated = computeOverviewMetricsFromRows([
    { final_decision: "quarantined", ground_truth_label: "threat", processing_time_ms: 100, human_review_status: "not_required" },
    { final_decision: "verified", ground_truth_label: "threat", processing_time_ms: 100, human_review_status: "not_required" }, // False Negative!
    { final_decision: "verified", ground_truth_label: "legitimate", processing_time_ms: 100, human_review_status: "not_required" },
    { final_decision: "quarantined", ground_truth_label: "legitimate", processing_time_ms: 100, human_review_status: "not_required" }, // False Positive!
    { final_decision: "pending_review", ground_truth_label: "threat", processing_time_ms: 100, human_review_status: "pending" }, // Excluded
  ]);

  assert.equal(populated.labeled_sample_count, 4);
  assert.equal(populated.pending_labeled_excluded, 1);
  assert.equal(populated.confusion_matrix.true_positives, 1);
  assert.equal(populated.confusion_matrix.false_negatives, 1);
  assert.equal(populated.confusion_matrix.true_negatives, 1);
  assert.equal(populated.confusion_matrix.false_positives, 1);
  assert.equal(populated.detection_accuracy, 50);
  assert.equal(populated.false_negative_rate, 50);
  assert.equal(populated.false_positive_rate, 50);
  assert.equal(populated.precision, 50);
  assert.equal(populated.recall, 50);
});

test("Malformed AI output falls back safely and confirmed threats cannot be downgraded", () => {
  const fin = extractFinancialSignalsDeterministic(
    "Urgent IBAN Update",
    "Wire EUR 10,000 to IBAN DE44500105175407324931"
  );
  const malformedA = validateAndNormalizeModelAResponse(
    { initial_risk_score: "not-a-number", initial_classification: "bogus_enum" },
    fin,
    { sender_email: "billing@apexcl0ud.de", subject: "Urgent IBAN Update", body_text: "Wire EUR 10,000 to IBAN DE44500105175407324931" },
    "OpenAI",
    "gpt-4o-mini"
  );
  assert.equal(malformedA.valid, false);
  assert.equal(malformedA.model_a_analysis.mode, "deterministic_fallback");

  const mockPhase1: Phase1Result = {
    is_duplicate: false,
    existing_email: null,
    message_id: "m1",
    content_hash: "h1",
    sender_name: "Lukas Weber",
    sender_email: "billing@apexcl0ud.de",
    sender_domain: "apexcl0ud.de",
    reply_to_email: "",
    reply_to_domain: "",
    auth_results: { spf: "unverified", dkim: "unverified", dmarc: "unverified", verification_source: "unverified_manual" },
    claimed_vendor: "Apex Cloud",
    extracted_financials: malformedA.extracted_financials,
    model_a_analysis: malformedA.model_a_analysis,
  };

  const mockPhase2: Phase2Result = {
    matched_vendor: MOCK_VENDORS[0],
    vendor_verification: {
      matched: true,
      match_type: "fuzzy_name",
      matched_vendor_id: "v1",
      matched_vendor_name: "Apex Cloud Infrastructure GmbH",
      confidence: 0.9,
      approved_domains: ["apexcloud.de"],
      verified_ibans: [maskIban("DE89370400440532013000")],
      amount_exceeds_auto_limit: false,
      max_auto_approve_amount: 50000,
      executive_impersonation: { detected: false, matched_executive_name: null, matched_executive_title: null, official_email: null, reason: null },
    },
    domain_mismatch: {
      status: "homoglyph_attack",
      sender_domain: "apexcl0ud.de",
      reply_to_domain: null,
      closest_approved_domain: "apexcloud.de",
      edit_distance: 1,
      homoglyph_normalized_match: true,
      reply_to_mismatch: false,
      auth_failures: [],
      details: "Homoglyph attack",
    },
    iban_mismatch: {
      status: "iban_mismatch",
      extracted_iban: "DE44500105175407324931",
      checksum_valid: true,
      verified_ibans: [maskIban("DE89370400440532013000")],
      details: "Mismatch",
    },
    urls_inspected: inspectEmailUrlsStatic("", "", undefined, MOCK_VENDORS),
    attachments_metadata: inspectAttachmentMetadata(undefined),
    deterministic_flags: ["LOOKALIKE_DOMAIN", "IBAN_MISMATCH"],
  };

  // Even if LLM says "verified" and score 5, deterministic guardrails force quarantine >= 75
  const merged = validateAndMergeModelBAudit(
    {
      agrees_with_model_a: true,
      audit_verdict: "verified",
      calibrated_risk_score: 5,
      calibrated_classification: "verified_legitimate",
      reasoning: "Looks fine",
      confidence: 0.95,
    },
    mockPhase1,
    mockPhase2,
    "Anthropic",
    "claude-sonnet-4-6"
  );
  assert.equal(merged.audit_verdict, "quarantined");
  assert.ok(merged.calibrated_risk_score >= 75);

  // Malformed Model B falls back safely
  const malformedB = validateAndMergeModelBAudit(
    { audit_verdict: "invalid_verdict" },
    mockPhase1,
    mockPhase2,
    "Anthropic",
    "claude-sonnet-4-6"
  );
  assert.equal(malformedB.mode, "deterministic_fallback");
  assert.equal(malformedB.audit_verdict, "quarantined");

  assert.equal(
    determineCrossModelStatus(mockPhase1, "live_llm", "Anthropic", "claude-sonnet-4-6"),
    "deterministic_fallback"
  );
});

test("Privacy redaction, URL inspection, and attachment metadata checks", () => {
  const redacted = redactSensitiveTextForAi(
    "Wire to IBAN DE89370400440532013000 and SSN 123-45-6789"
  );
  assert.equal(redacted.includes("DE89370400440532013000"), false);
  assert.equal(redacted.includes("123-45-6789"), false);
  assert.equal(sanitizeWebhookUrlDisplay("https://hooks.slack.com/services/T1/B1/SECRET"), "https://hooks.slack.com/••••");
  assert.equal(
    sanitizeSafeErrorMessage(new Error("connect postgresql://user:pass@host/db"), "Safe error"),
    "Safe error"
  );

  const urlRes = inspectEmailUrlsStatic(
    "Action needed",
    "Verify at http://198.51.100.5/pay or https://apexcl0ud.de/login or https://bit.ly/3xyz",
    '<a href="https://evil.com/steal">https://apexcloud.de/invoice</a>',
    MOCK_VENDORS
  );
  assert.equal(urlRes.external_reputation_status, "unavailable_not_configured");
  assert.ok(urlRes.high_risk_count >= 2);

  const attRes = inspectAttachmentMetadata([
    { filename: "invoice.pdf.exe", content_type: "application/pdf", size_bytes: 1024 },
  ]);
  assert.equal(attRes.malware_scan_status, "unavailable_not_configured");
  assert.equal(attRes.high_risk_count, 1);
  assert.ok(attRes.attachments[0].flags.includes("DOUBLE_EXTENSION_MASQUERADE"));
});

test("Password hashing and role checks enforce authentication primitives", () => {
  const hash = hashPassword("StrongPassphrase!2026");
  assert.equal(verifyPassword("StrongPassphrase!2026", hash), true);
  assert.equal(verifyPassword("wrong-password", hash), false);

  const analyst = {
    id: "u1",
    tenant_id: "default",
    email: "analyst@example.com",
    name: "Analyst",
    role: "security_analyst" as const,
    is_approved: true,
    is_active: true,
    created_at: new Date().toISOString(),
  };
  assert.equal(hasRole(analyst, ["security_analyst"]), true);
  assert.equal(hasRole(analyst, ["approver", "security_admin"]), false);
});

test("Cross-model independence refuses single-gateway claims and prevents verified fake_invoice mismatch", () => {
  const livePhase1: Phase1Result = {
    is_duplicate: false,
    existing_email: null,
    message_id: "m-cm",
    content_hash: "h-cm",
    sender_name: "Henrik",
    sender_email: "billing@meridiandata.io",
    sender_domain: "meridiandata.io",
    reply_to_email: "",
    reply_to_domain: "",
    auth_results: { spf: "pass", dkim: "pass", dmarc: "pass", verification_source: "gateway_verified" },
    claimed_vendor: "Meridian Data Systems Ltd",
    extracted_financials: {
      invoice_number: "INV-2026-100",
      amount: 5000,
      currency: "EUR",
      due_date: null,
      iban: "NL91ABNA0417164300",
      iban_valid_checksum: true,
      swift_bic: null,
      bank_name: null,
      is_bank_change_request: false,
      urgency_tactics: [],
      requested_action: "Pay invoice",
    },
    model_a_analysis: {
      provider: "Neon AI Gateway",
      model: "gpt-4o-mini",
      mode: "live_llm",
      claimed_vendor: "Meridian Data Systems Ltd",
      claimed_executive: null,
      intent: "invoice",
      summary: "Normal invoice",
      initial_risk_score: 12,
      initial_classification: "verified_legitimate",
      indicators: [],
      confidence: 0.95,
    },
  };

  // Both models via single Neon AI Gateway must NOT claim independent_live
  assert.equal(
    determineCrossModelStatus(livePhase1, "live_llm", "Neon AI Gateway", "claude-sonnet-4-6"),
    "single_provider_or_same_family"
  );

  // Distinct direct providers & model families qualify as independent_live
  assert.equal(
    determineCrossModelStatus(
      { ...livePhase1, model_a_analysis: { ...livePhase1.model_a_analysis, provider: "OpenAI" } },
      "live_llm",
      "Anthropic",
      "claude-sonnet-4-6"
    ),
    "independent_live"
  );

  // Coherent verified decision cannot retain fake_invoice label
  const cleanPhase2: Phase2Result = {
    matched_vendor: MOCK_VENDORS[0],
    vendor_verification: {
      matched: true,
      match_type: "exact_domain",
      matched_vendor_id: "v1",
      matched_vendor_name: "Apex Cloud",
      confidence: 1,
      approved_domains: ["meridiandata.io"],
      verified_ibans: ["NL91 •••• •••• 4300"],
      amount_exceeds_auto_limit: false,
      max_auto_approve_amount: 50000,
      executive_impersonation: { detected: false, matched_executive_name: null, matched_executive_title: null, official_email: null, reason: null },
    },
    domain_mismatch: {
      status: "verified_match",
      sender_domain: "meridiandata.io",
      reply_to_domain: null,
      closest_approved_domain: "meridiandata.io",
      edit_distance: 0,
      homoglyph_normalized_match: false,
      reply_to_mismatch: false,
      auth_failures: [],
      details: "Exact match",
    },
    iban_mismatch: {
      status: "verified_iban_match",
      extracted_iban: "NL91ABNA0417164300",
      checksum_valid: true,
      verified_ibans: ["NL91 •••• •••• 4300"],
      details: "Matched",
    },
    urls_inspected: inspectEmailUrlsStatic("", "", undefined, MOCK_VENDORS),
    attachments_metadata: inspectAttachmentMetadata(undefined),
    deterministic_flags: [],
  };

  const mergedVerified = validateAndMergeModelBAudit(
    {
      agrees_with_model_a: true,
      audit_verdict: "verified",
      calibrated_risk_score: 14,
      calibrated_classification: "fake_invoice",
      reasoning: "Verified",
      confidence: 0.9,
    },
    livePhase1,
    cleanPhase2,
    "OpenAI",
    "gpt-4o-mini"
  );
  assert.equal(mergedVerified.audit_verdict, "verified");
  assert.equal(mergedVerified.calibrated_classification, "verified_legitimate");
});

test("CSRF origin validation, IBAN audit note masking, and rate limiting enforce safety", async () => {
  const crossOriginReq = new NextRequest("https://phaseguard.example.com/api/auth/login", {
    method: "POST",
    headers: {
      host: "phaseguard.example.com",
      origin: "https://evil-attacker.example",
      "content-type": "application/json",
    },
    body: JSON.stringify({ email: "a@b.com", password: "password1234" }),
  });
  assert.equal(checkCsrfOrigin(crossOriginReq), false);
  assert.equal((await postLogin(crossOriginReq)).status, 403);
  assert.equal((await postLogout(crossOriginReq)).status, 403);

  const sameOriginReq = new NextRequest("https://phaseguard.example.com/api/emails/analyze", {
    method: "POST",
    headers: { host: "phaseguard.example.com", origin: "https://phaseguard.example.com" },
  });
  assert.equal(checkCsrfOrigin(sameOriginReq), true);

  assert.equal(
    redactIbansInMessage("Approved bank change DE89370400440532013000 via callback").includes("DE89370400440532013000"),
    false
  );

  const rlKey = `test-rl-${Date.now()}`;
  assert.equal(checkInMemoryRateLimit(rlKey, 2, 60).allowed, true);
  assert.equal(checkInMemoryRateLimit(rlKey, 2, 60).allowed, true);
  assert.equal(checkInMemoryRateLimit(rlKey, 2, 60).allowed, false);
});

test("Every sensitive API route rejects anonymous requests with 401", async () => {
  const origAdminEmail = process.env.PHASEGUARD_ADMIN_EMAIL;
  const origAdminPass = process.env.PHASEGUARD_ADMIN_PASSWORD;
  delete process.env.PHASEGUARD_ADMIN_EMAIL;
  delete process.env.PHASEGUARD_ADMIN_PASSWORD;

  try {
    const anonGet = (url: string) => new NextRequest(url, { method: "GET" });
    const anonPost = (url: string) =>
      new NextRequest(url, {
        method: "POST",
        headers: { host: "phaseguard.example.com", origin: "https://phaseguard.example.com" },
      });
    const anonPut = (url: string) =>
      new NextRequest(url, {
        method: "PUT",
        headers: { host: "phaseguard.example.com", origin: "https://phaseguard.example.com" },
      });

    const checks: Array<[string, Promise<Response>]> = [
      ["GET /api/auth/me", getAuthMe(anonGet("https://phaseguard.example.com/api/auth/me"))],
      ["GET /api/overview", getOverview(anonGet("https://phaseguard.example.com/api/overview"))],
      ["GET /api/emails", getEmails(anonGet("https://phaseguard.example.com/api/emails"))],
      ["POST /api/emails/analyze", postAnalyze(anonPost("https://phaseguard.example.com/api/emails/analyze"))],
      ["POST /api/emails/seed-samples", postSeedSamples(anonPost("https://phaseguard.example.com/api/emails/seed-samples"))],
      ["GET /api/approvals", getApprovals(anonGet("https://phaseguard.example.com/api/approvals"))],
      [
        "POST /api/approvals/[id]",
        postApprovalDecision(
          anonPost("https://phaseguard.example.com/api/approvals/00000000-0000-0000-0000-000000000000"),
          { params: Promise.resolve({ id: "00000000-0000-0000-0000-000000000000" }) }
        ),
      ],
      ["GET /api/vendors", getVendors(anonGet("https://phaseguard.example.com/api/vendors"))],
      ["POST /api/vendors", postVendor(anonPost("https://phaseguard.example.com/api/vendors"))],
      ["GET /api/executives", getExecutives(anonGet("https://phaseguard.example.com/api/executives"))],
      ["POST /api/executives", postExecutive(anonPost("https://phaseguard.example.com/api/executives"))],
      ["GET /api/integrations", getIntegrations(anonGet("https://phaseguard.example.com/api/integrations"))],
      ["PUT /api/integrations", putIntegrations(anonPut("https://phaseguard.example.com/api/integrations"))],
      ["POST /api/integrations/slack/test", postSlackTest(anonPost("https://phaseguard.example.com/api/integrations/slack/test"))],
      ["POST /api/integrations/imap/sync", postImapSync(anonPost("https://phaseguard.example.com/api/integrations/imap/sync"))],
      ["GET /api/admin/users", getUsers(anonGet("https://phaseguard.example.com/api/admin/users"))],
      ["POST /api/admin/users", postUser(anonPost("https://phaseguard.example.com/api/admin/users"))],
      ["POST /api/admin/retention", postRetention(anonPost("https://phaseguard.example.com/api/admin/retention"))],
    ];

    for (const [label, promise] of checks) {
      const res = await promise;
      assert.equal(res.status, 401, `Expected 401 for anonymous ${label}`);
    }
  } finally {
    if (origAdminEmail !== undefined) process.env.PHASEGUARD_ADMIN_EMAIL = origAdminEmail;
    if (origAdminPass !== undefined) process.env.PHASEGUARD_ADMIN_PASSWORD = origAdminPass;
  }
});
