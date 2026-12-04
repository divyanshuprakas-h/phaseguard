"use client";

import { useEffect, useState } from "react";
import {
  CheckCircle2,
  Database,
  FileWarning,
  Globe,
  Landmark,
  Link2,
  ShieldAlert,
  Sparkles,
  X,
} from "lucide-react";
import DecryptedText from "@/components/DecryptedText";
import FadeContent from "@/components/FadeContent";
import SpotlightCard from "@/components/SpotlightCard";
import { maskIban } from "@/lib/security/iban";
import type { AuthEvidenceSource, CrossModelStatus, EmailRecord } from "@/lib/types";
import { DecisionBadge, RiskBadge, formatClassification } from "./StatusBadge";

function authSourceLabel(src?: AuthEvidenceSource): {
  label: string;
  classes: string;
} {
  switch (src) {
    case "gateway_verified":
      return {
        label: "Gateway Verified",
        classes: "border-emerald-200 bg-emerald-50 text-emerald-700",
      };
    case "scanner_supplied":
      return {
        label: "Scanner Supplied (Unverified Gateway)",
        classes: "border-amber-200 bg-amber-50 text-amber-800",
      };
    case "unverified_manual":
      return {
        label: "Unverified (Manual Submission)",
        classes: "border-amber-200 bg-amber-50 text-amber-800",
      };
    default:
      return {
        label: "Not Available",
        classes: "border-gray-200 bg-gray-100 text-gray-600",
      };
  }
}

function crossModelLabel(status?: CrossModelStatus): string {
  if (status === "independent_live")
    return "Independent Cross-Model Audit (Distinct Providers)";
  if (status === "single_provider_or_same_family")
    return "Single Gateway / Same Model Family";
  return "Deterministic Security Fallback";
}

export function InvestigationDrawer({
  email,
  canLabelGroundTruth,
  onClose,
  onUpdated,
}: {
  email: EmailRecord | null;
  canLabelGroundTruth: boolean;
  onClose: () => void;
  onUpdated: (updated: EmailRecord) => void;
}) {
  const [labeling, setLabeling] = useState(false);
  const [labelError, setLabelError] = useState<string | null>(null);

  useEffect(() => {
    if (!email) return;
    setLabelError(null);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [email, onClose]);

  if (!email) return null;

  const setGroundTruth = async (label: "legitimate" | "threat") => {
    if (!canLabelGroundTruth) return;
    setLabeling(true);
    setLabelError(null);
    try {
      const res = await fetch(`/api/emails/${email.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ground_truth_label: label }),
      });
      const data = await res.json();
      if (!res.ok) {
        setLabelError(data.error || "Failed to update evaluation label");
        return;
      }
      if (data.email) {
        onUpdated(data.email);
      }
    } finally {
      setLabeling(false);
    }
  };

  const authBadge = authSourceLabel(email.auth_results?.verification_source);
  const coverage = email.inspection_coverage;
  const urls = email.urls_inspected;
  const attachments = email.attachments_metadata;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/25 backdrop-blur-[2px]">
      <div className="h-full w-full max-w-3xl overflow-y-auto border-l border-gray-200 bg-[#f8f9fb] shadow-2xl">
        <div className="sticky top-0 z-10 flex items-center justify-between border-b border-gray-200 bg-white px-6 py-4">
          <div className="min-w-0 pr-4">
            <div className="flex flex-wrap items-center gap-2">
              <DecisionBadge decision={email.final_decision} />
              <RiskBadge risk={email.risk_level} score={email.risk_score} />
              <span className="font-mono text-[11px] text-gray-400">
                {email.processing_time_ms} ms
              </span>
            </div>
            <h2 className="mt-1.5 truncate text-base font-semibold text-gray-900">
              {email.subject}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-gray-200 bg-white p-1.5 text-gray-500 hover:bg-gray-50 hover:text-gray-900"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <FadeContent trigger="mount" duration={0.35} className="space-y-5 p-6">
          {/* Final Security Verdict & Reason */}
          <SpotlightCard
            theme="light"
            spotlightColor={
              email.final_decision === "verified"
                ? "#059669"
                : email.final_decision === "quarantined"
                ? "#dc2626"
                : "#d97706"
            }
            intensity={0.07}
            className="!rounded-xl !border !border-gray-200 !bg-white !p-5 !shadow-none"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-gray-500">
                Final Security Verdict
              </span>
              <span className="font-mono text-xs font-medium text-gray-900">
                <DecryptedText
                  text={
                    email.human_review_status === "approved" &&
                    email.threat_classification !== "verified_legitimate"
                      ? `Verified Legitimate (Pre-review: ${formatClassification(
                          email.threat_classification
                        )})`
                      : formatClassification(email.threat_classification)
                  }
                  animateOn="view"
                  speed={30}
                  maxIterations={8}
                />
              </span>
            </div>
            <p className="mt-2 text-sm leading-relaxed text-gray-800">
              {email.decision_reason}
            </p>
            <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-gray-100 pt-3">
              <div className="flex flex-wrap gap-1.5">
                {email.policy_actions.rules_triggered?.map((rule) => (
                  <span
                    key={rule}
                    className="rounded border border-gray-200 bg-gray-50 px-2 py-0.5 font-mono text-[10px] text-gray-600"
                  >
                    {rule}
                  </span>
                ))}
              </div>
              {canLabelGroundTruth && (
                <div className="flex items-center gap-1.5 text-xs">
                  <span className="text-gray-400">Eval Label:</span>
                  <button
                    type="button"
                    disabled={labeling}
                    onClick={() => setGroundTruth("legitimate")}
                    className={`rounded border px-2 py-0.5 text-[11px] font-medium ${
                      email.ground_truth_label === "legitimate"
                        ? "border-emerald-300 bg-emerald-50 text-emerald-700"
                        : "border-gray-200 bg-white text-gray-600 hover:bg-gray-50"
                    }`}
                  >
                    Legitimate
                  </button>
                  <button
                    type="button"
                    disabled={labeling}
                    onClick={() => setGroundTruth("threat")}
                    className={`rounded border px-2 py-0.5 text-[11px] font-medium ${
                      email.ground_truth_label === "threat"
                        ? "border-red-300 bg-red-50 text-red-700"
                        : "border-gray-200 bg-white text-gray-600 hover:bg-gray-50"
                    }`}
                  >
                    Threat
                  </button>
                </div>
              )}
            </div>
            {labelError && (
              <div className="mt-2 rounded border border-red-200 bg-red-50 px-2.5 py-1 text-[11px] text-red-700">
                {labelError}
              </div>
            )}
          </SpotlightCard>

          {/* Inspection Coverage Matrix */}
          <div className="rounded-xl border border-gray-200 bg-white p-4 text-xs">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-gray-500">
              Scanner Coverage &amp; Evidence Boundaries
            </div>
            <div className="mt-2.5 grid grid-cols-2 gap-2 sm:grid-cols-5">
              <div className="rounded-lg border border-gray-100 bg-gray-50 p-2">
                <div className="text-[10px] text-gray-400">Body Text</div>
                <div className="mt-0.5 font-medium text-emerald-700">
                  Inspected
                </div>
              </div>
              <div className="rounded-lg border border-gray-100 bg-gray-50 p-2">
                <div className="text-[10px] text-gray-400">Auth Headers</div>
                <div className="mt-0.5 font-medium text-gray-900">
                  {authBadge.label}
                </div>
              </div>
              <div className="rounded-lg border border-gray-100 bg-gray-50 p-2">
                <div className="text-[10px] text-gray-400">Links (Static)</div>
                <div className="mt-0.5 font-medium text-gray-900">
                  {urls ? `${urls.total_urls} checked` : "0 checked"}
                </div>
              </div>
              <div className="rounded-lg border border-gray-100 bg-gray-50 p-2">
                <div className="text-[10px] text-gray-400">Attachments</div>
                <div className="mt-0.5 font-medium text-gray-900">
                  {attachments
                    ? `${attachments.total_attachments} metadata`
                    : "0 checked"}
                </div>
              </div>
              <div className="rounded-lg border border-gray-100 bg-gray-50 p-2">
                <div className="text-[10px] text-gray-400">
                  AV / URL Intel API
                </div>
                <div className="mt-0.5 font-medium text-gray-500">
                  {coverage?.malware_engine === "unavailable_not_configured" ||
                  !coverage
                    ? "Unavailable"
                    : "Configured"}
                </div>
              </div>
            </div>
          </div>

          {/* Sender Identity, Auth Provenance & Content */}
          <div className="rounded-xl border border-gray-200 bg-white p-5">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-gray-500">
              1–4 · Sender Identity &amp; Message Content
            </h3>
            <div className="mt-3 grid grid-cols-1 gap-4 text-xs sm:grid-cols-3">
              <div>
                <div className="text-gray-400">Original Sender</div>
                <div className="mt-0.5 font-medium text-gray-900">
                  {email.sender_name || "No Display Name"}
                </div>
                <div className="font-mono text-gray-700">
                  {email.sender_email}
                </div>
                {email.reply_to_email && (
                  <div className="mt-1 font-mono text-[11px] text-gray-500">
                    Reply-To: {email.reply_to_email}
                  </div>
                )}
              </div>
              <div>
                <div className="text-gray-400">Sender Domain &amp; Auth</div>
                <div className="mt-0.5 font-mono font-medium text-gray-900">
                  {email.sender_domain}
                </div>
                <div className="mt-1.5 flex flex-wrap gap-1.5 font-mono text-[10px]">
                  <span className="rounded border border-gray-200 bg-gray-50 px-1.5 py-0.5">
                    SPF:{email.auth_results.spf}
                  </span>
                  <span className="rounded border border-gray-200 bg-gray-50 px-1.5 py-0.5">
                    DKIM:{email.auth_results.dkim}
                  </span>
                  <span className="rounded border border-gray-200 bg-gray-50 px-1.5 py-0.5">
                    DMARC:{email.auth_results.dmarc}
                  </span>
                </div>
                <span
                  className={`mt-1.5 inline-block rounded border px-1.5 py-0.5 text-[10px] font-medium ${authBadge.classes}`}
                >
                  {authBadge.label}
                </span>
              </div>
              <div>
                <div className="text-gray-400">Claimed Vendor</div>
                <div className="mt-0.5 font-medium text-gray-900">
                  {email.claimed_vendor ||
                    email.vendor_verification.matched_vendor_name ||
                    "Unattributed / Individual"}
                </div>
                <div className="mt-1 text-[11px] text-gray-500">
                  Received: {new Date(email.received_at).toLocaleString()}
                </div>
              </div>
            </div>

            <div className="mt-4 rounded-lg border border-gray-200 bg-gray-50 p-3.5">
              <div className="mb-1 text-[11px] font-medium text-gray-500">
                Subject: {email.subject}
              </div>
              <pre className="whitespace-pre-wrap font-sans text-xs leading-relaxed text-gray-800">
                {email.body_text}
              </pre>
            </div>
          </div>

          {/* Extracted Financial Information */}
          <div className="rounded-xl border border-gray-200 bg-white p-5">
            <div className="flex items-center gap-2">
              <Landmark className="h-4 w-4 text-gray-400" />
              <h3 className="text-xs font-semibold uppercase tracking-wider text-gray-500">
                5 · Extracted Financial Information (Deterministic + AI)
              </h3>
            </div>
            <div className="mt-3 grid grid-cols-2 gap-4 text-xs sm:grid-cols-4">
              <div>
                <div className="text-gray-400">Invoice #</div>
                <div className="mt-0.5 font-mono font-medium text-gray-900">
                  {email.extracted_financials.invoice_number || "None"}
                </div>
              </div>
              <div>
                <div className="text-gray-400">Amount</div>
                <div className="mt-0.5 font-mono font-medium text-gray-900">
                  {email.extracted_financials.amount !== null
                    ? `${email.extracted_financials.currency ?? ""} ${email.extracted_financials.amount.toLocaleString()}`
                    : "None"}
                </div>
              </div>
              <div>
                <div className="text-gray-400">Extracted IBAN (Masked)</div>
                <div className="mt-0.5 font-mono font-medium text-gray-900">
                  {email.extracted_financials.iban
                    ? maskIban(email.extracted_financials.iban)
                    : "None"}
                </div>
              </div>
              <div>
                <div className="text-gray-400">Bank Change Request</div>
                <div
                  className={`mt-0.5 font-medium ${
                    email.extracted_financials.is_bank_change_request
                      ? "text-red-700"
                      : "text-gray-700"
                  }`}
                >
                  {email.extracted_financials.is_bank_change_request
                    ? "Yes - Bank/IBAN Change"
                    : "No"}
                </div>
              </div>
            </div>
            {email.extracted_financials.urgency_tactics.length > 0 && (
              <div className="mt-3 flex flex-wrap gap-1.5 border-t border-gray-100 pt-3">
                <span className="text-[11px] text-gray-400">
                  Urgency / Coercion Signals:
                </span>
                {email.extracted_financials.urgency_tactics.map((t) => (
                  <span
                    key={t}
                    className="rounded border border-amber-200 bg-amber-50 px-2 py-0.5 text-[11px] text-amber-800"
                  >
                    {t.replace(/_/g, " ")}
                  </span>
                ))}
              </div>
            )}
          </div>

          {/* Deterministic DB Forensics */}
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            <div className="rounded-xl border border-gray-200 bg-white p-4">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-gray-800">
                <Database className="h-3.5 w-3.5 text-gray-500" />
                Deterministic: Vendor DB
              </div>
              <div className="mt-2 text-xs text-gray-700">
                {email.vendor_verification.matched ? (
                  <>
                    <div className="font-medium text-gray-900">
                      {email.vendor_verification.matched_vendor_name}
                    </div>
                    <div className="mt-0.5 text-[11px] text-gray-500">
                      Match: {email.vendor_verification.match_type} (
                      {Math.round(email.vendor_verification.confidence * 100)}%)
                    </div>
                    {email.vendor_verification.amount_exceeds_auto_limit && (
                      <div className="mt-1.5 rounded border border-amber-200 bg-amber-50 px-2 py-1 text-[11px] text-amber-800">
                        Exceeds auto-approve limit (
                        {email.vendor_verification.max_auto_approve_amount?.toLocaleString()}
                        )
                      </div>
                    )}
                  </>
                ) : (
                  <div className="text-gray-500">
                    No matching vendor record in database.
                  </div>
                )}
                {email.vendor_verification.executive_impersonation.detected && (
                  <div className="mt-2 rounded border border-red-200 bg-red-50 px-2 py-1.5 text-[11px] text-red-700">
                    {email.vendor_verification.executive_impersonation.reason}
                  </div>
                )}
              </div>
            </div>

            <div className="rounded-xl border border-gray-200 bg-white p-4">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-gray-800">
                <Globe className="h-3.5 w-3.5 text-gray-500" />
                Deterministic: Domain Forensics
              </div>
              <div className="mt-2 text-xs">
                <span
                  className={`inline-block rounded border px-2 py-0.5 text-[11px] font-medium ${
                    email.domain_mismatch.status === "verified_match"
                      ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                      : "border-red-200 bg-red-50 text-red-700"
                  }`}
                >
                  {email.domain_mismatch.status.replace(/_/g, " ")}
                </span>
                <p className="mt-2 text-[11px] leading-relaxed text-gray-600">
                  {email.domain_mismatch.details}
                </p>
                {email.domain_mismatch.edit_distance !== null &&
                  email.domain_mismatch.edit_distance > 0 && (
                    <div className="mt-1 font-mono text-[11px] text-gray-500">
                      Edit distance: {email.domain_mismatch.edit_distance}
                    </div>
                  )}
              </div>
            </div>

            <div className="rounded-xl border border-gray-200 bg-white p-4">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-gray-800">
                <ShieldAlert className="h-3.5 w-3.5 text-gray-500" />
                Deterministic: IBAN Checksum
              </div>
              <div className="mt-2 text-xs">
                <span
                  className={`inline-block rounded border px-2 py-0.5 text-[11px] font-medium ${
                    email.iban_mismatch.status === "verified_iban_match" ||
                    email.iban_mismatch.status === "no_iban_present"
                      ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                      : "border-red-200 bg-red-50 text-red-700"
                  }`}
                >
                  {email.iban_mismatch.status.replace(/_/g, " ")}
                </span>
                <p className="mt-2 text-[11px] leading-relaxed text-gray-600">
                  {email.iban_mismatch.details}
                </p>
              </div>
            </div>
          </div>

          {/* Links & Attachments Static Forensics */}
          {(urls || attachments) && (
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <div className="rounded-xl border border-gray-200 bg-white p-4 text-xs">
                <div className="flex items-center justify-between font-semibold text-gray-800">
                  <span className="flex items-center gap-1.5">
                    <Link2 className="h-3.5 w-3.5 text-gray-500" />
                    Static URL Inspection
                  </span>
                  <span className="text-[10px] font-normal text-gray-400">
                    External Intel: Unavailable
                  </span>
                </div>
                <p className="mt-1.5 text-[11px] text-gray-600">
                  {urls?.summary ?? "No URLs extracted."}
                </p>
                {urls && urls.urls.length > 0 && (
                  <ul className="mt-2 space-y-1.5">
                    {urls.urls.slice(0, 6).map((u) => (
                      <li
                        key={u.url}
                        className="rounded border border-gray-100 bg-gray-50 px-2 py-1 font-mono text-[10px] text-gray-700"
                      >
                        <div className="truncate">{u.url}</div>
                        {u.flags.length > 0 && (
                          <div className="mt-0.5 text-red-700">
                            {u.flags.join(", ")}
                          </div>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="rounded-xl border border-gray-200 bg-white p-4 text-xs">
                <div className="flex items-center justify-between font-semibold text-gray-800">
                  <span className="flex items-center gap-1.5">
                    <FileWarning className="h-3.5 w-3.5 text-gray-500" />
                    Attachment Metadata Checks
                  </span>
                  <span className="text-[10px] font-normal text-gray-400">
                    Malware AV: Unavailable
                  </span>
                </div>
                <p className="mt-1.5 text-[11px] text-gray-600">
                  {attachments?.summary ?? "No attachments inspected."}
                </p>
                {attachments && attachments.attachments.length > 0 && (
                  <ul className="mt-2 space-y-1.5">
                    {attachments.attachments.slice(0, 6).map((a) => (
                      <li
                        key={a.filename}
                        className="rounded border border-gray-100 bg-gray-50 px-2 py-1 font-mono text-[10px] text-gray-700"
                      >
                        <div>
                          {a.filename} ({a.content_type})
                        </div>
                        {a.flags.length > 0 && (
                          <div className="mt-0.5 text-red-700">
                            {a.flags.join(", ")}
                          </div>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          )}

          {/* AI Assessment (Clearly Separated from Deterministic Evidence) */}
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div className="rounded-xl border border-gray-200 bg-white p-5">
              <div className="flex items-center justify-between">
                <span className="flex items-center gap-1.5 text-xs font-semibold text-gray-900">
                  <Sparkles className="h-3.5 w-3.5 text-gray-500" />
                  AI Assessment · Model A
                </span>
                <span className="font-mono text-[11px] text-gray-500">
                  Score: {email.model_a_analysis.initial_risk_score}/100
                </span>
              </div>
              <div className="mt-1 text-[11px] text-gray-400">
                {email.model_a_analysis.provider} ·{" "}
                {email.model_a_analysis.model} ({email.model_a_analysis.mode})
              </div>
              <p className="mt-2.5 text-xs leading-relaxed text-gray-700">
                {email.model_a_analysis.summary}
              </p>
              <ul className="mt-3 space-y-1 text-[11px] text-gray-600">
                {email.model_a_analysis.indicators.map((ind) => (
                  <li key={ind} className="flex items-start gap-1.5">
                    <span className="mt-1 h-1 w-1 shrink-0 rounded-full bg-gray-400" />
                    {ind}
                  </li>
                ))}
              </ul>
            </div>

            <div className="rounded-xl border border-gray-200 bg-white p-5">
              <div className="flex items-center justify-between">
                <span className="flex items-center gap-1.5 text-xs font-semibold text-gray-900">
                  <CheckCircle2 className="h-3.5 w-3.5 text-gray-500" />
                  AI Audit · Model B
                </span>
                <span className="font-mono text-[11px] text-gray-500">
                  Score: {email.model_b_audit.calibrated_risk_score}/100
                </span>
              </div>
              <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px] text-gray-400">
                <span>
                  {email.model_b_audit.provider} · {email.model_b_audit.model}
                </span>
                <span>·</span>
                <span className="font-medium text-gray-700">
                  {crossModelLabel(email.model_b_audit.cross_model_status)}
                </span>
              </div>
              <p className="mt-2.5 text-xs leading-relaxed text-gray-700">
                {email.model_b_audit.reasoning}
              </p>
              {email.model_b_audit.discrepancies.length > 0 && (
                <div className="mt-3 rounded-lg border border-amber-200 bg-amber-50 p-2.5 text-[11px] text-amber-800">
                  {email.model_b_audit.discrepancies.join(" ")}
                </div>
              )}
            </div>
          </div>

          {/* Automation Delivery Telemetry */}
          <div className="rounded-xl border border-gray-200 bg-white px-5 py-3.5 text-xs text-gray-600">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span>
                Slack Alert:{" "}
                <strong className="font-medium text-gray-900">
                  {email.policy_actions.slack_notification?.status ?? "skipped"}
                </strong>
              </span>
              <span>
                n8n Callback:{" "}
                <strong className="font-medium text-gray-900">
                  {email.policy_actions.n8n_dispatch?.status ?? "skipped"}
                </strong>
              </span>
              <span>
                Source:{" "}
                <strong className="font-medium text-gray-900">
                  {email.source}
                </strong>
              </span>
            </div>
          </div>
        </FadeContent>
      </div>
    </div>
  );
}
