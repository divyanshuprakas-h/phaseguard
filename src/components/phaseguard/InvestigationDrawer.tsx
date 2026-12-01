"use client";

import { useEffect, useState } from "react";
import {
  CheckCircle2,
  Database,
  Globe,
  Landmark,
  ShieldAlert,
  Sparkles,
  X,
} from "lucide-react";
import DecryptedText from "@/components/DecryptedText";
import FadeContent from "@/components/FadeContent";
import SpotlightCard from "@/components/SpotlightCard";
import { maskIban } from "@/lib/security/iban";
import type { EmailRecord } from "@/lib/types";
import { DecisionBadge, RiskBadge, formatClassification } from "./StatusBadge";

export function InvestigationDrawer({
  email,
  onClose,
  onUpdated,
}: {
  email: EmailRecord | null;
  onClose: () => void;
  onUpdated: (updated: EmailRecord) => void;
}) {
  const [labeling, setLabeling] = useState(false);

  useEffect(() => {
    if (!email) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [email, onClose]);

  if (!email) return null;

  const setGroundTruth = async (label: "legitimate" | "threat") => {
    setLabeling(true);
    try {
      const res = await fetch(`/api/emails/${email.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ground_truth_label: label }),
      });
      const data = await res.json();
      if (res.ok && data.email) {
        onUpdated(data.email);
      }
    } finally {
      setLabeling(false);
    }
  };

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
          {/* 11 & 12: Final Security Verdict & Reason */}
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
                  text={formatClassification(email.threat_classification)}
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
              <div className="flex items-center gap-1.5 text-xs">
                <span className="text-gray-400">Eval Label:</span>
                <button
                  type="button"
                  disabled={labeling}
                  onClick={() => setGroundTruth("legitimate")}
                  className={`rounded px-2 py-0.5 text-[11px] font-medium border ${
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
                  className={`rounded px-2 py-0.5 text-[11px] font-medium border ${
                    email.ground_truth_label === "threat"
                      ? "border-red-300 bg-red-50 text-red-700"
                      : "border-gray-200 bg-white text-gray-600 hover:bg-gray-50"
                  }`}
                >
                  Threat
                </button>
              </div>
            </div>
          </SpotlightCard>

          {/* 1, 2, 3, 4: Identity, Domain, Claimed Vendor, Subject & Content */}
          <div className="rounded-xl border border-gray-200 bg-white p-5">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-gray-500">
              1–4 · Sender Identity & Message Content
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
                <div className="text-gray-400">Sender Domain & Auth</div>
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
              </div>
              <div>
                <div className="text-gray-400">Claimed Vendor</div>
                <div className="mt-0.5 font-medium text-gray-900">
                  {email.claimed_vendor ||
                    email.vendor_verification.matched_vendor_name ||
                    "Unattributed / Individual"}
                </div>
                <div className="mt-1 text-[11px] text-gray-500">
                  Received:{" "}
                  {new Date(email.received_at).toLocaleString()}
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

          {/* 5: Extracted Financial Information */}
          <div className="rounded-xl border border-gray-200 bg-white p-5">
            <div className="flex items-center gap-2">
              <Landmark className="h-4 w-4 text-gray-400" />
              <h3 className="text-xs font-semibold uppercase tracking-wider text-gray-500">
                5 · Extracted Financial Information
              </h3>
            </div>
            <div className="mt-3 grid grid-cols-2 gap-4 text-xs sm:grid-cols-4">
              <div>
                <div className="text-gray-400">Invoice #</div>
                <div className="mt-0.5 font-mono font-medium text-gray-900">
                  {email.extracted_financials.invoice_number || "None"}
                </div>
              </div>
