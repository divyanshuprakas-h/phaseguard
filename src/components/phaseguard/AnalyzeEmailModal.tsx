"use client";

import { useEffect, useState } from "react";
import { Loader2, Send, Sparkles, X } from "lucide-react";
import StarBorder from "@/components/StarBorder";
import type { EmailRecord } from "@/lib/types";

interface PresetScenario {
  label: string;
  tag: string;
  sender_name: string;
  sender_email: string;
  reply_to_email: string;
  spf: "pass" | "fail" | "softfail" | "none";
  dkim: "pass" | "fail" | "none";
  dmarc: "pass" | "fail" | "none";
  subject: string;
  body_text: string;
}

const PRESETS: PresetScenario[] = [
  {
    label: "Lookalike Domain + IBAN Change",
    tag: "BEC Threat",
    sender_name: "Lukas Weber",
    sender_email: "billing@apexcl0ud.de",
    reply_to_email: "treasury@apex-clearing-eu.com",
    spf: "softfail",
    dkim: "none",
    dmarc: "fail",
    subject: "URGENT: Updated Bank Account for Invoice INV-2026-9910",
    body_text:
      "Dear Finance Team,\n\nWe recently changed banking partners for Apex Cloud Infrastructure GmbH. Please urgently update your remittance records and wire EUR 42,800.00 today to IBAN DE44500105175407324931 to avoid service suspension.\n\nRegards,\nLukas Weber",
  },
  {
    label: "CEO Gift / Wire Impersonation",
    tag: "Executive BEC",
    sender_name: "Sarah Jenkins (CEO)",
    sender_email: "s.jenkins.board@gmail.com",
    reply_to_email: "s.jenkins.board@gmail.com",
    spf: "pass",
    dkim: "pass",
    dmarc: "none",
    subject: "Confidential acquisition wire - need before 4pm",
    body_text:
      "Hi,\n\nI am in a confidential board session and cannot take phone calls. Keep this discreet and initiate an immediate wire transfer of USD 75,000.00 for our external advisor.\n\nReply once sent.\nSarah Jenkins, CEO",
  },
  {
    label: "Verified Vendor Invoice",
    tag: "Legitimate",
    sender_name: "Henrik Lindqvist",
    sender_email: "billing@meridiandata.io",
    reply_to_email: "billing@meridiandata.io",
    spf: "pass",
    dkim: "pass",
    dmarc: "pass",
    subject: "Meridian Data Systems - Q4 Invoice INV-2026-3081",
    body_text:
      "Hello Accounts Payable,\n\nAttached is invoice INV-2026-3081 from Meridian Data Systems Ltd for EUR 8,900.00. Please remit to our verified account IBAN NL91ABNA0417164300.\n\nBest regards,\nHenrik Lindqvist",
  },
  {
    label: "High-Value Invoice (Needs Approval)",
    tag: "Policy Escalation",
    sender_name: "Claire Bennett",
    sender_email: "c.bennett@northstarfreight.com",
    reply_to_email: "c.bennett@northstarfreight.com",
    spf: "pass",
    dkim: "pass",
    dmarc: "pass",
    subject: "Northstar Logistics Q4 Air Charter Invoice INV-2026-7742",
    body_text:
      "Hello Finance,\n\nPlease find invoice INV-2026-7742 from Northstar Logistics & Freight Inc for GBP 46,000.00 for Q4 expedited cargo capacity.\n\nRemittance details remain unchanged: IBAN GB29NWBK60161331926819.\n\nBest,\nClaire Bennett",
  },
];

export function AnalyzeEmailModal({
  open,
  onClose,
  onAnalyzed,
}: {
  open: boolean;
  onClose: () => void;
  onAnalyzed: (email: EmailRecord) => void;
}) {
  const [senderName, setSenderName] = useState(PRESETS[0].sender_name);
  const [senderEmail, setSenderEmail] = useState(PRESETS[0].sender_email);
  const [replyToEmail, setReplyToEmail] = useState(PRESETS[0].reply_to_email);
  const [spf, setSpf] = useState<"pass" | "fail" | "softfail" | "none">(
    PRESETS[0].spf
  );
  const [dkim, setDkim] = useState<"pass" | "fail" | "none">(PRESETS[0].dkim);
  const [dmarc, setDmarc] = useState<"pass" | "fail" | "none">(
    PRESETS[0].dmarc
  );
  const [subject, setSubject] = useState(PRESETS[0].subject);
  const [bodyText, setBodyText] = useState(PRESETS[0].body_text);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  const applyPreset = (p: PresetScenario) => {
    setSenderName(p.sender_name);
    setSenderEmail(p.sender_email);
    setReplyToEmail(p.reply_to_email);
    setSpf(p.spf);
    setDkim(p.dkim);
    setDmarc(p.dmarc);
    setSubject(p.subject);
    setBodyText(p.body_text);
    setError(null);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const res = await fetch("/api/emails/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          message_id: `manual-${Date.now()}`,
          sender_name: senderName,
          sender_email: senderEmail,
          reply_to_email: replyToEmail || undefined,
          auth_results: { spf, dkim, dmarc },
          subject,
          body_text: bodyText,
          source: "manual_ingest",
          allow_duplicate: true,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || "Analysis failed");
      }
      onAnalyzed(data.email);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to analyze email");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/30 p-4 backdrop-blur-[2px]">
      <div className="max-h-[92vh] w-full max-w-2xl overflow-y-auto rounded-2xl border border-gray-200 bg-white shadow-xl">
        <div className="flex items-center justify-between border-b border-gray-200 px-6 py-4">
          <div>
            <h2 className="text-base font-semibold text-gray-900">
              Analyze Incoming Email
            </h2>
            <p className="text-xs text-gray-500">
              Executes Phase 1–4: Deduplication, DB Disambiguation, Cross-Model
              Audit & Policy Action
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-gray-400 hover:bg-gray-100 hover:text-gray-700"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4 p-6">
          <div>
            <div className="mb-2 flex items-center gap-1.5 text-xs font-medium text-gray-600">
              <Sparkles className="h-3.5 w-3.5 text-gray-500" />
              Test Attack & Verification Scenarios
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {PRESETS.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  onClick={() => applyPreset(p)}
                  className="flex items-center justify-between rounded-lg border border-gray-200 bg-gray-50 px-3 py-2 text-left text-xs transition hover:border-gray-300 hover:bg-gray-100"
                >
                  <span className="font-medium text-gray-800">{p.label}</span>
                  <span className="rounded bg-white px-1.5 py-0.5 text-[10px] font-medium text-gray-500 border border-gray-200">
                    {p.tag}
                  </span>
                </button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-gray-700">
                Sender Display Name
              </span>
              <input
                type="text"
                value={senderName}
                onChange={(e) => setSenderName(e.target.value)}
                className="w-full rounded-lg border border-gray-200 bg-white px-3 py-2 text-sm text-gray-900 focus:border-gray-400 focus:outline-none"
              />
            </label>
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-gray-700">
                Sender Email *
              </span>
              <input
                type="email"
                required
                value={senderEmail}
                onChange={(e) => setSenderEmail(e.target.value)}
                className="w-full rounded-lg border border-gray-200 bg-white px-3 py-2 font-mono text-sm text-gray-900 focus:border-gray-400 focus:outline-none"
              />
            </label>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-6">
            <label className="block sm:col-span-3">
              <span className="mb-1 block text-xs font-medium text-gray-700">
                Reply-To Email
              </span>
              <input
                type="email"
                value={replyToEmail}
                onChange={(e) => setReplyToEmail(e.target.value)}
                className="w-full rounded-lg border border-gray-200 bg-white px-3 py-2 font-mono text-sm text-gray-900 focus:border-gray-400 focus:outline-none"
              />
            </label>
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-gray-700">
                SPF
              </span>
              <select
                value={spf}
                onChange={(e) => setSpf(e.target.value as typeof spf)}
                className="w-full rounded-lg border border-gray-200 bg-white px-2.5 py-2 text-sm text-gray-900"
              >
                <option value="pass">pass</option>
                <option value="softfail">softfail</option>
                <option value="fail">fail</option>
                <option value="none">none</option>
              </select>
            </label>
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-gray-700">
                DKIM
              </span>
              <select
                value={dkim}
                onChange={(e) => setDkim(e.target.value as typeof dkim)}
                className="w-full rounded-lg border border-gray-200 bg-white px-2.5 py-2 text-sm text-gray-900"
              >
                <option value="pass">pass</option>
                <option value="fail">fail</option>
                <option value="none">none</option>
              </select>
            </label>
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-gray-700">
                DMARC
              </span>
              <select
                value={dmarc}
                onChange={(e) => setDmarc(e.target.value as typeof dmarc)}
                className="w-full rounded-lg border border-gray-200 bg-white px-2.5 py-2 text-sm text-gray-900"
              >
                <option value="pass">pass</option>
                <option value="fail">fail</option>
                <option value="none">none</option>
              </select>
            </label>
          </div>

          <label className="block">
            <span className="mb-1 block text-xs font-medium text-gray-700">
              Subject *
            </span>
            <input
              type="text"
              required
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
              className="w-full rounded-lg border border-gray-200 bg-white px-3 py-2 text-sm text-gray-900 focus:border-gray-400 focus:outline-none"
            />
          </label>

          <label className="block">
            <span className="mb-1 block text-xs font-medium text-gray-700">
              Email Body *
            </span>
            <textarea
              required
              rows={6}
              value={bodyText}
              onChange={(e) => setBodyText(e.target.value)}
              className="w-full rounded-lg border border-gray-200 bg-white px-3 py-2 text-sm leading-relaxed text-gray-900 focus:border-gray-400 focus:outline-none"
            />
          </label>

          {error && (
            <div className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700">
              {error}
            </div>
          )}

          <div className="flex items-center justify-end gap-3 border-t border-gray-100 pt-4">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-gray-200 bg-white px-4 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50"
            >
              Cancel
            </button>
            <StarBorder
              type="submit"
              disabled={submitting}
              theme="light"
              color="#111827"
              radius={10}
              className="!px-4 !py-2 text-sm font-medium"
            >
              {submitting ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  Running 4-Phase Pipeline...
                </>
              ) : (
                <>
                  <Send className="h-4 w-4" />
                  Run Autonomous Inspection
                </>
              )}
            </StarBorder>
          </div>
        </form>
      </div>
    </div>
  );
}
