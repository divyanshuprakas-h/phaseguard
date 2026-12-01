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
