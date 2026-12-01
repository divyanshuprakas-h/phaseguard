"use client";

import { useState } from "react";
import { CheckCircle2, Clock, Eye, ShieldAlert, XCircle } from "lucide-react";
import FadeContent from "@/components/FadeContent";
import SpotlightCard from "@/components/SpotlightCard";
import StarBorder from "@/components/StarBorder";
import type { EmailRecord } from "@/lib/types";
import { DecisionBadge, RiskBadge } from "./StatusBadge";

export function ApprovalCenterSection({
  pendingEmails,
  onSelectEmail,
  onRefresh,
}: {
  pendingEmails: EmailRecord[];
  onSelectEmail: (email: EmailRecord) => void;
  onRefresh: () => Promise<void>;
}) {
  const [reviewer, setReviewer] = useState("Finance Security Officer");
  const [notesById, setNotesById] = useState<Record<string, string>>({});
  const [trustIbanById, setTrustIbanById] = useState<Record<string, boolean>>(
    {}
  );
  const [busyId, setBusyId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  const handleDecision = async (
    email: EmailRecord,
    action: "approve" | "reject"
  ) => {
    setBusyId(email.id);
    setFeedback(null);
    try {
      const res = await fetch(`/api/approvals/${email.id}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action,
          reviewer,
          note: notesById[email.id] ?? "",
          trust_new_iban: Boolean(trustIbanById[email.id]),
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || "Action failed");
      }
      setFeedback(
        action === "approve"
          ? `Approved & released "${email.subject}". Audit log recorded.`
          : `Rejected & quarantined "${email.subject}". Threat audit logged.`
      );
      await onRefresh();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : "Failed to submit decision");
    } finally {
      setBusyId(null);
    }
  };

  return (
    <FadeContent trigger="mount" duration={0.4} className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-gray-200 bg-white px-5 py-4">
        <div className="flex items-center gap-2.5">
          <Clock className="h-4 w-4 text-amber-600" />
          <div>
            <h2 className="text-sm font-semibold text-gray-900">
              Human Approval Center ({pendingEmails.length} Pending)
            </h2>
            <p className="text-xs text-gray-500">
              High-value transactions, cross-model disagreements, and unverified
              entities awaiting manual authorization.
            </p>
          </div>
        </div>
        <label className="flex items-center gap-2 text-xs text-gray-600">
          <span>Reviewer:</span>
          <input
            type="text"
            value={reviewer}
            onChange={(e) => setReviewer(e.target.value)}
            className="rounded-lg border border-gray-200 px-2.5 py-1 text-xs text-gray-900"
          />
        </label>
      </div>

      {feedback && (
        <div className="rounded-xl border border-gray-200 bg-white px-4 py-3 text-xs font-medium text-gray-800">
          {feedback}
        </div>
      )}

      {pendingEmails.length === 0 ? (
        <div className="rounded-xl border border-gray-200 bg-white py-16 text-center">
          <CheckCircle2 className="mx-auto h-6 w-6 text-emerald-600" />
          <p className="mt-2 text-sm font-medium text-gray-900">
            Approval queue is clear
          </p>
          <p className="mt-1 text-xs text-gray-500">
            All incoming emails have either cleared autonomous verification or
            been quarantined.
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {pendingEmails.map((email) => {
            const isBusy = busyId === email.id;
            return (
              <SpotlightCard
                key={email.id}
                theme="light"
                spotlightColor="#d97706"
                intensity={0.07}
                className="!rounded-xl !border !border-amber-200/80 !bg-white !p-5 !shadow-none"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <DecisionBadge decision={email.final_decision} />
                      <RiskBadge
