"use client";

import { useState } from "react";
import { CheckCircle2, Clock, Eye, Lock, ShieldAlert, XCircle } from "lucide-react";
import FadeContent from "@/components/FadeContent";
import SpotlightCard from "@/components/SpotlightCard";
import StarBorder from "@/components/StarBorder";
import type { AuthUser, EmailRecord } from "@/lib/types";
import { DecisionBadge, RiskBadge } from "./StatusBadge";

export function ApprovalCenterSection({
  currentUser,
  canApprove,
  pendingEmails,
  onSelectEmail,
  onRefresh,
}: {
  currentUser: AuthUser;
  canApprove: boolean;
  pendingEmails: EmailRecord[];
  onSelectEmail: (email: EmailRecord) => void;
  onRefresh: () => Promise<void>;
}) {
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
    if (!canApprove) return;
    setBusyId(email.id);
    setFeedback(null);
    try {
      const res = await fetch(`/api/approvals/${email.id}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action,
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
          ? `Approved & released "${email.subject}". Audit log recorded for ${currentUser.email}.`
          : `Rejected & quarantined "${email.subject}". Threat audit logged for ${currentUser.email}.`
      );
      await onRefresh();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : "Failed to submit decision");
      await onRefresh();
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
              entities awaiting atomic approver authorization.
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2 rounded-lg border border-gray-200 bg-gray-50 px-3 py-1.5 text-xs text-gray-700">
          <Lock className="h-3.5 w-3.5 text-gray-500" />
          <span>
            Authenticated Actor:{" "}
            <strong className="font-medium text-gray-900">
              {currentUser.name}
            </strong>{" "}
            <span className="font-mono text-[11px] text-gray-500">
              ({currentUser.role})
            </span>
          </span>
        </div>
      </div>

      {!canApprove && (
        <div className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-900">
          Read-only queue: your role (<code>{currentUser.role}</code>) cannot
          approve or reject pending items. Sign in as an <code>approver</code>{" "}
          or <code>security_admin</code> to release or quarantine.
        </div>
      )}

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
            All incoming emails have either cleared verification or been
            quarantined.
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
                        risk={email.risk_level}
                        score={email.risk_score}
                      />
                      <span className="font-mono text-xs text-gray-500">
                        {email.sender_email}
                      </span>
                    </div>
                    <h3 className="mt-2 text-sm font-semibold text-gray-900">
                      {email.subject}
                    </h3>
                    <p className="mt-1.5 text-xs leading-relaxed text-gray-600">
                      {email.decision_reason}
                    </p>
                  </div>

                  <button
                    type="button"
                    onClick={() => onSelectEmail(email)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-gray-200 bg-gray-50 px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-100"
                  >
                    <Eye className="h-3.5 w-3.5" />
                    Inspect Full Forensics
                  </button>
                </div>

                <div className="mt-4 grid grid-cols-1 gap-3 rounded-lg border border-gray-100 bg-gray-50 p-3 text-xs sm:grid-cols-3">
                  <div>
                    <span className="text-gray-400">Vendor Match: </span>
                    <span className="font-medium text-gray-900">
                      {email.vendor_verification.matched_vendor_name ||
                        "Unregistered Vendor"}
                    </span>
                  </div>
                  <div>
                    <span className="text-gray-400">Requested Amount: </span>
                    <span className="font-mono font-medium text-gray-900">
                      {email.extracted_financials.amount !== null
                        ? `${email.extracted_financials.currency ?? ""} ${email.extracted_financials.amount.toLocaleString()}`
                        : "None"}
                    </span>
                  </div>
                  <div>
                    <span className="text-gray-400">Domain / IBAN: </span>
                    <span className="font-mono text-gray-800">
                      {email.domain_mismatch.status.replace(/_/g, " ")} /{" "}
                      {email.iban_mismatch.status.replace(/_/g, " ")}
                    </span>
                  </div>
                </div>

                {canApprove && (
                  <div className="mt-4 flex flex-col gap-3 border-t border-gray-100 pt-4 sm:flex-row sm:items-center sm:justify-between">
                    <div className="flex flex-1 flex-col gap-2 sm:flex-row sm:items-center">
                      <input
                        type="text"
                        placeholder="Audit note (e.g. Verified via out-of-band phone callback)..."
                        value={notesById[email.id] ?? ""}
                        onChange={(e) =>
                          setNotesById({
                            ...notesById,
                            [email.id]: e.target.value,
                          })
                        }
                        className="w-full rounded-lg border border-gray-200 px-3 py-2 text-xs text-gray-900 sm:max-w-md"
                      />
                      {email.matched_vendor_id &&
                        email.extracted_financials.iban &&
                        email.extracted_financials.iban_valid_checksum &&
                        (email.iban_mismatch.status === "iban_mismatch" ||
                          email.iban_mismatch.status ===
                            "unverified_vendor_iban") && (
                          <label className="flex items-center gap-1.5 text-xs text-gray-600">
                            <input
                              type="checkbox"
                              checked={Boolean(trustIbanById[email.id])}
                              onChange={(e) =>
                                setTrustIbanById({
                                  ...trustIbanById,
                                  [email.id]: e.target.checked,
                                })
                              }
                            />
                            Trust IBAN on vendor
                          </label>
                        )}
                    </div>

                    <div className="flex shrink-0 items-center gap-2.5">
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleDecision(email, "reject")}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-red-200 bg-red-50 px-3.5 py-2 text-xs font-medium text-red-700 hover:bg-red-100 disabled:opacity-50"
                      >
                        <XCircle className="h-3.5 w-3.5" />
                        Reject &amp; Quarantine
                      </button>

                      <StarBorder
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleDecision(email, "approve")}
                        theme="light"
                        color="#059669"
                        backgroundColor="#ecfdf5"
                        textColor="#047857"
                        borderColor="#a7f3d0"
                        radius={8}
                        className="!px-3.5 !py-2 text-xs font-medium"
                      >
                        <ShieldAlert className="hidden" />
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        Approve &amp; Release
                      </StarBorder>
                    </div>
                  </div>
                )}
              </SpotlightCard>
            );
          })}
        </div>
      )}
    </FadeContent>
  );
}
