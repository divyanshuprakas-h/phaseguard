"use client";

import { Search } from "lucide-react";
import FadeContent from "@/components/FadeContent";
import type { EmailRecord, FinalDecision } from "@/lib/types";
import { DecisionBadge, RiskBadge, formatClassification } from "./StatusBadge";

type FilterOption = "all" | FinalDecision;

const FILTERS: Array<{ value: FilterOption; label: string }> = [
  { value: "all", label: "All Emails" },
  { value: "verified", label: "Verified" },
  { value: "suspicious", label: "Suspicious" },
  { value: "quarantined", label: "Quarantined" },
  { value: "pending_review", label: "Pending Review" },
];

export function MonitoringSection({
  emails,
  filter,
  search,
  onFilterChange,
  onSearchChange,
  onSelectEmail,
}: {
  emails: EmailRecord[];
  filter: FilterOption;
  search: string;
  onFilterChange: (next: FilterOption) => void;
  onSearchChange: (next: string) => void;
  onSelectEmail: (email: EmailRecord) => void;
}) {
  const visible = emails.filter((e) => {
    const matchesFilter = filter === "all" || e.final_decision === filter;
    const q = search.trim().toLowerCase();
    const matchesQuery =
      !q ||
      e.sender_email.toLowerCase().includes(q) ||
      e.claimed_vendor.toLowerCase().includes(q) ||
      e.subject.toLowerCase().includes(q) ||
      e.sender_domain.toLowerCase().includes(q);
    return matchesFilter && matchesQuery;
  });

  return (
    <FadeContent trigger="mount" duration={0.4} className="space-y-4">
      <div className="flex flex-col justify-between gap-3 rounded-xl border border-gray-200 bg-white p-4 sm:flex-row sm:items-center">
        <div className="flex flex-wrap items-center gap-1.5">
          {FILTERS.map((f) => {
            const active = filter === f.value;
            return (
              <button
                key={f.value}
                type="button"
                onClick={() => onFilterChange(f.value)}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                  active
                    ? "bg-gray-900 text-white"
                    : "bg-gray-100 text-gray-600 hover:bg-gray-200 hover:text-gray-900"
                }`}
              >
                {f.label}
              </button>
            );
          })}
        </div>

        <div className="relative w-full sm:w-72">
          <Search className="pointer-events-none absolute top-1/2 left-3 h-3.5 w-3.5 -translate-y-1/2 text-gray-400" />
          <input
            type="text"
            value={search}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Filter sender, domain, vendor, subject..."
            className="w-full rounded-lg border border-gray-200 bg-gray-50 py-1.5 pr-3 pl-8 text-xs text-gray-900 placeholder:text-gray-400 focus:border-gray-400 focus:bg-white focus:outline-none"
          />
        </div>
      </div>

      <div className="overflow-hidden rounded-xl border border-gray-200 bg-white">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left">
            <thead>
              <tr className="border-b border-gray-200 bg-gray-50 text-[11px] font-semibold uppercase tracking-wider text-gray-500">
                <th className="px-4 py-3">Sender Email</th>
                <th className="px-4 py-3">Claimed Company</th>
                <th className="px-4 py-3">Subject</th>
                <th className="px-4 py-3">Received</th>
                <th className="px-4 py-3">Threat Classification</th>
                <th className="px-4 py-3">Risk Level</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Final Decision</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-100 text-sm">
              {visible.length === 0 ? (
                <tr>
                  <td
                    colSpan={8}
                    className="px-4 py-12 text-center text-sm text-gray-500"
                  >
                    No emails match the current filter.
                  </td>
                </tr>
              ) : (
                visible.map((email) => (
                  <tr
                    key={email.id}
                    onClick={() => onSelectEmail(email)}
                    className="cursor-pointer transition hover:bg-gray-50"
                  >
                    <td className="px-4 py-3.5">
                      <div className="font-mono text-xs font-medium text-gray-900">
                        {email.sender_email}
                      </div>
                      {email.sender_name && (
                        <div className="text-xs text-gray-500">
                          {email.sender_name}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3.5 text-xs text-gray-700">
                      {email.claimed_vendor ||
                        email.vendor_verification.matched_vendor_name ||
                        "-"}
                    </td>
                    <td className="max-w-[260px] truncate px-4 py-3.5 text-xs font-medium text-gray-900">
                      {email.subject}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3.5 font-mono text-xs text-gray-500">
                      {new Date(email.received_at).toLocaleString([], {
                        month: "short",
                        day: "numeric",
                        hour: "2-digit",
                        minute: "2-digit",
                      })}
                    </td>
                    <td className="px-4 py-3.5 text-xs text-gray-700">
                      {email.human_review_status === "approved" &&
                      email.threat_classification !== "verified_legitimate" ? (
                        <div>
                          <div className="text-gray-900">Verified Legitimate</div>
                          <div className="text-[10px] text-gray-400">
                            Pre-review: {formatClassification(email.threat_classification)}
                          </div>
                        </div>
                      ) : (
                        formatClassification(email.threat_classification)
                      )}
                    </td>
                    <td className="px-4 py-3.5">
                      <RiskBadge risk={email.risk_level} score={email.risk_score} />
                    </td>
                    <td className="px-4 py-3.5 text-xs capitalize text-gray-600">
                      {email.processing_status.replace(/_/g, " ")}
                    </td>
                    <td className="px-4 py-3.5">
                      <DecisionBadge decision={email.final_decision} />
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </FadeContent>
  );
}
