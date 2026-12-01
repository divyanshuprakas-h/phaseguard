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

