"use client";

import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Gauge,
  Mail,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import AnimatedList, { type AnimatedListItem } from "@/components/AnimatedList";
import CountUp from "@/components/CountUp";
import FadeContent from "@/components/FadeContent";
import SpotlightCard from "@/components/SpotlightCard";
import type { EmailRecord, OverviewMetrics } from "@/lib/types";
import { DecisionBadge, formatClassification } from "./StatusBadge";

function formatRelativeTime(iso: string): string {
  const diffMin = Math.max(
    0,
    Math.round((Date.now() - new Date(iso).getTime()) / 60000)
  );
  if (diffMin < 1) return "just now";
  if (diffMin < 60) return `${diffMin}m ago`;
  const hrs = Math.round(diffMin / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.round(hrs / 24)}d ago`;
}

export function OverviewSection({
  metrics,
  recentEmails,
  onSelectEmail,
  onNavigateTab,
  onSeedSamples,
  seeding,
}: {
  metrics: OverviewMetrics;
  recentEmails: EmailRecord[];
  onSelectEmail: (email: EmailRecord) => void;
  onNavigateTab: (tab: "monitoring" | "approvals") => void;
  onSeedSamples: () => void;
  seeding: boolean;
}) {
  const cards = [
    {
      label: "Total Emails Processed",
      value: metrics.total_emails,
      decimals: 0,
      suffix: "",
      icon: Mail,
      spotlight: "#18181b",
      accent: "text-gray-900",
    },
    {
      label: "Verified Emails",
      value: metrics.verified_emails,
      decimals: 0,
      suffix: "",
      icon: ShieldCheck,
      spotlight: "#059669",
      accent: "text-emerald-700",
    },
    {
      label: "Suspicious Emails",
      value: metrics.suspicious_emails,
      decimals: 0,
      suffix: "",
      icon: AlertTriangle,
      spotlight: "#d97706",
      accent: "text-amber-700",
    },
    {
      label: "Quarantined Emails",
      value: metrics.quarantined_emails,
      decimals: 0,
      suffix: "",
      icon: ShieldAlert,
      spotlight: "#dc2626",
      accent: "text-red-700",
    },
    {
      label: "Pending Human Approvals",
      value: metrics.pending_approvals,
      decimals: 0,
      suffix: "",
      icon: Clock,
      spotlight: "#d97706",
      accent: "text-amber-700",
    },
    {
      label: "Detection Accuracy",
      value: metrics.detection_accuracy,
      decimals: 1,
      suffix: "%",
      icon: CheckCircle2,
      spotlight: "#059669",
      accent: "text-gray-900",
    },
    {
      label: "False Positive Rate",
      value: metrics.false_positive_rate,
      decimals: 1,
      suffix: "%",
      icon: Activity,
      spotlight: "#18181b",
      accent: "text-gray-900",
    },
    {
      label: "Avg Processing Time",
      value: metrics.avg_processing_time_ms,
      decimals: 0,
      suffix: " ms",
      icon: Gauge,
      spotlight: "#18181b",
      accent: "text-gray-900",
    },
  ];

  const listItems: AnimatedListItem[] = recentEmails.map((email) => ({
    id: email.id,
    title: email.subject,
    description: `${email.sender_email} · ${
      email.claimed_vendor ||
      email.vendor_verification.matched_vendor_name ||
      "Unverified Entity"
    }`,
    meta: formatRelativeTime(email.received_at),
  }));

  return (
    <FadeContent trigger="mount" duration={0.45} className="space-y-8">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {cards.map((card, idx) => {
          const Icon = card.icon;
          return (
            <SpotlightCard
              key={card.label}
              theme="light"
              spotlightColor={card.spotlight}
              intensity={0.09}
              borderGlow={0.35}
              className="!rounded-xl !border !border-gray-200 !bg-white !p-5 !shadow-none"
            >
              <div className="flex items-start justify-between">
                <span className="text-xs font-medium text-gray-500">
                  {card.label}
                </span>
                <Icon className="h-4 w-4 text-gray-400" />
              </div>
              <div
                className={`mt-3 text-2xl font-semibold tracking-tight ${card.accent}`}
              >
                <CountUp
                  to={card.value}
                  decimals={card.decimals}
                  suffix={card.suffix}
                  duration={0.9}
                  delay={idx * 0.04}
                  trigger="load"
                />
              </div>
            </SpotlightCard>
          );
        })}
      </div>

      <div className="rounded-xl border border-gray-200 bg-white">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-gray-200 px-6 py-4">
          <div>
            <h2 className="text-sm font-semibold text-gray-900">
              Recent Security Activity
            </h2>
            <p className="text-xs text-gray-500">
              Latest emails evaluated across Phase 1–4. Select any event to
              inspect cross-model forensics.
            </p>
          </div>
          <div className="flex items-center gap-2">
            {metrics.total_emails === 0 && (
              <button
                type="button"
                onClick={onSeedSamples}
                disabled={seeding}
                className="rounded-lg border border-gray-200 bg-gray-50 px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-100 disabled:opacity-50"
              >
                {seeding ? "Running Pipeline..." : "Load Evaluation Samples"}
              </button>
            )}
            {metrics.pending_approvals > 0 && (
              <button
                type="button"
                onClick={() => onNavigateTab("approvals")}
                className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-1.5 text-xs font-medium text-amber-800 hover:bg-amber-100"
              >
                Review {metrics.pending_approvals} Pending
              </button>
            )}
            <button
              type="button"
              onClick={() => onNavigateTab("monitoring")}
              className="rounded-lg border border-gray-200 bg-white px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50"
            >
              View All Emails
            </button>
          </div>
        </div>

        <div className="p-4">
          {recentEmails.length === 0 ? (
            <div className="py-12 text-center text-sm text-gray-500">
              No emails processed yet. Click &ldquo;Load Evaluation Samples&rdquo;
              or &ldquo;Analyze Email&rdquo; to execute the 4-phase security
              pipeline.
            </div>
          ) : (
            <AnimatedList
              items={listItems}
              theme="light"
              frame={false}
              showGradients={false}
              width="100%"
              maxHeight={460}
              gap={8}
              radius={10}
              animation="fade"
              stagger={0.04}
              onItemSelect={(_item, index) => {
                const target = recentEmails[index];
                if (target) onSelectEmail(target);
              }}
              renderItem={(_item, index) => {
                const email = recentEmails[index];
                return (
                  <div className="flex w-full items-center justify-between gap-4 px-1 py-0.5">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <span className="truncate text-sm font-medium text-gray-900">
                          {email.subject}
                        </span>
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-gray-500">
                        <span className="font-mono text-gray-700">
                          {email.sender_email}
                        </span>
                        <span>·</span>
                        <span>
                          {email.claimed_vendor ||
                            email.vendor_verification.matched_vendor_name ||
                            "Unknown Entity"}
                        </span>
                        <span>·</span>
                        <span>
                          {formatClassification(email.threat_classification)}
                        </span>
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-3">
                      <span className="hidden font-mono text-xs text-gray-400 sm:inline">
                        {formatRelativeTime(email.received_at)}
                      </span>
                      <DecisionBadge decision={email.final_decision} />
                    </div>
                  </div>
                );
              }}
            />
          )}
        </div>
      </div>
    </FadeContent>
  );
}
