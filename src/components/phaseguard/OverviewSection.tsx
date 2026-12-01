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
