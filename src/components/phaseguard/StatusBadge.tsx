"use client";

import type { FinalDecision, RiskLevel, ThreatClassification } from "@/lib/types";
import { AlertTriangle, CheckCircle2, Clock, ShieldAlert } from "lucide-react";

const DECISION_STYLES: Record<
  FinalDecision,
  { label: string; classes: string; icon: typeof CheckCircle2 }
> = {
  verified: {
    label: "Verified",
    classes: "bg-emerald-50 text-emerald-700 border-emerald-200",
    icon: CheckCircle2,
  },
  quarantined: {
    label: "Quarantined",
    classes: "bg-red-50 text-red-700 border-red-200",
    icon: ShieldAlert,
  },
  pending_review: {
    label: "Pending Review",
    classes: "bg-amber-50 text-amber-800 border-amber-200",
    icon: Clock,
  },
  suspicious: {
    label: "Suspicious",
    classes: "bg-amber-50 text-amber-700 border-amber-200",
    icon: AlertTriangle,
  },
};

const RISK_STYLES: Record<RiskLevel, string> = {
  low: "bg-emerald-50 text-emerald-700 border-emerald-200",
  medium: "bg-amber-50 text-amber-800 border-amber-200",
  high: "bg-red-50 text-red-700 border-red-200",
  critical: "bg-red-100 text-red-800 border-red-300 font-semibold",
};

export function DecisionBadge({ decision }: { decision: FinalDecision }) {
  const cfg = DECISION_STYLES[decision] ?? DECISION_STYLES.suspicious;
  const Icon = cfg.icon;
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium ${cfg.classes}`}
    >
      <Icon className="h-3.5 w-3.5" />
      {cfg.label}
    </span>
  );
}

export function RiskBadge({
  risk,
  score,
}: {
  risk: RiskLevel;
  score?: number;
}) {
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-medium uppercase tracking-wide ${RISK_STYLES[risk]}`}
    >
      {risk}
      {score !== undefined ? ` · ${score}` : ""}
    </span>
  );
}

export function formatClassification(c: ThreatClassification): string {
  return c
    .split("_")
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(" ");
}
