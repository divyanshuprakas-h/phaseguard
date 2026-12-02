"use client";

import { useCallback, useState } from "react";
import {
  Activity,
  Building2,
  Clock,
  Mail,
  Plus,
  RefreshCw,
  Shield,
  Workflow,
} from "lucide-react";
import BlurText from "@/components/BlurText";
import ShinyText from "@/components/ShinyText";
import StarBorder from "@/components/StarBorder";
import type {
  EmailRecord,
  ExecutiveRecord,
  FinalDecision,
  OverviewMetrics,
  VendorRecord,
} from "@/lib/types";
import { AnalyzeEmailModal } from "./AnalyzeEmailModal";
import { ApprovalCenterSection } from "./ApprovalCenterSection";
import { IntegrationsSection } from "./IntegrationsSection";
import { InvestigationDrawer } from "./InvestigationDrawer";
import { MonitoringSection } from "./MonitoringSection";
import { OverviewSection } from "./OverviewSection";
import { VendorManagementSection } from "./VendorManagementSection";

type NavTab =
  | "overview"
  | "monitoring"
  | "approvals"
  | "vendors"
  | "integrations";

const TAB_TITLES: Record<NavTab, { title: string; subtitle: string }> = {
  overview: {
    title: "Security Overview",
    subtitle:
      "Real-time autonomous 4-phase BEC defense telemetry and recent threat activity.",
  },
  monitoring: {
    title: "Email Security Monitoring",
    subtitle:
      "Inspect sender authentication, vendor disambiguation, and cross-model verdicts.",
  },
  approvals: {
    title: "Human Approval Center",
    subtitle:
      "Manual authorization queue for high-value invoices and cross-model escalations.",
  },
  vendors: {
    title: "Vendor & Executive Registry",
    subtitle:
      "Authoritative domains, verified IBANs, primary contacts, and protected executives.",
  },
  integrations: {
    title: "Automation & Integrations",
    subtitle:
      "n8n workflows, Slack alerts, IMAP inbox ingestion, Neon Postgres, and React Bits.",
  },
};

export function PhaseGuardApp({
  initialMetrics,
  initialEmails,
  initialVendors,
  initialExecutives,
}: {
  initialMetrics: OverviewMetrics;
  initialEmails: EmailRecord[];
  initialVendors: VendorRecord[];
  initialExecutives: ExecutiveRecord[];
}) {
  const [activeTab, setActiveTab] = useState<NavTab>("overview");
  const [metrics, setMetrics] = useState<OverviewMetrics>(initialMetrics);
  const [emails, setEmails] = useState<EmailRecord[]>(initialEmails);
  const [vendors, setVendors] = useState<VendorRecord[]>(initialVendors);
  const [executives, setExecutives] =
    useState<ExecutiveRecord[]>(initialExecutives);

  const [monitoringFilter, setMonitoringFilter] = useState<
    "all" | FinalDecision
  >("all");
  const [monitoringSearch, setMonitoringSearch] = useState("");
  const [selectedEmail, setSelectedEmail] = useState<EmailRecord | null>(null);
  const [analyzeOpen, setAnalyzeOpen] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [seeding, setSeeding] = useState(false);

  const refreshAll = useCallback(async () => {
    setRefreshing(true);
    try {
      const [ovRes, emRes, venRes] = await Promise.all([
        fetch("/api/overview"),
        fetch("/api/emails?limit=150"),
        fetch("/api/vendors"),
      ]);
      if (ovRes.ok) {
        const ov = await ovRes.json();
        if (ov.metrics) setMetrics(ov.metrics);
      }
      if (emRes.ok) {
        const em = await emRes.json();
        if (em.emails) setEmails(em.emails);
      }
      if (venRes.ok) {
        const ven = await venRes.json();
        if (ven.vendors) setVendors(ven.vendors);
        if (ven.executives) setExecutives(ven.executives);
      }
    } finally {
      setRefreshing(false);
    }
  }, []);

  const handleSeedSamples = async () => {
    setSeeding(true);
    try {
      await fetch("/api/emails/seed-samples", { method: "POST" });
      await refreshAll();
    } finally {
      setSeeding(false);
    }
  };

  const pendingApprovals = emails.filter(
    (e) =>
      e.final_decision === "pending_review" ||
      e.human_review_status === "pending"
  );

  const navItems: Array<{
    id: NavTab;
    label: string;
    icon: typeof Activity;
    badge?: number;
  }> = [
    { id: "overview", label: "Overview", icon: Activity },
    { id: "monitoring", label: "Email Monitoring", icon: Mail },
    {
      id: "approvals",
      label: "Human Approval",
      icon: Clock,
      badge: pendingApprovals.length,
    },
    { id: "vendors", label: "Vendor Management", icon: Building2 },
    { id: "integrations", label: "n8n & Slack", icon: Workflow },
  ];

  const heading = TAB_TITLES[activeTab];

  return (
    <div className="min-h-screen bg-[#f8f9fb] text-[#111827]">
      <div className="mx-auto flex min-h-screen max-w-[1440px] flex-col lg:flex-row">
        {/* Clean Minimalist Sidebar */}
        <aside className="w-full shrink-0 border-b border-gray-200 bg-white lg:w-64 lg:border-r lg:border-b-0">
          <div className="flex items-center gap-2.5 border-b border-gray-200 px-6 py-5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-gray-200 bg-gray-900 text-white">
              <Shield className="h-4 w-4" />
            </div>
            <div>
              <div className="text-sm font-semibold tracking-tight text-gray-900">
                PhaseGuard
              </div>
              <div className="text-[11px] text-gray-500">
                BEC & Vendor Defense
