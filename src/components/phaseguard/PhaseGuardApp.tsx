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
              </div>
            </div>
          </div>

          <nav className="flex gap-1 overflow-x-auto p-3 lg:flex-col">
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  className={`flex shrink-0 items-center justify-between rounded-lg px-3 py-2.5 text-xs font-medium transition ${
                    active
                      ? "bg-gray-900 text-white"
                      : "text-gray-600 hover:bg-gray-100 hover:text-gray-900"
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon className="h-4 w-4" />
                    {item.label}
                  </span>
                  {item.badge !== undefined && item.badge > 0 && (
                    <span
                      className={`ml-2 rounded-full px-1.5 py-0.5 text-[10px] font-semibold ${
                        active
                          ? "bg-amber-400 text-gray-900"
                          : "bg-amber-100 text-amber-800"
                      }`}
                    >
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          <div className="hidden border-t border-gray-100 p-5 lg:block">
            <div className="text-[11px] font-medium text-gray-400 uppercase tracking-wider">
              Pipeline Status
            </div>
            <div className="mt-2 flex items-center gap-2 text-xs">
              <span className="h-2 w-2 rounded-full bg-emerald-500" />
              <ShinyText
                text="4-Phase Engine Active"
                color="#374151"
                shineColor="#9ca3af"
                speed={3.2}
                className="text-xs font-medium"
              />
            </div>
            <div className="mt-3 space-y-1 text-[11px] text-gray-500">
              <div>1. Dedup & AI Model A</div>
              <div>2. DB Entity Disambiguation</div>
              <div>3. Cross-Model Audit (B)</div>
              <div>4. Policy, Slack & n8n</div>
            </div>
          </div>
        </aside>

        {/* Main Workspace */}
        <main className="flex-1 p-5 sm:p-8">
          <header className="mb-8 flex flex-wrap items-center justify-between gap-4 border-b border-gray-200 pb-5">
            <div>
              <BlurText
                key={activeTab}
                text={heading.title}
                trigger="load"
                delay={40}
                stepDuration={0.25}
                blur={6}
                distance={16}
                className="text-xl font-semibold tracking-tight text-gray-900"
              />
              <p className="mt-1 text-xs text-gray-500">{heading.subtitle}</p>
            </div>

            <div className="flex items-center gap-2.5">
              <button
                type="button"
                onClick={refreshAll}
                disabled={refreshing}
                className="inline-flex items-center gap-1.5 rounded-lg border border-gray-200 bg-white px-3 py-2 text-xs font-medium text-gray-700 hover:bg-gray-50"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`}
                />
                Refresh
              </button>

              <StarBorder
                type="button"
                onClick={() => setAnalyzeOpen(true)}
                theme="light"
                color="#18181b"
                radius={8}
                className="!px-3.5 !py-2 text-xs font-medium"
              >
                <Plus className="h-3.5 w-3.5" />
                Analyze Email
              </StarBorder>
            </div>
          </header>

          {activeTab === "overview" && (
            <OverviewSection
              metrics={metrics}
              recentEmails={emails.slice(0, 8)}
              onSelectEmail={setSelectedEmail}
              onNavigateTab={(tab) => setActiveTab(tab)}
              onSeedSamples={handleSeedSamples}
              seeding={seeding}
            />
          )}

          {activeTab === "monitoring" && (
            <MonitoringSection
              emails={emails}
              filter={monitoringFilter}
              search={monitoringSearch}
              onFilterChange={setMonitoringFilter}
              onSearchChange={setMonitoringSearch}
              onSelectEmail={setSelectedEmail}
            />
          )}

          {activeTab === "approvals" && (
            <ApprovalCenterSection
              pendingEmails={pendingApprovals}
              onSelectEmail={setSelectedEmail}
              onRefresh={refreshAll}
            />
          )}

          {activeTab === "vendors" && (
            <VendorManagementSection
              vendors={vendors}
              executives={executives}
              onRefresh={refreshAll}
            />
          )}

          {activeTab === "integrations" && (
            <IntegrationsSection onSynced={refreshAll} />
          )}
        </main>
      </div>

      <InvestigationDrawer
        email={selectedEmail}
        onClose={() => setSelectedEmail(null)}
        onUpdated={(updated) => {
          setSelectedEmail(updated);
          void refreshAll();
        }}
      />

      <AnalyzeEmailModal
        open={analyzeOpen}
        onClose={() => setAnalyzeOpen(false)}
        onAnalyzed={(newEmail) => {
          setSelectedEmail(newEmail);
          void refreshAll();
        }}
      />
    </div>
  );
}
