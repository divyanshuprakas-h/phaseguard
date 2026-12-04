"use client";

import { useCallback, useState } from "react";
import {
  Activity,
  Building2,
  Clock,
  LogOut,
  Mail,
  Plus,
  RefreshCw,
  Shield,
  Users,
  Workflow,
} from "lucide-react";
import BlurText from "@/components/BlurText";
import ShinyText from "@/components/ShinyText";
import StarBorder from "@/components/StarBorder";
import type {
  AuthUser,
  EmailRecord,
  ExecutiveRecord,
  FinalDecision,
  OverviewMetrics,
  VendorRecord,
} from "@/lib/types";
import { AdminUsersSection } from "./AdminUsersSection";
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
  | "integrations"
  | "users";

const TAB_TITLES: Record<NavTab, { title: string; subtitle: string }> = {
  overview: {
    title: "Security Overview",
    subtitle:
      "Real-time autonomous 4-phase BEC defense telemetry and recent threat activity.",
  },
  monitoring: {
    title: "Email Security Monitoring",
    subtitle:
      "Inspect sender authentication provenance, vendor disambiguation, and pipeline verdicts.",
  },
  approvals: {
    title: "Human Approval Center",
    subtitle:
      "Authenticated authorization queue for high-value invoices and cross-model escalations.",
  },
  vendors: {
    title: "Vendor & Executive Registry",
    subtitle:
      "Authoritative domains, verified IBANs, primary contacts, and protected executives.",
  },
  integrations: {
    title: "Automation & Integrations",
    subtitle:
      "n8n workflows, Slack alerts, IMAP inbox ingestion, trusted gateway boundaries, and retention.",
  },
  users: {
    title: "Users & Governance",
    subtitle:
      "Single-tenant role management (Admin, Analyst, Approver) and data retention purge.",
  },
};

export function PhaseGuardApp({
  currentUser,
  demoSeedingEnabled,
  initialMetrics,
  initialEmails,
  initialPendingApprovals,
  initialVendors,
  initialExecutives,
}: {
  currentUser: AuthUser;
  demoSeedingEnabled: boolean;
  initialMetrics: OverviewMetrics;
  initialEmails: EmailRecord[];
  initialPendingApprovals: EmailRecord[];
  initialVendors: VendorRecord[];
  initialExecutives: ExecutiveRecord[];
}) {
  const [activeTab, setActiveTab] = useState<NavTab>("overview");
  const [metrics, setMetrics] = useState<OverviewMetrics>(initialMetrics);
  const [emails, setEmails] = useState<EmailRecord[]>(initialEmails);
  const [pendingApprovals, setPendingApprovals] = useState<EmailRecord[]>(
    initialPendingApprovals
  );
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

  const isAdmin = currentUser.role === "security_admin";
  const canAnalyze =
    currentUser.role === "security_analyst" || isAdmin;
  const canApprove =
    currentUser.role === "approver" || isAdmin;
  const canLabelGroundTruth =
    currentUser.role === "security_analyst" || isAdmin;

  const refreshAll = useCallback(async () => {
    setRefreshing(true);
    try {
      const [ovRes, emRes, apRes, venRes] = await Promise.all([
        fetch("/api/overview"),
        fetch("/api/emails?limit=150"),
        fetch("/api/approvals"),
        fetch("/api/vendors"),
      ]);
      if (ovRes.status === 401 || emRes.status === 401 || apRes.status === 401) {
        window.location.reload();
        return;
      }
      if (ovRes.ok) {
        const ov = await ovRes.json();
        if (ov.metrics) setMetrics(ov.metrics);
      }
      if (emRes.ok) {
        const em = await emRes.json();
        if (em.emails) setEmails(em.emails);
      }
      if (apRes.ok) {
        const ap = await apRes.json();
        if (ap.approvals) setPendingApprovals(ap.approvals);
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

  const handleLogout = async () => {
    await fetch("/api/auth/logout", { method: "POST" });
    window.location.reload();
  };

  const pendingCount = metrics.pending_approvals ?? pendingApprovals.length;

  const navItems: Array<{
    id: NavTab;
    label: string;
    icon: typeof Activity;
    badge?: number;
    visible: boolean;
  }> = [
    { id: "overview", label: "Overview", icon: Activity, visible: true },
    { id: "monitoring", label: "Email Monitoring", icon: Mail, visible: true },
    {
      id: "approvals",
      label: "Human Approval",
      icon: Clock,
      badge: pendingCount,
      visible: true,
    },
    { id: "vendors", label: "Vendor Management", icon: Building2, visible: true },
    { id: "integrations", label: "n8n & Slack", icon: Workflow, visible: isAdmin },
    { id: "users", label: "Users & Retention", icon: Users, visible: isAdmin },
  ];

  const heading = TAB_TITLES[activeTab];

  return (
    <div className="min-h-screen bg-[#f8f9fb] text-[#111827]">
      <div className="mx-auto flex min-h-screen max-w-[1440px] flex-col lg:flex-row">
        {/* Clean Minimalist Sidebar */}
        <aside className="flex w-full shrink-0 flex-col justify-between border-b border-gray-200 bg-white lg:w-64 lg:border-r lg:border-b-0">
          <div>
            <div className="flex items-center gap-2.5 border-b border-gray-200 px-6 py-5">
              <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-gray-200 bg-gray-900 text-white">
                <Shield className="h-4 w-4" />
              </div>
              <div>
                <div className="text-sm font-semibold tracking-tight text-gray-900">
                  PhaseGuard
                </div>
                <div className="text-[11px] text-gray-500">
                  BEC &amp; Vendor Defense
                </div>
              </div>
            </div>

            <nav className="flex gap-1 overflow-x-auto p-3 lg:flex-col">
              {navItems
                .filter((i) => i.visible)
                .map((item) => {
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
              <div className="text-[11px] font-medium uppercase tracking-wider text-gray-400">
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
                <div>1. Dedup &amp; AI Model A</div>
                <div>2. DB Entity &amp; Link/File Checks</div>
                <div>3. Cross-Model Audit (B)</div>
                <div>4. Policy, Slack &amp; n8n</div>
              </div>
            </div>
          </div>

          <div className="border-t border-gray-100 p-4">
            <div className="text-xs font-medium text-gray-900">
              {currentUser.name}
            </div>
            <div className="truncate font-mono text-[11px] text-gray-500">
              {currentUser.email}
            </div>
            <div className="mt-1.5 flex items-center justify-between gap-2">
              <span className="rounded border border-gray-200 bg-gray-50 px-1.5 py-0.5 font-mono text-[10px] text-gray-700">
                {currentUser.role}
              </span>
              <button
                type="button"
                onClick={handleLogout}
                className="inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] font-medium text-gray-600 hover:bg-gray-100 hover:text-gray-900"
              >
                <LogOut className="h-3 w-3" />
                Sign out
              </button>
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

              {canAnalyze && (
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
              )}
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
              demoSeedingEnabled={demoSeedingEnabled}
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
              currentUser={currentUser}
              canApprove={canApprove}
              pendingEmails={pendingApprovals}
              onSelectEmail={setSelectedEmail}
              onRefresh={refreshAll}
            />
          )}

          {activeTab === "vendors" && (
            <VendorManagementSection
              canManage={isAdmin}
              vendors={vendors}
              executives={executives}
              onRefresh={refreshAll}
            />
          )}

          {activeTab === "integrations" && isAdmin && (
            <IntegrationsSection onSynced={refreshAll} />
          )}

          {activeTab === "users" && isAdmin && (
            <AdminUsersSection
              currentUser={currentUser}
              onPurged={refreshAll}
            />
          )}
        </main>
      </div>

      <InvestigationDrawer
        email={selectedEmail}
        canLabelGroundTruth={canLabelGroundTruth}
        onClose={() => setSelectedEmail(null)}
        onUpdated={(updated) => {
          setSelectedEmail(updated);
          void refreshAll();
        }}
      />

      {canAnalyze && (
        <AnalyzeEmailModal
          open={analyzeOpen}
          onClose={() => setAnalyzeOpen(false)}
          onAnalyzed={(newEmail) => {
            setSelectedEmail(newEmail);
            void refreshAll();
          }}
        />
      )}
    </div>
  );
}
