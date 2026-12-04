"use client";

import { useEffect, useState } from "react";
import {
  CheckCircle2,
  Cpu,
  Database,
  Download,
  Inbox,
  RefreshCw,
  Save,
  Send,
  Workflow,
} from "lucide-react";
import FadeContent from "@/components/FadeContent";
import SpotlightCard from "@/components/SpotlightCard";

interface IntegrationsApiResponse {
  config: {
    slack_webhook_configured: boolean;
    slack_webhook_preview: string;
    slack_channel: string;
    n8n_webhook_configured: boolean;
    n8n_webhook_preview: string;
    n8n_webhook_secret_configured: boolean;
    n8n_webhook_secret_strong: boolean;
    imap_host: string;
    imap_port: number;
    imap_secure: boolean;
    imap_user: string;
    imap_pass_configured: boolean;
    imap_mailbox: string;
    model_a: string;
    model_b: string;
    auto_quarantine_threshold: number;
    include_raw_content_in_alerts: boolean;
    retention_days: number;
    trusted_auth_gateway_hosts: string[];
    n8n_trust_gateway_auth: boolean;
  };
  environment_capabilities: {
    neon_postgres: boolean;
    neon_ai_gateway: boolean;
    openai: boolean;
    anthropic: boolean;
    gemini: boolean;
    slack_bot_token: boolean;
  };
}

export function IntegrationsSection({
  onSynced,
}: {
  onSynced: () => Promise<void>;
}) {
  const [data, setData] = useState<IntegrationsApiResponse | null>(null);
  const [slackUrl, setSlackUrl] = useState("");
  const [slackChannel, setSlackChannel] = useState("#security-alerts");
  const [n8nUrl, setN8nUrl] = useState("");
  const [n8nSecret, setN8nSecret] = useState("");
  const [imapHost, setImapHost] = useState("");
  const [imapPort, setImapPort] = useState("993");
  const [imapSecure, setImapSecure] = useState(true);
  const [imapUser, setImapUser] = useState("");
  const [imapPass, setImapPass] = useState("");
  const [imapMailbox, setImapMailbox] = useState("INBOX");
  const [modelA, setModelA] = useState("gpt-4o-mini");
  const [modelB, setModelB] = useState("claude-sonnet-4-6");
  const [threshold, setThreshold] = useState("75");
  const [includeRawAlerts, setIncludeRawAlerts] = useState(false);
  const [retentionDays, setRetentionDays] = useState("90");
  const [trustedGatewayHosts, setTrustedGatewayHosts] = useState("");
  const [n8nTrustGatewayAuth, setN8nTrustGatewayAuth] = useState(false);

  const [saving, setSaving] = useState(false);
  const [testingSlack, setTestingSlack] = useState(false);
  const [syncingImap, setSyncingImap] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const loadConfig = async () => {
    const res = await fetch("/api/integrations");
    if (!res.ok) return;
    const json = (await res.json()) as IntegrationsApiResponse;
    setData(json);
    setSlackUrl("");
    setSlackChannel(json.config.slack_channel || "#security-alerts");
    setN8nUrl("");
    setN8nSecret("");
    setImapHost(json.config.imap_host || "");
    setImapPort(String(json.config.imap_port || 993));
    setImapSecure(Boolean(json.config.imap_secure));
    setImapUser(json.config.imap_user || "");
    setImapMailbox(json.config.imap_mailbox || "INBOX");
    setModelA(json.config.model_a || "gpt-4o-mini");
    setModelB(json.config.model_b || "claude-sonnet-4-6");
    setThreshold(String(json.config.auto_quarantine_threshold || 75));
    setIncludeRawAlerts(Boolean(json.config.include_raw_content_in_alerts));
    setRetentionDays(String(json.config.retention_days || 90));
    setTrustedGatewayHosts(
      (json.config.trusted_auth_gateway_hosts ?? []).join(", ")
    );
    setN8nTrustGatewayAuth(Boolean(json.config.n8n_trust_gateway_auth));
  };

  useEffect(() => {
    void loadConfig();
  }, []);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setStatusMsg(null);
    try {
      const res = await fetch("/api/integrations", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          slack_webhook_url: slackUrl.trim() || undefined,
          slack_channel: slackChannel,
          n8n_webhook_url: n8nUrl.trim() || undefined,
          n8n_webhook_secret: n8nSecret.trim() || undefined,
          imap_host: imapHost,
          imap_port: Number(imapPort || 993),
          imap_secure: imapSecure,
          imap_user: imapUser,
          imap_pass: imapPass || undefined,
          imap_mailbox: imapMailbox,
          model_a: modelA,
          model_b: modelB,
          auto_quarantine_threshold: Number(threshold || 75),
          include_raw_content_in_alerts: includeRawAlerts,
          retention_days: Number(retentionDays || 90),
          trusted_auth_gateway_hosts: trustedGatewayHosts
            .split(",")
            .map((h) => h.trim().toLowerCase())
            .filter(Boolean),
          n8n_trust_gateway_auth: n8nTrustGatewayAuth,
        }),
      });
      const json = await res.json();
      if (!res.ok) {
        throw new Error(json.error || "Failed to save integration configuration");
      }
      await loadConfig();
      setStatusMsg("Security & integration settings saved.");
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Save failed");
    } finally {
      setSaving(false);
    }
  };

  const handleTestSlack = async () => {
    setTestingSlack(true);
    setStatusMsg(null);
    try {
      const res = await fetch("/api/integrations/slack/test", {
        method: "POST",
      });
      const json = await res.json();
      setStatusMsg(
        json.delivered
          ? `Slack test message delivered to ${json.channel}.`
          : `Slack test failed: ${json.error || json.status}`
      );
    } finally {
      setTestingSlack(false);
    }
  };

  const handleSyncImap = async () => {
    setSyncingImap(true);
    setStatusMsg(null);
    try {
      const res = await fetch("/api/integrations/imap/sync", {
        method: "POST",
      });
      const json = await res.json();
      if (!res.ok) {
        setStatusMsg(`IMAP Sync: ${json.error}`);
      } else {
        setStatusMsg(
          `IMAP Sync complete: fetched ${json.fetched} unread email(s) and ran Phase 1–4.`
        );
        await onSynced();
      }
    } finally {
      setSyncingImap(false);
    }
  };

  const caps = data?.environment_capabilities;
  const multiDirectProviders =
    [caps?.openai, caps?.anthropic, caps?.gemini].filter(Boolean).length >= 2;

  return (
    <FadeContent trigger="mount" duration={0.4} className="space-y-6">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <SpotlightCard
          theme="light"
          spotlightColor="#059669"
          intensity={0.07}
          className="!rounded-xl !border !border-gray-200 !bg-white !p-4 !shadow-none"
        >
          <div className="flex items-center justify-between text-xs text-gray-500">
            <span>Neon Lakebase Postgres</span>
            <Database className="h-4 w-4 text-emerald-600" />
          </div>
          <div className="mt-2 flex items-center gap-1.5 text-sm font-semibold text-gray-900">
            <CheckCircle2 className="h-4 w-4 text-emerald-600" />
            {caps?.neon_postgres ? "Connected (Live DB)" : "Missing DATABASE_URL"}
          </div>
        </SpotlightCard>

        <SpotlightCard
          theme="light"
          spotlightColor="#18181b"
          intensity={0.07}
          className="!rounded-xl !border !border-gray-200 !bg-white !p-4 !shadow-none"
        >
          <div className="flex items-center justify-between text-xs text-gray-500">
            <span>AI Cross-Model Engine</span>
            <Cpu className="h-4 w-4 text-gray-500" />
          </div>
          <div className="mt-2 text-sm font-semibold text-gray-900">
            {multiDirectProviders
              ? "Independent Providers Active"
              : caps?.neon_ai_gateway
              ? "Single Gateway + Deterministic"
              : "Deterministic Engine Only"}
          </div>
        </SpotlightCard>

        <SpotlightCard
          theme="light"
          spotlightColor="#18181b"
          intensity={0.07}
          className="!rounded-xl !border !border-gray-200 !bg-white !p-4 !shadow-none"
        >
          <div className="flex items-center justify-between text-xs text-gray-500">
            <span>Webhook Secret Posture</span>
            <Send className="h-4 w-4 text-gray-500" />
          </div>
          <div className="mt-2 text-sm font-semibold text-gray-900">
            {data?.config.n8n_webhook_secret_strong
              ? "Strong Secret Active"
              : "Action Needed (>= 32 chars)"}
          </div>
        </SpotlightCard>

        <SpotlightCard
          theme="light"
          spotlightColor="#18181b"
          intensity={0.07}
          className="!rounded-xl !border !border-gray-200 !bg-white !p-4 !shadow-none"
        >
          <div className="flex items-center justify-between text-xs text-gray-500">
            <span>Alert Privacy Mode</span>
            <Workflow className="h-4 w-4 text-gray-500" />
          </div>
          <div className="mt-2 text-sm font-semibold text-gray-900">
            {data?.config.include_raw_content_in_alerts
              ? "Full Metadata Opt-In"
              : "Minimal Alerts (Redacted)"}
          </div>
        </SpotlightCard>
      </div>

      {statusMsg && (
        <div className="rounded-xl border border-gray-200 bg-white px-4 py-3 text-xs font-medium text-gray-800">
          {statusMsg}
        </div>
      )}

      <form
        onSubmit={handleSave}
        className="space-y-6 rounded-xl border border-gray-200 bg-white p-6"
      >
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-gray-100 pb-4">
          <div>
            <h3 className="text-sm font-semibold text-gray-900">
              Automation, Slack, IMAP, Gateway &amp; Privacy Settings
            </h3>
            <p className="text-xs text-gray-500">
              Secrets and webhook URLs are write-only and SSRF-validated before
              persisting.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={handleTestSlack}
              disabled={testingSlack}
              className="inline-flex items-center gap-1.5 rounded-lg border border-gray-200 bg-white px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50"
            >
              <Send className="h-3.5 w-3.5" />
              {testingSlack ? "Sending..." : "Test Slack"}
            </button>
            <button
              type="button"
              onClick={handleSyncImap}
              disabled={syncingImap}
              className="inline-flex items-center gap-1.5 rounded-lg border border-gray-200 bg-white px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${syncingImap ? "animate-spin" : ""}`}
              />
              {syncingImap ? "Syncing..." : "Sync IMAP Inbox"}
            </button>
            <button
              type="submit"
              disabled={saving}
              className="inline-flex items-center gap-1.5 rounded-lg bg-gray-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-gray-800"
            >
              <Save className="h-3.5 w-3.5" />
              {saving ? "Saving..." : "Save Settings"}
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
          <div className="space-y-3 text-xs">
            <h4 className="font-semibold text-gray-800">
              Slack &amp; n8n Webhook Dispatch (HTTPS Only)
            </h4>
            <label className="block">
              <span className="mb-1 block text-gray-600">
                Slack Incoming Webhook URL (hooks.slack.com)
              </span>
              <input
                type="password"
                placeholder={
                  data?.config.slack_webhook_configured
                    ? `${data.config.slack_webhook_preview} (configured)`
                    : "https://hooks.slack.com/services/..."
                }
                value={slackUrl}
                onChange={(e) => setSlackUrl(e.target.value)}
                className="w-full rounded-lg border border-gray-200 px-3 py-2 font-mono text-xs"
              />
            </label>
            <label className="block">
              <span className="mb-1 block text-gray-600">Slack Channel</span>
              <input
                type="text"
                value={slackChannel}
                onChange={(e) => setSlackChannel(e.target.value)}
                className="w-full rounded-lg border border-gray-200 px-3 py-2 font-mono text-xs"
              />
            </label>
            <label className="block">
              <span className="mb-1 block text-gray-600">
                Outbound n8n Webhook URL
              </span>
              <input
                type="password"
                placeholder={
                  data?.config.n8n_webhook_configured
                    ? `${data.config.n8n_webhook_preview} (configured)`
                    : "https://your-n8n.example/webhook/phaseguard-events"
                }
                value={n8nUrl}
                onChange={(e) => setN8nUrl(e.target.value)}
                className="w-full rounded-lg border border-gray-200 px-3 py-2 font-mono text-xs"
              />
            </label>
            <label className="block">
              <span className="mb-1 block text-gray-600">
                n8n Shared Secret (&ge; 32 chars, no defaults)
              </span>
              <input
                type="password"
                placeholder={
                  data?.config.n8n_webhook_secret_configured
                    ? data.config.n8n_webhook_secret_strong
                      ? "•••••••• (strong secret configured)"
                      : "Replace weak/default secret (>= 32 chars)"
                    : "Enter random >= 32 char secret"
                }
                value={n8nSecret}
                onChange={(e) => setN8nSecret(e.target.value)}
                className="w-full rounded-lg border border-gray-200 px-3 py-2 font-mono text-xs"
              />
            </label>
            <label className="flex items-center gap-2 pt-1 text-gray-700">
              <input
                type="checkbox"
                checked={includeRawAlerts}
                onChange={(e) => setIncludeRawAlerts(e.target.checked)}
              />
              Include email subject &amp; decision text in Slack/n8n alerts (off
              by default for privacy)
            </label>
          </div>

          <div className="space-y-3 text-xs">
            <h4 className="font-semibold text-gray-800">
              IMAP, Trusted Auth Gateway &amp; Retention Policy
            </h4>
            <div className="grid grid-cols-3 gap-2">
              <label className="col-span-2 block">
                <span className="mb-1 block text-gray-600">IMAP Host</span>
                <input
                  type="text"
                  placeholder="imap.gmail.com"
                  value={imapHost}
                  onChange={(e) => setImapHost(e.target.value)}
                  className="w-full rounded-lg border border-gray-200 px-3 py-2 font-mono text-xs"
                />
              </label>
              <label className="block">
                <span className="mb-1 block text-gray-600">Port &amp; TLS</span>
                <div className="flex items-center gap-2">
                  <input
                    type="number"
                    value={imapPort}
                    onChange={(e) => setImapPort(e.target.value)}
                    className="w-full rounded-lg border border-gray-200 px-3 py-2 font-mono text-xs"
                  />
                  <label className="flex shrink-0 items-center gap-1 text-gray-600">
                    <input
                      type="checkbox"
                      checked={imapSecure}
                      onChange={(e) => setImapSecure(e.target.checked)}
                    />
                    TLS
                  </label>
                </div>
              </label>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <label className="block">
                <span className="mb-1 block text-gray-600">IMAP Username</span>
                <input
                  type="text"
                  placeholder="security@company.com"
                  value={imapUser}
                  onChange={(e) => setImapUser(e.target.value)}
                  className="w-full rounded-lg border border-gray-200 px-3 py-2 font-mono text-xs"
                />
              </label>
              <label className="block">
                <span className="mb-1 block text-gray-600">
                  IMAP App Password
                </span>
                <input
                  type="password"
                  placeholder={
                    data?.config.imap_pass_configured
                      ? "•••••••• (configured)"
                      : "App password"
                  }
                  value={imapPass}
                  onChange={(e) => setImapPass(e.target.value)}
                  className="w-full rounded-lg border border-gray-200 px-3 py-2 font-mono text-xs"
                />
              </label>
            </div>
            <label className="block">
              <span className="mb-1 block text-gray-600">
                Trusted Mail Auth Gateway Hosts (comma-separated authserv-id)
              </span>
              <input
                type="text"
                placeholder="mx.google.com, protection.outlook.com"
                value={trustedGatewayHosts}
                onChange={(e) => setTrustedGatewayHosts(e.target.value)}
                className="w-full rounded-lg border border-gray-200 px-3 py-2 font-mono text-xs"
              />
            </label>
            <label className="flex items-center gap-2 text-gray-700">
              <input
                type="checkbox"
                checked={n8nTrustGatewayAuth}
                onChange={(e) => setN8nTrustGatewayAuth(e.target.checked)}
              />
              Trust gateway-verified SPF/DKIM/DMARC from authenticated n8n
              ingestion
            </label>
            <div className="grid grid-cols-4 gap-2">
              <label className="block">
                <span className="mb-1 block text-gray-600">Model A</span>
                <input
                  type="text"
                  value={modelA}
                  onChange={(e) => setModelA(e.target.value)}
                  className="w-full rounded-lg border border-gray-200 px-2.5 py-2 font-mono text-xs"
                />
              </label>
              <label className="block">
                <span className="mb-1 block text-gray-600">Model B</span>
                <input
                  type="text"
                  value={modelB}
                  onChange={(e) => setModelB(e.target.value)}
                  className="w-full rounded-lg border border-gray-200 px-2.5 py-2 font-mono text-xs"
                />
              </label>
              <label className="block">
                <span className="mb-1 block text-gray-600">Quarantine</span>
                <input
                  type="number"
                  min={50}
                  max={99}
                  value={threshold}
                  onChange={(e) => setThreshold(e.target.value)}
                  className="w-full rounded-lg border border-gray-200 px-2.5 py-2 font-mono text-xs"
                />
              </label>
              <label className="block">
                <span className="mb-1 block text-gray-600">Retention (d)</span>
                <input
                  type="number"
                  min={1}
                  max={3650}
                  value={retentionDays}
                  onChange={(e) => setRetentionDays(e.target.value)}
                  className="w-full rounded-lg border border-gray-200 px-2.5 py-2 font-mono text-xs"
                />
              </label>
            </div>
          </div>
        </div>
      </form>

      <div className="rounded-xl border border-gray-200 bg-white p-6">
        <div className="flex items-center gap-2">
          <Inbox className="h-4 w-4 text-gray-600" />
          <h3 className="text-sm font-semibold text-gray-900">
            n8n Automation Workflows &amp; Inbound Webhook
          </h3>
        </div>
        <p className="mt-1 text-xs text-gray-500">
          Import either JSON workflow directly into n8n and set{" "}
          <code className="rounded bg-gray-100 px-1.5 py-0.5 font-mono text-gray-800">
            $env.N8N_WEBHOOK_SECRET
          </code>{" "}
          to your random 32+ character secret.
        </p>

        <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2">
          <a
            href="/n8n/phaseguard-email-ingestion-workflow.json"
            download
            className="flex items-center justify-between rounded-lg border border-gray-200 bg-gray-50 px-4 py-3 text-xs font-medium text-gray-800 hover:bg-gray-100"
          >
            <div>
              <div className="font-semibold">
                Email Ingestion &amp; Autonomous Triage Workflow
              </div>
              <div className="mt-0.5 text-[11px] text-gray-500">
                IMAP Trigger → PhaseGuard API → Decision Switch → Minimal Slack
                Alert
              </div>
            </div>
            <Download className="h-4 w-4 text-gray-500" />
          </a>

          <a
            href="/n8n/phaseguard-slack-approval-workflow.json"
            download
            className="flex items-center justify-between rounded-lg border border-gray-200 bg-gray-50 px-4 py-3 text-xs font-medium text-gray-800 hover:bg-gray-100"
          >
            <div>
              <div className="font-semibold">
                Human Approval Notification Workflow
              </div>
              <div className="mt-0.5 text-[11px] text-gray-500">
                PhaseGuard Escalation → Slack Alert with Authenticated Case Link
              </div>
            </div>
            <Download className="h-4 w-4 text-gray-500" />
          </a>
        </div>
      </div>
    </FadeContent>
  );
}
