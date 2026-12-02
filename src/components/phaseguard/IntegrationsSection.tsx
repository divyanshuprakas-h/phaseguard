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
    n8n_webhook_url: string;
    n8n_webhook_secret_configured: boolean;
    imap_host: string;
    imap_port: number;
    imap_secure: boolean;
    imap_user: string;
    imap_pass_configured: boolean;
    imap_mailbox: string;
    model_a: string;
    model_b: string;
    auto_quarantine_threshold: number;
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
    setN8nUrl(json.config.n8n_webhook_url || "");
    setImapHost(json.config.imap_host || "");
    setImapPort(String(json.config.imap_port || 993));
    setImapSecure(Boolean(json.config.imap_secure));
    setImapUser(json.config.imap_user || "");
    setImapMailbox(json.config.imap_mailbox || "INBOX");
    setModelA(json.config.model_a || "gpt-4o-mini");
    setModelB(json.config.model_b || "claude-sonnet-4-6");
    setThreshold(String(json.config.auto_quarantine_threshold || 75));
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
          n8n_webhook_url: n8nUrl,
          n8n_webhook_secret: n8nSecret || undefined,
          imap_host: imapHost,
          imap_port: Number(imapPort || 993),
          imap_secure: imapSecure,
          imap_user: imapUser,
          imap_pass: imapPass || undefined,
          imap_mailbox: imapMailbox,
          model_a: modelA,
          model_b: modelB,
          auto_quarantine_threshold: Number(threshold || 75),
        }),
      });
      if (!res.ok) throw new Error("Failed to save integration configuration");
      await loadConfig();
      setStatusMsg("Configuration persisted to Neon Postgres.");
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

  return (
    <FadeContent trigger="mount" duration={0.4} className="space-y-6">
      {/* Live Stack Status */}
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
            {caps?.openai || caps?.anthropic || caps?.gemini
              ? "Direct LLM Keys Active"
              : caps?.neon_ai_gateway
              ? "Neon Gateway + Fallback Ready"
              : "Deterministic Engine Active"}
          </div>
        </SpotlightCard>

        <SpotlightCard
          theme="light"
          spotlightColor="#18181b"
          intensity={0.07}
          className="!rounded-xl !border !border-gray-200 !bg-white !p-4 !shadow-none"
        >
          <div className="flex items-center justify-between text-xs text-gray-500">
            <span>Slack Security Alerts</span>
            <Send className="h-4 w-4 text-gray-500" />
          </div>
          <div className="mt-2 text-sm font-semibold text-gray-900">
            {data?.config.slack_webhook_configured || caps?.slack_bot_token
              ? `Configured (${data?.config.slack_channel})`
              : "Awaiting Webhook URL"}
          </div>
        </SpotlightCard>

        <SpotlightCard
          theme="light"
          spotlightColor="#18181b"
          intensity={0.07}
          className="!rounded-xl !border !border-gray-200 !bg-white !p-4 !shadow-none"
        >
          <div className="flex items-center justify-between text-xs text-gray-500">
            <span>React Bits Registry</span>
            <Workflow className="h-4 w-4 text-gray-500" />
          </div>
          <div className="mt-2 text-sm font-semibold text-gray-900">
            @react-bits Connected
          </div>
          <div className="mt-0.5 text-[11px] text-gray-500">
            9 live components from reactbits.dev
          </div>
        </SpotlightCard>
      </div>

      {statusMsg && (
        <div className="rounded-xl border border-gray-200 bg-white px-4 py-3 text-xs font-medium text-gray-800">
          {statusMsg}
        </div>
      )}

      {/* Configuration Form */}
      <form
        onSubmit={handleSave}
        className="space-y-6 rounded-xl border border-gray-200 bg-white p-6"
      >
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-gray-100 pb-4">
          <div>
            <h3 className="text-sm font-semibold text-gray-900">
              Automation, Slack, IMAP & Cross-Model Settings
            </h3>
