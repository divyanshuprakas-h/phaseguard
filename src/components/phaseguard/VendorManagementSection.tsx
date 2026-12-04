"use client";

import { useEffect, useState } from "react";
import {
  Building2,
  CheckCircle2,
  Edit3,
  Globe,
  Landmark,
  Mail,
  Plus,
  Shield,
  Trash2,
  X,
} from "lucide-react";
import FadeContent from "@/components/FadeContent";
import SpotlightCard from "@/components/SpotlightCard";
import { maskIban } from "@/lib/security/iban";
import type { ExecutiveRecord, RiskLevel, VendorRecord } from "@/lib/types";

interface VendorFormState {
  name: string;
  aliases: string;
  approved_domains: string;
  verified_ibans: string;
  bankName: string;
  swift: string;
  primary_contact_name: string;
  primary_contact_email: string;
  primary_contact_phone: string;
  risk_tier: RiskLevel;
  max_auto_approve_amount: string;
  notes: string;
}

const EMPTY_FORM: VendorFormState = {
  name: "",
  aliases: "",
  approved_domains: "",
  verified_ibans: "",
  bankName: "",
  swift: "",
  primary_contact_name: "",
  primary_contact_email: "",
  primary_contact_phone: "",
  risk_tier: "medium",
  max_auto_approve_amount: "25000",
  notes: "",
};

export function VendorManagementSection({
  canManage,
  vendors,
  executives,
  onRefresh,
}: {
  canManage: boolean;
  vendors: VendorRecord[];
  executives: ExecutiveRecord[];
  onRefresh: () => Promise<void>;
}) {
  const [modalOpen, setModalOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [form, setForm] = useState<VendorFormState>(EMPTY_FORM);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [execName, setExecName] = useState("");
  const [execTitle, setExecTitle] = useState("");
  const [execEmail, setExecEmail] = useState("");
  const [addingExec, setAddingExec] = useState(false);
  const [execError, setExecError] = useState<string | null>(null);

  useEffect(() => {
    if (!modalOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setModalOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [modalOpen]);

  const openAdd = () => {
    if (!canManage) return;
    setEditingId(null);
    setForm(EMPTY_FORM);
    setError(null);
    setModalOpen(true);
  };

  const openEdit = (v: VendorRecord) => {
    if (!canManage) return;
    setEditingId(v.id);
    setForm({
      name: v.name,
      aliases: v.aliases.join(", "),
      approved_domains: v.approved_domains.join(", "),
      verified_ibans: v.verified_ibans.join(", "),
      bankName: v.bank_details.bankName ?? "",
      swift: v.bank_details.swift ?? "",
      primary_contact_name: v.primary_contact_name,
      primary_contact_email: v.primary_contact_email,
      primary_contact_phone: v.primary_contact_phone,
      risk_tier: v.risk_tier,
      max_auto_approve_amount: String(v.max_auto_approve_amount),
      notes: v.notes,
    });
    setError(null);
    setModalOpen(true);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canManage) return;
    setSaving(true);
    setError(null);
    try {
      const payload = {
        name: form.name,
        aliases: form.aliases
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        approved_domains: form.approved_domains
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        verified_ibans: form.verified_ibans
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        bank_details: {
          bankName: form.bankName || undefined,
          swift: form.swift || undefined,
        },
        primary_contact_name: form.primary_contact_name,
        primary_contact_email: form.primary_contact_email,
        primary_contact_phone: form.primary_contact_phone,
        risk_tier: form.risk_tier,
        max_auto_approve_amount: Number(form.max_auto_approve_amount || 25000),
        notes: form.notes,
      };

      const res = await fetch(
        editingId ? `/api/vendors/${editingId}` : "/api/vendors",
        {
          method: editingId ? "PATCH" : "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        }
      );
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || "Failed to save vendor");
      }
      setModalOpen(false);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save");
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (v: VendorRecord) => {
    if (!canManage) return;
    if (!confirm(`Remove verified vendor "${v.name}" from Neon Postgres?`)) return;
    await fetch(`/api/vendors/${v.id}`, { method: "DELETE" });
    await onRefresh();
  };

  const handleAddExecutive = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canManage) return;
    setAddingExec(true);
    setExecError(null);
    try {
      const res = await fetch("/api/executives", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: execName,
          title: execTitle,
          official_email: execEmail,
        }),
      });
      if (res.ok) {
        setExecName("");
        setExecTitle("");
        setExecEmail("");
        await onRefresh();
      } else {
        const d = await res.json().catch(() => ({}));
        setExecError(d.error || "Failed to add executive");
      }
    } finally {
      setAddingExec(false);
    }
  };

  const handleDeleteExecutive = async (id: string) => {
    if (!canManage) return;
    await fetch(`/api/executives?id=${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
    await onRefresh();
  };

  return (
    <FadeContent trigger="mount" duration={0.4} className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-gray-200 bg-white px-5 py-4">
        <div>
          <h2 className="text-sm font-semibold text-gray-900">
            Verified Vendor Registry ({vendors.length})
          </h2>
          <p className="text-xs text-gray-500">
            Authoritative source of truth for Phase 2 Deterministic Entity
            Disambiguation &amp; IBAN verification.
          </p>
        </div>
        {canManage && (
          <button
            type="button"
            onClick={openAdd}
            className="inline-flex items-center gap-1.5 rounded-lg bg-gray-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-gray-800"
          >
            <Plus className="h-3.5 w-3.5" />
            Add Vendor
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {vendors.map((vendor) => (
          <SpotlightCard
            key={vendor.id}
            theme="light"
            spotlightColor="#18181b"
            intensity={0.07}
            className="!rounded-xl !border !border-gray-200 !bg-white !p-5 !shadow-none"
          >
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-3">
                <div className="rounded-lg border border-gray-200 bg-gray-50 p-2 text-gray-700">
                  <Building2 className="h-4 w-4" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-gray-900">
                    {vendor.name}
                  </h3>
                  <div className="mt-0.5 text-xs text-gray-500">
                    Auto-approve limit: $
                    {vendor.max_auto_approve_amount.toLocaleString()} · Risk
                    tier: {vendor.risk_tier}
                  </div>
                </div>
              </div>
              {canManage && (
                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    onClick={() => openEdit(vendor)}
                    className="rounded-lg p-1.5 text-gray-400 hover:bg-gray-100 hover:text-gray-800"
                    title="Edit vendor"
                  >
                    <Edit3 className="h-3.5 w-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDelete(vendor)}
                    className="rounded-lg p-1.5 text-gray-400 hover:bg-red-50 hover:text-red-600"
                    title="Delete vendor"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              )}
            </div>

            <div className="mt-4 space-y-2.5 border-t border-gray-100 pt-3.5 text-xs">
              <div className="flex items-start gap-2">
                <Globe className="mt-0.5 h-3.5 w-3.5 shrink-0 text-gray-400" />
                <div>
                  <span className="text-gray-500">Approved Domains: </span>
                  <span className="font-mono text-gray-900">
                    {vendor.approved_domains.join(", ")}
                  </span>
                </div>
              </div>

              <div className="flex items-start gap-2">
                <Landmark className="mt-0.5 h-3.5 w-3.5 shrink-0 text-gray-400" />
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-gray-500">Verified IBANs:</span>
                  {vendor.verified_ibans.length > 0 ? (
                    vendor.verified_ibans.map((iban) => (
                      <span
                        key={iban}
                        className="inline-flex items-center gap-1 rounded border border-emerald-200 bg-emerald-50 px-2 py-0.5 font-mono text-[11px] text-emerald-800"
                      >
                        <CheckCircle2 className="h-3 w-3" />
                        {maskIban(iban)}
                      </span>
                    ))
                  ) : (
                    <span className="text-gray-400">None registered</span>
                  )}
                </div>
              </div>

              <div className="flex items-start gap-2">
                <Mail className="mt-0.5 h-3.5 w-3.5 shrink-0 text-gray-400" />
                <div className="text-gray-700">
                  <span className="text-gray-500">Primary Contact: </span>
                  {vendor.primary_contact_name} (
                  <span className="font-mono">{vendor.primary_contact_email}</span>
                  )
                  {vendor.primary_contact_phone
                    ? ` · ${vendor.primary_contact_phone}`
                    : ""}
                </div>
              </div>
            </div>
          </SpotlightCard>
        ))}
      </div>

      {/* Protected Executives for CEO Impersonation Defense */}
      <div className="rounded-xl border border-gray-200 bg-white p-5">
        <div className="flex items-center gap-2">
          <Shield className="h-4 w-4 text-gray-600" />
          <h3 className="text-sm font-semibold text-gray-900">
            Protected Executive Identities (CEO / CFO Impersonation Guard)
          </h3>
        </div>
        <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-3">
          {executives.map((exec) => (
            <div
              key={exec.id}
              className="flex items-center justify-between rounded-lg border border-gray-200 bg-gray-50 px-3.5 py-2.5 text-xs"
            >
              <div>
                <div className="font-semibold text-gray-900">{exec.name}</div>
                <div className="text-gray-500">{exec.title}</div>
                <div className="mt-0.5 font-mono text-[11px] text-gray-700">
                  {exec.official_email}
                </div>
              </div>
              {canManage && (
                <button
                  type="button"
                  onClick={() => handleDeleteExecutive(exec.id)}
                  className="rounded p-1 text-gray-400 hover:bg-red-50 hover:text-red-600"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
          ))}
        </div>

        {canManage && (
          <form
            onSubmit={handleAddExecutive}
            className="mt-4 flex flex-wrap items-center gap-2 border-t border-gray-100 pt-4"
          >
            <input
              type="text"
              required
              placeholder="Executive Name"
              value={execName}
              onChange={(e) => setExecName(e.target.value)}
              className="rounded-lg border border-gray-200 px-3 py-1.5 text-xs"
            />
            <input
              type="text"
              required
              placeholder="Title (e.g. VP Finance)"
              value={execTitle}
              onChange={(e) => setExecTitle(e.target.value)}
              className="rounded-lg border border-gray-200 px-3 py-1.5 text-xs"
            />
            <input
              type="email"
              required
              placeholder="Official Corporate Email"
              value={execEmail}
              onChange={(e) => setExecEmail(e.target.value)}
              className="rounded-lg border border-gray-200 px-3 py-1.5 font-mono text-xs"
            />
            <button
              type="submit"
              disabled={addingExec}
              className="rounded-lg border border-gray-200 bg-gray-100 px-3 py-1.5 text-xs font-medium text-gray-800 hover:bg-gray-200"
            >
              Add Executive
            </button>
          </form>
        )}
        {execError && (
          <div className="mt-2 rounded-lg border border-red-200 bg-red-50 px-3 py-1.5 text-xs text-red-700">
            {execError}
          </div>
        )}
      </div>

      {modalOpen && canManage && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/30 p-4 backdrop-blur-[2px]">
          <div className="max-h-[92vh] w-full max-w-xl overflow-y-auto rounded-2xl border border-gray-200 bg-white shadow-xl">
            <div className="flex items-center justify-between border-b border-gray-200 px-6 py-4">
              <h3 className="text-sm font-semibold text-gray-900">
                {editingId ? "Edit Vendor" : "Add Verified Vendor"}
              </h3>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="rounded-lg p-1 text-gray-400 hover:bg-gray-100 hover:text-gray-700"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <form onSubmit={handleSave} className="space-y-3.5 p-6 text-xs">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <label className="block">
                  <span className="mb-1 block font-medium text-gray-700">
                    Vendor Name *
                  </span>
                  <input
                    required
                    type="text"
                    value={form.name}
                    onChange={(e) => setForm({ ...form, name: e.target.value })}
                    className="w-full rounded-lg border border-gray-200 px-3 py-2 text-sm"
                  />
                </label>
                <label className="block">
                  <span className="mb-1 block font-medium text-gray-700">
                    Aliases (comma-separated)
                  </span>
                  <input
                    type="text"
                    value={form.aliases}
                    onChange={(e) =>
                      setForm({ ...form, aliases: e.target.value })
                    }
                    className="w-full rounded-lg border border-gray-200 px-3 py-2 text-sm"
                  />
                </label>
              </div>

              <label className="block">
                <span className="mb-1 block font-medium text-gray-700">
                  Approved Domains * (comma-separated)
                </span>
                <input
                  required
                  type="text"
                  placeholder="apexcloud.de, billing.apexcloud.de"
                  value={form.approved_domains}
                  onChange={(e) =>
                    setForm({ ...form, approved_domains: e.target.value })
                  }
                  className="w-full rounded-lg border border-gray-200 px-3 py-2 font-mono text-sm"
                />
              </label>

              <label className="block">
                <span className="mb-1 block font-medium text-gray-700">
                  Verified IBANs (comma-separated, ISO 7064 Mod-97 validated)
                </span>
                <input
                  type="text"
                  placeholder="DE89370400440532013000"
                  value={form.verified_ibans}
                  onChange={(e) =>
                    setForm({ ...form, verified_ibans: e.target.value })
                  }
                  className="w-full rounded-lg border border-gray-200 px-3 py-2 font-mono text-sm"
                />
              </label>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <label className="block">
                  <span className="mb-1 block font-medium text-gray-700">
                    Primary Contact Name *
                  </span>
                  <input
                    required
                    type="text"
                    value={form.primary_contact_name}
                    onChange={(e) =>
                      setForm({ ...form, primary_contact_name: e.target.value })
                    }
                    className="w-full rounded-lg border border-gray-200 px-3 py-2 text-sm"
                  />
                </label>
                <label className="block">
                  <span className="mb-1 block font-medium text-gray-700">
                    Primary Contact Email *
                  </span>
                  <input
                    required
                    type="email"
                    value={form.primary_contact_email}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        primary_contact_email: e.target.value,
                      })
                    }
                    className="w-full rounded-lg border border-gray-200 px-3 py-2 font-mono text-sm"
                  />
                </label>
                <label className="block">
                  <span className="mb-1 block font-medium text-gray-700">
                    Contact Phone
                  </span>
                  <input
                    type="text"
                    value={form.primary_contact_phone}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        primary_contact_phone: e.target.value,
                      })
                    }
                    className="w-full rounded-lg border border-gray-200 px-3 py-2 text-sm"
                  />
                </label>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <label className="block">
                  <span className="mb-1 block font-medium text-gray-700">
                    Risk Tier
                  </span>
                  <select
                    value={form.risk_tier}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        risk_tier: e.target.value as RiskLevel,
                      })
                    }
                    className="w-full rounded-lg border border-gray-200 px-3 py-2 text-sm"
                  >
                    <option value="low">Low</option>
                    <option value="medium">Medium</option>
                    <option value="high">High</option>
                    <option value="critical">Critical</option>
                  </select>
                </label>
                <label className="block">
                  <span className="mb-1 block font-medium text-gray-700">
                    Auto-Approve Amount Ceiling
                  </span>
                  <input
                    type="number"
                    min={0}
                    value={form.max_auto_approve_amount}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        max_auto_approve_amount: e.target.value,
                      })
                    }
                    className="w-full rounded-lg border border-gray-200 px-3 py-2 text-sm"
                  />
                </label>
              </div>

              {error && (
                <div className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-red-700">
                  {error}
                </div>
              )}

              <div className="flex justify-end gap-2 border-t border-gray-100 pt-4">
                <button
                  type="button"
                  onClick={() => setModalOpen(false)}
                  className="rounded-lg border border-gray-200 px-4 py-2 font-medium text-gray-700 hover:bg-gray-50"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="rounded-lg bg-gray-900 px-4 py-2 font-medium text-white hover:bg-gray-800 disabled:opacity-50"
                >
                  {saving ? "Saving..." : "Save Vendor"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </FadeContent>
  );
}
