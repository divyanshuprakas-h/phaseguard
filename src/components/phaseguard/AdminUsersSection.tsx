"use client";

import { useEffect, useState } from "react";
import { Shield, Trash2, UserPlus, Users } from "lucide-react";
import FadeContent from "@/components/FadeContent";
import type { AuthUser, UserRole } from "@/lib/types";

export function AdminUsersSection({
  currentUser,
  onPurged,
}: {
  currentUser: AuthUser;
  onPurged: () => Promise<void>;
}) {
  const [users, setUsers] = useState<AuthUser[]>([]);
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [role, setRole] = useState<UserRole>("security_analyst");
  const [password, setPassword] = useState("");
  const [creating, setCreating] = useState(false);
  const [purging, setPurging] = useState(false);
  const [status, setStatus] = useState<string | null>(null);

  const loadUsers = async () => {
    const res = await fetch("/api/admin/users");
    if (!res.ok) return;
    const data = await res.json();
    if (data.users) setUsers(data.users);
  };

  useEffect(() => {
    void loadUsers();
  }, []);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreating(true);
    setStatus(null);
    try {
      const res = await fetch("/api/admin/users", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email,
          name,
          role,
          password,
          is_approved: true,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Failed to create user");
      setEmail("");
      setName("");
      setPassword("");
      setStatus(`Provisioned ${data.user.email} (${data.user.role}).`);
      await loadUsers();
    } catch (err) {
      setStatus(err instanceof Error ? err.message : "Failed to create user");
    } finally {
      setCreating(false);
    }
  };

  const handleUpdateUser = async (
    id: string,
    patch: Partial<Pick<AuthUser, "role" | "is_approved" | "is_active">>
  ) => {
    setStatus(null);
    const res = await fetch("/api/admin/users", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id, ...patch }),
    });
    const data = await res.json();
    if (!res.ok) {
      setStatus(data.error || "Update failed");
      return;
    }
    setStatus("User permissions updated.");
    await loadUsers();
  };

  const handleRetentionPurge = async () => {
    setPurging(true);
    setStatus(null);
    try {
      const res = await fetch("/api/admin/retention", { method: "POST" });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Retention purge failed");
      setStatus(
        `Retention purge complete (${data.retention_days}d window): deleted ${data.deleted_emails} expired email(s) and ${data.deleted_audit_logs} old audit log(s).`
      );
      await onPurged();
    } catch (err) {
      setStatus(err instanceof Error ? err.message : "Retention purge failed");
    } finally {
      setPurging(false);
    }
  };

  return (
    <FadeContent trigger="mount" duration={0.4} className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-gray-200 bg-white px-5 py-4">
        <div className="flex items-center gap-2.5">
          <Users className="h-4 w-4 text-gray-600" />
          <div>
            <h2 className="text-sm font-semibold text-gray-900">
              Access Control &amp; Data Retention
            </h2>
            <p className="text-xs text-gray-500">
              Manage single-tenant roles (Admin, Analyst, Approver) and enforce
              retention cleanup.
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={handleRetentionPurge}
          disabled={purging}
          className="inline-flex items-center gap-1.5 rounded-lg border border-red-200 bg-red-50 px-3 py-1.5 text-xs font-medium text-red-700 hover:bg-red-100 disabled:opacity-50"
        >
          <Trash2 className="h-3.5 w-3.5" />
          {purging ? "Purging..." : "Run Retention Purge"}
        </button>
      </div>

      {status && (
        <div className="rounded-xl border border-gray-200 bg-white px-4 py-3 text-xs font-medium text-gray-800">
          {status}
        </div>
      )}

      <div className="rounded-xl border border-gray-200 bg-white p-5">
        <h3 className="flex items-center gap-1.5 text-sm font-semibold text-gray-900">
          <UserPlus className="h-4 w-4 text-gray-500" />
          Provision Approved User
        </h3>
        <form
          onSubmit={handleCreate}
          className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-5"
        >
          <input
            type="text"
            required
            placeholder="Full Name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="rounded-lg border border-gray-200 px-3 py-2 text-xs"
          />
          <input
            type="email"
            required
            placeholder="Corporate Email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="rounded-lg border border-gray-200 px-3 py-2 font-mono text-xs"
          />
          <select
            value={role}
            onChange={(e) => setRole(e.target.value as UserRole)}
            className="rounded-lg border border-gray-200 px-3 py-2 text-xs"
          >
            <option value="security_analyst">Security Analyst</option>
            <option value="approver">Approver</option>
            <option value="security_admin">Security Admin</option>
          </select>
          <input
            type="password"
            required
            minLength={12}
            placeholder="Password (>= 12 chars)"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="rounded-lg border border-gray-200 px-3 py-2 text-xs"
          />
          <button
            type="submit"
            disabled={creating}
            className="rounded-lg bg-gray-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-gray-800 disabled:opacity-50"
          >
            {creating ? "Creating..." : "Create User"}
          </button>
        </form>
      </div>

      <div className="overflow-hidden rounded-xl border border-gray-200 bg-white">
        <table className="w-full border-collapse text-left text-xs">
          <thead>
            <tr className="border-b border-gray-200 bg-gray-50 text-[11px] font-semibold uppercase tracking-wider text-gray-500">
              <th className="px-4 py-3">User</th>
              <th className="px-4 py-3">Role</th>
              <th className="px-4 py-3">Approval</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-100">
            {users.map((u) => {
              const isSelf = u.id === currentUser.id;
              return (
                <tr key={u.id}>
                  <td className="px-4 py-3">
                    <div className="font-medium text-gray-900">{u.name}</div>
                    <div className="font-mono text-[11px] text-gray-500">
                      {u.email}
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <select
                      disabled={isSelf}
                      value={u.role}
                      onChange={(e) =>
                        void handleUpdateUser(u.id, {
                          role: e.target.value as UserRole,
                        })
                      }
                      className="rounded border border-gray-200 bg-white px-2 py-1 text-xs disabled:opacity-60"
                    >
                      <option value="security_admin">security_admin</option>
                      <option value="security_analyst">security_analyst</option>
                      <option value="approver">approver</option>
                    </select>
                  </td>
                  <td className="px-4 py-3">
                    <span
                      className={`inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-medium ${
                        u.is_approved
                          ? "bg-emerald-50 text-emerald-700"
                          : "bg-amber-50 text-amber-800"
                      }`}
                    >
                      <Shield className="h-3 w-3" />
                      {u.is_approved ? "Approved" : "Pending"}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    <span
                      className={`rounded px-2 py-0.5 text-[11px] font-medium ${
                        u.is_active
                          ? "bg-gray-100 text-gray-800"
                          : "bg-red-50 text-red-700"
                      }`}
                    >
                      {u.is_active ? "Active" : "Disabled"}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    {!isSelf && (
                      <div className="flex gap-2">
                        {!u.is_approved && (
                          <button
                            type="button"
                            onClick={() =>
                              void handleUpdateUser(u.id, { is_approved: true })
                            }
                            className="rounded border border-emerald-200 bg-emerald-50 px-2 py-1 text-[11px] font-medium text-emerald-700"
                          >
                            Approve
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() =>
                            void handleUpdateUser(u.id, {
                              is_active: !u.is_active,
                            })
                          }
                          className="rounded border border-gray-200 bg-white px-2 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-50"
                        >
                          {u.is_active ? "Disable" : "Enable"}
                        </button>
                      </div>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </FadeContent>
  );
}
