"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Loader2, Lock, Shield } from "lucide-react";

export function LoginView({ authReady }: { authReady: boolean }) {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || "Sign-in failed");
      }
      router.refresh();
      window.location.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sign-in failed");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#f8f9fb] p-4 text-[#111827]">
      <div className="w-full max-w-md rounded-2xl border border-gray-200 bg-white p-8 shadow-sm">
        <div className="flex items-center gap-3 border-b border-gray-100 pb-5">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gray-900 text-white">
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-base font-semibold tracking-tight text-gray-900">
              PhaseGuard Security Console
            </h1>
            <p className="text-xs text-gray-500">
              Single-tenant BEC &amp; Vendor Defense · Sign in required
            </p>
          </div>
        </div>

        {!authReady && (
          <div className="mt-5 rounded-xl border border-amber-200 bg-amber-50 p-3.5 text-xs leading-relaxed text-amber-900">
            <strong>Initial admin setup required:</strong> Configure{" "}
            <code className="rounded bg-amber-100 px-1 py-0.5 font-mono">
              PHASEGUARD_ADMIN_EMAIL
            </code>{" "}
            and{" "}
            <code className="rounded bg-amber-100 px-1 py-0.5 font-mono">
              PHASEGUARD_ADMIN_PASSWORD
            </code>{" "}
            (&ge; 12 characters) in your deployment environment variables, or
            provision an initial user via{" "}
            <code className="rounded bg-amber-100 px-1 py-0.5 font-mono">
              scripts/provision-user.ts
            </code>
            .
          </div>
        )}

        <form onSubmit={handleSubmit} className="mt-6 space-y-4">
          <label className="block">
            <span className="mb-1.5 block text-xs font-medium text-gray-700">
              Corporate Email
            </span>
            <input
              type="email"
              required
              autoComplete="email"
              placeholder="admin@company.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full rounded-lg border border-gray-200 bg-white px-3.5 py-2.5 text-sm text-gray-900 focus:border-gray-400 focus:outline-none"
            />
          </label>

          <label className="block">
            <span className="mb-1.5 block text-xs font-medium text-gray-700">
              Password
            </span>
            <input
              type="password"
              required
              autoComplete="current-password"
              placeholder="Enter your password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full rounded-lg border border-gray-200 bg-white px-3.5 py-2.5 text-sm text-gray-900 focus:border-gray-400 focus:outline-none"
            />
          </label>

          {error && (
            <div className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="flex w-full items-center justify-center gap-2 rounded-lg bg-gray-900 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-gray-800 disabled:opacity-50"
          >
            {submitting ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                Verifying Session...
              </>
            ) : (
              <>
                <Lock className="h-4 w-4" />
                Sign In to PhaseGuard
              </>
            )}
          </button>
        </form>

        <p className="mt-5 border-t border-gray-100 pt-4 text-[11px] leading-relaxed text-gray-500">
          Access is restricted to administrator-approved accounts. Roles
          enforced server-side: Security Administrator, Security Analyst, and
          Approver.
        </p>
      </div>
    </div>
  );
}
