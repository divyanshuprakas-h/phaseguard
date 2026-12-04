import { getServerSessionUser } from "@/lib/auth";
import {
  countUsers,
  getOverviewMetrics,
  listEmails,
  listExecutives,
  listPendingApprovals,
  listVendors,
} from "@/lib/db";
import { LoginView } from "@/components/phaseguard/LoginView";
import { PhaseGuardApp } from "@/components/phaseguard/PhaseGuardApp";

export const dynamic = "force-dynamic";

export default async function HomePage() {
  const user = await getServerSessionUser();

  if (!user) {
    let totalUsers = 0;
    try {
      totalUsers = await countUsers();
    } catch {
      totalUsers = 0;
    }
    const envAdminConfigured = Boolean(
      process.env.PHASEGUARD_ADMIN_EMAIL?.trim() &&
        (process.env.PHASEGUARD_ADMIN_PASSWORD?.length ?? 0) >= 12
    );
    return <LoginView authReady={totalUsers > 0 || envAdminConfigured} />;
  }

  const [metrics, emails, pendingApprovals, vendors, executives] = await Promise.all([
    getOverviewMetrics(),
    listEmails({ limit: 150 }),
    listPendingApprovals(),
    listVendors(),
    listExecutives(),
  ]);

  const isProd =
    process.env.VERCEL_ENV === "production" ||
    (process.env.NODE_ENV === "production" && !process.env.VERCEL_ENV);
  const demoSeedingEnabled =
    user.role === "security_admin" &&
    !isProd &&
    process.env.PHASEGUARD_DEMO_MODE === "true";

  return (
    <PhaseGuardApp
      currentUser={user}
      demoSeedingEnabled={demoSeedingEnabled}
      initialMetrics={metrics}
      initialEmails={emails}
      initialPendingApprovals={pendingApprovals}
      initialVendors={vendors}
      initialExecutives={executives}
    />
  );
}
