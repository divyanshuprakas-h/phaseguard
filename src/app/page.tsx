import {
  getOverviewMetrics,
  listEmails,
  listExecutives,
  listVendors,
} from "@/lib/db";
import { PhaseGuardApp } from "@/components/phaseguard/PhaseGuardApp";

export const dynamic = "force-dynamic";

export default async function HomePage() {
  const [metrics, emails, vendors, executives] = await Promise.all([
    getOverviewMetrics(),
    listEmails({ limit: 150 }),
    listVendors(),
    listExecutives(),
  ]);

  return (
    <PhaseGuardApp
      initialMetrics={metrics}
      initialEmails={emails}
      initialVendors={vendors}
      initialExecutives={executives}
    />
  );
}
