import { NextRequest, NextResponse } from "next/server";
import { requireAuth } from "@/lib/auth";

export async function GET(req: NextRequest) {
  const auth = await requireAuth(req);
  if (!auth.ok) return auth.response;

  const isProd =
    process.env.VERCEL_ENV === "production" ||
    (process.env.NODE_ENV === "production" && !process.env.VERCEL_ENV);

  return NextResponse.json({
    user: auth.user,
    demo_seeding_enabled:
      !isProd && process.env.PHASEGUARD_DEMO_MODE === "true",
  });
}
