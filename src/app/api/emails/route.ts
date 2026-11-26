import { NextRequest, NextResponse } from "next/server";
import { listEmails } from "@/lib/db";

export async function GET(req: NextRequest) {
  try {
    const { searchParams } = new URL(req.url);
    const decision = searchParams.get("decision") ?? "all";
    const search = searchParams.get("search") ?? "";
    const limit = Number(searchParams.get("limit") ?? 100);

    const emails = await listEmails({ decision, search, limit });
    return NextResponse.json({ emails });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to fetch emails" },
      { status: 500 }
    );
  }
}
