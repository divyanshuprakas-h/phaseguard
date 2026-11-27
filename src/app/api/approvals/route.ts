import { NextResponse } from "next/server";
import { listEmails } from "@/lib/db";

export async function GET() {
  try {
    const pending = await listEmails({ decision: "pending_review", limit: 100 });
    return NextResponse.json({ approvals: pending });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to load approvals" },
      { status: 500 }
    );
  }
}
