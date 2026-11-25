import { NextResponse } from "next/server";
import { queryRows } from "@/lib/db";

export async function GET() {
  try {
    const [row] = await queryRows<{ now: string }>(`SELECT NOW()::text AS now`);
    return NextResponse.json({
      status: "healthy",
      database: "neon_postgres",
      timestamp: row?.now,
      ai_gateway_configured: Boolean(
        process.env.NEON_AI_GATEWAY_BASE_URL && process.env.NEON_AI_GATEWAY_TOKEN
      ),
      providers: {
        openai: Boolean(process.env.OPENAI_API_KEY),
        anthropic: Boolean(process.env.ANTHROPIC_API_KEY),
        gemini: Boolean(process.env.GEMINI_API_KEY),
        neon_ai_gateway: Boolean(
          process.env.NEON_AI_GATEWAY_BASE_URL && process.env.NEON_AI_GATEWAY_TOKEN
        ),
      },
    });
  } catch (err) {
    return NextResponse.json(
      {
        status: "error",
        error: err instanceof Error ? err.message : "Database check failed",
      },
      { status: 500 }
    );
  }
}
