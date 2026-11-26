import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { processEmailThroughPhaseGuard } from "@/lib/pipeline/orchestrator";

const AnalyzeSchema = z.object({
  message_id: z.string().optional(),
  sender_name: z.string().optional(),
  sender_email: z.string().email(),
  reply_to_email: z.string().optional(),
  auth_results: z
    .object({
      spf: z.enum(["pass", "fail", "softfail", "neutral", "none"]).optional(),
      dkim: z.enum(["pass", "fail", "none"]).optional(),
      dmarc: z.enum(["pass", "fail", "none"]).optional(),
    })
    .optional(),
  subject: z.string().min(1),
  body_text: z.string().min(1),
  received_at: z.string().optional(),
  source: z.string().optional(),
  ground_truth_label: z.enum(["legitimate", "threat"]).nullable().optional(),
  allow_duplicate: z.boolean().optional(),
});

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const parsed = AnalyzeSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Invalid email payload", details: parsed.error.flatten() },
        { status: 400 }
      );
    }

    const result = await processEmailThroughPhaseGuard(parsed.data, {
      allowDuplicate: parsed.data.allow_duplicate,
    });

    return NextResponse.json(result, {
      status: result.deduplicated ? 200 : 201,
    });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Analysis failed" },
      { status: 500 }
    );
  }
}
