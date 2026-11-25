import { getIntegrationConfig, insertAuditLog } from "../db";
import type { EmailRecord, IncomingEmailInput } from "../types";
import { runPhase1DeduplicationAndExtraction } from "./phase1";
import { runPhase2EntityDisambiguation } from "./phase2";
import { runPhase3CrossModelReflection } from "./phase3";
import { runPhase4PolicyAndAction } from "./phase4";

export interface PipelineExecutionResult {
  deduplicated: boolean;
  email: EmailRecord;
}

export async function processEmailThroughPhaseGuard(
  input: IncomingEmailInput,
  options?: { allowDuplicate?: boolean }
): Promise<PipelineExecutionResult> {
  const startedAtMs = Date.now();
  const config = await getIntegrationConfig();

  // Phase 1: Deduplication & AI Model A Extraction
  const phase1 = await runPhase1DeduplicationAndExtraction(
    input,
    config.model_a,
    options
  );

  if (phase1.is_duplicate && phase1.existing_email) {
    await insertAuditLog(
      phase1.existing_email.id,
      "phase1-deduplicator",
      "duplicate_suppressed",
      {
        message_id: phase1.message_id,
        content_hash: phase1.content_hash,
        source: input.source ?? "webhook",
      }
    );
    return {
      deduplicated: true,
      email: phase1.existing_email,
    };
  }

  // Phase 2: Deterministic Entity Disambiguation
  const phase2 = await runPhase2EntityDisambiguation(phase1);

  // Phase 3: Cross-Model Reflection Loop (AI Model B)
  const modelB = await runPhase3CrossModelReflection(
    input,
    phase1,
    phase2,
    config.model_b
  );

  // Phase 4: Autonomous Policy & Action
  const email = await runPhase4PolicyAndAction({
    input,
    phase1,
    phase2,
    modelB,
    config,
    startedAtMs,
  });

  return {
    deduplicated: false,
    email,
  };
}
