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
  options?: { allowDuplicate?: boolean; allowGroundTruthOverride?: boolean }
): Promise<PipelineExecutionResult> {
  const startedAtMs = Date.now();
  const config = await getIntegrationConfig();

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

  const phase2 = await runPhase2EntityDisambiguation(phase1, {
    subject: input.subject,
    body_text: input.body_text,
    html_body: input.html_body,
    attachments: input.attachments,
  });

  const modelB = await runPhase3CrossModelReflection(
    input,
    phase1,
    phase2,
    config.model_b
  );

  const persisted = await runPhase4PolicyAndAction({
    input,
    phase1,
    phase2,
    modelB,
    config,
    startedAtMs,
    allowGroundTruthOverride: options?.allowGroundTruthOverride,
  });

  return {
    deduplicated: persisted.deduplicatedOnInsert,
    email: persisted.email,
  };
}
