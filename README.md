# PhaseGuard - Autonomous AI-Powered BEC & Vendor Impersonation Defense

PhaseGuard is an autonomous 4-phase email security defense platform built with **Next.js**, **React Bits (`@react-bits` / `reactbits.dev`)**, **Neon Lakebase Postgres**, **Multi-Provider AI Cross-Model Reflection**, **n8n Automation Workflows**, **IMAP Ingestion**, and **Slack Security Alerts**.

## Key Features

- **Real-time BEC & Vendor Impersonation Detection**: Detects lookalike domains, Unicode/digit homoglyph spoofing, and unauthorized bank/IBAN change requests.
- **Deterministic + AI Hybrid Verification**: Combines ISO 7064 Mod-97 IBAN checksums and Damerau-Levenshtein domain distance with dual-model AI adversarial reflection.
- **Automated Triage & Human-in-the-Loop**: Routes emails into `verified`, `suspicious`, `quarantined`, or `pending_review` with Slack Block Kit approval workflows.
- **Full Audit Trail**: Persists deduplication hashes, extraction evidence, and policy decisions in Neon Postgres.

## Four-Phase Security Pipeline

1. **Phase 1: Deduplication & AI Extraction**: SHA-256 content hashing + `Message-ID` lookup against Neon Postgres prevents duplicate processing; AI Model A + deterministic financial/IBAN regex extractors capture claimed vendor, executive names, invoice numbers, amounts, IBANs, and social engineering cues.
2. **Phase 2: Deterministic Entity Disambiguation**: Verifies sender/reply-to domains against the Neon `vendors` and `executives` registry using Damerau-Levenshtein edit distance, Unicode/digit homoglyph normalization, free webmail checks, and ISO 7064 Mod-97 IBAN checksum + verified IBAN comparison.
3. **Phase 3: Cross-Model Reflection Loop**: AI Model B performs an independent adversarial audit of Model A's extraction alongside Phase 2 deterministic evidence, resolving false positives and calibrating the final risk score (`0-100`).
4. **Phase 4: Autonomous Policy & Action**: Routes emails into `verified`, `suspicious`, `quarantined`, or `pending_review`, persists full audit logs in Neon Postgres, sends Slack Block Kit alerts, and fires outbound n8n webhooks.

## React Bits (`reactbits.dev`) Integration

Configured via `components.json`:
```json
{
  "registries": {
    "@react-bits": "https://reactbits.dev/r/{name}.json"
  }
}
```
And `.vscode/mcp.json` (`shadcn@latest mcp`) for pulling additional React Bits components.

## Running Locally

```bash
npm install
npm run dev
```

Configure optional keys in `.env.local` or in the **n8n & Slack** UI tab:
- `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY` (or Neon AI Gateway credits)
- `SLACK_WEBHOOK_URL` or `SLACK_BOT_TOKEN`
- `N8N_WEBHOOK_URL` and `N8N_WEBHOOK_SECRET`
- `IMAP_HOST`, `IMAP_USER`, `IMAP_PASS`

Import the ready-to-run workflows from `public/n8n/` into your n8n instance:
- `phaseguard-email-ingestion-workflow.json`
- `phaseguard-slack-approval-workflow.json`
