# PhaseGuard — Autonomous AI-Powered BEC & Vendor Impersonation Defense

PhaseGuard is an autonomous 4-phase email security defense platform built with **Next.js**, **React Bits (`@react-bits` / `reactbits.dev`)**, **Neon Lakebase Postgres**, **Multi-Provider AI Cross-Model Reflection**, **n8n Automation Workflows**, **IMAP Ingestion**, and **Slack Security Alerts**.

## Four-Phase Security Pipeline

1. **Phase 1 — Deduplication & AI Extraction**: SHA-256 content hashing + `Message-ID` lookup against Neon Postgres prevents duplicate processing; AI Model A + deterministic financial/IBAN regex extractors capture claimed vendor, executive names, invoice numbers, amounts, IBANs, and social engineering cues.
2. **Phase 2 — Deterministic Entity Disambiguation**: Verifies sender/reply-to domains against the Neon `vendors` and `executives` registry using Damerau-Levenshtein edit distance, Unicode/digit homoglyph normalization, free webmail checks, and ISO 7064 Mod-97 IBAN checksum + verified IBAN comparison.
3. **Phase 3 — Cross-Model Reflection Loop**: AI Model B performs an independent adversarial audit of Model A's extraction alongside Phase 2 deterministic evidence, resolving false positives and calibrating the final risk score (`0–100`).
4. **Phase 4 — Autonomous Policy & Action**: Routes emails into `verified`, `suspicious`, `quarantined`, or `pending_review`, persists full audit logs in Neon Postgres, sends Slack Block Kit alerts, and fires outbound n8n webhooks.

## React Bits (`reactbits.dev`) Integration

Configured via `components.json`:
```json
{
  "registries": {
    "@react-bits": "https://reactbits.dev/r/{name}.json"
  }
