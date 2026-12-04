# PhaseGuard - Autonomous AI-Powered BEC & Vendor Impersonation Defense

PhaseGuard is a single-tenant Business Email Compromise (BEC) and vendor impersonation defense platform built with **Next.js (App Router)**, **TypeScript**, **Neon Postgres**, **Multi-Provider AI Reflection**, **n8n Automation**, **IMAP TLS Ingestion**, and **Slack Alerts**.

## Authentication & Role-Based Access Control (RBAC)

- **Server-verified sessions**: Passwords are salted and hashed with `scrypt` (`timingSafeEqual` verification). Sessions use opaque 32-byte tokens stored SHA-256 hashed in the Postgres `sessions` table and delivered via `HttpOnly`, `SameSite=Lax`, `Secure` cookies.
- **Single-tenant boundary**: All user, email, vendor, executive, and audit records are scoped to `tenant_id = 'default'`. Unapproved (`is_approved = false`) or disabled (`is_active = false`) accounts are rejected (`403`).
- **Roles enforced on every API route**:
  - `security_admin`: Manage users/roles/approvals, integration settings, IMAP sync, Slack test, vendor/executive registries, retention purge, and read/analyze/approve.
  - `security_analyst`: View telemetry/emails/vendors, submit manual email analysis, and label ground-truth outcomes (audited).
  - `approver`: View pending approvals and atomically approve/release or reject/quarantine pending items (actor ID derived strictly from session).

## Key Features

- **Real-time BEC & Vendor Impersonation Detection**: Detects lookalike domains, Unicode/digit homoglyph spoofing, and unauthorized bank/IBAN change requests.
- **Deterministic + AI Hybrid Verification**: Combines ISO 7064 Mod-97 IBAN checksums and Damerau-Levenshtein domain distance with dual-model AI adversarial reflection.
- **Automated Triage & Human-in-the-Loop**: Routes emails into `verified`, `suspicious`, `quarantined`, or `pending_review` with Slack Block Kit approval workflows.
- **Full Audit Trail**: Persists deduplication hashes, extraction evidence, and policy decisions in Neon Postgres.

## Four-Phase Security Pipeline

1. **Phase 1 — Deduplication, Redaction & AI Extraction**: SHA-256 normalized content hash + `Message-ID` idempotency against Neon Postgres; deterministic financial/IBAN extraction runs prior to AI redaction; Model A JSON output is strictly validated with Zod and falls back deterministically if malformed.
2. **Phase 2 — Deterministic Entity, URL & Attachment Forensics**: Checks sender/reply-to domains against `vendors` and `executives` using Damerau-Levenshtein distance, homoglyph normalization, free-webmail checks, ISO 7064 Mod-97 IBAN verification, static URL inspection (IP hosts, shorteners, punycode, lookalike URLs, `href` mismatches), and attachment metadata/double-extension rules. External URL reputation APIs and AV malware engines are clearly reported as `unavailable_not_configured` unless integrated.
3. **Phase 3 — Cross-Model Reflection Audit**: Model B output is Zod-validated, clamped, and guarded so deterministic threats (executive impersonation, lookalike domains, IBAN mismatches, dangerous attachments) can never be downgraded by AI leniency. Cross-model independence is reported accurately (`independent_live` vs `single_provider_or_same_family` vs `deterministic_fallback`).
4. **Phase 4 — Atomic Policy, Privacy-Safe Alerts & Audit**: Routes emails idempotently (`ON CONFLICT DO NOTHING`), sends minimal metadata alerts to Slack/n8n by default (raw content opt-in only), and logs all actions with actor IDs.

## Email Authentication Evidence Boundary

- **Manual submissions** (`/api/emails/analyze`) always record authentication evidence as `unverified_manual` (`SPF/DKIM/DMARC: unverified`). Callers cannot self-assert `pass`.
- **IMAP ingestion**: Configure `TRUSTED_AUTH_GATEWAY_HOSTS` (comma-separated `authserv-id` hostnames of your trusted receiving MX, e.g., `mx.google.com,protection.outlook.com`). Only top-most `Authentication-Results` headers emitted by a configured trusted gateway host are marked `gateway_verified`; others are marked `scanner_supplied` and do not receive trust bonuses.
- **n8n webhook ingestion** (`/api/webhooks/n8n/ingest`): Requires `N8N_WEBHOOK_SECRET` (>= 32 random chars; fails closed if missing or weak/default). Authentication results are marked `gateway_verified` only when `N8N_TRUST_GATEWAY_AUTH=true` and `trusted_gateway_host` matches `TRUSTED_AUTH_GATEWAY_HOSTS`.

## AI Data Flow & Privacy Controls

- **Fields sent to AI providers (`src/lib/pipeline/phase1.ts`, `phase3.ts`)**: `sender_name`, `sender_email`, `reply_to_email`, `auth_results` status, redacted `subject` (max 300 chars), redacted `body_text` (max 6,000 chars), and deterministic verification flags.
- **Redaction before AI calls (`src/lib/security/privacy.ts`)**: Full IBANs are masked (`DE89 •••• •••• 3000`), payment card numbers and SSNs are replaced with `[REDACTED_*]`, and raw IBANs are omitted from Model B audit payloads.
- **Alerts & logs**: Slack and outbound n8n payloads omit raw email bodies and full IBANs by default (`include_raw_content_in_alerts = false`).
- **Retention**: Configured via `retention_days` (default `90`) in Integrations and executed via `POST /api/admin/retention` (or the Users & Retention admin UI) to purge non-pending emails and audit logs older than the retention window. Note: automatic scheduled execution requires configuring an external/Vercel cron hitting an authenticated admin trigger; manual purge is available directly in the admin console.

## Running Locally & Deploying

```bash
npm ci
npm run typecheck
npm run lint
npm test        # requires Node >= 22.6 for --experimental-strip-types
npm run build
```

Required production environment variables (configure via `.env.local` or Vercel Environment Variables):
- `DATABASE_URL`
- `PHASEGUARD_ADMIN_EMAIL` and `PHASEGUARD_ADMIN_PASSWORD` (>= 12 chars) for initial admin bootstrap
- `N8N_WEBHOOK_SECRET` (random >= 32 characters; never use `phaseguard-n8n-secret` or `change-me`)
- Optional: `NEON_AI_GATEWAY_BASE_URL` & `NEON_AI_GATEWAY_TOKEN`, or `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` / `GEMINI_API_KEY`
- Optional: `SLACK_WEBHOOK_URL` / `SLACK_BOT_TOKEN`, `N8N_WEBHOOK_URL`, `IMAP_HOST` / `IMAP_USER` / `IMAP_PASS`, `TRUSTED_AUTH_GATEWAY_HOSTS`
