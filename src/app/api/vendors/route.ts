import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { requireAuth } from "@/lib/auth";
import {
  DEFAULT_TENANT_ID,
  insertAuditLog,
  listExecutives,
  listVendors,
  queryRows,
} from "@/lib/db";
import {
  InvalidJsonError,
  PayloadTooLargeError,
  readJsonBodyWithLimit,
} from "@/lib/security/http";
import { normalizeIban, validateIbanChecksum } from "@/lib/security/iban";
import { sanitizeSafeErrorMessage } from "@/lib/security/privacy";

const CreateVendorSchema = z.object({
  name: z.string().min(2).max(200),
  aliases: z.array(z.string().max(120)).max(25).default([]),
  approved_domains: z.array(z.string().min(3).max(253)).min(1).max(25),
  verified_ibans: z.array(z.string().max(40)).max(20).default([]),
  bank_details: z
    .object({
      bankName: z.string().max(120).optional(),
      swift: z.string().max(20).optional(),
      country: z.string().max(60).optional(),
    })
    .default({}),
  primary_contact_name: z.string().min(2).max(120),
  primary_contact_email: z.string().email().max(200),
  primary_contact_phone: z.string().max(40).default(""),
  risk_tier: z.enum(["low", "medium", "high", "critical"]).default("medium"),
  max_auto_approve_amount: z.number().nonnegative().default(25000),
  notes: z.string().max(1000).default(""),
});

export async function GET(req: NextRequest) {
  const auth = await requireAuth(req, [
    "security_admin",
    "security_analyst",
    "approver",
  ]);
  if (!auth.ok) return auth.response;

  try {
    const [vendors, executives] = await Promise.all([
      listVendors(),
      listExecutives(),
    ]);
    return NextResponse.json({ vendors, executives });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "Failed to fetch vendors") },
      { status: 500 }
    );
  }
}

export async function POST(req: NextRequest) {
  const auth = await requireAuth(req, ["security_admin"]);
  if (!auth.ok) return auth.response;

  try {
    const body = await readJsonBodyWithLimit(req, 64 * 1024);
    const parsed = CreateVendorSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Validation failed", details: parsed.error.flatten() },
        { status: 400 }
      );
    }

    const cleanDomains = parsed.data.approved_domains.map((d) =>
      d.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "")
    );
    const cleanIbans = parsed.data.verified_ibans
      .map((i) => normalizeIban(i))
      .filter(Boolean);

    const invalidIbans = cleanIbans.filter((i) => !validateIbanChecksum(i));
    if (invalidIbans.length > 0) {
      return NextResponse.json(
        { error: "One or more supplied IBANs failed ISO 7064 Mod-97 validation." },
        { status: 400 }
      );
    }

    const [created] = await queryRows<{ id: string }>(
      `INSERT INTO vendors (
        tenant_id, name, aliases, approved_domains, verified_ibans, bank_details,
        primary_contact_name, primary_contact_email, primary_contact_phone,
        risk_tier, max_auto_approve_amount, notes
      ) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10, $11, $12)
      RETURNING id`,
      [
        DEFAULT_TENANT_ID,
        parsed.data.name.trim(),
        parsed.data.aliases.map((a) => a.trim()).filter(Boolean),
        cleanDomains,
        cleanIbans,
        JSON.stringify(parsed.data.bank_details),
        parsed.data.primary_contact_name.trim(),
        parsed.data.primary_contact_email.trim().toLowerCase(),
        parsed.data.primary_contact_phone.trim(),
        parsed.data.risk_tier,
        parsed.data.max_auto_approve_amount,
        parsed.data.notes.trim(),
      ]
    );

    await insertAuditLog(null, auth.user.id, "vendor_created", {
      actor_email: auth.user.email,
      vendor_id: created.id,
      vendor_name: parsed.data.name,
      approved_domains: cleanDomains,
    });

    const vendors = await listVendors();
    const vendor = vendors.find((v) => v.id === created.id);
    return NextResponse.json({ vendor }, { status: 201 });
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return NextResponse.json({ error: err.message }, { status: 413 });
    }
    if (err instanceof InvalidJsonError) {
      return NextResponse.json({ error: err.message }, { status: 400 });
    }
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "Failed to create vendor") },
      { status: 500 }
    );
  }
}
