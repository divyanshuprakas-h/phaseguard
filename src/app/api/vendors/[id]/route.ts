import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { requireAuth } from "@/lib/auth";
import {
  DEFAULT_TENANT_ID,
  insertAuditLog,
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

const UuidSchema = z.string().uuid();

const UpdateVendorSchema = z.object({
  name: z.string().min(2).max(200).optional(),
  aliases: z.array(z.string().max(120)).max(25).optional(),
  approved_domains: z.array(z.string().min(3).max(253)).min(1).max(25).optional(),
  verified_ibans: z.array(z.string().max(40)).max(20).optional(),
  bank_details: z
    .object({
      bankName: z.string().max(120).optional(),
      swift: z.string().max(20).optional(),
      country: z.string().max(60).optional(),
    })
    .optional(),
  primary_contact_name: z.string().min(2).max(120).optional(),
  primary_contact_email: z.string().email().max(200).optional(),
  primary_contact_phone: z.string().max(40).optional(),
  risk_tier: z.enum(["low", "medium", "high", "critical"]).optional(),
  max_auto_approve_amount: z.number().nonnegative().optional(),
  notes: z.string().max(1000).optional(),
});

export async function PATCH(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const auth = await requireAuth(req, ["security_admin"]);
  if (!auth.ok) return auth.response;

  try {
    const { id } = await context.params;
    if (!UuidSchema.safeParse(id).success) {
      return NextResponse.json({ error: "Invalid vendor ID format" }, { status: 400 });
    }
    const body = await readJsonBodyWithLimit(req, 64 * 1024);
    const parsed = UpdateVendorSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Validation failed", details: parsed.error.flatten() },
        { status: 400 }
      );
    }

    const existingList = await listVendors();
    const existing = existingList.find((v) => v.id === id);
    if (!existing) {
      return NextResponse.json({ error: "Vendor not found" }, { status: 404 });
    }

    const cleanDomains = parsed.data.approved_domains
      ? parsed.data.approved_domains.map((d) =>
          d.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "")
        )
      : existing.approved_domains;

    const cleanIbans = parsed.data.verified_ibans
      ? parsed.data.verified_ibans.map((i) => normalizeIban(i)).filter(Boolean)
      : existing.verified_ibans;

    const invalidIbans = cleanIbans.filter((i) => !validateIbanChecksum(i));
    if (invalidIbans.length > 0) {
      return NextResponse.json(
        { error: "One or more supplied IBANs failed ISO 7064 Mod-97 validation." },
        { status: 400 }
      );
    }

    await queryRows(
      `UPDATE vendors SET
        name = $1,
        aliases = $2,
        approved_domains = $3,
        verified_ibans = $4,
        bank_details = $5::jsonb,
        primary_contact_name = $6,
        primary_contact_email = $7,
        primary_contact_phone = $8,
        risk_tier = $9,
        max_auto_approve_amount = $10,
        notes = $11,
        updated_at = NOW()
      WHERE id = $12 AND tenant_id = $13`,
      [
        parsed.data.name?.trim() ?? existing.name,
        parsed.data.aliases
          ? parsed.data.aliases.map((a) => a.trim()).filter(Boolean)
          : existing.aliases,
        cleanDomains,
        cleanIbans,
        JSON.stringify(parsed.data.bank_details ?? existing.bank_details),
        parsed.data.primary_contact_name?.trim() ?? existing.primary_contact_name,
        parsed.data.primary_contact_email?.trim().toLowerCase() ??
          existing.primary_contact_email,
        parsed.data.primary_contact_phone?.trim() ?? existing.primary_contact_phone,
        parsed.data.risk_tier ?? existing.risk_tier,
        parsed.data.max_auto_approve_amount ?? existing.max_auto_approve_amount,
        parsed.data.notes?.trim() ?? existing.notes,
        id,
        DEFAULT_TENANT_ID,
      ]
    );

    await insertAuditLog(null, auth.user.id, "vendor_updated", {
      actor_email: auth.user.email,
      vendor_id: id,
      vendor_name: parsed.data.name ?? existing.name,
    });

    const updatedList = await listVendors();
    return NextResponse.json({
      vendor: updatedList.find((v) => v.id === id),
    });
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return NextResponse.json({ error: err.message }, { status: 413 });
    }
    if (err instanceof InvalidJsonError) {
      return NextResponse.json({ error: err.message }, { status: 400 });
    }
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "Failed to update vendor") },
      { status: 500 }
    );
  }
}

export async function DELETE(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const auth = await requireAuth(req, ["security_admin"]);
  if (!auth.ok) return auth.response;

  try {
    const { id } = await context.params;
    if (!UuidSchema.safeParse(id).success) {
      return NextResponse.json({ error: "Invalid vendor ID format" }, { status: 400 });
    }
    const deleted = await queryRows<{ id: string }>(
      `DELETE FROM vendors WHERE id = $1 AND tenant_id = $2 RETURNING id`,
      [id, DEFAULT_TENANT_ID]
    );
    if (!deleted[0]) {
      return NextResponse.json({ error: "Vendor not found" }, { status: 404 });
    }
    await insertAuditLog(null, auth.user.id, "vendor_deleted", {
      actor_email: auth.user.email,
      vendor_id: id,
    });
    return NextResponse.json({ deleted: true, id });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizeSafeErrorMessage(err, "Failed to delete vendor") },
      { status: 500 }
    );
  }
}
