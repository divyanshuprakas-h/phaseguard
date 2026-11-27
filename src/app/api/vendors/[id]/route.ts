import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { insertAuditLog, listVendors, queryRows } from "@/lib/db";
import { normalizeIban, validateIbanChecksum } from "@/lib/security/iban";

const UuidSchema = z.string().uuid();

const UpdateVendorSchema = z.object({
  name: z.string().min(2).optional(),
  aliases: z.array(z.string()).optional(),
  approved_domains: z.array(z.string().min(3)).min(1).optional(),
  verified_ibans: z.array(z.string()).optional(),
  bank_details: z
    .object({
      bankName: z.string().optional(),
      swift: z.string().optional(),
      country: z.string().optional(),
    })
    .optional(),
  primary_contact_name: z.string().min(2).optional(),
  primary_contact_email: z.string().email().optional(),
  primary_contact_phone: z.string().optional(),
  risk_tier: z.enum(["low", "medium", "high", "critical"]).optional(),
  max_auto_approve_amount: z.number().nonnegative().optional(),
  notes: z.string().optional(),
});

export async function PATCH(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await context.params;
    if (!UuidSchema.safeParse(id).success) {
      return NextResponse.json({ error: "Invalid vendor ID format" }, { status: 400 });
    }
    const body = await req.json();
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
        {
          error: `Invalid IBAN Mod-97 checksum: ${invalidIbans.join(", ")}`,
        },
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
      WHERE id = $12`,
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
      ]
    );

    await insertAuditLog(null, "vendor-admin", "vendor_updated", {
      vendor_id: id,
      vendor_name: parsed.data.name ?? existing.name,
    });

    const updatedList = await listVendors();
    return NextResponse.json({
      vendor: updatedList.find((v) => v.id === id),
    });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to update vendor" },
      { status: 500 }
    );
  }
}

export async function DELETE(
  _req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await context.params;
    if (!UuidSchema.safeParse(id).success) {
      return NextResponse.json({ error: "Invalid vendor ID format" }, { status: 400 });
    }
    await queryRows(`DELETE FROM vendors WHERE id = $1`, [id]);
    await insertAuditLog(null, "vendor-admin", "vendor_deleted", {
      vendor_id: id,
    });
    return NextResponse.json({ deleted: true, id });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to delete vendor" },
      { status: 500 }
    );
  }
}
