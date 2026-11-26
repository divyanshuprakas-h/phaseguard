import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  insertAuditLog,
  listExecutives,
  listVendors,
  queryRows,
} from "@/lib/db";
import { normalizeIban, validateIbanChecksum } from "@/lib/security/iban";

const CreateVendorSchema = z.object({
  name: z.string().min(2),
  aliases: z.array(z.string()).default([]),
  approved_domains: z.array(z.string().min(3)).min(1),
  verified_ibans: z.array(z.string()).default([]),
  bank_details: z
    .object({
      bankName: z.string().optional(),
      swift: z.string().optional(),
      country: z.string().optional(),
    })
    .default({}),
  primary_contact_name: z.string().min(2),
  primary_contact_email: z.string().email(),
  primary_contact_phone: z.string().default(""),
  risk_tier: z.enum(["low", "medium", "high", "critical"]).default("medium"),
  max_auto_approve_amount: z.number().nonnegative().default(25000),
  notes: z.string().default(""),
});

export async function GET() {
  try {
    const [vendors, executives] = await Promise.all([
      listVendors(),
      listExecutives(),
    ]);
    return NextResponse.json({ vendors, executives });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to fetch vendors" },
      { status: 500 }
    );
  }
}

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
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
        {
          error: `Invalid IBAN Mod-97 checksum: ${invalidIbans.join(", ")}`,
        },
        { status: 400 }
      );
    }

    const [created] = await queryRows<{ id: string }>(
      `INSERT INTO vendors (
        name, aliases, approved_domains, verified_ibans, bank_details,
        primary_contact_name, primary_contact_email, primary_contact_phone,
        risk_tier, max_auto_approve_amount, notes
      ) VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10, $11)
      RETURNING id`,
      [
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

    await insertAuditLog(null, "vendor-admin", "vendor_created", {
      vendor_id: created.id,
      vendor_name: parsed.data.name,
      approved_domains: cleanDomains,
    });

    const vendors = await listVendors();
    const vendor = vendors.find((v) => v.id === created.id);
    return NextResponse.json({ vendor }, { status: 201 });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to create vendor" },
      { status: 500 }
    );
  }
}
