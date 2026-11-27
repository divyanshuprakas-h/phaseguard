import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { insertAuditLog, listExecutives, queryRows } from "@/lib/db";

const UuidSchema = z.string().uuid();

const CreateExecutiveSchema = z.object({
  name: z.string().min(2),
  title: z.string().min(2),
  official_email: z.string().email(),
  department: z.string().default("Executive"),
});

export async function GET() {
  try {
    const executives = await listExecutives();
    return NextResponse.json({ executives });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to fetch executives" },
      { status: 500 }
    );
  }
}

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const parsed = CreateExecutiveSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Invalid executive fields", details: parsed.error.flatten() },
        { status: 400 }
      );
    }

    const [created] = await queryRows<{ id: string }>(
      `INSERT INTO executives (name, title, official_email, department)
       VALUES ($1, $2, $3, $4)
       RETURNING *`,
      [
        parsed.data.name.trim(),
        parsed.data.title.trim(),
        parsed.data.official_email.trim().toLowerCase(),
        parsed.data.department.trim(),
      ]
    );
    await insertAuditLog(null, "vendor-admin", "executive_added", {
      executive_id: created.id,
      official_email: parsed.data.official_email.trim().toLowerCase(),
    });
    return NextResponse.json({ executive: created }, { status: 201 });
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Failed to add executive";
    const status = msg.toLowerCase().includes("duplicate") || msg.includes("23505") ? 409 : 500;
    return NextResponse.json(
      { error: status === 409 ? "An executive with that email already exists." : msg },
      { status }
    );
  }
}

export async function DELETE(req: NextRequest) {
  try {
    const { searchParams } = new URL(req.url);
    const id = searchParams.get("id");
    if (!id || !UuidSchema.safeParse(id).success) {
      return NextResponse.json({ error: "Invalid or missing executive id" }, { status: 400 });
    }
    await queryRows(`DELETE FROM executives WHERE id = $1`, [id]);
    await insertAuditLog(null, "vendor-admin", "executive_deleted", { executive_id: id });
    return NextResponse.json({ deleted: true, id });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to delete executive" },
      { status: 500 }
    );
  }
}
