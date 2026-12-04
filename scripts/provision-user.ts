import { DEFAULT_TENANT_ID, queryRows } from "../src/lib/db";
import { hashPassword } from "../src/lib/auth";
import type { UserRole } from "../src/lib/types";

async function main() {
  const email = process.env.PROVISION_USER_EMAIL?.trim().toLowerCase();
  const password = process.env.PROVISION_USER_PASSWORD ?? "";
  const name = process.env.PROVISION_USER_NAME?.trim() || "PhaseGuard User";
  const role = (process.env.PROVISION_USER_ROLE?.trim() || "security_admin") as UserRole;

  if (!email || password.length < 12) {
    throw new Error(
      "Set PROVISION_USER_EMAIL and PROVISION_USER_PASSWORD (>= 12 chars) in environment."
    );
  }
  if (!["security_admin", "security_analyst", "approver"].includes(role)) {
    throw new Error("PROVISION_USER_ROLE must be security_admin, security_analyst, or approver.");
  }

  const rows = await queryRows<{ id: string; email: string; role: string }>(
    `INSERT INTO users (tenant_id, email, name, role, password_hash, is_approved, is_active)
     VALUES ($1, $2, $3, $4, $5, TRUE, TRUE)
     ON CONFLICT (email) DO UPDATE SET
       name = EXCLUDED.name,
       role = EXCLUDED.role,
       password_hash = EXCLUDED.password_hash,
       is_approved = TRUE,
       is_active = TRUE,
       updated_at = NOW()
     RETURNING id, email, role`,
    [DEFAULT_TENANT_ID, email, name, role, hashPassword(password)]
  );

  console.log("Provisioned user:", rows[0]);
}

main()
  .then(() => process.exit(0))
  .catch((err) => {
    console.error(err instanceof Error ? err.message : "Provision failed");
    process.exit(1);
  });
