import { timingSafeEqual } from "crypto";
import { NextRequest } from "next/server";

export function safeCompareSecret(expected: string, actual: string): boolean {
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(actual, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

const KNOWN_WEAK_SECRETS = new Set([
  "phaseguard-n8n-secret",
  "change-me",
  "changeme",
  "secret",
  "default",
  "password",
  "phaseguard",
  "test-secret",
  "dev-secret",
]);

export function validateWebhookSecretStrength(secret: string | undefined | null): {
  valid: boolean;
  reason?: string;
} {
  const trimmed = (secret ?? "").trim();
  if (!trimmed) {
    return {
      valid: false,
      reason: "N8N_WEBHOOK_SECRET is not configured. Configure a random secret of at least 32 characters.",
    };
  }
  if (KNOWN_WEAK_SECRETS.has(trimmed.toLowerCase())) {
    return {
      valid: false,
      reason: "Configured N8N_WEBHOOK_SECRET uses a banned default/weak value. Replace it with a strong random secret (>= 32 chars).",
    };
  }
  if (trimmed.length < 32) {
    return {
      valid: false,
      reason: "N8N_WEBHOOK_SECRET must be at least 32 characters long.",
    };
  }
  return { valid: true };
}

export class PayloadTooLargeError extends Error {
  constructor(maxBytes: number) {
    super(`Request body exceeds maximum allowed size (${maxBytes} bytes).`);
    this.name = "PayloadTooLargeError";
  }
}

export class InvalidJsonError extends Error {
  constructor() {
    super("Malformed JSON request body.");
    this.name = "InvalidJsonError";
  }
}

export async function readJsonBodyWithLimit<T = unknown>(
  req: NextRequest,
  maxBytes = 256 * 1024
): Promise<T> {
  const contentLengthHeader = req.headers.get("content-length");
  if (contentLengthHeader) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw new PayloadTooLargeError(maxBytes);
    }
  }

  const text = await req.text();
  if (Buffer.byteLength(text, "utf8") > maxBytes) {
    throw new PayloadTooLargeError(maxBytes);
  }

  try {
    return JSON.parse(text) as T;
  } catch {
    throw new InvalidJsonError();
  }
}

export function getClientIp(req: NextRequest): string {
  const xff = req.headers.get("x-forwarded-for");
  if (xff) {
    const first = xff.split(",")[0]?.trim();
    if (first) return first;
  }
  const realIp = req.headers.get("x-real-ip")?.trim();
  return realIp || "unknown";
}

const memoryBuckets = new Map<string, { windowStartMs: number; count: number }>();

export function checkInMemoryRateLimit(
  key: string,
  limit: number,
  windowSeconds: number
): { allowed: boolean; remaining: number; retryAfterSeconds: number } {
  const now = Date.now();
  const windowMs = windowSeconds * 1000;
  const existing = memoryBuckets.get(key);

  if (!existing || now - existing.windowStartMs >= windowMs) {
    memoryBuckets.set(key, { windowStartMs: now, count: 1 });
    return { allowed: true, remaining: Math.max(0, limit - 1), retryAfterSeconds: 0 };
  }

  existing.count += 1;
  if (existing.count > limit) {
    const retryAfterSeconds = Math.max(
      1,
      Math.ceil((existing.windowStartMs + windowMs - now) / 1000)
    );
    return { allowed: false, remaining: 0, retryAfterSeconds };
  }

  return {
    allowed: true,
    remaining: Math.max(0, limit - existing.count),
    retryAfterSeconds: 0,
  };
}
