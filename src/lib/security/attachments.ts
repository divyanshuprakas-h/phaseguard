import type {
  AttachmentInput,
  AttachmentInspectionItem,
  AttachmentInspectionResult,
  RiskLevel,
} from "../types";

const HIGH_RISK_EXTENSIONS = new Set([
  "exe", "scr", "bat", "cmd", "com", "pif", "vbs", "vbe", "js", "jse",
  "wsf", "wsh", "ps1", "psm1", "hta", "cpl", "msi", "msp", "iso", "img",
  "vhd", "vhdx", "lnk", "reg", "jar", "dll",
]);

const MACRO_OR_SCRIPT_EXTENSIONS = new Set([
  "docm", "xlsm", "pptm", "dotm", "xltm", "html", "htm", "svg",
]);

const EXPECTED_MIME_PREFIXES: Record<string, string[]> = {
  pdf: ["application/pdf"],
  png: ["image/png"],
  jpg: ["image/jpeg"],
  jpeg: ["image/jpeg"],
  csv: ["text/csv", "text/plain", "application/vnd.ms-excel"],
  txt: ["text/plain"],
  docx: ["application/vnd.openxmlformats-officedocument.wordprocessingml.document", "application/zip"],
  xlsx: ["application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "application/zip"],
};

export function inspectAttachmentMetadata(
  attachments: AttachmentInput[] | undefined
): AttachmentInspectionResult {
  const list = attachments ?? [];
  const items: AttachmentInspectionItem[] = [];

  for (const att of list.slice(0, 25)) {
    const filename = (att.filename || "unnamed").trim().slice(0, 200);
    const contentType = (att.content_type || "application/octet-stream")
      .trim()
      .toLowerCase();
    const sizeBytes = Math.max(0, Math.round(Number(att.size_bytes ?? 0)));

    const parts = filename.toLowerCase().split(".");
    const ext = parts.length > 1 ? parts[parts.length - 1] : "";
    const flags: string[] = [];

    if (parts.length >= 3) {
      const prevExt = parts[parts.length - 2];
      if (
        ["pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"].includes(prevExt) &&
        (HIGH_RISK_EXTENSIONS.has(ext) || MACRO_OR_SCRIPT_EXTENSIONS.has(ext))
      ) {
        flags.push("DOUBLE_EXTENSION_MASQUERADE");
      }
    }

    if (HIGH_RISK_EXTENSIONS.has(ext)) {
      flags.push(`EXECUTABLE_OR_SCRIPT_EXTENSION:.${ext}`);
    } else if (MACRO_OR_SCRIPT_EXTENSIONS.has(ext)) {
      flags.push(`MACRO_OR_ACTIVE_CONTENT:.${ext}`);
    }

    const expectedMimes = EXPECTED_MIME_PREFIXES[ext];
    if (
      expectedMimes &&
      contentType !== "application/octet-stream" &&
      !expectedMimes.some((m) => contentType.startsWith(m))
    ) {
      flags.push("MIME_EXTENSION_MISMATCH");
    }

    if (sizeBytes > 25 * 1024 * 1024) {
      flags.push("OVERSIZED_ATTACHMENT");
    }

    let risk: RiskLevel = "low";
    if (
      HIGH_RISK_EXTENSIONS.has(ext) ||
      flags.includes("DOUBLE_EXTENSION_MASQUERADE")
    ) {
      risk = "critical";
    } else if (
      MACRO_OR_SCRIPT_EXTENSIONS.has(ext) ||
      flags.includes("MIME_EXTENSION_MISMATCH")
    ) {
      risk = "high";
    } else if (flags.length > 0) {
      risk = "medium";
    }

    items.push({
      filename,
      content_type: contentType,
      size_bytes: sizeBytes,
      extension: ext || "none",
      flags,
      risk,
    });
  }

  const highRiskCount = items.filter(
    (i) => i.risk === "high" || i.risk === "critical"
  ).length;

  return {
    total_attachments: items.length,
    attachments: items,
    high_risk_count: highRiskCount,
    malware_scan_status: "unavailable_not_configured",
    summary:
      items.length === 0
        ? "No attachment metadata provided (malware sandbox not configured)."
        : highRiskCount > 0
        ? `${highRiskCount} high-risk attachment(s) flagged by file-type metadata checks (malware AV engine unavailable/not configured).`
        : `${items.length} attachment metadata record(s) checked with safe extensions (malware AV engine unavailable/not configured).`,
  };
}
