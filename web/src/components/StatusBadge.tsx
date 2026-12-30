import type { Severity, ShareStatus } from "../types";

export function StatusBadge({ status }: { status: ShareStatus }) {
  const cls =
    status === "READY"
      ? "badge-ready"
      : status === "QUARANTINED"
        ? "badge-quarantined"
        : status === "SCANNING"
          ? "badge-scanning"
          : status === "PENDING_UPLOAD"
            ? "badge-pending"
            : "badge-muted";

  return <span className={`badge ${cls}`}>{status.replace("_", " ")}</span>;
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  const cls =
    severity === "CRITICAL" || severity === "HIGH"
      ? "badge-quarantined"
      : severity === "MEDIUM"
        ? "badge-pending"
        : severity === "LOW"
          ? "badge-scanning"
          : "badge-ready";

  return <span className={`badge ${cls}`}>{severity}</span>;
}
