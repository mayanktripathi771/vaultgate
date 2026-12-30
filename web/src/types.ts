export type ShareStatus =
  | "PENDING_UPLOAD"
  | "SCANNING"
  | "READY"
  | "QUARANTINED"
  | "EXPIRED"
  | "REVOKED";

export type DLPAction = "block" | "warn";

export type Severity = "NONE" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface DLPFinding {
  rule_id: string;
  title: string;
  severity: Exclude<Severity, "NONE">;
  line_number: number;
  snippet: string;
  entropy?: number;
}

export interface DLPSummary {
  highest_severity: Severity;
  total_findings: number;
  truncated: boolean;
  binary_skipped: boolean;
  findings: DLPFinding[];
}

export interface SharePolicy {
  max_downloads: number;
  dlp_action: DLPAction;
}

export interface Share {
  share_id: string;
  owner_id: string;
  file_name: string;
  content_type: string;
  size_bytes: number;
  s3_key: string;
  status: ShareStatus;
  policy: SharePolicy;
  download_count: number;
  dlp_summary?: DLPSummary;
  created_at: string;
  scanned_at?: string;
  expires_at: number;
  has_password: boolean;
}

export interface PublicShareView {
  share_id: string;
  file_name: string;
  content_type: string;
  size_bytes: number;
  status: ShareStatus;
  requires_password: boolean;
  downloads_remaining: number;
  highest_severity?: Severity;
  dlp_action: DLPAction;
  expires_at: number;
}

export interface AuditEvent {
  share_id: string;
  event_id: string;
  event_type: string;
  actor: string;
  outcome: string;
  details: string;
  timestamp: string;
}

export interface Principal {
  sub: string;
  email: string;
  name: string;
  role: string;
}

export interface CreateSharePayload {
  file: File;
  ttl_seconds: number;
  max_downloads: number;
  dlp_action: DLPAction;
  password: string;
}
