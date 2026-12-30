package model

// ShareStatus represents the lifecycle state of a shared object.
type ShareStatus string

const (
	StatusPendingUpload ShareStatus = "PENDING_UPLOAD"
	StatusScanning      ShareStatus = "SCANNING"
	StatusReady         ShareStatus = "READY"
	StatusQuarantined   ShareStatus = "QUARANTINED"
	StatusExpired       ShareStatus = "EXPIRED"
	StatusRevoked       ShareStatus = "REVOKED"
)

// DLPAction specifies what the scanner does when HIGH or CRITICAL findings are detected.
type DLPAction string

const (
	DLPActionBlock DLPAction = "block"
	DLPActionWarn  DLPAction = "warn"
)

// Policy defines access controls for a share.
type Policy struct {
	MaxDownloads int       `json:"max_downloads" dynamodbav:"max_downloads"`
	DLPAction    DLPAction `json:"dlp_action" dynamodbav:"dlp_action"`
	PasswordHash string    `json:"-" dynamodbav:"password_hash,omitempty"`
}

// DLPFinding represents a single redacted detection produced by the Python DLP worker.
type DLPFinding struct {
	RuleID     string   `json:"rule_id" dynamodbav:"rule_id"`
	Title      string   `json:"title" dynamodbav:"title"`
	Severity   string   `json:"severity" dynamodbav:"severity"`
	LineNumber int      `json:"line_number" dynamodbav:"line_number"`
	Snippet    string   `json:"snippet" dynamodbav:"snippet"`
	Entropy    *float64 `json:"entropy,omitempty" dynamodbav:"entropy,omitempty"`
}

// DLPSummary aggregates scan outcomes for a share.
type DLPSummary struct {
	HighestSeverity string       `json:"highest_severity" dynamodbav:"highest_severity"`
	TotalFindings   int          `json:"total_findings" dynamodbav:"total_findings"`
	Truncated       bool         `json:"truncated" dynamodbav:"truncated"`
	BinarySkipped   bool         `json:"binary_skipped" dynamodbav:"binary_skipped"`
	Findings        []DLPFinding `json:"findings" dynamodbav:"findings"`
}

// Share is the persistent DynamoDB metadata record for a VaultGate share.
type Share struct {
	ShareID       string      `json:"share_id" dynamodbav:"share_id"`
	OwnerID       string      `json:"owner_id" dynamodbav:"owner_id"`
	FileName      string      `json:"file_name" dynamodbav:"file_name"`
	ContentType   string      `json:"content_type" dynamodbav:"content_type"`
	SizeBytes     int64       `json:"size_bytes" dynamodbav:"size_bytes"`
	S3Key         string      `json:"s3_key" dynamodbav:"s3_key"`
	Status        ShareStatus `json:"status" dynamodbav:"status"`
	Policy        Policy      `json:"policy" dynamodbav:"policy"`
	DownloadCount int         `json:"download_count" dynamodbav:"download_count"`
	DLPSummary    *DLPSummary `json:"dlp_summary,omitempty" dynamodbav:"dlp_summary,omitempty"`
	CreatedAt     string      `json:"created_at" dynamodbav:"created_at"`
	ScannedAt     string      `json:"scanned_at,omitempty" dynamodbav:"scanned_at,omitempty"`
	ExpiresAt     int64       `json:"expires_at" dynamodbav:"expires_at"` // Unix epoch seconds (DynamoDB TTL)
	HasPassword   bool        `json:"has_password" dynamodbav:"-"`
}

// PopulateComputed fills API-only derived fields before JSON serialization.
func (s *Share) PopulateComputed() {
	s.HasPassword = s.Policy.PasswordHash != ""
}

// PublicShareView exposes only non-sensitive metadata on the recipient download page.
type PublicShareView struct {
	ShareID            string      `json:"share_id"`
	FileName           string      `json:"file_name"`
	ContentType        string      `json:"content_type"`
	SizeBytes          int64       `json:"size_bytes"`
	Status             ShareStatus `json:"status"`
	RequiresPassword   bool        `json:"requires_password"`
	DownloadsRemaining int         `json:"downloads_remaining"`
	HighestSeverity    string      `json:"highest_severity,omitempty"`
	DLPAction          DLPAction   `json:"dlp_action"`
	ExpiresAt          int64       `json:"expires_at"`
}

// AuditEvent is an immutable append-only log entry stored in vaultgate_audit_logs.
type AuditEvent struct {
	ShareID   string `json:"share_id" dynamodbav:"share_id"`
	EventSK   string `json:"-" dynamodbav:"event_sk"`
	EventID   string `json:"event_id" dynamodbav:"event_id"`
	EventType string `json:"event_type" dynamodbav:"event_type"`
	Actor     string `json:"actor" dynamodbav:"actor"`
	Outcome   string `json:"outcome" dynamodbav:"outcome"`
	Details   string `json:"details" dynamodbav:"details"`
	Timestamp string `json:"timestamp" dynamodbav:"timestamp"`
}

// ScanJob is the SQS payload dispatched to the Python DLP worker.
type ScanJob struct {
	ShareID string `json:"share_id"`
	S3Key   string `json:"s3_key"`
}

// Principal represents an authenticated caller extracted from a verified JWT.
type Principal struct {
	UserID string `json:"sub"`
	Email  string `json:"email"`
	Name   string `json:"name"`
	Role   string `json:"role"`
}
