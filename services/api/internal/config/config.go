package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds environment-driven configuration for the VaultGate API server.
type Config struct {
	Port                 string
	Env                  string
	LogLevel             string
	JWTSecret            string
	DevLoginEnabled      bool
	OIDCIssuerURL        string
	OIDCClientID         string
	OIDCClientSecret     string
	OIDCRedirectURL      string
	AWSRegion            string
	AWSEndpointURL       string
	AWSPublicEndpointURL string
	S3Bucket             string
	DynamoDBSharesTable  string
	DynamoDBAuditTable   string
	SQSScanQueueURL      string
	MaxUploadBytes       int64
	DefaultTTL           time.Duration
	MaxTTL               time.Duration
	PresignPutTTL        time.Duration
	PresignGetTTL        time.Duration
	CORSAllowedOrigins   []string
	RateLimitPerMinute   int
}

func Load() Config {
	return Config{
		Port:                 getEnv("PORT", "8080"),
		Env:                  getEnv("ENV", "development"),
		LogLevel:             getEnv("LOG_LEVEL", "info"),
		JWTSecret:            getEnv("JWT_SECRET", "vaultgate-dev-secret-change-in-production-32bytes"),
		DevLoginEnabled:      getBool("DEV_LOGIN_ENABLED", true),
		OIDCIssuerURL:        os.Getenv("OIDC_ISSUER_URL"),
		OIDCClientID:         os.Getenv("OIDC_CLIENT_ID"),
		OIDCClientSecret:     os.Getenv("OIDC_CLIENT_SECRET"),
		OIDCRedirectURL:      getEnv("OIDC_REDIRECT_URL", "http://localhost:8080/api/v1/auth/oidc/callback"),
		AWSRegion:            getEnv("AWS_REGION", "ap-northeast-1"),
		AWSEndpointURL:       os.Getenv("AWS_ENDPOINT_URL"),
		AWSPublicEndpointURL: os.Getenv("AWS_PUBLIC_ENDPOINT_URL"),
		S3Bucket:             getEnv("S3_BUCKET", "vaultgate-uploads"),
		DynamoDBSharesTable:  getEnv("DYNAMODB_SHARES_TABLE", "vaultgate_shares"),
		DynamoDBAuditTable:   getEnv("DYNAMODB_AUDIT_TABLE", "vaultgate_audit_logs"),
		SQSScanQueueURL:      os.Getenv("SQS_SCAN_QUEUE_URL"),
		MaxUploadBytes:       getInt64("MAX_UPLOAD_BYTES", 25*1024*1024),
		DefaultTTL:           time.Duration(getInt64("DEFAULT_TTL_SECONDS", 86400)) * time.Second,
		MaxTTL:               time.Duration(getInt64("MAX_TTL_SECONDS", 7*86400)) * time.Second,
		PresignPutTTL:        time.Duration(getInt64("PRESIGN_PUT_TTL_SECONDS", 900)) * time.Second,
		PresignGetTTL:        time.Duration(getInt64("PRESIGN_GET_TTL_SECONDS", 300)) * time.Second,
		CORSAllowedOrigins:   splitCSV(getEnv("CORS_ALLOWED_ORIGINS", "http://localhost:5173,http://localhost:3000")),
		RateLimitPerMinute:   int(getInt64("RATE_LIMIT_PER_MINUTE", 120)),
	}
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getBool(key string, fallback bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	if v == "" {
		return fallback
	}
	return v == "true" || v == "1" || v == "yes"
}

func getInt64(key string, fallback int64) int64 {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return fallback
	}
	return n
}

func splitCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
