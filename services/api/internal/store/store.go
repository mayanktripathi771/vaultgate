package store

import (
	"context"
	"errors"
	"time"

	"github.com/vaultgate/api/internal/model"
)

var (
	ErrNotFound              = errors.New("share not found")
	ErrDownloadLimitExceeded = errors.New("download limit exceeded")
	ErrShareUnavailable      = errors.New("share is not available for download")
)

type ShareStore interface {
	Create(ctx context.Context, share model.Share) error
	Get(ctx context.Context, shareID string) (model.Share, error)
	ListByOwner(ctx context.Context, ownerID string) ([]model.Share, error)
	UpdateStatus(ctx context.Context, shareID string, status model.ShareStatus) error
	IncrementDownloadAtomic(ctx context.Context, shareID string, nowEpoch int64) (model.Share, error)
}

type AuditStore interface {
	Append(ctx context.Context, event model.AuditEvent) error
	ListByShare(ctx context.Context, shareID string) ([]model.AuditEvent, error)
}

type BlobStore interface {
	PresignPut(ctx context.Context, key, contentType string, ttl time.Duration) (string, error)
	PresignGet(ctx context.Context, key, downloadName string, ttl time.Duration) (string, error)
	HeadObject(ctx context.Context, key string) (int64, error)
	DeleteObject(ctx context.Context, key string) error
}

type ScanQueue interface {
	EnqueueScan(ctx context.Context, job model.ScanJob) error
}
