package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/vaultgate/api/internal/config"
	"github.com/vaultgate/api/internal/model"
	"github.com/vaultgate/api/internal/store"
)

var (
	ErrForbidden     = errors.New("forbidden")
	ErrInvalidInput  = errors.New("invalid input")
	ErrInvalidPass   = errors.New("invalid password")
	ErrQuarantined   = errors.New("share quarantined by DLP policy")
	ErrUploadMissing = errors.New("uploaded object not found in storage")
	ErrBadState      = errors.New("share state does not allow this action")
)

type CreateShareInput struct {
	FileName     string          `json:"file_name"`
	ContentType  string          `json:"content_type"`
	SizeBytes    int64           `json:"size_bytes"`
	TTLSeconds   int64           `json:"ttl_seconds"`
	MaxDownloads int             `json:"max_downloads"`
	DLPAction    model.DLPAction `json:"dlp_action"`
	Password     string          `json:"password"`
}

type CreateShareOutput struct {
	Share     model.Share `json:"share"`
	UploadURL string      `json:"upload_url"`
	ExpiresIn int64       `json:"upload_url_expires_in"`
}

type DownloadOutput struct {
	DownloadURL string `json:"download_url"`
	FileName    string `json:"file_name"`
	ExpiresIn   int64  `json:"expires_in"`
	Remaining   int    `json:"downloads_remaining"`
}

type ShareService struct {
	shares store.ShareStore
	audits store.AuditStore
	blobs  store.BlobStore
	queue  store.ScanQueue
	cfg    config.Config
	nowFn  func() time.Time
}

func NewShareService(
	shares store.ShareStore,
	audits store.AuditStore,
	blobs store.BlobStore,
	queue store.ScanQueue,
	cfg config.Config,
) *ShareService {
	return &ShareService{
		shares: shares,
		audits: audits,
		blobs:  blobs,
		queue:  queue,
		cfg:    cfg,
		nowFn:  time.Now,
	}
}

func (s *ShareService) CreateShare(ctx context.Context, owner model.Principal, in CreateShareInput) (CreateShareOutput, error) {
	fileName := sanitizeFileName(in.FileName)
	if fileName == "" {
		return CreateShareOutput{}, fmt.Errorf("%w: file_name is required", ErrInvalidInput)
	}
	if in.SizeBytes < 0 || in.SizeBytes > s.cfg.MaxUploadBytes {
		return CreateShareOutput{}, fmt.Errorf("%w: size_bytes must be between 0 and %d", ErrInvalidInput, s.cfg.MaxUploadBytes)
	}

	ttl := s.cfg.DefaultTTL
	if in.TTLSeconds > 0 {
		ttl = time.Duration(in.TTLSeconds) * time.Second
		if ttl > s.cfg.MaxTTL {
			ttl = s.cfg.MaxTTL
		}
	}

	if in.MaxDownloads < 0 {
		return CreateShareOutput{}, fmt.Errorf("%w: max_downloads cannot be negative", ErrInvalidInput)
	}

	action := in.DLPAction
	if action == "" {
		action = model.DLPActionBlock
	}
	if action != model.DLPActionBlock && action != model.DLPActionWarn {
		return CreateShareOutput{}, fmt.Errorf("%w: dlp_action must be 'block' or 'warn'", ErrInvalidInput)
	}

	pwHash := ""
	if strings.TrimSpace(in.Password) != "" {
		hash, err := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
		if err != nil {
			return CreateShareOutput{}, err
		}
		pwHash = string(hash)
	}

	shareID := "vg_" + randomHex(8)
	s3Key := fmt.Sprintf("uploads/%s/%s", shareID, fileName)
	now := s.nowFn().UTC()
	contentType := strings.TrimSpace(in.ContentType)
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	share := model.Share{
		ShareID:     shareID,
		OwnerID:     owner.UserID,
		FileName:    fileName,
		ContentType: contentType,
		SizeBytes:   in.SizeBytes,
		S3Key:       s3Key,
		Status:      model.StatusPendingUpload,
		Policy: model.Policy{
			MaxDownloads: in.MaxDownloads,
			DLPAction:    action,
			PasswordHash: pwHash,
		},
		CreatedAt: now.Format(time.RFC3339Nano),
		ExpiresAt: now.Add(ttl).Unix(),
	}
	share.PopulateComputed()

	if err := s.shares.Create(ctx, share); err != nil {
		return CreateShareOutput{}, err
	}

	uploadURL, err := s.blobs.PresignPut(ctx, s3Key, contentType, s.cfg.PresignPutTTL)
	if err != nil {
		return CreateShareOutput{}, err
	}

	_ = s.recordAudit(ctx, shareID, "SHARE_CREATED", owner.UserID, "OK",
		fmt.Sprintf("file=%s max_downloads=%d dlp_action=%s", fileName, in.MaxDownloads, action))

	return CreateShareOutput{
		Share:     share,
		UploadURL: uploadURL,
		ExpiresIn: int64(s.cfg.PresignPutTTL.Seconds()),
	}, nil
}

func (s *ShareService) FinalizeUpload(ctx context.Context, owner model.Principal, shareID string) (model.Share, error) {
	share, err := s.GetOwnedShare(ctx, owner, shareID)
	if err != nil {
		return model.Share{}, err
	}
	if share.Status != model.StatusPendingUpload {
		return model.Share{}, fmt.Errorf("%w: status is %s", ErrBadState, share.Status)
	}

	if _, err := s.blobs.HeadObject(ctx, share.S3Key); err != nil {
		return model.Share{}, ErrUploadMissing
	}

	if err := s.shares.UpdateStatus(ctx, shareID, model.StatusScanning); err != nil {
		return model.Share{}, err
	}
	if err := s.queue.EnqueueScan(ctx, model.ScanJob{ShareID: shareID, S3Key: share.S3Key}); err != nil {
		return model.Share{}, err
	}

	share.Status = model.StatusScanning
	share.PopulateComputed()
	_ = s.recordAudit(ctx, shareID, "UPLOAD_FINALIZED", owner.UserID, "OK", "queued for async DLP scan")
	return share, nil
}

func (s *ShareService) ListShares(ctx context.Context, owner model.Principal) ([]model.Share, error) {
	shares, err := s.shares.ListByOwner(ctx, owner.UserID)
	if err != nil {
		return nil, err
	}
	nowEpoch := s.nowFn().UTC().Unix()
	for i := range shares {
		if shares[i].Status == model.StatusReady && shares[i].ExpiresAt <= nowEpoch {
			shares[i].Status = model.StatusExpired
		}
		shares[i].PopulateComputed()
	}
	return shares, nil
}

func (s *ShareService) GetOwnedShare(ctx context.Context, owner model.Principal, shareID string) (model.Share, error) {
	share, err := s.shares.Get(ctx, shareID)
	if err != nil {
		return model.Share{}, err
	}
	if share.OwnerID != owner.UserID && owner.Role != "admin" {
		return model.Share{}, ErrForbidden
	}
	if share.Status == model.StatusReady && share.ExpiresAt <= s.nowFn().UTC().Unix() {
		share.Status = model.StatusExpired
	}
	share.PopulateComputed()
	return share, nil
}

func (s *ShareService) RevokeShare(ctx context.Context, owner model.Principal, shareID string) error {
	share, err := s.GetOwnedShare(ctx, owner, shareID)
	if err != nil {
		return err
	}
	if err := s.shares.UpdateStatus(ctx, shareID, model.StatusRevoked); err != nil {
		return err
	}
	_ = s.blobs.DeleteObject(ctx, share.S3Key)
	_ = s.recordAudit(ctx, shareID, "SHARE_REVOKED", owner.UserID, "OK", "share revoked and object deleted")
	return nil
}

func (s *ShareService) ListAuditLogs(ctx context.Context, owner model.Principal, shareID string) ([]model.AuditEvent, error) {
	if _, err := s.GetOwnedShare(ctx, owner, shareID); err != nil {
		return nil, err
	}
	return s.audits.ListByShare(ctx, shareID)
}

func (s *ShareService) GetPublicView(ctx context.Context, shareID string) (model.PublicShareView, error) {
	share, err := s.shares.Get(ctx, shareID)
	if err != nil {
		return model.PublicShareView{}, err
	}
	status := share.Status
	if status == model.StatusReady && share.ExpiresAt <= s.nowFn().UTC().Unix() {
		status = model.StatusExpired
	}
	remaining := -1
	if share.Policy.MaxDownloads > 0 {
		remaining = share.Policy.MaxDownloads - share.DownloadCount
		if remaining < 0 {
			remaining = 0
		}
	}
	highest := ""
	if share.DLPSummary != nil {
		highest = share.DLPSummary.HighestSeverity
	}
	return model.PublicShareView{
		ShareID:            share.ShareID,
		FileName:           share.FileName,
		ContentType:        share.ContentType,
		SizeBytes:          share.SizeBytes,
		Status:             status,
		RequiresPassword:   share.Policy.PasswordHash != "",
		DownloadsRemaining: remaining,
		HighestSeverity:    highest,
		DLPAction:          share.Policy.DLPAction,
		ExpiresAt:          share.ExpiresAt,
	}, nil
}

func (s *ShareService) RequestDownload(ctx context.Context, shareID, password, actor string) (DownloadOutput, error) {
	share, err := s.shares.Get(ctx, shareID)
	if err != nil {
		return DownloadOutput{}, err
	}

	if share.Status == model.StatusQuarantined {
		_ = s.recordAudit(ctx, shareID, "DOWNLOAD_DENIED", actor, "BLOCKED", "share quarantined by DLP policy")
		return DownloadOutput{}, ErrQuarantined
	}
	if share.Status != model.StatusReady || share.ExpiresAt <= s.nowFn().UTC().Unix() {
		_ = s.recordAudit(ctx, shareID, "DOWNLOAD_DENIED", actor, "UNAVAILABLE", fmt.Sprintf("status=%s", share.Status))
		return DownloadOutput{}, store.ErrShareUnavailable
	}

	if share.Policy.PasswordHash != "" {
		if err := bcrypt.CompareHashAndPassword([]byte(share.Policy.PasswordHash), []byte(password)); err != nil {
			_ = s.recordAudit(ctx, shareID, "DOWNLOAD_DENIED", actor, "UNAUTHORIZED", "invalid password")
			return DownloadOutput{}, ErrInvalidPass
		}
	}

	updated, err := s.shares.IncrementDownloadAtomic(ctx, shareID, s.nowFn().UTC().Unix())
	if err != nil {
		_ = s.recordAudit(ctx, shareID, "DOWNLOAD_DENIED", actor, "LIMIT", err.Error())
		return DownloadOutput{}, err
	}

	url, err := s.blobs.PresignGet(ctx, updated.S3Key, updated.FileName, s.cfg.PresignGetTTL)
	if err != nil {
		return DownloadOutput{}, err
	}

	remaining := -1
	if updated.Policy.MaxDownloads > 0 {
		remaining = updated.Policy.MaxDownloads - updated.DownloadCount
		if remaining < 0 {
			remaining = 0
		}
	}

	_ = s.recordAudit(ctx, shareID, "DOWNLOAD_GRANTED", actor, "OK",
		fmt.Sprintf("download_count=%d", updated.DownloadCount))

	return DownloadOutput{
		DownloadURL: url,
		FileName:    updated.FileName,
		ExpiresIn:   int64(s.cfg.PresignGetTTL.Seconds()),
		Remaining:   remaining,
	}, nil
}

func (s *ShareService) recordAudit(ctx context.Context, shareID, eventType, actor, outcome, details string) error {
	now := s.nowFn().UTC()
	ts := now.Format(time.RFC3339Nano)
	eventID := randomHex(6)
	return s.audits.Append(ctx, model.AuditEvent{
		ShareID:   shareID,
		EventSK:   ts + "#" + eventID,
		EventID:   eventID,
		EventType: eventType,
		Actor:     actor,
		Outcome:   outcome,
		Details:   details,
		Timestamp: ts,
	})
}

func sanitizeFileName(raw string) string {
	base := filepath.Base(strings.TrimSpace(raw))
	if base == "." || base == "/" || base == ".." {
		return ""
	}
	base = strings.ReplaceAll(base, "\x00", "")
	base = strings.ReplaceAll(base, " ", "_")
	return base
}

func randomHex(n int) string {
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}
