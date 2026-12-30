package service

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vaultgate/api/internal/config"
	"github.com/vaultgate/api/internal/model"
	"github.com/vaultgate/api/internal/store"
)

func newTestService() (*ShareService, *store.MemoryStore) {
	mem := store.NewMemoryStore()
	cfg := config.Load()
	svc := NewShareService(mem, mem, mem, mem, cfg)
	return svc, mem
}

func TestFullShareLifecycleAndAuditTrail(t *testing.T) {
	ctx := context.Background()
	svc, mem := newTestService()
	owner := model.Principal{UserID: "usr_alice", Email: "alice@example.com", Role: "member"}

	created, err := svc.CreateShare(ctx, owner, CreateShareInput{
		FileName:     "../secrets/report.txt",
		ContentType:  "text/plain",
		SizeBytes:    256,
		TTLSeconds:   3600,
		MaxDownloads: 2,
		DLPAction:    model.DLPActionBlock,
		Password:     "correct-horse-battery",
	})
	if err != nil {
		t.Fatalf("CreateShare failed: %v", err)
	}
	if created.Share.FileName != "report.txt" {
		t.Fatalf("expected sanitized filename report.txt, got %s", created.Share.FileName)
	}
	if !created.Share.HasPassword {
		t.Fatalf("expected HasPassword=true")
	}

	mem.SeedObject(created.Share.S3Key, 256)
	finalized, err := svc.FinalizeUpload(ctx, owner, created.Share.ShareID)
	if err != nil {
		t.Fatalf("FinalizeUpload failed: %v", err)
	}
	if finalized.Status != model.StatusScanning {
		t.Fatalf("expected SCANNING, got %s", finalized.Status)
	}
	if len(mem.Jobs) != 1 {
		t.Fatalf("expected 1 enqueued scan job, got %d", len(mem.Jobs))
	}

	// Simulate Python DLP worker marking the share READY.
	if err := mem.UpdateStatus(ctx, created.Share.ShareID, model.StatusReady); err != nil {
		t.Fatalf("UpdateStatus failed: %v", err)
	}

	if _, err := svc.RequestDownload(ctx, created.Share.ShareID, "wrong", "anon"); !errors.Is(err, ErrInvalidPass) {
		t.Fatalf("expected ErrInvalidPass, got %v", err)
	}

	dl, err := svc.RequestDownload(ctx, created.Share.ShareID, "correct-horse-battery", "anon")
	if err != nil {
		t.Fatalf("RequestDownload failed: %v", err)
	}
	if dl.Remaining != 1 {
		t.Fatalf("expected remaining=1, got %d", dl.Remaining)
	}

	events, err := svc.ListAuditLogs(ctx, owner, created.Share.ShareID)
	if err != nil {
		t.Fatalf("ListAuditLogs failed: %v", err)
	}
	if len(events) < 4 {
		t.Fatalf("expected >=4 audit events, got %d", len(events))
	}
}

func TestAtomicMaxDownloadUnderConcurrency(t *testing.T) {
	ctx := context.Background()
	svc, mem := newTestService()
	owner := model.Principal{UserID: "usr_bob", Role: "member"}

	created, err := svc.CreateShare(ctx, owner, CreateShareInput{
		FileName:     "one-time.txt",
		SizeBytes:    128,
		MaxDownloads: 1,
		DLPAction:    model.DLPActionBlock,
	})
	if err != nil {
		t.Fatalf("CreateShare failed: %v", err)
	}
	_ = mem.UpdateStatus(ctx, created.Share.ShareID, model.StatusReady)

	var succeeded atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := svc.RequestDownload(ctx, created.Share.ShareID, "", "anon"); err == nil {
				succeeded.Add(1)
			}
		}()
	}
	wg.Wait()

	if succeeded.Load() != 1 {
		t.Fatalf("expected exactly 1 download to succeed, got %d", succeeded.Load())
	}
}

func TestQuarantinedAndExpiredSharesAreBlocked(t *testing.T) {
	ctx := context.Background()
	svc, mem := newTestService()
	owner := model.Principal{UserID: "usr_carol", Role: "member"}

	created, _ := svc.CreateShare(ctx, owner, CreateShareInput{
		FileName:   "leaked.env",
		TTLSeconds: 60,
	})
	_ = mem.UpdateStatus(ctx, created.Share.ShareID, model.StatusQuarantined)

	if _, err := svc.RequestDownload(ctx, created.Share.ShareID, "", "anon"); !errors.Is(err, ErrQuarantined) {
		t.Fatalf("expected ErrQuarantined, got %v", err)
	}

	_ = mem.UpdateStatus(ctx, created.Share.ShareID, model.StatusReady)
	svc.nowFn = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if _, err := svc.RequestDownload(ctx, created.Share.ShareID, "", "anon"); !errors.Is(err, store.ErrShareUnavailable) {
		t.Fatalf("expected ErrShareUnavailable after expiry, got %v", err)
	}
}

func TestOwnershipEnforcement(t *testing.T) {
	ctx := context.Background()
	svc, _ := newTestService()
	alice := model.Principal{UserID: "usr_alice", Role: "member"}
	mallory := model.Principal{UserID: "usr_mallory", Role: "member"}

	created, _ := svc.CreateShare(ctx, alice, CreateShareInput{FileName: "private.txt"})
	if _, err := svc.GetOwnedShare(ctx, mallory, created.Share.ShareID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for non-owner, got %v", err)
	}
}
