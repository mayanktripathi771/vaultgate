package auth

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/vaultgate/api/internal/model"
)

func TestTokenIssueAndVerify(t *testing.T) {
	tm := NewTokenManager("test-secret-key-at-least-32-bytes!", "vaultgate")
	want := model.Principal{
		UserID: "usr_123",
		Email:  "mayank@example.com",
		Name:   "Mayank",
		Role:   "member",
	}

	tok, err := tm.Issue(want, time.Hour)
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}

	got, err := tm.Verify(tok)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if got != want {
		t.Fatalf("principal mismatch: got %+v, want %+v", got, want)
	}
}

func TestTokenRejectsTamperingAndExpiry(t *testing.T) {
	tm := NewTokenManager("test-secret-key-at-least-32-bytes!", "vaultgate")
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tm.nowFn = func() time.Time { return base }

	tok, err := tm.Issue(model.Principal{UserID: "usr_1"}, 10*time.Minute)
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}

	parts := strings.Split(tok, ".")
	tampered := parts[0] + "." + parts[1] + ".invalidsig"
	if _, err := tm.Verify(tampered); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken, got %v", err)
	}

	tm.nowFn = func() time.Time { return base.Add(15 * time.Minute) }
	if _, err := tm.Verify(tok); !errors.Is(err, ErrExpiredToken) {
		t.Fatalf("expected ErrExpiredToken, got %v", err)
	}
}
