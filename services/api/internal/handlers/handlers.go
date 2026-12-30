package handlers

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/vaultgate/api/internal/auth"
	"github.com/vaultgate/api/internal/config"
	"github.com/vaultgate/api/internal/middleware"
	"github.com/vaultgate/api/internal/model"
	"github.com/vaultgate/api/internal/service"
	"github.com/vaultgate/api/internal/store"
)

type Server struct {
	svc    *service.ShareService
	tokens *auth.TokenManager
	cfg    config.Config
}

func NewServer(svc *service.ShareService, tokens *auth.TokenManager, cfg config.Config) *Server {
	return &Server{svc: svc, tokens: tokens, cfg: cfg}
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	requireAuth := middleware.RequireAuth(s.tokens)

	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /readyz", s.handleHealth)

	mux.HandleFunc("POST /api/v1/auth/dev-login", s.handleDevLogin)
	mux.HandleFunc("GET /api/v1/auth/me", requireAuth(s.handleMe))
	mux.HandleFunc("GET /api/v1/auth/oidc/status", s.handleOIDCStatus)

	mux.HandleFunc("POST /api/v1/shares", requireAuth(s.handleCreateShare))
	mux.HandleFunc("GET /api/v1/shares", requireAuth(s.handleListShares))
	mux.HandleFunc("GET /api/v1/shares/{id}", requireAuth(s.handleGetShare))
	mux.HandleFunc("POST /api/v1/shares/{id}/finalize", requireAuth(s.handleFinalizeShare))
	mux.HandleFunc("DELETE /api/v1/shares/{id}", requireAuth(s.handleRevokeShare))
	mux.HandleFunc("GET /api/v1/shares/{id}/audit", requireAuth(s.handleListAudit))
	mux.HandleFunc("GET /api/v1/shares/{id}/events", requireAuth(s.handleShareEventsSSE))

	mux.HandleFunc("GET /api/v1/public/{id}", s.handlePublicMeta)
	mux.HandleFunc("POST /api/v1/public/{id}/download", s.handlePublicDownload)

	return mux
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"service": "vaultgate-api",
	})
}

func (s *Server) handleOIDCStatus(w http.ResponseWriter, _ *http.Request) {
	configured := strings.TrimSpace(s.cfg.OIDCIssuerURL) != "" && strings.TrimSpace(s.cfg.OIDCClientID) != ""
	writeJSON(w, http.StatusOK, map[string]any{
		"dev_login_enabled": s.cfg.DevLoginEnabled,
		"oidc_configured":   configured,
		"oidc_issuer":       s.cfg.OIDCIssuerURL,
	})
}

func (s *Server) handleDevLogin(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.DevLoginEnabled {
		writeError(w, http.StatusForbidden, "dev login is disabled in this environment")
		return
	}
	var req struct {
		Email string `json:"email"`
		Name  string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email == "" || !strings.Contains(email, "@") {
		writeError(w, http.StatusBadRequest, "valid email is required")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = strings.Split(email, "@")[0]
	}

	sum := sha256.Sum256([]byte(email))
	principal := model.Principal{
		UserID: "usr_" + hex.EncodeToString(sum[:6]),
		Email:  email,
		Name:   name,
		Role:   "member",
	}

	token, err := s.tokens.Issue(principal, 24*time.Hour)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to issue token")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"token": token,
		"user":  principal,
	})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	principal, _ := middleware.PrincipalFromContext(r.Context())
	writeJSON(w, http.StatusOK, principal)
}

func (s *Server) handleCreateShare(w http.ResponseWriter, r *http.Request) {
	principal, _ := middleware.PrincipalFromContext(r.Context())
	var input service.CreateShareInput
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	out, err := s.svc.CreateShare(r.Context(), principal, input)
	if err != nil {
		mapServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleListShares(w http.ResponseWriter, r *http.Request) {
	principal, _ := middleware.PrincipalFromContext(r.Context())
	shares, err := s.svc.ListShares(r.Context(), principal)
	if err != nil {
		mapServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"shares": shares})
}

func (s *Server) handleGetShare(w http.ResponseWriter, r *http.Request) {
	principal, _ := middleware.PrincipalFromContext(r.Context())
	share, err := s.svc.GetOwnedShare(r.Context(), principal, r.PathValue("id"))
	if err != nil {
		mapServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, share)
}

func (s *Server) handleFinalizeShare(w http.ResponseWriter, r *http.Request) {
	principal, _ := middleware.PrincipalFromContext(r.Context())
	share, err := s.svc.FinalizeUpload(r.Context(), principal, r.PathValue("id"))
	if err != nil {
		mapServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, share)
}

func (s *Server) handleRevokeShare(w http.ResponseWriter, r *http.Request) {
	principal, _ := middleware.PrincipalFromContext(r.Context())
	if err := s.svc.RevokeShare(r.Context(), principal, r.PathValue("id")); err != nil {
		mapServiceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	principal, _ := middleware.PrincipalFromContext(r.Context())
	events, err := s.svc.ListAuditLogs(r.Context(), principal, r.PathValue("id"))
	if err != nil {
		mapServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

// handleShareEventsSSE pushes share status updates over Server-Sent Events while scanning.
func (s *Server) handleShareEventsSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	principal, _ := middleware.PrincipalFromContext(r.Context())
	shareID := r.PathValue("id")

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	timeout := time.After(60 * time.Second)
	lastStatus := model.ShareStatus("")

	for {
		share, err := s.svc.GetOwnedShare(r.Context(), principal, shareID)
		if err != nil {
			fmt.Fprintf(w, "event: error\ndata: %q\n\n", err.Error())
			flusher.Flush()
			return
		}
		if share.Status != lastStatus {
			lastStatus = share.Status
			payload, _ := json.Marshal(share)
			fmt.Fprintf(w, "event: update\ndata: %s\n\n", payload)
			flusher.Flush()
		}
		if share.Status == model.StatusReady ||
			share.Status == model.StatusQuarantined ||
			share.Status == model.StatusRevoked ||
			share.Status == model.StatusExpired {
			return
		}

		select {
		case <-r.Context().Done():
			return
		case <-timeout:
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) handlePublicMeta(w http.ResponseWriter, r *http.Request) {
	view, err := s.svc.GetPublicView(r.Context(), r.PathValue("id"))
	if err != nil {
		mapServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handlePublicDownload(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	actor := anonymizeActor(r.RemoteAddr)
	out, err := s.svc.RequestDownload(r.Context(), r.PathValue("id"), req.Password, actor)
	if err != nil {
		mapServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func anonymizeActor(remoteAddr string) string {
	sum := sha256.Sum256([]byte(remoteAddr))
	return "public:" + hex.EncodeToString(sum[:4])
}

func mapServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, service.ErrForbidden):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, service.ErrInvalidInput):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, service.ErrInvalidPass):
		writeError(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, service.ErrQuarantined):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, store.ErrDownloadLimitExceeded):
		writeError(w, http.StatusGone, err.Error())
	case errors.Is(err, store.ErrShareUnavailable):
		writeError(w, http.StatusGone, err.Error())
	case errors.Is(err, service.ErrUploadMissing):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, service.ErrBadState):
		writeError(w, http.StatusConflict, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "internal server error")
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
