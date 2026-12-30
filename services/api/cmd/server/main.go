package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/vaultgate/api/internal/auth"
	"github.com/vaultgate/api/internal/config"
	"github.com/vaultgate/api/internal/handlers"
	"github.com/vaultgate/api/internal/middleware"
	"github.com/vaultgate/api/internal/service"
	"github.com/vaultgate/api/internal/store"
)

func main() {
	cfg := config.Load()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: parseLogLevel(cfg.LogLevel),
	}))
	slog.SetDefault(logger)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	awsClients, err := store.NewAWSClients(ctx, cfg)
	cancel()
	if err != nil {
		logger.Error("failed to initialize AWS clients", "error", err)
		os.Exit(1)
	}

	tokenMgr := auth.NewTokenManager(cfg.JWTSecret, "vaultgate-api")
	shareSvc := service.NewShareService(awsClients, awsClients, awsClients, awsClients, cfg)
	srv := handlers.NewServer(shareSvc, tokenMgr, cfg)
	limiter := middleware.NewRateLimiter(cfg.RateLimitPerMinute)

	handler := middleware.RequestID(
		middleware.SecurityHeaders(
			middleware.CORS(cfg.CORSAllowedOrigins)(
				middleware.AccessLog(logger)(
					limiter.Middleware(srv.Routes()),
				),
			),
		),
	)

	httpServer := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("vaultgate-api listening", "addr", httpServer.Addr, "env", cfg.Env, "region", cfg.AWSRegion)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		logger.Error("server error", "error", err)
		os.Exit(1)
	case sig := <-stop:
		logger.Info("shutting down gracefully", "signal", sig.String())
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer shutdownCancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		logger.Error("forced shutdown", "error", err)
	}
}

func parseLogLevel(raw string) slog.Level {
	switch raw {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
