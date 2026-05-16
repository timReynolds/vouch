package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"sort"
	"syscall"
	"time"

	"github.com/timreynolds/vouch/internal/audit"
	"github.com/timreynolds/vouch/internal/config"
	metricspkg "github.com/timreynolds/vouch/internal/metrics"
	otelpkg "github.com/timreynolds/vouch/internal/otel"
	"github.com/timreynolds/vouch/internal/server"
	"github.com/timreynolds/vouch/internal/truststate"
)

func main() {
	if err := run(); err != nil {
		slog.Error("vouch failed", "error", err)
		os.Exit(1)
	}
}

func run() error {
	configPath := flag.String("config", "", "path to YAML config file")
	migrateOnly := flag.Bool("migrate", false, "apply embedded SQL migrations against audit.dsn and exit")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}

	if *migrateOnly {
		if cfg.Audit.Driver != "postgres" || cfg.Audit.DSN == "" {
			return fmt.Errorf("--migrate requires audit.driver=postgres and audit.dsn to be set")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		slog.Info("running migrations", "dsn_present", true)
		return audit.RunMigrations(ctx, cfg.Audit.DSN)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	if !cfg.Cache.HAMode && cfg.Cache.IsPodLocal() {
		logger.Warn("cache is pod-local; set cache.ha_mode: true for single-replica intent, or switch cache.object_store.url to s3:// / gs:// / azblob:// for HA")
	}

	tracingShutdown, err := otelpkg.Init(context.Background(), cfg.OTel)
	if err != nil {
		return fmt.Errorf("init tracing: %w", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := tracingShutdown(ctx); err != nil {
			logger.Warn("otel: shutdown failed", "error", err)
		}
	}()

	appMetrics, err := metricspkg.New(nil)
	if err != nil {
		return err
	}

	var enabledEcosystems []string
	for name, eco := range cfg.Ecosystems {
		if eco.Enabled {
			enabledEcosystems = append(enabledEcosystems, name)
		}
	}
	sort.Strings(enabledEcosystems)
	appMetrics.Prime(enabledEcosystems, cfg.Audit.Driver)
	appMetrics.SetBuildInfo(runtime.Version(), vcsRevision())

	if cfg.Audit.Driver == "postgres" && cfg.Audit.RunMigrations {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if err := audit.RunMigrations(ctx, cfg.Audit.DSN); err != nil {
			cancel()
			return fmt.Errorf("apply migrations: %w", err)
		}
		cancel()
	}

	recorder, err := newRecorder(context.Background(), cfg.Audit)
	if err != nil {
		return err
	}
	// Capture the underlying Postgres recorder (if any) before the async
	// wrap shadows the concrete type. The pruner needs the *sql.DB
	// directly, and AsyncRecorder intentionally hides its inner
	// recorder to keep the Recorder interface narrow.
	var pgRecorder *audit.PostgresRecorder
	if pg, ok := recorder.(*audit.PostgresRecorder); ok {
		pgRecorder = pg
	}
	if cfg.Audit.Async {
		driver := cfg.Audit.Driver
		recorder = audit.NewAsyncRecorder(recorder, audit.AsyncOpts{
			QueueSize:     cfg.Audit.QueueSize,
			BatchSize:     cfg.Audit.BatchSize,
			FlushInterval: time.Duration(cfg.Audit.FlushIntervalMs) * time.Millisecond,
			Logger:        logger,
			OnDrop:        func(audit.Entry) { appMetrics.RecordAuditDropped(driver) },
		})
	}
	defer recorder.Close()

	trustStore, err := newTrustStateStore(context.Background(), cfg.TrustState)
	if err != nil {
		return err
	}
	defer trustStore.Close()

	readinessCtx, cancelReadiness := context.WithCancel(context.Background())
	defer cancelReadiness()
	readiness := server.NewReadiness(logger)

	if cfg.Audit.Driver == "postgres" && cfg.Audit.RetentionDays > 0 && pgRecorder != nil {
		pruner := audit.NewPruner(
			pgRecorder.DB(),
			time.Duration(cfg.Audit.RetentionDays)*24*time.Hour,
			1*time.Hour,
			logger,
		).WithMetrics(appMetrics)
		pruner.Start(readinessCtx)
		logger.Info("audit pruner started", "retention_days", cfg.Audit.RetentionDays)
	}

	handler, err := server.New(cfg, recorder, trustStore, appMetrics, readiness, logger)
	if err != nil {
		return err
	}
	readiness.Start(readinessCtx)

	readTimeout, writeTimeout, idleTimeout, maxHeaderBytes := cfg.Server.EffectiveTimeouts()
	httpServer := &http.Server{
		Addr:              cfg.Server.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("vouch listening", "addr", cfg.Server.ListenAddr)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	signalCh := make(chan os.Signal, 1)
	signal.Notify(signalCh, os.Interrupt, syscall.SIGTERM)

	select {
	case err := <-errCh:
		return err
	case <-signalCh:
		drainSeconds := cfg.Server.DrainSeconds
		if drainSeconds == 0 {
			drainSeconds = 5
		}
		shutdownSeconds := cfg.Server.ShutdownSeconds
		if shutdownSeconds == 0 {
			shutdownSeconds = 30
		}
		logger.Info("draining", "drain_seconds", drainSeconds, "shutdown_seconds", shutdownSeconds)
		readiness.Drain()
		time.Sleep(time.Duration(drainSeconds) * time.Second)
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(shutdownSeconds)*time.Second)
		defer cancel()
		return httpServer.Shutdown(ctx)
	}
}

func newTrustStateStore(ctx context.Context, cfg config.TrustStateConfig) (truststate.Store, error) {
	switch cfg.Driver {
	case "", "noop":
		return truststate.NewNoopStore(), nil
	case "memory":
		return truststate.NewMemoryStore(), nil
	case "postgres":
		if cfg.DSN == "" {
			return nil, fmt.Errorf("trust_state.dsn is required for postgres trust state driver")
		}
		return truststate.NewPostgresStore(ctx, cfg.DSN)
	default:
		return nil, fmt.Errorf("unsupported trust state driver %q", cfg.Driver)
	}
}

func newRecorder(ctx context.Context, cfg config.AuditConfig) (audit.Recorder, error) {
	switch cfg.Driver {
	case "", "noop":
		return audit.NewNoopRecorder(), nil
	case "jsonl":
		if cfg.Path == "" {
			return nil, fmt.Errorf("audit.path is required for jsonl audit driver")
		}
		return audit.NewJSONLRecorder(cfg.Path)
	case "postgres":
		if cfg.DSN == "" {
			return nil, fmt.Errorf("audit.dsn is required for postgres audit driver")
		}
		return audit.NewPostgresRecorder(ctx, cfg.DSN, audit.PostgresOpts{
			MaxOpenConns:    cfg.MaxOpenConns,
			MaxIdleConns:    cfg.MaxIdleConns,
			ConnMaxIdleTime: time.Duration(cfg.ConnMaxIdleSeconds) * time.Second,
		})
	default:
		return nil, fmt.Errorf("unsupported audit driver %q", cfg.Driver)
	}
}

// vcsRevision returns the embedded VCS revision (set by Go 1.18+ when
// building from a git tree). Empty string when unavailable.
func vcsRevision() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, s := range bi.Settings {
		if s.Key == "vcs.revision" {
			return s.Value
		}
	}
	return ""
}
