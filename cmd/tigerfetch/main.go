package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"tiger2go/internal/abusech"
	"tiger2go/internal/alerting"
	"tiger2go/internal/config"
	"tiger2go/internal/cve"
	"tiger2go/internal/db"
	"tiger2go/internal/ghsa"
	"tiger2go/internal/ingestor"
	"tiger2go/internal/lifecycle"
	"tiger2go/internal/maintenance"
	"tiger2go/internal/metrics"
	"tiger2go/internal/msf"
	"tiger2go/internal/nuclei"
	"tiger2go/internal/osv"
	"tiger2go/internal/packages"

	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	version = "dev"
	commit  = "none"
)

func main() {
	// Configure structured logging level from LOG_LEVEL env var
	var level slog.Level
	if err := level.UnmarshalText([]byte(os.Getenv("LOG_LEVEL"))); err != nil {
		level = slog.LevelInfo
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))

	slog.Info("Starting TigerFetch...")

	// Record build info and start time
	metrics.RecordBuildInfo(version, commit)
	metrics.RecordStartTime()

	// Load configuration
	cfg, err := config.Load()
	if err != nil {
		slog.Error("Failed to load config", "error", err)
		os.Exit(1)
	}

	// Validate database URL is set
	if cfg.DatabaseURL == "" {
		slog.Error("DATABASE_URL is required")
		os.Exit(1)
	}

	ctx := context.Background()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Run database migrations
	slog.Info("Running database migrations...")
	if err := db.Migrate(cfg.DatabaseURL, "migrations"); err != nil {
		slog.Error("Failed to run migrations", "error", err)
		os.Exit(1)
	}

	// Create database connection pool
	pool, err := db.NewPool(ctx, cfg.DatabaseURL)
	if err != nil {
		slog.Error("Failed to create database pool", "error", err)
		os.Exit(1)
	}
	defer pool.Close()

	// Register pgxpool metrics collector
	metrics.RegisterDBCollector(pool)

	slog.Info("Database connected successfully")

	// Start HTTP server for metrics/health
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "OK")
	})
	mux.Handle("/metrics", promhttp.Handler())

	server := &http.Server{
		Addr:         cfg.ServerBind,
		Handler:      metrics.InstrumentHandler(mux),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  30 * time.Second,
	}

	// Start server in goroutine
	go func() {
		slog.Info("Starting HTTP server", "addr", cfg.ServerBind)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("HTTP server error", "error", err)
			os.Exit(1)
		}
	}()

	// WaitGroup to track all worker goroutines for clean shutdown
	var workers sync.WaitGroup

	// Run CVE enrichment workers if enabled
	if cfg.NVD.Enabled {
		workers.Add(1)
		go func() {
			defer workers.Done()
			runner := cve.NewNvdRunner(pool, cfg.NVD)
			interval, err := cfg.NVD.GetPollDuration()
			if err != nil || interval <= 0 {
				slog.Warn("Invalid NVD poll interval, using default 1h", "error", err)
				interval = 1 * time.Hour
			}
			ticker := time.NewTimer(0) // fire immediately on first run
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := runner.Run(ctx); err != nil {
						slog.Error("NVD runner error", "error", err)
					}
					ticker.Reset(interval)
				}
			}
		}()
	}

	if cfg.KEV.Enabled {
		workers.Add(1)
		go func() {
			defer workers.Done()
			runner := cve.NewKevRunner(pool, cfg.KEV)
			interval, err := cfg.KEV.GetPollDuration()
			if err != nil || interval <= 0 {
				slog.Warn("Invalid KEV poll interval, using default 1h", "error", err)
				interval = 1 * time.Hour
			}
			ticker := time.NewTimer(0)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := runner.Run(ctx); err != nil {
						slog.Error("KEV runner error", "error", err)
					}
					ticker.Reset(interval)
				}
			}
		}()
	}

	if cfg.EPSS.Enabled {
		workers.Add(1)
		go func() {
			defer workers.Done()
			runner := cve.NewEpssRunner(pool, cfg.EPSS)
			interval, err := cfg.EPSS.GetPollDuration()
			if err != nil || interval <= 0 {
				slog.Warn("Invalid EPSS poll interval, using default 6h", "error", err)
				interval = 6 * time.Hour
			}
			ticker := time.NewTimer(0)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := runner.Run(ctx); err != nil {
						slog.Error("EPSS runner error", "error", err)
					}
					ticker.Reset(interval)
				}
			}
		}()
	}

	if os.Getenv("TIGERFETCH_PACKAGES") == "on" {
		workers.Add(1)
		go func() {
			defer workers.Done()
			packages.Run(ctx, pool)
		}()
	}

	if os.Getenv("TIGERFETCH_LIFECYCLE") == "on" {
		workers.Add(1)
		go func() {
			defer workers.Done()
			lifecycle.Run(ctx, pool)
		}()
	}

	if cfg.OSV.Enabled {
		workers.Add(1)
		go func() {
			defer workers.Done()
			runner := osv.NewRunner(pool, cfg.OSV)
			interval, err := cfg.OSV.GetPollDuration()
			if err != nil || interval <= 0 {
				slog.Warn("Invalid OSV poll interval, using default 24h", "error", err)
				interval = 24 * time.Hour
			}
			ticker := time.NewTimer(0)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := runner.Run(ctx); err != nil {
						slog.Error("OSV runner error", "error", err)
					}
					ticker.Reset(interval)
				}
			}
		}()
	}

	if cfg.GHSA.Enabled {
		workers.Add(1)
		go func() {
			defer workers.Done()
			runner := ghsa.NewRunner(pool, cfg.GHSA)
			interval, err := cfg.GHSA.GetPollDuration()
			if err != nil || interval <= 0 {
				slog.Warn("Invalid GHSA poll interval, using default 1h", "error", err)
				interval = time.Hour
			}
			ticker := time.NewTimer(0)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := runner.Run(ctx); err != nil {
						slog.Error("GHSA runner error", "error", err)
					}
					ticker.Reset(interval)
				}
			}
		}()
	}

	if cfg.Abusech.URLhaus.Enabled {
		workers.Add(1)
		go func() {
			defer workers.Done()
			runner := abusech.NewUrlhausRunner(pool, cfg.Abusech.URLhaus, cfg.Abusech.APIKey)
			interval, err := cfg.Abusech.URLhaus.GetPollDuration()
			if err != nil || interval <= 0 {
				slog.Warn("Invalid URLhaus poll interval, using default 1h", "error", err)
				interval = time.Hour
			}
			ticker := time.NewTimer(0)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := runner.Run(ctx); err != nil {
						slog.Error("URLhaus runner error", "error", err)
					}
					ticker.Reset(interval)
				}
			}
		}()
	}

	if cfg.Abusech.ThreatFox.Enabled {
		workers.Add(1)
		go func() {
			defer workers.Done()
			runner := abusech.NewThreatFoxRunner(pool, cfg.Abusech.ThreatFox, cfg.Abusech.APIKey)
			interval, err := cfg.Abusech.ThreatFox.GetPollDuration()
			if err != nil || interval <= 0 {
				slog.Warn("Invalid ThreatFox poll interval, using default 1h", "error", err)
				interval = time.Hour
			}
			ticker := time.NewTimer(0)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := runner.Run(ctx); err != nil {
						slog.Error("ThreatFox runner error", "error", err)
					}
					ticker.Reset(interval)
				}
			}
		}()
	}

	if cfg.Abusech.MalwareBazaar.Enabled {
		workers.Add(1)
		go func() {
			defer workers.Done()
			runner := abusech.NewMalwareBazaarRunner(pool, cfg.Abusech.MalwareBazaar, cfg.Abusech.APIKey)
			interval, err := cfg.Abusech.MalwareBazaar.GetPollDuration()
			if err != nil || interval <= 0 {
				slog.Warn("Invalid MalwareBazaar poll interval, using default 1h", "error", err)
				interval = time.Hour
			}
			ticker := time.NewTimer(0)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := runner.Run(ctx); err != nil {
						slog.Error("MalwareBazaar runner error", "error", err)
					}
					ticker.Reset(interval)
				}
			}
		}()
	}

	if cfg.MSF.Enabled {
		workers.Add(1)
		go func() {
			defer workers.Done()
			runner := msf.NewRunner(pool, cfg.MSF)
			interval, err := cfg.MSF.GetPollDuration()
			if err != nil || interval <= 0 {
				slog.Warn("Invalid MSF poll interval, using default 24h", "error", err)
				interval = 24 * time.Hour
			}
			ticker := time.NewTimer(0)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := runner.Run(ctx); err != nil {
						slog.Error("MSF runner error", "error", err)
					}
					ticker.Reset(interval)
				}
			}
		}()
	}

	if cfg.Nuclei.Enabled {
		workers.Add(1)
		go func() {
			defer workers.Done()
			runner := nuclei.NewRunner(pool, cfg.Nuclei)
			interval, err := cfg.Nuclei.GetPollDuration()
			if err != nil || interval <= 0 {
				slog.Warn("Invalid Nuclei poll interval, using default 24h", "error", err)
				interval = 24 * time.Hour
			}
			ticker := time.NewTimer(0)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := runner.Run(ctx); err != nil {
						slog.Error("Nuclei runner error", "error", err)
					}
					ticker.Reset(interval)
				}
			}
		}()
	}

	// Run RSS/Atom feed ingestor with bounded concurrency
	if len(cfg.Feeds) > 0 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			client := ingestor.New(pool)
			interval, err := cfg.GetIngestDuration()
			if err != nil || interval <= 0 {
				slog.Warn("Invalid ingest_interval, using default 1h", "error", err)
				interval = 1 * time.Hour
			}
			const maxConcurrent = 5
			sem := make(chan struct{}, maxConcurrent)
			ticker := time.NewTimer(0)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					var wg sync.WaitGroup
					for _, feedCfg := range cfg.Feeds {
						wg.Add(1)
						sem <- struct{}{} // acquire slot
						go func(fc config.Feed) {
							defer wg.Done()
							defer func() { <-sem }() // release slot
							if err := client.FetchAndSave(ctx, fc); err != nil {
								slog.Error("Feed ingestion error", "feed", fc.Name, "error", err)
							}
						}(feedCfg)
					}
					wg.Wait()
					ticker.Reset(interval)
				}
			}
		}()
	}

	// Run sleeper CVE alerting if enabled
	if cfg.Alerting.Enabled {
		workers.Add(1)
		go func() {
			defer workers.Done()
			runner := alerting.NewRunner(pool, cfg.Alerting)
			interval, err := cfg.Alerting.GetPollDuration()
			if err != nil || interval <= 0 {
				slog.Warn("Invalid alerting poll interval, using default 1h", "error", err)
				interval = 1 * time.Hour
			}
			// Delay first run by 30s to let EPSS ingest finish if both start together
			ticker := time.NewTimer(30 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := runner.Run(ctx); err != nil {
						slog.Error("Alerting runner error", "error", err)
					}
					ticker.Reset(interval)
				}
			}
		}()
	}

	// Run retention maintenance if enabled
	if cfg.Maintenance.Enabled {
		workers.Add(1)
		go func() {
			defer workers.Done()
			runner := maintenance.NewRunner(pool, cfg.Maintenance)
			interval, err := cfg.Maintenance.GetPollDuration()
			if err != nil || interval <= 0 {
				slog.Warn("Invalid maintenance poll interval, using default 24h", "error", err)
				interval = 24 * time.Hour
			}
			// Delay first run by 1m to keep partition DROPs out of the startup burst
			ticker := time.NewTimer(time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := runner.Run(ctx); err != nil {
						slog.Error("Maintenance runner error", "error", err)
					}
					ticker.Reset(interval)
				}
			}
		}()
	}

	slog.Info("TigerFetch started successfully")

	// Wait for interrupt signal
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh

	slog.Info("Shutting down...")
	cancel() // Cancel context to signal goroutines to stop

	// Wait for all worker goroutines to finish before closing the pool
	workers.Wait()
	slog.Info("All workers stopped")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()

	if err := server.Shutdown(shutdownCtx); err != nil {
		slog.Error("Server shutdown error", "error", err)
	}

	slog.Info("Shutdown complete")
}
