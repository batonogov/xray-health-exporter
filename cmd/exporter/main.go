package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/batonogov/xray-health-exporter/internal/checker"
	"github.com/batonogov/xray-health-exporter/internal/config"
	"github.com/batonogov/xray-health-exporter/internal/leaderelection"
	"github.com/batonogov/xray-health-exporter/internal/metrics"
	"github.com/batonogov/xray-health-exporter/internal/tunnel"
	xraycore "github.com/xtls/xray-core/core"
)

// Version is set via -ldflags at build time.
var Version = "dev"

// Commit is set via -ldflags at build time.
var Commit = "unknown"

// options are the command-line settings. The environment fills what the flags
// leave unset.
type options struct {
	configFile  string
	showVersion bool
	checkConfig bool
}

// parseOptions reads the command line. -config defaults to $CONFIG_FILE and
// then to the path used inside the container image.
func parseOptions(args []string, getenv func(string) string) (options, error) {
	var opts options
	flags := flag.NewFlagSet("xray-health-exporter", flag.ContinueOnError)
	flags.StringVar(&opts.configFile, "config", getenv("CONFIG_FILE"), "path to the YAML configuration file")
	flags.BoolVar(&opts.showVersion, "version", false, "print version information and exit")
	flags.BoolVar(&opts.checkConfig, "check-config", false, "validate the configuration and every tunnel it produces, then exit")
	if err := flags.Parse(args); err != nil {
		return opts, err
	}
	if flags.NArg() > 0 {
		return opts, fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if opts.configFile == "" {
		opts.configFile = config.DefaultConfigFile
	}
	return opts, nil
}

func setupLogger() {
	levelStr := os.Getenv("LOG_LEVEL")

	if os.Getenv("DEBUG") == "true" {
		if levelStr != "" {
			slog.Warn("DEBUG is deprecated, use LOG_LEVEL=debug instead; using LOG_LEVEL value", "log_level", levelStr)
		} else {
			levelStr = "debug"
		}
	}

	if levelStr == "" {
		levelStr = "info"
	}

	var level slog.Level
	switch strings.ToLower(levelStr) {
	case "debug":
		level = slog.LevelDebug
	case "info":
		level = slog.LevelInfo
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		slog.Warn("unknown LOG_LEVEL, falling back to info", "log_level", levelStr)
		level = slog.LevelInfo
	}

	opts := &slog.HandlerOptions{Level: level}

	var handler slog.Handler
	if strings.EqualFold(os.Getenv("LOG_FORMAT"), "json") {
		handler = slog.NewJSONHandler(os.Stderr, opts)
	} else {
		handler = slog.NewTextHandler(os.Stderr, opts)
	}

	slog.SetDefault(slog.New(handler))
}

func main() {
	opts, err := parseOptions(os.Args[1:], os.Getenv)
	if errors.Is(err, flag.ErrHelp) {
		os.Exit(0)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	if opts.showVersion {
		fmt.Printf("xray-health-exporter %s (commit %s, built with %s, xray-core %s)\n", Version, Commit, runtime.Version(), xraycore.Version())
		os.Exit(0)
	}

	setupLogger()

	metrics.InitStartTime()
	metrics.SetBuildInfo(Version, runtime.Version(), Commit)

	slog.Info("xray-health-exporter starting", "version", Version)

	configFile := opts.configFile

	if opts.checkConfig {
		if err := tunnel.CheckConfig(configFile, os.Stdout); err != nil {
			slog.Error("configuration check failed", "error", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	// RUN_ONCE mode: load config, check every tunnel once, print metrics to
	// stdout, and exit. No HTTP server, watchers, or leader election.
	if os.Getenv("RUN_ONCE") == "true" {
		metrics.SetLeader(true)

		slog.Info("running in run-once mode")

		allUp, err := tunnel.RunOnce(configFile, checker.DefaultChecker{}, tunnel.NewPrometheusMetrics(), os.Stdout)
		if err != nil {
			slog.Error("run-once failed", "error", err)
			os.Exit(1)
		}

		if !allUp {
			os.Exit(1)
		}
		os.Exit(0)
	}

	listenAddr := os.Getenv("LISTEN_ADDR")
	if listenAddr == "" {
		listenAddr = config.DefaultListenAddr
	}

	lec, err2 := leaderelection.ReadLeaderElectionConfig()
	if err2 != nil {
		slog.Error("invalid leader election config", "error", err2)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// When leader election is disabled this instance is the implicit leader for the
	// lifetime of the process. Set the gauge before serving /metrics to avoid a
	// brief window where scrapes see leader=0.
	if lec == nil {
		metrics.SetLeader(true)
	}

	metricsHandler := promhttp.Handler()
	if os.Getenv("METRICS_PROTECTED") == "true" {
		username := os.Getenv("METRICS_USERNAME")
		if username == "" {
			username = "metricsUser"
		}
		password := os.Getenv("METRICS_PASSWORD")
		if password == "" {
			slog.Error("METRICS_PASSWORD is required when METRICS_PROTECTED=true")
			os.Exit(1)
		}
		metricsHandler = basicAuthMiddleware(username, password, metricsHandler)
		slog.Info("metrics endpoint protected with Basic Auth")
	}

	mux := http.NewServeMux()
	mux.Handle("/metrics", metricsHandler)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	})

	server := &http.Server{
		Addr:              listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	slog.Info("metrics server listening", "address", listenAddr)

	serverErr := make(chan error, 1)
	go func() {
		serverErr <- server.ListenAndServe()
	}()

	// Resolve the host's real public IP once for ip-method checks.
	// If this fails, each ip check will retry the lookup.
	ipCheckURL := os.Getenv("IP_CHECK_URL")
	if ipCheckURL == "" {
		ipCheckURL = metrics.DefaultIPCheckURL
	}
	ipResolveCtx, ipResolveCancel := context.WithTimeout(context.Background(), 10*time.Second)
	realIP, ipErr := checker.ResolveRealIP(ipResolveCtx, ipCheckURL)
	ipResolveCancel()
	if ipErr != nil {
		slog.Warn("failed to resolve real IP at startup, each ip check will retry", "error", ipErr)
	}

	probeChecker := checker.NewDefaultChecker(realIP)
	probeMetrics := tunnel.NewPrometheusMetrics()

	// Configure optional Prometheus Pushgateway push. The push loop only runs
	// when this instance is the leader (checked via the xray_exporter_leader
	// gauge inside PushLoop), so it is safe to start even with leader election
	// enabled.
	pushCfg, err := metrics.ReadPushConfig(minCheckInterval(configFile))
	if err != nil {
		slog.Error("invalid push gateway config", "error", err)
		os.Exit(1)
	}
	if pushCfg != nil {
		slog.Info("push gateway enabled", "url", pushCfg.URL, "interval", pushCfg.Interval, "instance", pushCfg.Instance)
		go metrics.PushLoop(ctx, *pushCfg)
	}

	probingStopped := false
	probingDone := make(chan struct{})
	probingExit := make(chan error, 1)
	go func() {
		defer close(probingDone)
		err := runProbing(ctx, lec, configFile, probeChecker, probeMetrics)
		if err != nil {
			slog.Error("probing stopped", "error", err)
		}
		probingExit <- err
	}()

	select {
	case err := <-serverErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("HTTP server error", "error", err)
		}
	case <-ctx.Done():
	case <-probingDone:
		slog.Warn("probing exited unexpectedly, shutting down")
		probingStopped = true
	}

	slog.Info("shutdown signal received, stopping HTTP server")
	stop()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("HTTP server shutdown error", "error", err)
	}

	select {
	case <-probingDone:
	case <-time.After(15 * time.Second):
		slog.Warn("probing did not stop within timeout, exiting anyway", "timeout", "15s")
	}

	// A broken config or a failed startup must not look like a clean exit to a
	// supervisor. stop() above already canceled ctx, so the signal state is
	// captured before the shutdown.
	if probingStopped {
		if err := <-probingExit; err != nil {
			os.Exit(1)
		}
	}
}

// runProbing starts probing with or without leader election and reports the
// error that stopped it.
func runProbing(ctx context.Context, lec *leaderelection.LeaderElectionConfig, configFile string, checker tunnel.HealthChecker, mu tunnel.MetricsUpdater) error {
	if lec != nil {
		return leaderelection.RunWithLeaderElection(ctx, lec, configFile, checker, mu)
	}
	return tunnel.RunProbing(ctx, configFile, checker, mu)
}

// minCheckInterval loads the config file and returns the smallest check_interval
// among all tunnels (after defaults are applied). Returns 0 if the config
// cannot be loaded or no tunnels are configured.
//
// TODO: thread the already-parsed config from RunProbing through to avoid the
// second LoadConfig call. Currently low priority — LoadConfig is fast and only
// runs once at startup.
func minCheckInterval(configFile string) time.Duration {
	cfg, err := config.LoadConfig(configFile)
	if err != nil {
		return 0
	}
	var min time.Duration
	for _, t := range cfg.Tunnels {
		d, parseErr := time.ParseDuration(t.CheckInterval)
		if parseErr != nil {
			continue
		}
		if min == 0 || d < min {
			min = d
		}
	}
	return min
}
