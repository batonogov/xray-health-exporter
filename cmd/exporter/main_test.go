package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/batonogov/xray-health-exporter/internal/checker"
	"github.com/batonogov/xray-health-exporter/internal/config"
	"github.com/batonogov/xray-health-exporter/internal/tunnel"
)

func TestHealthEndpoint(t *testing.T) {
	req := httptest.NewRequest("GET", "/health", nil)
	w := httptest.NewRecorder()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	})

	handler.ServeHTTP(w, req)

	resp := w.Result()
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected status OK, got %v", resp.StatusCode)
	}

	body := make([]byte, 2)
	resp.Body.Read(body)
	if string(body) != "OK" {
		t.Errorf("expected body 'OK', got '%s'", string(body))
	}
}

func TestSetupLogger(t *testing.T) {
	tests := []struct {
		name      string
		env       map[string]string
		wantLevel slog.Level
	}{
		{
			name:      "default level (info)",
			env:       map[string]string{},
			wantLevel: slog.LevelInfo,
		},
		{
			name:      "debug level via LOG_LEVEL",
			env:       map[string]string{"LOG_LEVEL": "debug"},
			wantLevel: slog.LevelDebug,
		},
		{
			name:      "warn level",
			env:       map[string]string{"LOG_LEVEL": "warn"},
			wantLevel: slog.LevelWarn,
		},
		{
			name:      "error level",
			env:       map[string]string{"LOG_LEVEL": "error"},
			wantLevel: slog.LevelError,
		},
		{
			name:      "warning level (alias)",
			env:       map[string]string{"LOG_LEVEL": "warning"},
			wantLevel: slog.LevelWarn,
		},
		{
			name:      "unknown level falls back to info",
			env:       map[string]string{"LOG_LEVEL": "verbose"},
			wantLevel: slog.LevelInfo,
		},
		{
			name:      "json format",
			env:       map[string]string{"LOG_FORMAT": "json"},
			wantLevel: slog.LevelInfo,
		},
		{
			name:      "deprecated DEBUG=true",
			env:       map[string]string{"DEBUG": "true"},
			wantLevel: slog.LevelDebug,
		},
		{
			name:      "DEBUG=true with LOG_LEVEL set (LOG_LEVEL wins)",
			env:       map[string]string{"DEBUG": "true", "LOG_LEVEL": "error"},
			wantLevel: slog.LevelError,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			envKeys := []string{"LOG_LEVEL", "LOG_FORMAT", "DEBUG"}
			origVals := make(map[string]string)
			for _, k := range envKeys {
				origVals[k] = os.Getenv(k)
				os.Unsetenv(k)
			}
			defer func() {
				for _, k := range envKeys {
					if origVals[k] == "" {
						os.Unsetenv(k)
					} else {
						os.Setenv(k, origVals[k])
					}
				}
			}()

			for k, v := range tt.env {
				os.Setenv(k, v)
			}

			setupLogger()

			logger := slog.Default()
			ctx := context.Background()
			if !logger.Handler().Enabled(ctx, tt.wantLevel) {
				t.Errorf("expected level %v to be enabled", tt.wantLevel)
			}
			if tt.wantLevel > slog.LevelDebug {
				belowLevel := tt.wantLevel - 4
				if logger.Handler().Enabled(ctx, belowLevel) {
					t.Errorf("expected level %v to be disabled (wantLevel=%v)", belowLevel, tt.wantLevel)
				}
			}
		})
	}
}

func TestSetupLogger_InfoLevelIsNotReportedUnknown(t *testing.T) {
	t.Setenv("LOG_LEVEL", "info")
	t.Setenv("DEBUG", "")
	t.Setenv("LOG_FORMAT", "")

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	saved := slog.Default()
	t.Cleanup(func() { slog.SetDefault(saved) })
	slog.SetDefault(slog.New(slog.NewTextHandler(w, nil)))

	setupLogger()
	w.Close()

	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("failed to read log output: %v", err)
	}
	if strings.Contains(string(out), "unknown LOG_LEVEL") {
		t.Errorf("LOG_LEVEL=info must not warn: %s", out)
	}
	if !slog.Default().Handler().Enabled(context.Background(), slog.LevelInfo) {
		t.Error("LOG_LEVEL=info must keep the info level enabled")
	}
}

// A config that cannot be loaded must reach the supervisor as a failure, not
// as a clean exit.
func TestRunProbingReportsStartupFailure(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.yaml")
	err := runProbing(context.Background(), nil, missing, checker.DefaultChecker{}, tunnel.NewPrometheusMetrics())
	if err == nil {
		t.Fatal("runProbing returned nil for a missing config file")
	}
}

func TestParseOptions(t *testing.T) {
	t.Run("config comes from the environment", func(t *testing.T) {
		opts, err := parseOptions(nil, func(key string) string {
			if key == "CONFIG_FILE" {
				return "/etc/exporter/config.yaml"
			}
			return ""
		})
		if err != nil || opts.configFile != "/etc/exporter/config.yaml" || opts.showVersion || opts.checkConfig {
			t.Fatalf("got %+v, %v", opts, err)
		}
	})
	t.Run("built-in default", func(t *testing.T) {
		opts, err := parseOptions(nil, func(string) string { return "" })
		if err != nil || opts.configFile != config.DefaultConfigFile {
			t.Fatalf("got %+v, %v", opts, err)
		}
	})
	t.Run("flags", func(t *testing.T) {
		opts, err := parseOptions([]string{"-config", "a.yaml", "--version", "--check-config"}, func(string) string { return "" })
		if err != nil || opts.configFile != "a.yaml" || !opts.showVersion || !opts.checkConfig {
			t.Fatalf("got %+v, %v", opts, err)
		}
	})
	t.Run("the flag wins over the environment", func(t *testing.T) {
		opts, err := parseOptions([]string{"-config", "a.yaml"}, func(string) string { return "/from/env.yaml" })
		if err != nil || opts.configFile != "a.yaml" {
			t.Fatalf("got %+v, %v", opts, err)
		}
	})
	t.Run("unknown flag", func(t *testing.T) {
		if _, err := parseOptions([]string{"-bogus"}, func(string) string { return "" }); err == nil {
			t.Fatal("unknown flag accepted")
		}
	})
	t.Run("stray argument", func(t *testing.T) {
		_, err := parseOptions([]string{"extra.yaml"}, func(string) string { return "" })
		if err == nil || !strings.Contains(err.Error(), `unexpected argument "extra.yaml"`) {
			t.Fatalf("stray argument: %v", err)
		}
	})
}
