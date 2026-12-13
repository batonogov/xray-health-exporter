package tunnel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/batonogov/xray-health-exporter/internal/metrics"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/xtls/xray-core/core"
)

const (
	isolationGood    = "vless://" + isolationUUID + "@127.0.0.1:1?type=tcp#"
	isolationUUID    = "11111111-2222-4333-8444-555555555555"
	isolationNoStart = "vless://" + isolationUUID + "@127.0.0.1:1?unknownParameter=1#"
	isolationTypo    = "vless://" + isolationUUID + "@edge.example.com:abc#"
)

func serveText(body func() string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, body())
	}))
}

func newIsolationManager(t *testing.T) *TunnelManager {
	t.Helper()
	metrics.CleanupSubscriptionMetrics(nil)
	t.Cleanup(func() { metrics.CleanupSubscriptionMetrics(nil) })
	tm := NewTunnelManager(mockChecker{}, NewPrometheusMetrics())
	tm.instances = []*TunnelInstance{}
	t.Cleanup(func() { StopTunnels(tm.instances) })
	return tm
}

func writeIsolationConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func forceRefetch(tm *TunnelManager) {
	for key, state := range tm.sources {
		state.lastAttempt = time.Time{}
		tm.sources[key] = state
	}
}

func skipped(t *testing.T, source, reason string) float64 {
	t.Helper()
	return testutil.ToFloat64(metrics.SubscriptionSkipped.WithLabelValues(source, reason))
}

func instanceNames(tm *TunnelManager) string {
	var names []string
	for _, ti := range tm.instances {
		names = append(names, ti.Name)
	}
	return strings.Join(names, ",")
}

// A subscription is third-party input: one broken entry must not hide the
// servers next to it or block the other sources of the candidate.
func TestSubscriptionIsolation_SkipsBrokenEntries(t *testing.T) {
	mixed := serveText(func() string {
		return isolationGood + "good\n" + isolationTypo + "typo\n" + isolationNoStart + "unknown\n" + "tuic://id:pass@127.0.0.1:443#proto\n"
	})
	defer mixed.Close()
	healthy := serveText(func() string { return isolationGood + "fine\n" })
	defer healthy.Close()
	path := writeIsolationConfig(t, fmt.Sprintf(
		"subscriptions:\n  - name: mixed\n    url: %q\n  - name: healthy\n    url: %q\n", mixed.URL, healthy.URL))

	tm := newIsolationManager(t)
	if err := tm.reloadConfig(path); err != nil {
		t.Fatalf("a broken entry failed the whole reload: %v", err)
	}
	if names := instanceNames(tm); names != "good,fine" {
		t.Fatalf("running tunnels = %q, want good,fine", names)
	}
	for reason, want := range map[string]float64{
		metrics.SkipInvalid: 1, metrics.SkipUnsupported: 1, metrics.SkipStart: 1,
		metrics.SkipDuplicate: 0, metrics.SkipLimit: 0,
	} {
		if got := skipped(t, "mixed", reason); got != want {
			t.Errorf("mixed skipped{%s} = %v, want %v", reason, got, want)
		}
	}
	if got := testutil.ToFloat64(metrics.SubscriptionServers.WithLabelValues("mixed")); got != 2 {
		t.Errorf("mixed accepted server count = %v, want 2 (the typo and the protocol are skipped before the response is accepted)", got)
	}
	if got := testutil.ToFloat64(metrics.SubscriptionUp.WithLabelValues("healthy")); got != 1 {
		t.Errorf("healthy source marked down by its neighbour: up = %v", got)
	}
	if got := testutil.ToFloat64(metrics.SubscriptionRefreshErrors.WithLabelValues("healthy")); got != 0 {
		t.Errorf("healthy source charged a refresh error: %v", got)
	}
	for _, reason := range metrics.SubscriptionSkipReasons {
		if got := skipped(t, "healthy", reason); got != 0 {
			t.Errorf("healthy skipped{%s} = %v", reason, got)
		}
	}
	if got := testutil.ToFloat64(metrics.ExporterTunnelsConfigured); got != 2 {
		t.Errorf("xray_exporter_tunnels_configured = %v, want 2", got)
	}
}

// A server whose link stops working keeps being monitored through its
// previous incarnation until the link is fixed or the entry disappears.
// A server whose link stops working keeps being monitored through its
// previous incarnation until a working link replaces it or the entry
// disappears.
func TestSubscriptionIsolation_KeepsPreviousInstanceWhenLinkBreaks(t *testing.T) {
	var state atomic.Int32 // 0: original link, 1: broken link, 2: repaired link
	server := serveText(func() string {
		switch state.Load() {
		case 1:
			return isolationNoStart + "node\n"
		case 2:
			return "vless://" + isolationUUID + "@127.0.0.1:2?type=tcp#node\n"
		default:
			return isolationGood + "node\n"
		}
	})
	defer server.Close()
	path := writeIsolationConfig(t, fmt.Sprintf("subscriptions:\n  - name: src\n    url: %q\n    update_interval: 1h\n", server.URL))

	tm := newIsolationManager(t)
	if err := tm.reloadConfig(path); err != nil {
		t.Fatal(err)
	}
	original := tm.instances[0]

	state.Store(1)
	forceRefetch(tm)
	if err := tm.reloadConfigContext(context.Background(), path, true); err != nil {
		t.Fatalf("a broken link failed the refresh: %v", err)
	}
	if names := instanceNames(tm); names != "node" || tm.instances[0] != original {
		t.Fatalf("previous incarnation was not kept: tunnels = %q, same instance = %v", names, tm.instances[0] == original)
	}
	if got := skipped(t, "src", metrics.SkipStart); got != 1 {
		t.Fatalf("skipped{start} = %v, want 1", got)
	}

	state.Store(2)
	forceRefetch(tm)
	if err := tm.reloadConfigContext(context.Background(), path, true); err != nil {
		t.Fatal(err)
	}
	if len(tm.instances) != 1 || tm.instances[0] == original {
		t.Fatal("a working link did not replace the previous incarnation")
	}
	for _, reason := range metrics.SubscriptionSkipReasons {
		if got := skipped(t, "src", reason); got != 0 {
			t.Errorf("skipped{%s} = %v after the repair, want 0", reason, got)
		}
	}
}

// Tunnel names are metric labels. A name that is already taken is the one
// thing a provider cannot fix by itself, so that entry loses.
func TestSubscriptionIsolation_SkipsDuplicateNames(t *testing.T) {
	first := serveText(func() string { return isolationGood + "node\n" + isolationGood + "static\n" })
	defer first.Close()
	second := serveText(func() string { return isolationGood + "node\n" })
	defer second.Close()
	native := filepath.Join(t.TempDir(), "xray.json")
	if err := os.WriteFile(native, []byte(`{"outbounds":[{"protocol":"freedom"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	path := writeIsolationConfig(t, fmt.Sprintf(
		"tunnels:\n  - name: static\n    xray_config_file: %q\nsubscriptions:\n  - name: first\n    url: %q\n  - name: second\n    url: %q\n",
		native, first.URL, second.URL))

	tm := newIsolationManager(t)
	if err := tm.reloadConfig(path); err != nil {
		t.Fatal(err)
	}
	if names := instanceNames(tm); names != "static,node" {
		t.Fatalf("running tunnels = %q, want static,node", names)
	}
	if got := skipped(t, "first", metrics.SkipDuplicate); got != 1 {
		t.Errorf("first skipped{duplicate} = %v, want 1 (the static tunnel owns its name)", got)
	}
	if got := skipped(t, "second", metrics.SkipDuplicate); got != 1 {
		t.Errorf("second skipped{duplicate} = %v, want 1", got)
	}
}

// Entries the operator wrote stay fail-fast.
func TestSubscriptionIsolation_StaticTunnelsStillFailFast(t *testing.T) {
	healthy := serveText(func() string { return isolationGood + "fine\n" })
	defer healthy.Close()
	path := writeIsolationConfig(t, fmt.Sprintf(
		"tunnels:\n  - name: mine\n    url: %q\nsubscriptions:\n  - name: src\n    url: %q\n", isolationNoStart+"mine", healthy.URL))

	tm := newIsolationManager(t)
	err := tm.reloadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "failed to initialize tunnel") {
		t.Fatalf("a broken static tunnel did not fail the reload: %v", err)
	}
	if len(tm.instances) != 0 {
		t.Fatal("rejected candidate left tunnels running")
	}
}

func TestSubscriptionIsolation_HonoursMaxServers(t *testing.T) {
	server := serveText(func() string { return isolationGood + "one\n" + isolationGood + "two\n" })
	defer server.Close()
	path := writeIsolationConfig(t, fmt.Sprintf("subscriptions:\n  - name: src\n    url: %q\n    max_servers: 1\n", server.URL))

	tm := newIsolationManager(t)
	if err := tm.reloadConfig(path); err != nil {
		t.Fatal(err)
	}
	if names := instanceNames(tm); names != "one" {
		t.Fatalf("running tunnels = %q, want one", names)
	}
	if got := skipped(t, "src", metrics.SkipLimit); got != 1 {
		t.Errorf("skipped{limit} = %v, want 1", got)
	}
	if got := testutil.ToFloat64(metrics.SubscriptionServers.WithLabelValues("src")); got != 1 {
		t.Errorf("accepted server count = %v, want 1", got)
	}
}

func TestRunOnce_IsolatesBrokenSubscriptionEntries(t *testing.T) {
	mixed := serveText(func() string {
		return isolationGood + "good\n" + isolationNoStart + "unknown\n" + isolationTypo + "typo\n"
	})
	defer mixed.Close()
	path := writeIsolationConfig(t, fmt.Sprintf("subscriptions:\n  - url: %q\n", mixed.URL))

	var out bytes.Buffer
	tm := NewTunnelManager(mockChecker{}, NewPrometheusMetrics())
	_, err := RunOnce(path, mockChecker{}, tm.metrics, &out)
	if err != nil {
		t.Fatalf("RUN_ONCE failed on a broken subscription entry: %v", err)
	}
	if !strings.Contains(out.String(), `name="good"`) {
		t.Error("RUN_ONCE dropped the healthy server")
	}
	for _, name := range []string{"unknown", "typo"} {
		if strings.Contains(out.String(), `name="`+name+`"`) {
			t.Errorf("RUN_ONCE reported the skipped server %q", name)
		}
	}
}

func TestStartGuardedTurnsCorePanicIntoError(t *testing.T) {
	instance, err := startGuarded(func() (instance *core.Instance, err error) { panic("boom") })
	if instance != nil || err == nil || !strings.Contains(err.Error(), "xray panicked: boom") {
		t.Fatalf("got instance %v, err %v", instance, err)
	}
}

type scriptedChecker struct {
	calls atomic.Int32
	fail  atomic.Bool
}

func (c *scriptedChecker) Check(_ *TunnelInstance) CheckResult {
	c.calls.Add(1)
	if c.fail.Load() {
		return CheckResult{Up: false, Err: errors.New("boom")}
	}
	return CheckResult{Up: true}
}

// The log reports state changes. A tunnel that stays down or stays up does
// not produce a line per check.
func TestRunTunnelCheckerLogsStateTransitions(t *testing.T) {
	// The checker goroutine writes while this test polls, so the buffer is
	// synchronized.
	logs := &syncBuffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	checker := &scriptedChecker{}
	checker.fail.Store(true)
	ti := &TunnelInstance{Name: "flap", CheckInterval: 20 * time.Millisecond, CheckTimeout: time.Second, MaxBackoff: 100 * time.Millisecond, BackoffMultiplier: 1}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); RunTunnelChecker(ctx, ti, checker, NewPrometheusMetrics()) }()

	deadline := time.Now().Add(3 * time.Second)
	for checker.calls.Load() < 4 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	checker.fail.Store(false)
	for !strings.Contains(logs.String(), "tunnel recovered") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	for message, want := range map[string]int{`msg="tunnel DOWN"`: 1, `msg="tunnel recovered"`: 1, `msg="tunnel UP"`: 0} {
		if got := strings.Count(logs.String(), message); got != want {
			t.Errorf("%s logged %d times, want %d. Log:\n%s", message, got, want, logs.String())
		}
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
