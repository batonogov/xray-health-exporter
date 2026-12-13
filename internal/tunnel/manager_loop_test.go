package tunnel

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/batonogov/xray-health-exporter/internal/metrics"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

type failingChecker struct {
	calls atomic.Int32
}

func (c *failingChecker) Check(_ *TunnelInstance) CheckResult {
	c.calls.Add(1)
	return CheckResult{Up: false, Err: errors.New("boom")}
}

// RunTunnelChecker used to record errors only for the first check, so in
// daemon mode xray_tunnel_error_total grew once per tunnel lifetime.
func TestRunTunnelCheckerCountsEveryFailedCheck(t *testing.T) {
	name := "loop-error-count"
	ti := &TunnelInstance{
		Name:          name,
		MetricLabels:  MetricLabels{Server: "127.0.0.1:1", Security: "none"},
		CheckInterval: 20 * time.Millisecond,
		CheckTimeout:  time.Second,
	}
	checker := &failingChecker{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		RunTunnelChecker(ctx, ti, checker, NewPrometheusMetrics())
	}()

	deadline := time.Now().Add(3 * time.Second)
	for checker.calls.Load() < 4 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	calls := checker.calls.Load()
	if calls < 4 {
		t.Fatalf("only %d checks ran", calls)
	}
	counter := metrics.TunnelErrorTotal.MustCurryWith(prometheus.Labels{
		"name": name, "server": "127.0.0.1:1", "security": "none", "sni": "", "reason": "unknown",
	})
	if counted := testutil.ToFloat64(counter); counted != float64(calls) {
		t.Fatalf("xray_tunnel_error_total = %v after %d failed checks", counted, calls)
	}
}
