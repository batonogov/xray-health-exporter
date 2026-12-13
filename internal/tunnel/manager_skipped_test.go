package tunnel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/batonogov/xray-health-exporter/internal/metrics"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestSubscriptionSkippedServersPublished(t *testing.T) {
	metrics.CleanupSubscriptionMetrics(nil)
	t.Cleanup(func() { metrics.CleanupSubscriptionMetrics(nil) })

	body := "vless://11111111-1111-4111-8111-111111111111@127.0.0.1:1?type=tcp#monitored\n" +
		"tuic://id:pass@example.com:443?sni=example.com\ntg://proxy?server=192.0.2.1&port=443&secret=abc\n"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(body))
	}))
	defer server.Close()

	config := "subscriptions:\n  - url: " + server.URL + "\n    name: mixed\n    update_interval: 1h\n"
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}

	tm := NewTunnelManager(mockChecker{}, NewPrometheusMetrics())
	tm.instances = []*TunnelInstance{}
	t.Cleanup(func() { StopTunnels(tm.instances) })
	if err := tm.reloadConfigContext(context.Background(), path, false); err != nil {
		t.Fatal(err)
	}
	if got := testutil.ToFloat64(metrics.SubscriptionServers.WithLabelValues("mixed")); got != 1 {
		t.Errorf("xray_subscription_servers = %v, want 1", got)
	}
	if got := testutil.ToFloat64(metrics.SubscriptionSkipped.WithLabelValues("mixed", metrics.SkipUnsupported)); got != 2 {
		t.Errorf("xray_subscription_skipped_servers{reason=unsupported} = %v, want 2", got)
	}
}
