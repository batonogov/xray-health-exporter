package config

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/batonogov/xray-health-exporter/internal/metrics"
)

func fetchForTest(t *testing.T, sub Subscription, body string) FetchResult {
	t.Helper()
	result, err := fetchResultForTest(sub, body)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func fetchResultForTest(sub Subscription, body string) (FetchResult, error) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(body))
	}))
	defer server.Close()
	sub.URL = server.URL
	return FetchSubscriptionResult(context.Background(), sub)
}

// Each format skips the entries it cannot use instead of failing the response.
func TestSubscriptionFormatsIsolateBrokenEntries(t *testing.T) {
	t.Run("text", func(t *testing.T) {
		result := fetchForTest(t, Subscription{Format: "text"},
			"vless://11111111-1111-4111-8111-111111111111@a.example.com:443#a\n"+
				"this is not a link\n"+
				"vless://11111111-1111-4111-8111-111111111111@b.example.com:443#b\n"+
				"ssr://legacy\n")
		if len(result.Tunnels) != 2 || result.Skipped[metrics.SkipInvalid] != 1 || result.Skipped[metrics.SkipUnsupported] != 1 {
			t.Fatalf("tunnels %d, skipped %v", len(result.Tunnels), result.Skipped)
		}
	})
	t.Run("xray", func(t *testing.T) {
		result := fetchForTest(t, Subscription{Format: "xray"}, `[
			{"remarks":"good","outbounds":[{"protocol":"freedom"}]},
			{"remarks":"no outbounds"},
			"not an object",
			{"remarks":"also good","outbounds":[{"protocol":"freedom"}]}
		]`)
		if len(result.Tunnels) != 2 || result.Skipped[metrics.SkipInvalid] != 2 || len(result.Skipped) != 1 {
			t.Fatalf("tunnels %d, skipped %v", len(result.Tunnels), result.Skipped)
		}
	})
	t.Run("clash", func(t *testing.T) {
		result := fetchForTest(t, Subscription{Format: "clash"}, `proxies:
  - {name: good, type: vless, server: a.example.com, port: 443, uuid: id}
  - {name: unknown option, type: vless, server: b.example.com, port: 443, uuid: id, tfo: true}
  - {name: other type, type: tuic, server: c.example.com, port: 443}
  - {name: bad port, type: trojan, server: d.example.com, port: 0, password: x}
`)
		if len(result.Tunnels) != 1 || result.Skipped[metrics.SkipInvalid] != 2 || result.Skipped[metrics.SkipUnsupported] != 1 {
			t.Fatalf("tunnels %d, skipped %v", len(result.Tunnels), result.Skipped)
		}
	})
}

// A response cannot exhaust exporter resources: entries above max_servers are
// dropped and provider names are bounded before they become metric labels.
func TestFetchSubscription_ClampsServersAndNames(t *testing.T) {
	long := strings.Repeat("é", MaxTunnelNameRunes*2)
	result := fetchForTest(t, Subscription{Format: "text", MaxServers: 2},
		"vless://11111111-1111-4111-8111-111111111111@a.example.com:443#"+long+"\n"+
			"vless://11111111-1111-4111-8111-111111111111@b.example.com:443#b\n"+
			"vless://11111111-1111-4111-8111-111111111111@c.example.com:443#c\n")
	if len(result.Tunnels) != 2 || result.Skipped[metrics.SkipLimit] != 1 {
		t.Fatalf("tunnels %d, skipped %v", len(result.Tunnels), result.Skipped)
	}
	if got := []rune(result.Tunnels[0].Name); len(got) != MaxTunnelNameRunes {
		t.Fatalf("name has %d characters, want %d", len(got), MaxTunnelNameRunes)
	}
}

func TestMaxServersDefaultAndValidation(t *testing.T) {
	body := ""
	for _, name := range []string{"a", "b", "c"} {
		body += "vless://11111111-1111-4111-8111-111111111111@" + name + ".example.com:443#" + name + "\n"
	}
	if result := fetchForTest(t, Subscription{Format: "text", MaxServers: 0}, body); len(result.Tunnels) != 3 || len(result.Skipped) != 0 {
		t.Fatalf("default limit changed a small response: tunnels %d, skipped %v", len(result.Tunnels), result.Skipped)
	}
	if _, err := fetchResultForTest(Subscription{Format: "text", MaxServers: -1}, body); err == nil || !strings.Contains(err.Error(), "max_servers") {
		t.Fatalf("negative max_servers: %v", err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("subscriptions:\n  - url: https://example.com/sub\n    max_servers: -5\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "max_servers") {
		t.Fatalf("config with max_servers: -5 loaded: %v", err)
	}
}

// The operator writes static tunnel names, so an overlong one is rejected
// instead of silently shortened.
func TestTunnelValidate_RejectsOverlongName(t *testing.T) {
	tunnel := &Tunnel{Name: strings.Repeat("n", MaxTunnelNameRunes), URL: "vless://11111111-1111-4111-8111-111111111111@a.example.com:443", CheckURL: "https://example.com", CheckInterval: "30s", CheckTimeout: "30s"}
	if err := tunnel.Validate(); err != nil {
		t.Fatalf("a name of exactly %d characters was rejected: %v", MaxTunnelNameRunes, err)
	}
	tunnel.Name += "n"
	err := tunnel.Validate()
	if err == nil || !strings.Contains(err.Error(), "at most 128 characters") {
		t.Fatalf("overlong name was not rejected: %v", err)
	}
}
