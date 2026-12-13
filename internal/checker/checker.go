// Package checker provides the default health-checker implementation that
// performs real SOCKS5 HTTP health-checks against tunnel instances.
//
// Three check methods are supported (configurable per tunnel via check_method):
//   - "http" (default): GET the check_url and expect status 200, 301, 302,
//     or 307.
//   - "ip": GET an IP-echo service through the proxy and compare the returned
//     IP with the host's real public IP. Startup normally resolves the real IP
//     once; if that fails, each ip check retries it. The check passes if the
//     proxy IP differs from the real IP.
//   - "download": download from a URL through the proxy and verify that at
//     least download_min_size bytes are received.
package checker

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/batonogov/xray-health-exporter/internal/metrics"
	"github.com/batonogov/xray-health-exporter/internal/socks"
	"github.com/batonogov/xray-health-exporter/internal/tunnel"
)

// DefaultChecker is the production HealthChecker that performs real SOCKS5
// HTTP health-checks. The real public IP is normally resolved once at startup
// via ResolveRealIP and stored for ip-method checks.
type DefaultChecker struct {
	realIP string
}

// NewDefaultChecker creates a DefaultChecker with the pre-resolved real public
// IP. Pass an empty string to retry resolution on each ip-method check.
func NewDefaultChecker(realIP string) DefaultChecker {
	return DefaultChecker{realIP: realIP}
}

// Check dispatches the health-check to the method configured on the tunnel
// instance (http, ip, or download). The default is http for backward
// compatibility.
func (dc DefaultChecker) Check(ti *tunnel.TunnelInstance) tunnel.CheckResult {
	method := ti.CheckMethod
	if method == "" {
		method = metrics.DefaultCheckMethod
	}
	switch method {
	case "ip":
		return dc.checkByIP(ti)
	case "download":
		return checkByDownload(ti)
	default:
		return PerformCheck(ti)
	}
}

// newSOCKSClient builds an HTTP client that routes through the tunnel's
// SOCKS5 proxy. It verifies the SOCKS port is reachable first.
func newSOCKSClient(ti *tunnel.TunnelInstance, timeout time.Duration) (*http.Client, error) {
	socksProxy := fmt.Sprintf("127.0.0.1:%d", ti.SocksPort)

	// Check that the SOCKS5 proxy port is reachable.
	conn, err := net.DialTimeout("tcp", socksProxy, min(metrics.SocksDialTimeout, timeout))
	if err != nil {
		return nil, err
	}
	conn.Close()

	dialer := socks.NewSOCKS5Dialer(socksProxy, timeout)

	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: dialer.DialContext,
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: false,
			},
			DisableKeepAlives: true,
		},
	}, nil
}

// ttfbRequest builds a GET request instrumented with httptrace so that the
// time-to-first-byte (TTFB) can be measured. The returned *atomic.Int64 holds
// the TTFB in nanoseconds once GotFirstResponseByte fires.
func ttfbRequest(ctx context.Context, start time.Time, url string) (*http.Request, *atomic.Int64, error) {
	var ttfbNanos atomic.Int64
	trace := &httptrace.ClientTrace{
		GotFirstResponseByte: func() {
			ttfbNanos.Store(time.Since(start).Nanoseconds())
		},
	}
	req, err := http.NewRequestWithContext(
		httptrace.WithClientTrace(ctx, trace),
		http.MethodGet, url, nil,
	)
	return req, &ttfbNanos, err
}

// resolveLatency returns the TTFB if the httptrace callback fired, otherwise
// falls back to the total elapsed time so latency stays meaningful even when
// the callback never fires (error before first byte or empty body).
func resolveLatency(ttfbNanos *atomic.Int64, start time.Time) time.Duration {
	if nanos := ttfbNanos.Load(); nanos > 0 {
		return time.Duration(nanos)
	}
	return time.Since(start)
}

// PerformCheck performs a single HTTP health-check on a tunnel instance and
// returns a CheckResult. This is the "http" method — the default check
// behaviour. It does NOT update Prometheus metrics or log results — that is
// the caller's responsibility.
//
// The CheckResult contract:
//   - Up==true  => tunnel is reachable with an acceptable HTTP status.
//     Err may be non-nil when the body could not be fully read (partial success).
//   - Up==false => tunnel is down; Err describes the reason.
func PerformCheck(ti *tunnel.TunnelInstance) tunnel.CheckResult {
	start := time.Now()

	client, err := newSOCKSClient(ti, ti.CheckTimeout)
	if err != nil {
		return tunnel.CheckResult{Up: false, Err: err}
	}

	req, ttfbNanos, err := ttfbRequest(context.Background(), start, ti.CheckURL)
	if err != nil {
		return tunnel.CheckResult{Up: false, Err: err}
	}

	resp, err := client.Do(req)
	if err != nil {
		return tunnel.CheckResult{Up: false, Err: err}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusMovedPermanently && resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusTemporaryRedirect {
		return tunnel.CheckResult{
			Up:         false,
			HTTPStatus: resp.StatusCode,
			Err:        fmt.Errorf("bad status code: %d", resp.StatusCode),
		}
	}

	// Read a small portion of the body to verify the connection is fully working.
	// This is excluded from the latency (TTFB) measurement.
	_, bodyErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))

	return tunnel.CheckResult{
		Up:         true,
		Latency:    resolveLatency(ttfbNanos, start),
		HTTPStatus: resp.StatusCode,
		Err:        bodyErr,
	}
}

// realIPCache holds the public IP resolved for each echo URL by checks that
// run without a value resolved at startup.
var realIPCache = struct {
	sync.Mutex
	byURL map[string]string
}{byURL: map[string]string{}}

// sharedRealIP resolves the host's public IP once per echo URL. Callers that
// arrive during a lookup wait for it instead of repeating the request, so
// parallel checks in RUN_ONCE mode share one lookup. A failed lookup is not
// cached.
func sharedRealIP(ipCheckURL string) (string, error) {
	realIPCache.Lock()
	defer realIPCache.Unlock()
	if realIP, ok := realIPCache.byURL[ipCheckURL]; ok {
		return realIP, nil
	}
	realIP, err := ResolveRealIP(context.Background(), ipCheckURL)
	if err != nil {
		return "", err
	}
	realIPCache.byURL[ipCheckURL] = realIP
	return realIP, nil
}

// checkByIP verifies that traffic is actually routed through the proxy by
// comparing the IP returned via the proxy against the host's real public IP.
// The check succeeds if the proxy IP differs from the real IP. If the real IP
// was not resolved at startup, resolution is retried for each call.
func (dc DefaultChecker) checkByIP(ti *tunnel.TunnelInstance) tunnel.CheckResult {
	realIP := dc.realIP
	if realIP == "" {
		var err error
		realIP, err = sharedRealIP(ti.IPCheckURL)
		if err != nil {
			return tunnel.CheckResult{Up: false, Err: fmt.Errorf("failed to resolve real IP: %w", err)}
		}
	}

	start := time.Now()

	client, err := newSOCKSClient(ti, ti.CheckTimeout)
	if err != nil {
		return tunnel.CheckResult{Up: false, Err: err}
	}

	req, ttfbNanos, err := ttfbRequest(context.Background(), start, ti.IPCheckURL)
	if err != nil {
		return tunnel.CheckResult{Up: false, Err: err}
	}

	resp, err := client.Do(req)
	if err != nil {
		return tunnel.CheckResult{Up: false, Err: err}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return tunnel.CheckResult{
			Up:         false,
			HTTPStatus: resp.StatusCode,
			Err:        fmt.Errorf("ip check returned bad status: %d", resp.StatusCode),
		}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil {
		return tunnel.CheckResult{Up: false, Err: err}
	}

	proxyIP, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	if err != nil {
		return tunnel.CheckResult{
			Up:         false,
			HTTPStatus: resp.StatusCode,
			Err:        fmt.Errorf("ip check returned %q, not an IP address", strings.TrimSpace(string(body))),
		}
	}
	realAddr, err := netip.ParseAddr(realIP)
	if err != nil {
		return tunnel.CheckResult{Up: false, Err: fmt.Errorf("resolved real IP %q is not an IP address", realIP)}
	}

	// 4-in-6 spellings of one address must not pass as a different exit.
	if proxyIP.Unmap() == realAddr.Unmap() {
		return tunnel.CheckResult{
			Up:         false,
			HTTPStatus: resp.StatusCode,
			Err:        fmt.Errorf("proxy IP (%s) matches real IP — traffic is not routed through the proxy", proxyIP),
		}
	}

	return tunnel.CheckResult{
		Up:         true,
		Latency:    resolveLatency(ttfbNanos, start),
		HTTPStatus: resp.StatusCode,
	}
}

// checkByDownload verifies the tunnel by downloading from a URL through the
// proxy and checking that at least DownloadMinSize bytes are received. It uses
// a separate DownloadTimeout (typically longer than CheckTimeout).
func checkByDownload(ti *tunnel.TunnelInstance) tunnel.CheckResult {
	start := time.Now()

	client, err := newSOCKSClient(ti, ti.DownloadTimeout)
	if err != nil {
		return tunnel.CheckResult{Up: false, Err: err}
	}

	req, ttfbNanos, err := ttfbRequest(context.Background(), start, ti.DownloadURL)
	if err != nil {
		return tunnel.CheckResult{Up: false, Err: err}
	}

	resp, err := client.Do(req)
	if err != nil {
		return tunnel.CheckResult{Up: false, Err: err}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return tunnel.CheckResult{
			Up:         false,
			HTTPStatus: resp.StatusCode,
			Err:        fmt.Errorf("download returned bad status: %d", resp.StatusCode),
		}
	}

	// Read until we have DownloadMinSize bytes or EOF.
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, ti.DownloadMinSize))
	if err != nil {
		return tunnel.CheckResult{Up: false, Err: err}
	}

	if n < ti.DownloadMinSize {
		return tunnel.CheckResult{
			Up:         false,
			HTTPStatus: resp.StatusCode,
			Err:        fmt.Errorf("downloaded %d bytes, need at least %d", n, ti.DownloadMinSize),
		}
	}

	return tunnel.CheckResult{
		Up:         true,
		Latency:    resolveLatency(ttfbNanos, start),
		HTTPStatus: resp.StatusCode,
	}
}

// ResolveRealIP determines the host's real public IP by making a direct
// (non-proxy) GET request to an IP-echo service. Call once at startup; the
// result is stored in DefaultChecker for ip-method checks.
func ResolveRealIP(ctx context.Context, ipCheckURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ipCheckURL, nil)
	if err != nil {
		return "", err
	}

	client := realIPClient()
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("ip check returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil {
		return "", err
	}

	ip := strings.TrimSpace(string(body))
	if _, err := netip.ParseAddr(ip); err != nil {
		return "", fmt.Errorf("IP-echo service returned %q, not an IP address", ip)
	}
	return ip, nil
}

// realIPClient builds a client that ignores proxy environment variables: the
// exit IP of a system proxy is not the host's real IP.
func realIPClient() *http.Client {
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
}
