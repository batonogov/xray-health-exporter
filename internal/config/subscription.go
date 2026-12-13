package config

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/batonogov/xray-health-exporter/internal/metrics"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxSubscriptionBytes = 10 * 1024 * 1024

func validateSubscription(sub Subscription) error {
	u, err := url.Parse(sub.URL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("url must be an absolute HTTP or HTTPS URL")
	}
	if sub.UpdateInterval != "" {
		if d, err := time.ParseDuration(sub.UpdateInterval); err != nil || d <= 0 {
			return errors.New("update_interval must be a positive duration")
		}
	}
	if sub.Timeout != "" {
		if d, err := time.ParseDuration(sub.Timeout); err != nil || d <= 0 {
			return errors.New("timeout must be a positive duration")
		}
	}
	switch sub.Format {
	case "", "auto", "text", "xray", "clash":
	default:
		return errors.New("format must be auto, text, xray, or clash")
	}
	if sub.MaxServers < 0 {
		return errors.New("max_servers must not be negative")
	}
	return nil
}

// FetchResult is the outcome of one subscription fetch.
type FetchResult struct {
	Tunnels []Tunnel
	// Skipped counts, per reason, the entries the exporter does not monitor.
	Skipped map[string]int
}

func (r *FetchResult) addSkipped(reason string, count int) {
	if r.Skipped == nil {
		r.Skipped = map[string]int{}
	}
	r.Skipped[reason] += count
}

// clamp keeps a response within max_servers and bounds provider-supplied
// names, which become metric labels.
func (r *FetchResult) clamp(sub Subscription) {
	limit := sub.MaxServers
	if limit == 0 {
		limit = DefaultMaxSubscriptionServers
	}
	if len(r.Tunnels) > limit {
		r.addSkipped(metrics.SkipLimit, len(r.Tunnels)-limit)
		r.Tunnels = r.Tunnels[:limit]
	}
	for i := range r.Tunnels {
		if name := []rune(r.Tunnels[i].Name); len(name) > MaxTunnelNameRunes {
			r.Tunnels[i].Name = string(name[:MaxTunnelNameRunes])
		}
	}
}

// FetchSubscription retains the original URL-only API. New callers should use
// FetchSubscriptionResult to configure the request and propagate cancellation.
func FetchSubscription(subURL string) ([]Tunnel, error) {
	tunnels, err := fetchSubscription(context.Background(), Subscription{URL: subURL}, true)
	return tunnels, err
}

// FetchSubscriptionContext retrieves and parses a complete subscription. Empty,
// malformed, and oversized responses are errors, so callers can retain old state.
func FetchSubscriptionContext(ctx context.Context, sub Subscription) ([]Tunnel, error) {
	tunnels, err := fetchSubscription(ctx, sub, false)
	return tunnels, err
}

// FetchSubscriptionResult retrieves and parses a complete subscription and also
// reports how many entries were skipped because the exporter cannot monitor them.
func FetchSubscriptionResult(ctx context.Context, sub Subscription) (FetchResult, error) {
	return fetchSubscriptionResult(ctx, sub, false)
}

func fetchSubscriptionResult(ctx context.Context, sub Subscription, allowEmpty bool) (FetchResult, error) {
	if err := validateSubscription(sub); err != nil {
		return FetchResult{}, err
	}
	timeout := 30 * time.Second
	if sub.Timeout != "" {
		timeout, _ = time.ParseDuration(sub.Timeout)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sub.URL, nil)
	if err != nil {
		return FetchResult{}, errors.New("invalid subscription request")
	}
	for name, value := range sub.Headers {
		req.Header.Set(name, value)
		if strings.EqualFold(name, "Host") {
			req.Host = value
		}
	}
	if sub.UserAgent != "" {
		req.Header.Set("User-Agent", sub.UserAgent)
	}
	client := &http.Client{Timeout: timeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		// Go generates Referer from the previous URL, whose path or query can
		// contain subscription credentials. Never send it, even to the same origin.
		req.Header.Del("Referer")
		// Custom headers may contain credentials. Do not forward them to another origin.
		if len(via) > 0 && (req.URL.Scheme != via[0].URL.Scheme || req.URL.Host != via[0].URL.Host) {
			for name := range sub.Headers {
				req.Header.Del(name)
			}
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
			req.Host = ""
		}
		return nil
	}}
	resp, err := client.Do(req)
	if err != nil {
		// net/http errors contain the full URL (often including a subscription token).
		if ctx.Err() != nil {
			return FetchResult{}, ctx.Err()
		}
		var timeoutErr interface{ Timeout() bool }
		if errors.As(err, &timeoutErr) && timeoutErr.Timeout() {
			return FetchResult{}, errors.New("subscription request timed out")
		}
		return FetchResult{}, errors.New("subscription request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return FetchResult{}, fmt.Errorf("subscription returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSubscriptionBytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return FetchResult{}, ctx.Err()
		}
		return FetchResult{}, errors.New("failed to read subscription response")
	}
	if len(body) > maxSubscriptionBytes {
		return FetchResult{}, errors.New("subscription exceeds 10 MiB limit")
	}
	body = bytes.TrimSpace(bytes.TrimPrefix(body, []byte{0xef, 0xbb, 0xbf}))
	if len(body) == 0 && allowEmpty {
		return FetchResult{}, nil
	}
	result, err := parseSubscriptionResult(body, sub.Format)
	if err != nil {
		return FetchResult{}, err
	}
	result.clamp(sub)
	return result, nil
}

func fetchSubscription(ctx context.Context, sub Subscription, allowEmpty bool) ([]Tunnel, error) {
	result, err := fetchSubscriptionResult(ctx, sub, allowEmpty)
	return result.Tunnels, err
}

// ResolveSubscriptionsContext returns successful sources alongside an aggregate
// error. Callers must not replace old source state when a fetch fails.
func ResolveSubscriptionsContext(ctx context.Context, cfg *Config) ([]Tunnel, error) {
	var all []Tunnel
	var errs []error
	for i, sub := range cfg.Subscriptions {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		tunnels, err := FetchSubscriptionContext(ctx, sub)
		if err != nil {
			errs = append(errs, fmt.Errorf("subscription %d: %w", i, err))
			continue
		}
		for j := range tunnels {
			ApplyTunnelDefaults(&tunnels[j], cfg.Defaults)
		}
		all = append(all, tunnels...)
	}
	return all, errors.Join(errs...)
}

// ResolveSubscriptions is the legacy best-effort resolver.
func ResolveSubscriptions(cfg *Config) []Tunnel {
	tunnels, err := ResolveSubscriptionsContext(context.Background(), cfg)
	if err != nil {
		slog.Error("failed to resolve subscriptions", "error", err)
	}
	return tunnels
}

func decodeSubscriptionBase64(content string) ([]byte, error) {
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := encoding.DecodeString(content); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64")
}

func parseSubscription(body []byte, format string) ([]Tunnel, error) {
	result, err := parseSubscriptionResult(body, format)
	return result.Tunnels, err
}

func parseSubscriptionResult(body []byte, format string) (FetchResult, error) {
	if len(body) == 0 {
		return FetchResult{}, errors.New("empty subscription response")
	}
	if format == "" || format == "auto" {
		if decoded, err := decodeSubscriptionBase64(string(body)); err == nil {
			body = bytes.TrimSpace(decoded)
		}
		if len(body) == 0 {
			return FetchResult{}, errors.New("empty subscription response")
		}
		var object map[string]json.RawMessage
		if body[0] == '{' && json.Unmarshal(body, &object) == nil {
			if _, ok := object["proxies"]; ok {
				return parseClashSubscription(body)
			}
		}
		switch {
		case body[0] == '{' || body[0] == '[':
			format = "xray"
		case bytes.Contains(body, []byte("proxies:")):
			format = "clash"
		default:
			format = "text"
		}
	}
	switch format {
	case "xray":
		return parseXraySubscription(body)
	case "clash":
		return parseClashSubscription(body)
	case "text":
		return parseTextSubscription(body)
	default:
		return FetchResult{}, errors.New("unsupported subscription format")
	}
}

// supportedShareLinkSchemes lists the share-link protocols the exporter can
// monitor. Entries the exporter cannot use are skipped and counted per reason,
// so one line never hides the servers around it.
var supportedShareLinkSchemes = map[string]bool{
	"vless": true, "vmess": true, "trojan": true, "ss": true,
	"hysteria2": true, "hy2": true, "wireguard": true, "wg": true,
}

func parseTextSubscription(body []byte) (FetchResult, error) {
	content := strings.TrimSpace(string(body))
	if decoded, err := decodeSubscriptionBase64(content); err == nil {
		content = strings.TrimSpace(string(decoded))
	}
	var result FetchResult
	seen := make(map[string]bool)
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		u, err := url.Parse(line)
		if err != nil || u.Scheme == "" {
			result.addSkipped(metrics.SkipInvalid, 1)
			continue
		}
		if !supportedShareLinkSchemes[u.Scheme] {
			result.addSkipped(metrics.SkipUnsupported, 1)
			continue
		}
		if seen[line] {
			continue
		}
		seen[line] = true
		name := u.Fragment
		if name == "" && u.Scheme == "vmess" {
			if decoded, err := decodeSubscriptionBase64(strings.TrimPrefix(line, "vmess://")); err == nil {
				var vmess struct {
					Name string `json:"ps"`
					Host string `json:"add"`
				}
				if json.Unmarshal(decoded, &vmess) == nil {
					name = vmess.Name
					if name == "" {
						name = vmess.Host
					}
				}
			}
		}
		if name == "" && u.Scheme == "ss" && u.User == nil {
			payload := strings.SplitN(strings.TrimPrefix(line, "ss://"), "#", 2)[0]
			if decoded, err := decodeSubscriptionBase64(payload); err == nil {
				if decodedURL, err := url.Parse("ss://" + string(decoded)); err == nil && decodedURL.User != nil {
					name = decodedURL.Host
				}
			}
		} else if name == "" && u.Scheme != "vmess" {
			name = u.Host
		}
		if name == "" {
			sum := sha256.Sum256([]byte(line))
			name = fmt.Sprintf("server-%x", sum[:6])
		}
		result.Tunnels = append(result.Tunnels, Tunnel{Name: name, URL: line})
	}
	if len(result.Tunnels) == 0 {
		return FetchResult{}, errors.New("subscription contains no supported servers")
	}
	return result, nil
}

func parseXraySubscription(body []byte) (FetchResult, error) {
	var configs []json.RawMessage
	if len(bytes.TrimSpace(body)) > 0 && bytes.TrimSpace(body)[0] == '[' {
		if json.Unmarshal(body, &configs) != nil {
			return FetchResult{}, errors.New("invalid Xray JSON subscription")
		}
	} else {
		configs = []json.RawMessage{body}
	}
	if len(configs) == 0 {
		return FetchResult{}, errors.New("Xray subscription contains no configs")
	}
	var result FetchResult
	for _, raw := range configs {
		var cfg map[string]json.RawMessage
		var outbounds []json.RawMessage
		if json.Unmarshal(raw, &cfg) != nil || cfg == nil ||
			json.Unmarshal(cfg["outbounds"], &outbounds) != nil || len(outbounds) == 0 {
			result.addSkipped(metrics.SkipInvalid, 1)
			continue
		}
		var name string
		_ = json.Unmarshal(cfg["remarks"], &name)
		if name == "" {
			_ = json.Unmarshal(cfg["name"], &name)
		}
		if name == "" {
			sum := sha256.Sum256(raw)
			name = fmt.Sprintf("xray-%x", sum[:6])
		}
		result.Tunnels = append(result.Tunnels, Tunnel{Name: name, XrayConfigJSON: append(json.RawMessage(nil), raw...)})
	}
	if len(result.Tunnels) == 0 {
		return FetchResult{}, fmt.Errorf("Xray subscription contains no usable configs (%d rejected)", len(configs))
	}
	return result, nil
}
