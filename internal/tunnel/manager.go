package tunnel

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/batonogov/xray-health-exporter/internal/config"
	"github.com/batonogov/xray-health-exporter/internal/metrics"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/xtls/xray-core/infra/conf"
)

// TunnelManager manages tunnel instances with thread-safe access.
type TunnelManager struct {
	mu            sync.RWMutex
	reloadMu      sync.Mutex
	sources       map[string]subscriptionState
	desiredConfig *config.Config
	fingerprints  map[*TunnelInstance]string
	changed       chan struct{}
	instances     []*TunnelInstance
	NextSocksPort int
	config        *config.Config
	checker       HealthChecker
	metrics       MetricsUpdater
}

// NewTunnelManager creates a TunnelManager with the given dependencies.
// Pass nil for defaults; the caller (cmd/exporter) should inject production
// implementations.
func NewTunnelManager(checker HealthChecker, mu MetricsUpdater) *TunnelManager {
	return &TunnelManager{checker: checker, metrics: mu, sources: make(map[string]subscriptionState), fingerprints: make(map[*TunnelInstance]string), changed: make(chan struct{}, 1)}
}

// InitTunnel creates and starts a single tunnel instance from config.
func InitTunnel(tunnel *config.Tunnel, socksPort int) (*TunnelInstance, error) {
	checkInterval, err := config.ParsePositiveDuration(tunnel.CheckInterval, "check_interval")
	if err != nil {
		return nil, err
	}

	checkTimeout, err := config.ParsePositiveDuration(tunnel.CheckTimeout, "check_timeout")
	if err != nil {
		return nil, err
	}

	maxBackoffStr := tunnel.MaxBackoff
	if maxBackoffStr == "" {
		maxBackoffStr = metrics.DefaultMaxBackoff.String()
	}
	maxBackoff, err := config.ParsePositiveDuration(maxBackoffStr, "max_backoff")
	if err != nil {
		return nil, err
	}

	backoffMultiplier := metrics.DefaultBackoffMult
	if tunnel.BackoffMultiplier != nil {
		backoffMultiplier = *tunnel.BackoffMultiplier
	}
	if math.IsNaN(backoffMultiplier) || math.IsInf(backoffMultiplier, 0) || backoffMultiplier < 1.0 {
		return nil, fmt.Errorf("backoff_multiplier must be >= 1.0 and finite, got %v", backoffMultiplier)
	}

	// Check method fields (issue #114).
	checkMethod := tunnel.CheckMethod
	if checkMethod == "" {
		checkMethod = metrics.DefaultCheckMethod
	}

	ipCheckURL := tunnel.IPCheckURL
	if ipCheckURL == "" {
		ipCheckURL = metrics.DefaultIPCheckURL
	}

	downloadURL := tunnel.DownloadURL
	if downloadURL == "" {
		downloadURL = metrics.DefaultDownloadURL
	}

	downloadTimeoutStr := tunnel.DownloadTimeout
	if downloadTimeoutStr == "" {
		downloadTimeoutStr = metrics.DefaultDownloadTimeout.String()
	}
	downloadTimeout, err := config.ParsePositiveDuration(downloadTimeoutStr, "download_timeout")
	if err != nil {
		return nil, err
	}

	downloadMinSize := tunnel.DownloadMinSize
	if downloadMinSize == 0 {
		downloadMinSize = metrics.DefaultDownloadMinSize
	}

	if downloadMinSize < 0 {
		return nil, fmt.Errorf("download_min_size must be positive")
	}

	xrayConfigJSON, vlessConfig, metricLabels, err := tunnelConfig(tunnel, socksPort)
	if err != nil {
		return nil, err
	}

	slog.Debug("starting Xray instance", "tunnel", tunnel.Name, "socks_port", socksPort)

	xrayInstance, err := StartXray(xrayConfigJSON)
	if err != nil {
		return nil, fmt.Errorf("failed to start Xray: %v", err)
	}

	name := tunnel.Name
	if name == "" {
		if metricLabels.Server != "" {
			name = metricLabels.Server
		} else {
			name = fmt.Sprintf("tunnel-port-%d", socksPort)
		}
	}

	return &TunnelInstance{
		Name:              name,
		VLESSConfig:       vlessConfig,
		MetricLabels:      metricLabels,
		XrayInstance:      xrayInstance,
		SocksPort:         socksPort,
		CheckURL:          tunnel.CheckURL,
		CheckInterval:     checkInterval,
		CheckTimeout:      checkTimeout,
		MaxBackoff:        maxBackoff,
		BackoffMultiplier: backoffMultiplier,
		CheckMethod:       checkMethod,
		IPCheckURL:        ipCheckURL,
		DownloadURL:       downloadURL,
		DownloadTimeout:   downloadTimeout,
		DownloadMinSize:   downloadMinSize,
	}, nil
}

// tunnelConfig builds the exporter-owned Xray configuration of one tunnel for
// the given local SOCKS port and the labels its metrics carry. Nothing is
// started.
func tunnelConfig(tunnel *config.Tunnel, socksPort int) (xrayConfigJSON []byte, vlessConfig *VLESSConfig, metricLabels MetricLabels, err error) {
	if len(tunnel.XrayConfigJSON) > 0 {
		xrayConfigJSON, metricLabels, err = LoadXrayConfigJSON(tunnel.XrayConfigJSON, socksPort)
		if err != nil {
			return nil, nil, MetricLabels{}, err
		}
	} else if tunnel.URL != "" && !strings.HasPrefix(tunnel.URL, "vless://") {
		xrayConfigJSON, metricLabels, err = CreateShareLinkConfig(tunnel.URL, socksPort)
		if err != nil {
			return nil, nil, MetricLabels{}, err
		}
	} else if tunnel.XrayConfigFile != "" {
		xrayConfigJSON, metricLabels, err = LoadXrayConfigFile(tunnel.XrayConfigFile, socksPort)
		if err != nil {
			return nil, nil, MetricLabels{}, fmt.Errorf("failed to load xray config file: %v", err)
		}
	} else {
		vlessConfig, err = ParseVLESSURL(tunnel.URL)
		if err != nil {
			return nil, nil, MetricLabels{}, fmt.Errorf("failed to parse VLESS URL: %v", err)
		}

		metricLabels = MetricLabels{
			Server:   fmt.Sprintf("%s:%d", vlessConfig.Address, vlessConfig.Port),
			Security: vlessConfig.Security,
			SNI:      vlessConfig.SNI,
		}

		xrayConfigJSON, err = CreateXrayConfig(vlessConfig, socksPort)
		if err != nil {
			return nil, nil, MetricLabels{}, fmt.Errorf("failed to create Xray config: %v", err)
		}
	}
	return xrayConfigJSON, vlessConfig, metricLabels, nil
}

// buildXrayConfig runs a generated configuration through the pinned core's
// loader without creating an instance.
func buildXrayConfig(configJSON []byte) error {
	var cfg conf.Config
	if err := json.Unmarshal(configJSON, &cfg); err != nil {
		return fmt.Errorf("invalid Xray config: %v", err)
	}
	if _, err := cfg.Build(); err != nil {
		return fmt.Errorf("Xray rejected the config: %v", err)
	}
	return nil
}

// createTunnelInstances creates and starts all tunnel instances from config,
// assigns SOCKS ports, and waits for the ports to become ready. It does NOT
// start periodic checker goroutines — that is the caller's responsibility.
// This is shared between InitializeTunnels (daemon) and RunOnce (one-shot).
// createTunnelInstances starts every tunnel and fails on the first one that
// cannot start.
func createTunnelInstances(cfg *config.Config, baseSocksPort int) ([]*TunnelInstance, int, error) {
	return createTunnelInstancesFrom(cfg, baseSocksPort, len(cfg.Tunnels))
}

// createTunnelInstancesFrom starts the tunnels and waits for their SOCKS ports.
// Entries from index skippableFrom on come from subscriptions: one that cannot
// start is skipped with a warning instead of failing the whole run.
func createTunnelInstancesFrom(cfg *config.Config, baseSocksPort, skippableFrom int) ([]*TunnelInstance, int, error) {
	if len(cfg.Tunnels) == 0 {
		return nil, baseSocksPort, fmt.Errorf("no tunnels to initialize")
	}

	var tunnelInstances []*TunnelInstance

	// Collect custom ports to avoid conflicts during auto-assignment.
	reserved := make(map[int]bool)
	for _, t := range cfg.Tunnels {
		if t.SocksPort > 0 {
			reserved[t.SocksPort] = true
		}
	}

	nextAutoPort := baseSocksPort

	for i, tunnel := range cfg.Tunnels {
		var socksPort int
		if tunnel.SocksPort > 0 {
			socksPort = tunnel.SocksPort
		} else {
			for reserved[nextAutoPort] {
				nextAutoPort++
			}
			socksPort = nextAutoPort
			nextAutoPort++
		}

		slog.Debug("initializing tunnel", "index", i+1, "tunnel", tunnel.Name, "socks_port", socksPort)

		ti, err := InitTunnel(&tunnel, socksPort)
		if err != nil {
			if i >= skippableFrom {
				slog.Warn("skipping subscription server", "server", tunnel.Name, "error", err)
				continue
			}
			// Cleanup already created instances
			for _, instance := range tunnelInstances {
				instance.XrayInstance.Close()
				if instance.cancelFunc != nil {
					instance.cancelFunc()
				}
			}
			return nil, baseSocksPort, fmt.Errorf("failed to initialize tunnel %d: %v", i+1, err)
		}

		tunnelInstances = append(tunnelInstances, ti)

		slog.Info("started tunnel",
			"tunnel", ti.Name,
			"server", ti.MetricLabels.Server,
			"security", ti.MetricLabels.Security,
			"socks_port", socksPort)
	}

	// Wait for all SOCKS ports to become ready
	for _, ti := range tunnelInstances {
		if err := WaitForSOCKSPort(ti.SocksPort, metrics.SocksStartupTimeout); err != nil {
			slog.Warn("SOCKS port not ready", "tunnel", ti.Name, "port", ti.SocksPort, "error", err)
		}
	}

	return tunnelInstances, nextAutoPort, nil
}

// InitializeTunnels creates and starts all tunnel instances from config and
// launches periodic checker goroutines for each.
// Returns the instances and the next available auto-port (past all assigned auto-ports).
func InitializeTunnels(cfg *config.Config, baseSocksPort int, checker HealthChecker, mu MetricsUpdater) ([]*TunnelInstance, int, error) {
	tunnelInstances, nextAutoPort, err := createTunnelInstances(cfg, baseSocksPort)
	if err != nil {
		return nil, baseSocksPort, err
	}

	// Start checker goroutines for all tunnels
	for _, ti := range tunnelInstances {
		ctx, cancel := context.WithCancel(context.Background())
		ti.cancelFunc = cancel
		ti.checkerDone = make(chan struct{})
		go func() { defer close(ti.checkerDone); RunTunnelChecker(ctx, ti, checker, mu) }()
	}

	return tunnelInstances, nextAutoPort, nil
}

// StopTunnels gracefully stops all tunnel instances.
func StopTunnels(instances []*TunnelInstance) {
	for _, ti := range instances {
		if ti.cancelFunc != nil {
			ti.cancelFunc()
		}
		if ti.XrayInstance != nil {
			ti.XrayInstance.Close()
		}
	}
	// A check already in flight may still record metrics after cancellation.
	// Join before callers remove its metric series.
	for _, ti := range instances {
		if ti.checkerDone != nil {
			<-ti.checkerDone
		}
	}
}

// checkAndRecord performs a single health-check through the given checker and
// records the result via metrics, with appropriate logging.
// checkAndRecord runs one check and records its outcome. The log reports
// state changes: the first failure at error level, steady failures at debug,
// and the recovery at info. It returns the result and whether the tunnel is
// down now.
func checkAndRecord(ti *TunnelInstance, checker HealthChecker, mu MetricsUpdater, wasDown bool) (CheckResult, bool) {
	result := checker.Check(ti)

	if !result.Up && result.Err != nil {
		mu.RecordError(ti.Name, ti.MetricLabels, result.Err)
	}

	if result.Up {
		if result.Err != nil {
			slog.Warn("failed to read response body", "tunnel", ti.Name, "error", result.Err)
		}
		if wasDown {
			slog.Info("tunnel recovered", "tunnel", ti.Name, "latency", result.Latency.Round(time.Millisecond))
		} else {
			slog.Debug("tunnel UP", "tunnel", ti.Name, "latency", result.Latency.Round(time.Millisecond))
		}
	} else if result.Err != nil {
		if wasDown {
			slog.Debug("tunnel DOWN", "tunnel", ti.Name, "error", result.Err)
		} else {
			slog.Error("tunnel DOWN", "tunnel", ti.Name, "error", result.Err)
		}
	}

	mu.Update(ti.Name, ti.MetricLabels, result)
	return result, !result.Up
}

// RunTunnelChecker runs periodic health-checks on a tunnel instance until ctx
// is canceled. It applies exponential backoff on consecutive failures.
// RunTunnelChecker runs periodic health-checks on a tunnel instance until ctx
// is canceled. It applies exponential backoff on consecutive failures.
func RunTunnelChecker(ctx context.Context, ti *TunnelInstance, checker HealthChecker, mu MetricsUpdater) {
	// Jitter for initial check — prevents thundering herd
	jitter := time.Duration(rand.Int64N(int64(ti.CheckInterval)))
	slog.Debug("staggering initial check", "tunnel", ti.Name, "jitter", jitter)
	timer := time.NewTimer(jitter)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		return
	}

	// The first failure counts, so a tunnel that is down from the start backs
	// off exactly like one that fails later.
	consecutiveFailures := 0
	if _, down := checkAndRecord(ti, checker, mu, false); down {
		consecutiveFailures = 1
	}

	ticker := time.NewTicker(ti.CheckInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if consecutiveFailures > 0 {
				interval := BackoffDuration(ti.CheckInterval, ti.BackoffMultiplier, ti.MaxBackoff, consecutiveFailures)
				slog.Debug("backoff active", "tunnel", ti.Name, "consecutive_failures", consecutiveFailures, "next_check_in", interval)
				ticker.Reset(interval)
			}

			_, down := checkAndRecord(ti, checker, mu, consecutiveFailures > 0)
			if down {
				consecutiveFailures++
			} else {
				consecutiveFailures = 0
				ticker.Reset(ti.CheckInterval)
			}
		}
	}
}

// BackoffDuration calculates the next check interval using exponential backoff.
func BackoffDuration(base time.Duration, multiplier float64, maxBackoff time.Duration, failures int) time.Duration {
	d := float64(base) * math.Pow(multiplier, float64(failures))
	if d > float64(maxBackoff) {
		return maxBackoff
	}
	result := time.Duration(d)
	if result > maxBackoff {
		return maxBackoff
	}
	if result < base {
		return base
	}
	return result
}

// WaitForSOCKSPort polls the SOCKS port until it accepts connections or the
// timeout expires.
func WaitForSOCKSPort(port int, timeout time.Duration) error {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err == nil {
			conn.Close()
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("port %d not ready after %v", port, timeout)
}

// tunnelMetricLabels returns the Prometheus label values for a tunnel instance.
func tunnelMetricLabels(ti *TunnelInstance) []string {
	return []string{
		ti.Name,
		ti.MetricLabels.Server,
		ti.MetricLabels.Security,
		ti.MetricLabels.SNI,
	}
}

// CleanupRemovedTunnelMetrics removes all Prometheus metrics for tunnel
// instances that exist in oldInstances but not in newInstances.
func CleanupRemovedTunnelMetrics(oldInstances, newInstances []*TunnelInstance) {
	if len(oldInstances) == 0 {
		return
	}

	newKeys := make(map[string]struct{}, len(newInstances))
	for _, ti := range newInstances {
		key := strings.Join(tunnelMetricLabels(ti), "|")
		newKeys[key] = struct{}{}
	}

	for _, ti := range oldInstances {
		key := strings.Join(tunnelMetricLabels(ti), "|")
		if _, exists := newKeys[key]; exists {
			continue
		}

		labels := tunnelMetricLabels(ti)
		metrics.TunnelUp.DeleteLabelValues(labels...)
		metrics.TunnelLatency.DeleteLabelValues(labels...)
		metrics.TunnelLatencyHistogram.DeleteLabelValues(labels...)
		metrics.TunnelLastSuccess.DeleteLabelValues(labels...)
		metrics.TunnelHTTPStatus.DeleteLabelValues(labels...)
		metrics.TunnelCheckTotal.DeleteLabelValues(labels[0], labels[1], labels[2], labels[3], "success")
		metrics.TunnelCheckTotal.DeleteLabelValues(labels[0], labels[1], labels[2], labels[3], "failure")

		// Delete error metrics for all known reason categories
		for _, reason := range metrics.ErrorReasons {
			metrics.TunnelErrorTotal.DeleteLabelValues(labels[0], labels[1], labels[2], labels[3], reason)
		}
	}
}

// subscriptionState keeps the last successfully applied response separately from
// the attempt time, so a temporary outage never deletes working tunnels.
type subscriptionState struct {
	tunnels         []config.Tunnel
	staged          []config.Tunnel // Fetched successfully, awaiting an atomic candidate apply.
	skipped         map[string]int  // Skipped entries of the accepted response, per reason.
	stagedSkipped   map[string]int  // Skipped entries of the staged response, per reason.
	lastAttempt     time.Time
	stagedAt        time.Time
	lastSuccess     time.Time
	lastFetchFailed bool
}

func subscriptionKey(sub config.Subscription) string {
	sub.UpdateInterval = ""
	data, _ := json.Marshal(sub)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func tunnelFingerprint(t config.Tunnel) (string, error) {
	data, err := json.Marshal(t)
	if err != nil {
		return "", err
	}
	if t.XrayConfigFile != "" {
		contents, err := os.ReadFile(t.XrayConfigFile)
		if err != nil {
			return "", err
		}
		data = append(data, contents...)
	}
	return fmt.Sprintf("%x", sha256.Sum256(data)), nil
}

func (tm *TunnelManager) reloadConfig(configFile string) error {
	return tm.reloadConfigContext(context.Background(), configFile, false)
}

// subscriptionName is the metric identity of a source.
func subscriptionName(sub config.Subscription, index int) string {
	if sub.Name != "" {
		return sub.Name
	}
	return fmt.Sprintf("subscription-%d", index+1)
}

// admitSubscriptionTunnels appends the entries of one source that the exporter
// can monitor to cfg.Tunnels and returns their source name, one per appended
// entry. An entry whose name is already taken or whose config does not
// validate is skipped and counted. Static tunnels keep failing the whole
// candidate; subscription entries come from a third party and are isolated.
func admitSubscriptionTunnels(cfg *config.Config, tunnels []config.Tunnel, source string, seen map[string]bool, skips map[string]map[string]int, rejected map[string][]string) []string {
	var origin []string
	for _, tunnel := range tunnels {
		config.ApplyTunnelDefaults(&tunnel, cfg.Defaults)
		reason := ""
		if seen[tunnel.Name] {
			reason = metrics.SkipDuplicate
		} else if err := tunnel.Validate(); err != nil {
			reason = metrics.SkipInvalid
		}
		if reason != "" {
			noteSkipped(skips, rejected, source, reason, tunnel.Name)
			continue
		}
		seen[tunnel.Name] = true
		cfg.Tunnels = append(cfg.Tunnels, tunnel)
		origin = append(origin, source)
	}
	return origin
}

// addSkips sums fetch-time skip counts into skips.
func addSkips(skips map[string]map[string]int, source string, counts map[string]int) {
	for reason, count := range counts {
		if skips[source] == nil {
			skips[source] = map[string]int{}
		}
		skips[source][reason] += count
	}
}

// noteSkipped records one entry the exporter does not monitor.
func noteSkipped(skips map[string]map[string]int, rejected map[string][]string, source, reason, name string) {
	if skips[source] == nil {
		skips[source] = map[string]int{}
	}
	skips[source][reason]++
	if rejected != nil {
		rejected[source] = append(rejected[source], name+" ("+reason+")")
	}
}

// warnSkipped reports once per source what the exporter does not monitor.
func warnSkipped(source string, skipped map[string]int, rejected []string) {
	total := 0
	reasons := make([]string, 0, len(metrics.SubscriptionSkipReasons))
	for _, reason := range metrics.SubscriptionSkipReasons {
		if skipped[reason] > 0 {
			reasons = append(reasons, fmt.Sprintf("%s=%d", reason, skipped[reason]))
			total += skipped[reason]
		}
	}
	if total == 0 {
		return
	}
	const listed = 20
	servers := append([]string(nil), rejected...)
	if len(servers) > listed {
		servers = append(servers[:listed:listed], fmt.Sprintf("and %d more", len(servers)-listed))
	}
	slog.Warn("subscription has servers the exporter cannot monitor", "subscription", source, "skipped", total, "reasons", strings.Join(reasons, " "), "servers", strings.Join(servers, ", "))
}

// reloadConfigContext serializes file changes and subscription refreshes. File
// changes reuse cached responses; scheduled refreshes fetch only due sources.
func (tm *TunnelManager) reloadConfigContext(ctx context.Context, configFile string, refresh bool) (err error) {
	tm.reloadMu.Lock()
	defer tm.reloadMu.Unlock()
	metrics.IncConfigReloadTotal()
	defer func() {
		if err != nil {
			metrics.IncConfigReloadErrorsTotal()
		}
	}()
	cfg, err := config.LoadConfig(configFile)
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}
	// Keep retry scheduling separate from the currently applied tunnels. A
	// newly added source must be retried even if its first response fails.
	tm.desiredConfig = cfg
	defer func() {
		select {
		case tm.changed <- struct{}{}:
		default:
		}
	}()
	if tm.sources == nil {
		tm.sources = make(map[string]subscriptionState)
	}
	pending := make(map[string]subscriptionState)
	keys := make([]string, len(cfg.Subscriptions))
	names := make(map[string]string, len(cfg.Subscriptions))
	var activeNames []string
	var unresolved error
	validatingCandidate := false
	defer func() {
		// A staged response is counted as rejected only once. Keep accepted state
		// intact, and retain any later failed HTTP status when publishing metrics.
		if err != nil && validatingCandidate {
			for _, key := range keys {
				state := tm.sources[key]
				if len(state.staged) != 0 {
					metrics.IncSubscriptionRefreshErrors(names[key])
					state.lastFetchFailed = true
					state.staged = nil
					state.stagedAt = time.Time{}
					tm.sources[key] = state
				}
			}
		}
		for _, key := range keys {
			state := tm.sources[key]
			metrics.UpdateSubscriptionStatus(names[key], len(state.tunnels) > 0 && !state.lastFetchFailed, state.lastSuccess, len(state.tunnels))
			metrics.SetSubscriptionSkipped(names[key], state.skipped)
		}
	}()
	for i, sub := range cfg.Subscriptions {
		name := subscriptionName(sub, i)
		key := subscriptionKey(sub)
		keys[i] = key
		names[key] = name
		activeNames = append(activeNames, name)
		state, exists := tm.sources[key]
		interval, _ := time.ParseDuration(sub.UpdateInterval)
		if !exists || (!refresh && len(state.tunnels) == 0 && len(state.staged) == 0) || (refresh && !time.Now().Before(state.lastAttempt.Add(interval))) {
			fetched, fetchErr := config.FetchSubscriptionResult(ctx, sub)
			state.lastAttempt = time.Now()
			if fetchErr == nil && len(fetched.Tunnels) == 0 {
				fetchErr = fmt.Errorf("empty subscription response")
			}
			if fetchErr != nil {
				state.lastFetchFailed = true
				metrics.IncSubscriptionRefreshErrors(name)
				slog.Warn("subscription refresh failed; retaining previous tunnels", "subscription_index", i, "error", fetchErr)
			} else {
				state.lastFetchFailed = false
				state.staged = fetched.Tunnels
				state.stagedSkipped = fetched.Skipped
				state.stagedAt = state.lastAttempt
			}
			tm.sources[key] = state
		}
		// Preserve successful responses across other sources' retry deadlines,
		// but promote them to last-good only after the entire candidate applies.
		if len(state.staged) != 0 {
			state.tunnels = state.staged
			state.skipped = state.stagedSkipped
			state.stagedSkipped = nil
			state.lastSuccess = state.stagedAt
			state.staged = nil
			state.stagedAt = time.Time{}
		}
		if len(state.tunnels) == 0 {
			unresolved = fmt.Errorf("subscription %d has no usable cached response", i+1)
			continue
		}
		pending[key] = state
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if unresolved != nil {
		return unresolved
	}
	origin := make([]string, len(cfg.Tunnels))
	seen := make(map[string]bool, len(cfg.Tunnels)+len(pending))
	for _, tunnel := range cfg.Tunnels {
		seen[tunnel.Name] = true
	}
	skips := make(map[string]map[string]int)
	rejected := make(map[string][]string)
	for _, key := range keys {
		state, active := pending[key]
		if !active {
			continue
		}
		addSkips(skips, names[key], state.skipped)
		origin = append(origin, admitSubscriptionTunnels(cfg, state.tunnels, names[key], seen, skips, rejected)...)
	}
	validatingCandidate = true
	if len(cfg.Tunnels) == 0 {
		return fmt.Errorf("no tunnels to initialize")
	}
	if err := config.ValidateTunnels(cfg); err != nil {
		return fmt.Errorf("config validation failed: %w", err)
	}
	startSkips, startRejected, err := tm.reconcile(ctx, cfg, origin)
	if err != nil {
		return err
	}
	for source, names := range startRejected {
		rejected[source] = append(rejected[source], names...)
	}
	for _, key := range keys {
		state, active := pending[key]
		if !active {
			continue
		}
		addSkips(skips, names[key], startSkips[names[key]])
		state.skipped = skips[names[key]]
		pending[key] = state
		warnSkipped(names[key], state.skipped, rejected[names[key]])
	}
	tm.sources = pending
	metrics.CleanupSubscriptionMetrics(activeNames)
	return nil
}

// reconcile starts only changed tunnels and keeps the old set intact if a new
// instance cannot start. Ports still owned by the old set remain reserved.
// reconcile starts only changed tunnels and keeps the old set intact if a new
// instance cannot start. Ports still owned by the old set remain reserved.
//
// origin names the subscription source of every tunnel, aligned with
// cfg.Tunnels; an empty entry is a static tunnel. A static tunnel that cannot
// start rolls the whole candidate back. A subscription entry is isolated: it
// is skipped and counted, and a server whose link stopped working keeps its
// previous instance until the link is fixed or the entry disappears. The skip
// counts per source and the skipped names are returned.
func (tm *TunnelManager) reconcile(ctx context.Context, cfg *config.Config, origin []string) (map[string]map[string]int, map[string][]string, error) {
	tm.mu.RLock()
	old := append([]*TunnelInstance(nil), tm.instances...)
	previousByName := make(map[string]*TunnelInstance, len(tm.instances))
	for _, ti := range tm.instances {
		previousByName[ti.Name] = ti
	}
	tm.mu.RUnlock()
	available := make(map[string][]*TunnelInstance)
	occupied := make(map[int]bool)
	for _, ti := range old {
		occupied[ti.SocksPort] = true
		if key := tm.fingerprints[ti]; key != "" {
			available[key] = append(available[key], ti)
		}
	}
	for _, t := range cfg.Tunnels {
		if t.SocksPort != 0 {
			occupied[t.SocksPort] = true
		}
	}
	var next, created []*TunnelInstance
	keys := make(map[*TunnelInstance]string)
	retained := make(map[*TunnelInstance]bool)
	skips := make(map[string]map[string]int)
	rejected := make(map[string][]string)
	rollback := func(err error) error { StopTunnels(created); return err }
	for i, t := range cfg.Tunnels {
		source := ""
		if i < len(origin) {
			source = origin[i]
		}
		key, err := tunnelFingerprint(t)
		if err != nil {
			if source != "" {
				noteSkipped(skips, rejected, source, metrics.SkipStart, t.Name)
				slog.Warn("skipping subscription server", "subscription", source, "server", t.Name, "error", err)
				continue
			}
			return nil, nil, rollback(err)
		}
		if candidates := available[key]; len(candidates) > 0 {
			ti := candidates[0]
			available[key] = candidates[1:]
			retained[ti] = true
			keys[ti] = key
			next = append(next, ti)
			continue
		}
		port := t.SocksPort
		if port == 0 {
			port = metrics.DefaultSocksPort
			for port <= 65535 && occupied[port] {
				port++
			}
			if port > 65535 {
				return nil, nil, rollback(fmt.Errorf("no SOCKS ports available"))
			}
		} else {
			for _, ti := range old {
				if ti.SocksPort == port {
					return nil, nil, rollback(fmt.Errorf("cannot replace active tunnel on explicit socks_port %d; restart required", port))
				}
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, nil, rollback(err)
		}
		ti, err := InitTunnel(&t, port)
		if err == nil {
			err = WaitForSOCKSPort(port, metrics.SocksStartupTimeout)
		}
		if err != nil {
			if ti != nil {
				StopTunnels([]*TunnelInstance{ti})
			}
			if source == "" {
				return nil, nil, rollback(fmt.Errorf("failed to initialize tunnel %q: %w", t.Name, err))
			}
			slog.Warn("skipping subscription server", "subscription", source, "server", t.Name, "error", err)
			// Keep monitoring the previous incarnation of a server whose new
			// link does not work.
			if previous := previousByName[t.Name]; previous != nil && !retained[previous] && tm.fingerprints[previous] != "" {
				retained[previous] = true
				keys[previous] = tm.fingerprints[previous]
				next = append(next, previous)
			}
			noteSkipped(skips, rejected, source, metrics.SkipStart, t.Name)
			continue
		}
		created = append(created, ti)
		occupied[port] = true
		next = append(next, ti)
		keys[ti] = key
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, rollback(err)
	}
	for _, ti := range created {
		checkCtx, cancel := context.WithCancel(ctx)
		ti.cancelFunc = cancel
		ti.checkerDone = make(chan struct{})
		go func() { defer close(ti.checkerDone); RunTunnelChecker(checkCtx, ti, tm.checker, tm.metrics) }()
	}
	tm.mu.Lock()
	tm.instances = next
	tm.config = cfg
	tm.fingerprints = keys
	tm.NextSocksPort = metrics.DefaultSocksPort
	for occupied[tm.NextSocksPort] {
		tm.NextSocksPort++
	}
	tm.mu.Unlock()
	var removed []*TunnelInstance
	for _, ti := range old {
		if !retained[ti] {
			removed = append(removed, ti)
		}
	}
	StopTunnels(removed)
	CleanupRemovedTunnelMetrics(removed, next)
	metrics.SetTunnelsConfigured(len(next))
	return skips, rejected, nil
}

// prometheusMetrics is the production MetricsUpdater backed by the global
// Prometheus gauge/counter vectors.
type prometheusMetrics struct{}

func (prometheusMetrics) Update(name string, ml MetricLabels, r CheckResult) {
	labels := prometheus.Labels{
		"name":     name,
		"server":   ml.Server,
		"security": ml.Security,
		"sni":      ml.SNI,
	}

	resultLabels := func(result string) prometheus.Labels {
		return prometheus.Labels{
			"name":     name,
			"server":   ml.Server,
			"security": ml.Security,
			"sni":      ml.SNI,
			"result":   result,
		}
	}

	if r.Up {
		metrics.TunnelUp.With(labels).Set(1)
		if r.Err == nil {
			metrics.TunnelLatency.With(labels).Set(r.Latency.Seconds())
			metrics.TunnelLatencyHistogram.With(labels).Observe(r.Latency.Seconds())
		}
		metrics.TunnelLastSuccess.With(labels).Set(float64(time.Now().Unix()))
		metrics.TunnelCheckTotal.With(resultLabels("success")).Inc()
	} else {
		metrics.TunnelUp.With(labels).Set(0)
		metrics.TunnelCheckTotal.With(resultLabels("failure")).Inc()
	}

	if r.HTTPStatus > 0 {
		metrics.TunnelHTTPStatus.With(labels).Set(float64(r.HTTPStatus))
	}
}

func (prometheusMetrics) RecordError(name string, ml MetricLabels, err error) {
	errorLabels := prometheus.Labels{
		"name":     name,
		"server":   ml.Server,
		"security": ml.Security,
		"sni":      ml.SNI,
		"reason":   metrics.ClassifyError(err),
	}
	metrics.TunnelErrorTotal.With(errorLabels).Inc()
}

// NewPrometheusMetrics returns a MetricsUpdater backed by the global Prometheus
// metric variables from the metrics package.
func NewPrometheusMetrics() MetricsUpdater {
	return prometheusMetrics{}
}

// RunProbing initializes tunnels, starts watchers, and blocks until ctx is
// canceled. On return all tunnel instances are stopped and per-tunnel metrics
// are cleared.
func RunProbing(ctx context.Context, configFile string, checker HealthChecker, mu MetricsUpdater) error {
	tunnelManager := NewTunnelManager(checker, mu)
	if err := tunnelManager.reloadConfigContext(ctx, configFile, false); err != nil {
		return err
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := WatchConfigFile(ctx, tunnelManager, configFile); err != nil {
			slog.Error("file watcher stopped", "error", err)
		}
	}()
	go func() {
		defer wg.Done()
		WatchSubscriptions(ctx, tunnelManager, configFile)
	}()

	slog.Info("probing started")
	slog.Info("config auto-reload enabled", "config_file", configFile)

	<-ctx.Done()
	wg.Wait()
	tunnelManager.reloadMu.Lock()
	defer tunnelManager.reloadMu.Unlock()

	tunnelManager.mu.Lock()
	finalInstances := tunnelManager.instances
	tunnelManager.instances = nil
	tunnelManager.mu.Unlock()

	StopTunnels(finalInstances)
	CleanupRemovedTunnelMetrics(finalInstances, nil)
	metrics.SetTunnelsConfigured(0)

	slog.Info("probing stopped")
	return nil
}
