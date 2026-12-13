package tunnel

import (
	"fmt"
	"io"

	"github.com/batonogov/xray-health-exporter/internal/config"
	"github.com/batonogov/xray-health-exporter/internal/metrics"
	clog "github.com/xtls/xray-core/common/log"
)

// CheckConfig validates a configuration the way the exporter applies it: the
// YAML, a fresh fetch of every subscription, and the Xray configuration of
// every resulting tunnel, built with the pinned core but never started. It is
// the dry run behind --check-config and writes a summary to w.
// CheckConfig validates a configuration the way the exporter applies it: the
// YAML, a fresh fetch of every subscription, and the Xray configuration of
// every resulting tunnel, built with the pinned core but never started. It is
// the dry run behind --check-config and writes a summary to w.
//
// A broken static tunnel fails the check. A broken subscription entry is
// isolated exactly as in the daemon: skipped, counted and reported, never a
// failure.
func CheckConfig(configFile string, w io.Writer) error {
	// The core's own logger writes to stdout until an instance replaces it.
	clog.RegisterHandler(xrayLogHandler{})

	cfg, static, origin, skips, rejected, err := loadCandidate(configFile)
	if err != nil {
		return err
	}
	if err := config.ValidateTunnels(cfg); err != nil {
		return fmt.Errorf("config validation failed: %w", err)
	}
	monitored, fromSubscriptions := 0, 0
	for i := range cfg.Tunnels {
		if err := checkTunnelConfig(&cfg.Tunnels[i]); err != nil {
			if i < static {
				return fmt.Errorf("tunnel %q: %w", cfg.Tunnels[i].Name, err)
			}
			noteSkipped(skips, rejected, origin[i], metrics.SkipStart, cfg.Tunnels[i].Name)
			continue
		}
		monitored++
		if i >= static {
			fromSubscriptions++
		}
	}
	warnSkippedSources(skips, rejected)

	skipped := 0
	for _, counts := range skips {
		for _, count := range counts {
			skipped += count
		}
	}
	if _, err := fmt.Fprintf(w, "configuration OK: %d tunnels (%d from subscriptions), %d subscription entries skipped\n", monitored, fromSubscriptions, skipped); err != nil {
		return fmt.Errorf("failed to write the summary: %w", err)
	}
	return nil
}

// checkTunnelConfig builds the Xray configuration of one tunnel with the
// pinned core. Nothing is started and no port is bound.
func checkTunnelConfig(tunnel *config.Tunnel) error {
	data, _, _, err := tunnelConfig(tunnel, metrics.DefaultSocksPort)
	if err != nil {
		return err
	}
	return buildXrayConfig(data)
}
