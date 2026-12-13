# Xray Health Exporter

English | [Русский](README.ru.md) | [فارسی](README.fa.md) | [简体中文](README.zh-CN.md)

[![CI](https://github.com/batonogov/xray-health-exporter/actions/workflows/ci.yml/badge.svg)](https://github.com/batonogov/xray-health-exporter/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/batonogov/xray-health-exporter)](https://github.com/batonogov/xray-health-exporter/releases/latest)
[![Go Version](https://img.shields.io/github/go-mod/go-version/batonogov/xray-health-exporter)](https://go.dev/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Prometheus exporter for monitoring Xray-core tunnels.

**Features:**

- Multiple tunnel support in a single instance
- Current VLESS URLs: RAW/TCP (with HTTP header obfuscation), XHTTP, gRPC, WebSocket, HTTPUpgrade, and mKCP (with seed and header disguise)
- Native Xray JSON config (`xray_config_file`) for protocols and transports registered by the pinned Xray-core
- Share links: VLESS, VMess, Trojan, Shadowsocks, Hysteria2 (`hysteria2://`, `hy2://`), and WireGuard (`wireguard://`, `wg://`)
- Subscriptions: text/Base64 share links, native Xray JSON, and supported Clash proxy lists
- HTTP, public-IP, and download health checks with TTFB latency
- YAML configuration with hot reload
- Automatic SOCKS port allocation
- Per-tunnel settings
- Optional Pushgateway delivery, Kubernetes leader election, and one-shot execution
- Subscription entries are isolated: a broken link never hides the servers next to it and is counted per reason
- `--version` and `--check-config` to inspect a build and dry-run a configuration

> Documentation on `main` describes the current source. For an installed binary or Docker image, use the README at its release tag; new features may not yet be in `latest`. The Helm chart updates its application version separately.

## How it works

Xray-core is embedded as a library: there is no sidecar and no extra process to supervise. Every tunnel gets its own Xray instance with a local SOCKS5 inbound on `127.0.0.1`. The checker sends its request through that inbound, so a tunnel counts as up only when real traffic comes back through the proxy.

```mermaid
flowchart LR
  C["config.yaml<br/>share links, subscriptions"] --> P["admission<br/>static tunnels fail fast,<br/>subscription entries isolated"]
  P --> X1["Xray instance 1<br/>SOCKS5 127.0.0.1:1080"]
  P --> X2["Xray instance N<br/>SOCKS5 127.0.0.1:108N"]
  X1 --> K["checker<br/>http, ip, download"]
  X2 --> K
  K --> M["/metrics and /health"]
```

## Installation

**Download a pre-built binary:**

```bash
# Linux amd64
wget https://github.com/batonogov/xray-health-exporter/releases/latest/download/xray-health-exporter-linux-amd64
chmod +x xray-health-exporter-linux-amd64

# Linux arm64
wget https://github.com/batonogov/xray-health-exporter/releases/latest/download/xray-health-exporter-linux-arm64
chmod +x xray-health-exporter-linux-arm64

# Linux arm (32-bit)
wget https://github.com/batonogov/xray-health-exporter/releases/latest/download/xray-health-exporter-linux-arm
chmod +x xray-health-exporter-linux-arm
```

Each binary ships with a `.sha256` file:

```bash
wget https://github.com/batonogov/xray-health-exporter/releases/latest/download/xray-health-exporter-linux-amd64.sha256
sha256sum -c xray-health-exporter-linux-amd64.sha256
./xray-health-exporter-linux-amd64 --version
```

**Docker:**

```bash
# Pull latest
docker pull ghcr.io/batonogov/xray-health-exporter:latest
```

> The Docker image runs as an unprivileged user `xray` (UID 10001)

**Helm (Kubernetes):**

```bash
helm repo add batonogov https://batonogov.github.io/helm-charts
helm install xray-health-exporter batonogov/xray-health-exporter -f values.yaml
```

See [`charts/xray-health-exporter`](https://github.com/batonogov/helm-charts/tree/main/charts/xray-health-exporter) — the chart includes leader election, RBAC for Lease, and an optional `ServiceMonitor`.

## Quick Start

1. **Create a configuration file** `config.yaml`:

```yaml
defaults:
  check_url: "https://www.google.com"
  check_interval: "30s"
  check_timeout: "30s"

# Subscriptions (optional) — automatic server fetching
subscriptions:
  - url: "https://provider.example.com/api/v1/client/subscribe?token=xxx"
    update_interval: "1h"

tunnels:
  # Option 1: VLESS URL
  - name: "Server 1"
    url: "vless://uuid@host1:443?type=tcp&security=reality&pbk=...&sni=google.com"

  # Option 2: native Xray JSON config
  - name: "Server 2"
    xray_config_file: "/etc/xray/server2.json"
```

See [config.example.yaml](config.example.yaml) for a full example.

2. **Run:**

```bash
# Docker
docker run --rm \
  --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  -v $(pwd)/config.yaml:/app/config.yaml:ro \
  -p 127.0.0.1:9273:9273 \
  ghcr.io/batonogov/xray-health-exporter:latest

# Downloaded binary
CONFIG_FILE=./config.yaml ./xray-health-exporter-linux-amd64

# From source (requires Go 1.27+)
CONFIG_FILE=./config.yaml go run ./cmd/exporter
```

The port is published on loopback only: `/metrics` lists your servers. Put a reverse proxy or a network policy in front of it before exposing it further.

## Metrics

All `xray_tunnel_*` metrics contain labels `name`, `server`, `security`, and `sni`. Key metrics:

- `xray_tunnel_up{name, server, security, sni}` - tunnel status (1=up, 0=down)
- `xray_tunnel_latency_seconds{name, server, security, sni}` - TTFB (time to first byte) latency
- `xray_tunnel_latency_histogram_seconds{name, server, security, sni}` - TTFB histogram
- `xray_tunnel_check_total{name, server, security, sni, result}` - check counter
- `xray_tunnel_last_success_timestamp{name, server, security, sni}` - timestamp of the last successful check
- `xray_tunnel_http_status{name, server, security, sni}` - HTTP status code from the check
- `xray_tunnel_error_total{name, server, security, sni, reason}` - categorized error counter
- `xray_exporter_leader` - 1 if this instance is actively probing tunnels (leader or leader election is disabled), 0 otherwise
- `xray_subscription_up{name}` - 1 while the source has an accepted response and its latest refresh succeeded
- `xray_subscription_skipped_servers{name, reason}` - subscription entries the exporter does not monitor, by reason
- `xray_exporter_tunnels_configured` - number of tunnels currently monitored

See [`docs/metrics.md`](docs/metrics.md) for the authoritative metric list, types, labels, buckets, and error reasons.

**Example metrics:**
```
xray_tunnel_up{name="Server 1",server="example.com:443",security="reality",sni="google.com"} 1
xray_tunnel_latency_seconds{name="Server 1",server="example.com:443",security="reality",sni="google.com"} 0.345
xray_tunnel_check_total{name="Server 1",server="example.com:443",security="reality",sni="google.com",result="success"} 42
xray_tunnel_last_success_timestamp{name="Server 1",server="example.com:443",security="reality",sni="google.com"} 1704117344
xray_tunnel_http_status{name="Server 1",server="example.com:443",security="reality",sni="google.com"} 200
```

> The `name` label uses the configured name, subscription metadata, or a generated fallback; see the naming rules under Configuration. Labels identify individual tunnels.

**Endpoints:**

- `/metrics` - Prometheus metrics
- `/health` - HTTP-server liveness: returns `200` while the server is running; does not check tunnel/subscription readiness and never requires Basic Auth

When using `xray_config_file` in Docker, mount the JSON file separately at its configured path. Remove unused demo tunnels and subscriptions: a failed initial subscription fetch prevents startup.

## Configuration

Configuration is specified via a YAML file. Example:

```yaml
# Global defaults (optional)
defaults:
  check_url: "https://www.google.com"
  check_interval: "30s"
  check_timeout: "30s"

# Subscriptions — automatic server fetching (optional)
subscriptions:
  - url: "https://provider.example.com/subscribe?token=xxx"
    update_interval: "1h"  # how often to update (default: 1h)

# List of tunnels to monitor
tunnels:
  # Option 1: VLESS URL
  - url: "vless://uuid@host:443?type=tcp&security=reality&pbk=...&sni=google.com"

  # Current VLESS + XHTTP + Reality
  - url: "vless://uuid@host:443?type=xhttp&security=reality&pbk=...&sni=example.com&fp=chrome&path=%2Fapi&mode=stream-up&extra=%7B%7D"

  # Option 2: native Xray JSON config
  - name: "VMess Server"
    xray_config_file: "/etc/xray/vmess.json"

  # With overridden parameters
  - name: "Backup Server"
    url: "vless://uuid@host:443?..."
    check_url: "https://1.1.1.1"
    check_interval: "60s"
    check_timeout: "45s"

  # With a custom SOCKS port (optional, auto-assigned by default)
  - name: "Server 3"
    url: "vless://uuid@host:443?..."
    socks_port: 2080
```

**Tunnel parameters:**
- `name` (optional) - tunnel name for logs and metrics. Static tunnels use the server endpoint, or `tunnel-port-N` if unavailable; subscriptions use response metadata or generated names
- `url` - VLESS, VMess, Trojan, Shadowsocks, Hysteria2, or WireGuard share URL (mutually exclusive with `xray_config_file`)
- `xray_config_file` - path to a native Xray JSON config (mutually exclusive with `url`). The exporter replaces its `log` and `inbounds` sections with exporter-controlled settings; other top-level sections, including `outbounds`, are preserved
- `check_url` (optional) - URL for availability checks
- `check_interval` (optional) - interval between checks
- `check_timeout` (optional) - check timeout
- `max_backoff` (optional) - maximum interval after repeated failures (default: `5m`)
- `backoff_multiplier` (optional) - failure-backoff growth factor, at least `1.0` (default: `2.0`)
- `check_method` (optional) - health-check method: `http` (default), `ip`, or `download` (see below)
- `ip_check_url` (optional) - IP-echo URL for the `ip` method (default: `https://api.ipify.org?format=text`)
- `download_url` (optional) - file URL for the `download` method (default: `https://proof.ovh.net/files/1Mb.dat`)
- `download_timeout` (optional) - timeout for the `download` method (default: `60s`)
- `download_min_size` (optional) - minimum bytes to receive for the `download` method (default: `51200`)
- `socks_port` (optional) - custom SOCKS5 port for this tunnel. Must be in range 1-65535. Duplicate ports across tunnels are not allowed. If not specified, ports are auto-assigned starting from 1080

**Subscription parameters:**
- `url` (required) - HTTP(S) URL returning text/Base64 links, native Xray JSON, or a supported Clash proxy list
- `name` (optional) - stable source name used in subscription metrics
- `update_interval` (optional) - positive refresh interval per source (default: `1h`)
- `timeout` (optional) - positive request timeout (default: `30s`)
- `format` (optional) - `auto` (default), `text`, `xray`, or `clash`
- `max_servers` (optional) - maximum servers taken from one response (default: `500`); entries above it are skipped with reason `limit`
- `headers` / `user_agent` (optional) - custom request headers and User-Agent

VLESS URLs follow the current Xray share-link format. Supported transports are `tcp`/`raw`, `xhttp`/`splithttp`, `grpc`, `ws`/`websocket`, `httpupgrade`, and `kcp`/`mkcp`. Legacy `type=http`, `h2`, and `h3` are converted to XHTTP `stream-one`. Supported parameters include `encryption`, `flow`, TCP `headerType`/`host`/`path`, XHTTP `host`/`path`/`mode`/`extra`, gRPC `serviceName`/`authority`/`mode`/`multiMode`, WebSocket `host`/`path`/`heartbeatPeriod` and HTTPUpgrade `host`/`path`, mKCP `seed`/`headerType`/`mtu`/`tti`, `fm` (FinalMask), TLS `sni`/`fp`/`alpn`/`ech`/`pcs`/`vcn`/`cs`, and REALITY `pbk`/`sid`/`pqv`/`spx`. Links exported by 3x-ui and Remnawave are accepted as they are. Unknown query parameters are rejected, so a tunnel is never monitored with options silently dropped. Hysteria2 links accept `sni`, `alpn`, `fp`, `ech`, `vcn`, `pinSHA256`, `obfs`, `obfs-password`, `mport`, and `fm`; WireGuard links accept `publickey`, `presharedkey`, `address`, `allowedips`, `mtu`, `reserved`, `keepalive`, and `dns`. See [`docs/configuration.md`](docs/configuration.md) for validation rules and defaults.

**Notes:**
- At least one tunnel or subscription must be specified
- Subscription lists support `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `hy2://`, `wireguard://`, and `wg://`; unsupported parameters inside a supported link fail explicitly
- Subscription entries are isolated: an unsupported protocol (`tuic://`, `masque://`, `tg://`, ...), a link that does not parse or start, a name that is already taken, or a server above `max_servers` is skipped, logged once per source, and counted in `xray_subscription_skipped_servers` by `reason`. The other servers of that source keep being monitored, and a server whose link stopped working keeps its previous instance. A response without a single usable server is an error. Static `tunnels:` entries still fail the whole reload
- VMess supports `auto`, `aes-128-gcm`, and `chacha20-poly1305`; `none`, `zero`, and unknown ciphers are rejected. The VMess `type` and `path` fields map to the TCP HTTP header obfuscation and to the mKCP seed and header disguise. Subscription redirects never send `Referer`
- Sources refresh independently; new subscriptions and interval changes apply without a restart. Failed refreshes retain the last working list in memory; unchanged tunnels keep running
- Empty or invalid responses never remove servers. Remove a subscription from YAML to remove its servers. RUN_ONCE fails on any subscription error
- `xray_subscription_*` metrics expose refresh health, last success, server count, and errors; see [configuration](docs/configuration.md) and [metrics](docs/metrics.md). Applying a saved response preserves newer fetch failures and the original fetch timestamp.
- SOCKS ports are assigned automatically starting from 1080 (1080, 1081, 1082...), or can be set explicitly per tunnel via `socks_port`
- Duration format: "30s", "1m", "1h30m" — intervals, timeouts, and max_backoff must be positive; invalid values reject startup/reload
- Configuration priority is per-tunnel YAML, then YAML `defaults`, supported environment defaults, and finally built-in defaults

### Check methods

Three health-check methods are available, configurable per tunnel via `check_method` (or globally via `defaults.check_method`):

- **`http`** (default) - GET the `check_url`; status `200`, `301`, `302`, or `307` passes.
- **`ip`** - GET an IP-echo service through the proxy with status `200`, then compare its answer with the direct host response. Both answers must be IP addresses; a body that is not one fails the check.
- **`download`** - Require status `200`, then download at least `download_min_size` bytes through the proxy within `download_timeout`.

All three methods measure successful-check latency as TTFB (time to first byte). See [`docs/check-methods.md`](docs/check-methods.md) for exact pass/fail behavior.

```yaml
defaults:
  check_method: "ip"
  ip_check_url: "https://api.ipify.org?format=text"
tunnels:
  - name: "Server 1"
    url: "vless://..."
    check_method: "download"
    download_url: "https://proof.ovh.net/files/1Mb.dat"
    download_min_size: 51200
```

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `CONFIG_FILE` | `/app/config.yaml` | Path to YAML configuration |
| `LISTEN_ADDR` | `:9273` | Listens on all interfaces by default. HTTP server address |
| `LOG_FORMAT` | `text` | Log format: `text` or `json` |
| `LOG_LEVEL` | `info` | Log level: `debug`, `info`, `warn`/`warning`, `error` |
| `XRAY_LOG_LEVEL` | `warning` | Log level of the embedded Xray (`debug`, `info`, `warning`, `error`, `none`). Its messages go through the exporter's logger |
| `DEBUG` | `false` | (Deprecated) Verbose output, use `LOG_LEVEL=debug` instead |
| `LEADER_ELECTION` | `false` | Enable k8s leader election (see below) |
| `LEADER_ELECTION_NAMESPACE` | pod namespace | Namespace for the Lease object |
| `LEADER_ELECTION_NAME` | `xray-health-exporter` | Lease name |
| `LEADER_ELECTION_IDENTITY` | `$HOSTNAME` | Unique replica ID |
| `CHECK_METHOD` | `http` | Default check method if not set in YAML: `http`, `ip`, or `download` |
| `IP_CHECK_URL` | `https://api.ipify.org?format=text` | IP-echo URL for the `ip` method |
| `DOWNLOAD_URL` | `https://proof.ovh.net/files/1Mb.dat` | File URL for the `download` method |
| `DOWNLOAD_TIMEOUT` | `60s` | Timeout for the `download` method |
| `DOWNLOAD_MIN_SIZE` | `51200` | Minimum bytes for the `download` method |
| `RUN_ONCE` | `false` | If `true`, run one check cycle, print metrics to stdout, and exit (see below) |
| `METRICS_PROTECTED` | `false` | Enable Basic Auth on `/metrics`; `/health` stays open |
| `METRICS_USERNAME` | `metricsUser` | Basic Auth username for `/metrics` |
| `METRICS_PASSWORD` | _(required when protected)_ | Basic Auth password for `/metrics` |
| `METRICS_PUSH_URL` | _(empty)_ | Full Pushgateway URL; may include `user:pass@`. Empty disables push |
| `METRICS_PUSH_INTERVAL` | min static-tunnel `check_interval`, or `30s` | Set at startup; subscription tunnels are excluded |
| `METRICS_INSTANCE` | `os.Hostname()` | Value of the `instance` grouping label for pushed metrics |

### Run-Once Mode

Set `RUN_ONCE=true` to execute a single check cycle and exit — useful for CI pipelines, scripts, and debugging. In this mode the exporter:

1. Loads the config and resolves subscriptions.
2. Starts Xray instances for all tunnels.
3. Performs exactly one health-check per tunnel (concurrently).
4. Prints all metrics to **stdout** in Prometheus text-exposition format.
5. Stops all tunnels and exits.

**Exit code:** `0` if all tunnels are up, `1` if any tunnel is down or an error occurred. Stdout carries metrics only; the log goes to stderr.

```bash
RUN_ONCE=true CONFIG_FILE=./config.yaml go run ./cmd/exporter
```

**Check a configuration without running it:**

```bash
./xray-health-exporter --check-config -config ./config.yaml
# configuration OK: 3 tunnels (1 from subscriptions), 1 subscription entries skipped
```

It loads the YAML, fetches every subscription once and builds the Xray configuration of every tunnel with the embedded core, without starting anything. A broken static tunnel exits with `1`; a broken subscription entry is reported and skipped.

**Command-line flags:** `-config <file>` (default: `$CONFIG_FILE`, then `/app/config.yaml`), `--check-config`, `--version`.

Loading or initialization failures exit RUN_ONCE before metrics are printed. Subscription status metrics (`xray_subscription_*`) are populated only in daemon mode.

> **Note:** In run-once mode the HTTP server, config watcher, and subscription watcher are **not** started. Leader election is ignored — the check always runs locally.

### Prometheus Pushgateway

When the exporter runs behind NAT or in a network where Prometheus cannot scrape `/metrics`, you can push metrics to a [Pushgateway](https://github.com/prometheus/pushgateway) instead:

```bash
METRICS_PUSH_URL=https://user:pass@pushgateway.example.com:9091
METRICS_PUSH_INTERVAL=30s
METRICS_INSTANCE=node-1
```

- Push is **complementary** — the `/metrics` HTTP endpoint stays available.
- Push only happens when this instance is the **leader** (or leader election is disabled).
- Credentials embedded in the URL (`user:pass@`) are extracted for HTTP Basic Auth automatically.
- The URL **path is ignored** — `prometheus/push` builds `/metrics/job/xray-health-exporter` itself, so do not include a reverse-proxy path prefix in `METRICS_PUSH_URL`.
- The **full default registry** is pushed (including `go_*` and `process_*` metrics), not only `xray_tunnel_*` series.

## High Availability (Kubernetes)

> Ready-made Helm chart: **[`batonogov/xray-health-exporter`](https://github.com/batonogov/helm-charts/tree/main/charts/xray-health-exporter)** — deploys the exporter with everything below out of the box (replicas, leader election, RBAC for Lease, optional `ServiceMonitor` / `PrometheusRule`).
>
> ```bash
> helm repo add batonogov https://batonogov.github.io/helm-charts
> helm install xray-health-exporter batonogov/xray-health-exporter \
>   -f values.yaml
> ```

When running with `replicas: >1` and scraping via `ServiceMonitor`, Prometheus will hit each pod independently, duplicating tunnel metrics. To solve this, enable leader election:

```yaml
env:
  - name: LEADER_ELECTION
    value: "true"
  - name: LEADER_ELECTION_IDENTITY
    valueFrom:
      fieldRef:
        fieldPath: metadata.name
  - name: LEADER_ELECTION_NAMESPACE
    valueFrom:
      fieldRef:
        fieldPath: metadata.namespace
```

Behavior:
- Only the leader initializes Xray tunnels and publishes `xray_tunnel_*` metrics; `xray_exporter_leader=1`.
- Followers respond to `/metrics` and `/health`, publish `xray_exporter_leader=0`, and retain general process/exporter metrics. The former leader's `xray_tunnel_*` series are cleared after its checks stop.
- On graceful leader termination (SIGTERM), the Lease is released immediately (`ReleaseOnCancel`), and a follower takes over within ~`RetryPeriod` (~5s). On a hard crash — within `LeaseDuration` (~30s).

**Warning:** If multiple different exporter deployments run in the same namespace, you **must** set a unique `LEADER_ELECTION_NAME` for each — otherwise they will contend for the same Lease.

**Warning:** `LEADER_ELECTION=true` requires running inside a Kubernetes pod (`InClusterConfig` is used). Outside a cluster, the exporter will fail with a config loading error.

Minimal RBAC (creates and updates Lease):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: xray-health-exporter
rules:
  - apiGroups: ["coordination.k8s.io"]
    resources: ["leases"]
    verbs: ["get", "create", "update"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: xray-health-exporter
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: xray-health-exporter
subjects:
  - kind: ServiceAccount
    name: xray-health-exporter
```

Since followers do not publish any `xray_tunnel_*` metrics, standard alerts (`xray_tunnel_up == 0`, `xray_tunnel_latency_seconds > X`) fire only on leader data — duplicates are excluded without additional PromQL filters.

## Prometheus

Add to `prometheus.yml`:

```yaml
scrape_configs:
  - job_name: 'xray-health'
    static_configs:
      - targets: ['localhost:9273']
```

Alert examples:
Ready-made alerting rules live in [`examples/alerts/xray-health-exporter.yml`](examples/alerts/xray-health-exporter.yml) and are validated with `promtool` in CI. Point Prometheus at them:

```yaml
rule_files:
  - /etc/prometheus/rules/*.yml
```

| Alert | Fires when |
| --- | --- |
| `XrayTunnelDown` | a tunnel is down for 5 minutes |
| `XrayHighLatency` | time to first byte stays above 2s for 10 minutes |
| `XraySubscriptionFailing` | a subscription has no fresh data for 15 minutes |
| `XraySubscriptionSkippedServers` | a subscription has entries the exporter cannot monitor |
| `XrayExporterAbsent` | no exporter is scraped for 10 minutes |

To see everything on one screen, `examples/docker-compose` starts the exporter with Prometheus, the alert rules and Grafana with the dashboard preloaded:

```bash
cp examples/docker-compose/exporter/config.example.yaml examples/docker-compose/exporter/config.yaml
docker compose -f examples/docker-compose/docker-compose.yml up -d --build
```

## Grafana Dashboard

A ready-to-use Grafana dashboard is available in the [`grafana/dashboard.json`](grafana/dashboard.json) file.

**Panels:**
- **Overview** — total tunnels, UP/DOWN counts, health rate, average latency
- **Tunnel Status** — table with current status, latency, last success time, and HTTP status code per tunnel
- **Latency** — time series of connection latency per tunnel
- **Check Results** — success/failure check rate per tunnel
- **HTTP Status Codes** — HTTP response code distribution over time
- **Last Success** — time since last successful health check per tunnel
- **Subscriptions and Errors** — sources up and failing, skipped servers by reason, reload errors, tunnel errors by reason

**Import:**

1. Open Grafana → Dashboards → Import
2. Upload `grafana/dashboard.json` or paste its contents
3. Select your Prometheus data source
4. Click Import

## Development

```bash
# Install pre-commit hooks
task install-hooks

# Run tests
task test
# or
go test -v -cover ./...

# Run tests with coverage report
go test -coverprofile=coverage.out ./...
go tool cover -html=coverage.out

# Local build
task build

# Everything CI runs, including the linter
task ci-test
```

### CI/CD

**Automated testing in Pull Requests:**
- All tests run on every PR
- Code coverage check (minimum 80%)
- Linting (`golangci-lint`) and `govulncheck`
- Alert rules validated with `promtool`
- Release image built and smoke-tested
- Code formatting check
- Build check
- Automatic comment with results in PR

**Pre-commit checks:**
- Go formatting (`go fmt`)
- Run tests
- Build check
- **Secret protection** (gitleaks, detect-private-key)

## License

MIT
