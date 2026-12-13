# AGENTS.md

Instructions for AI coding agents (Claude Code, Codex, Cursor, Aider, Jules, etc.) working in this repository.
This file is the canonical source of agent guidance. `CLAUDE.md` is a thin pointer to it.

> Deep reference lives in [`docs/`](./docs/):
> [architecture](./docs/architecture.md) · [configuration](./docs/configuration.md) · [metrics](./docs/metrics.md) · [check-methods](./docs/check-methods.md)
> User-facing docs: [`README.md`](./README.md) (EN) / [`README.ru.md`](./README.ru.md) (RU) / [`README.fa.md`](./README.fa.md) (FA) / [`README.zh-CN.md`](./README.zh-CN.md) (zh-CN)

## Project overview

Prometheus exporter on **Go 1.27+** for monitoring Xray-core tunnels. Supports VLESS/VMess/Trojan/Shadowsocks/Hysteria2/WireGuard share URLs

Three selectable check methods per tunnel via `check_method`: `http` (default, GET + accepted status), `ip` (IP-echo through the proxy compared to the host's real public IP), `download` (≥ `download_min_size` bytes received). The `http` method accepts status `200`, `301`, `302`, or `307`; `ip` and `download` require status `200`. Latency is **TTFB** (time to first byte) in all methods, instrumented via `net/http/httptrace`.

Run modes: daemon (HTTP server with `/metrics` + `/health`), optional push to Prometheus Pushgateway, optional Kubernetes leader election, and `RUN_ONCE` for a single check cycle (CI/scripts).

Entry point is **`./cmd/exporter`** (not `.`). Release versions are managed by release-please; use `.release-please-manifest.json`, `CHANGELOG.md`, or the latest GitHub release instead of hardcoding the current version in documentation.

## Build and test

Task runner: [`Taskfile.yml`](./Taskfile.yml) (https://taskfile.dev).

```bash
task build          # go build -ldflags="-X main.Version=dev -X main.Commit=dev" -o xray-health-exporter ./cmd/exporter
task test           # go test -v -cover ./...
task test-race      # with the race detector
task test-coverage  # writes coverage.out + prints per-function coverage
task ci-test        # local CI-like run: fmt + build + race + coverage summary
task run            # go run ./cmd/exporter
task docker-build
```

GitHub Actions additionally enforces the 80% coverage threshold, runs the `golangci-lint` and `govulncheck` workflows, validates the alert rules with `promtool`, builds and smoke-tests the release image, and builds the Docker image; `task ci-test` does not.

Run a single test:

```bash
go test -v -run TestName ./...
```

Local run: `CONFIG_FILE=./config.yaml go run ./cmd/exporter` (listens on `:9273` by default).

## Conventions

- **Go formatting**: `gofmt -s` is enforced in CI; unformatted code fails the build.
- **Coverage gate**: CI requires **≥ 80%** total coverage (`THRESHOLD=80` in `.github/workflows/ci.yml`).
- **Linting**: `golangci-lint` (`.golangci.yml`) runs in its own workflow; use `task lint` locally.
- **Linting**: `golangci-lint` (`.golangci.yml`) runs in CI; use `task lint` locally.
- **Tests**: write/extend tests for code you change, even if not asked. Tests live next to source (`*_test.go`).
- **Conventional commits**: the repo uses release-please (`release-type: go`). Commit types `docs`/`ci`/`test`/`style`/`build` are hidden from the CHANGELOG.
- **Versioning**: version + commit are injected via `-ldflags="-X main.Version=... -X main.Commit=..."` (see `task build`).
- **Secrets**: never commit `config.yaml` (gitignored) or any credentials. Use [`config.example.yaml`](./config.example.yaml) as a template. Pre-commit runs gitleaks + private-key detection.
- **Language**: English everywhere: source comments, workflows, release notes, commit messages, PR descriptions, `README.md`, `config.example.yaml`, and `docs/*.md`. `README.ru.md`, `README.fa.md`, and `README.zh-CN.md` are user-facing mirrors of `README.md`: update them in the same change as the English original.

## Architecture (brief)

```
cmd/exporter/        — entrypoint: main.go (run-mode dispatch, HTTP server, Basic Auth), auth.go
internal/config/     — YAML config, defaults, env-overrides, subscriptions
internal/checker/    — health-check implementation (DefaultChecker: http/ip/download)
internal/tunnel/     — TunnelManager, TunnelInstance, Xray lifecycle, watchers, RunOnce
internal/metrics/    — Prometheus metrics (metrics.go) + Pushgateway push (push.go)
internal/socks/      — SOCKS5 dialer
internal/leaderelection/ — k8s lease-based leader election (optional)
```

Run-mode dispatch happens in `cmd/exporter/main.go`:

1. **`RUN_ONCE=true`** → `tunnel.RunOnce`: one cycle → metrics to **stdout** → exit (0 = all up, 1 = any down/error). Watchers/HTTP/leader-election do **not** start.
2. **`LEADER_ELECTION=true`** → `leaderelection.RunWithLeaderElection` (only inside a k8s pod).
3. **Otherwise (default)** → daemon: `tunnel.RunProbing` (init + watchers + checker goroutines) + HTTP server + optional `PushLoop`. Shutdown on SIGINT/SIGTERM.

See [`docs/architecture.md`](./docs/architecture.md) for the full package map, key entities, run-mode details, and the hot-reload lifecycle.

## Gotchas (read before touching tunnel/Xray code)

- **SOCKS ports** are auto-assigned starting at 1080 (1080, 1081, …). Do not hardcode a port unless a tunnel sets an explicit `socks_port` (validated unique, range 1–65535).
- **Embedded Xray**: `CreateXrayConfig` builds raw JSON; `StartXray` unmarshals it into `conf.Config`, calls `Build`, creates `core.Instance`, and starts it. Xray config-schema changes can break compatibility — check the pinned version in `go.mod`.
- **Xray logging**: `StartXray` registers `xrayLogHandler` (`internal/tunnel/xray_log.go`) as the core's global log handler before `config.Build` and again after `core.New`, because the core installs its own stdout logger on package init and on every instance creation. All core messages go through `slog`; `XRAY_LOG_LEVEL` is the threshold. Never log share links or URLs in errors: wrap `net/url` errors with `safeurl.ParseError`.
- **Command line**: `parseOptions` (`cmd/exporter/main.go`) reads `-config`, `--check-config` and `--version`; the environment fills what flags leave unset. `--check-config` is `tunnel.CheckConfig`: `loadCandidate` (shared with `RUN_ONCE`), then `tunnelConfig` plus `buildXrayConfig` for every tunnel without `core.New`. A panic inside the core becomes an error through `startGuarded`.
- **Check loop**: `checkAndRecord` returns the result and logs state changes only. The first failed check counts towards backoff like every later one. `checkByIP` compares addresses with `netip.ParseAddr`, never strings.
- **Examples**: alert rules live in `examples/alerts/xray-health-exporter.yml` and are validated by `promtool` in CI; `examples/docker-compose` runs the exporter with Prometheus and Grafana (the Grafana entrypoint replaces the `${DS_PROMETHEUS}` import placeholder of `grafana/dashboard.json`). Keep the README alert table, the rules file and the dashboard in sync.
- **`WaitForSOCKSPort`** gives Xray time to start before the first check; respect it in new check paths.
- **Hot reload** compares old vs new tunnels; unchanged instances are reused. Do **not** recreate an Xray instance unnecessarily — ports can conflict. Metrics of removed tunnels are cleaned via `CleanupRemovedTunnelMetrics`.
- **`xray_config_file`**: the full JSON is loaded, but its `log` and `inbounds` sections are replaced with exporter-controlled settings (including one local SOCKS5 inbound). Other top-level sections, including `outbounds`, are preserved. Runtime support is limited to protocols and transports registered by the Xray-core version pinned in `go.mod`.
- **VLESS share links**: accepted transports are `tcp`/`raw`, `xhttp`/`splithttp`, `grpc`, `ws`/`websocket`, `httpupgrade`, and `kcp`/`mkcp`. Legacy `http`/`h2`/`h3` aliases normalize to XHTTP `stream-one`; unsupported transports, security values, unknown, duplicate, or malformed query parameters are rejected. TCP `headerType=http` builds an HTTP header authenticator from `host`/`path`. mKCP `seed`/`headerType` are emitted as `finalmask.udp` `mkcp-legacy` masks: the pinned core ignores the legacy `kcpSettings` `seed`/`header` fields. WebSocket `heartbeatPeriod` and TLS `cs` (cipher suites) are accepted, and gRPC `serviceName` may be empty. Remnawave (`remnawave/backend`, `XrayGeneratorService`) is the second reference next to 3x-ui: `TestRemnawaveShareLinks` feeds its VLESS, Trojan, Shadowsocks and Hysteria2 links through the pinned core.
- **Subscriptions**: text/Base64 share links, native Xray JSON single/array configs, and a supported subset of Clash proxy lists. Each source refreshes independently; intervals and new sources apply on hot reload. Failed refreshes retain last-good state in memory; empty/invalid responses are errors. Unchanged instances are reused. RUN_ONCE fails on any subscription error. Subscription entries are isolated (`admitSubscriptionTunnels` and the `source` branch of `reconcile`): a broken entry is skipped and counted per reason in `xray_subscription_skipped_servers`, a server whose link stopped working keeps its previous instance, and static `tunnels:` entries stay fail-fast. Limits: `max_servers` (default 500) and 128 characters per name.
- **Share links beyond VLESS**: `hysteria2://`/`hy2://` and `wireguard://`/`wg://` become native `hysteria` and `wireguard` outbounds. Entries with a protocol the exporter cannot convert are skipped and counted in `xray_subscription_skipped_servers`; a response without a usable server is an error. `StartXray` is guarded by `startGuarded`: a panic inside the core becomes an error. `TestShareLinksCarryTrafficThroughPinnedCore` pushes real traffic through every transport on loopback: run it after bumping xray-core.
- **`/metrics`** can be protected by Basic Auth (`METRICS_PROTECTED=true`); credentials are compared via `crypto/subtle.ConstantTimeCompare`. `/health` is always open (for k8s probes).
- **Pushgateway push** is complementary: the pull `/metrics` endpoint stays available; push runs only on the leader (fail-closed via the `xray_exporter_leader` gauge).

## Metrics

All `xray_tunnel_*` metrics carry labels `name, server, security, sni`. The error counter uses the label **`reason`** (not `error_type`), with categories from `metrics.ClassifyError`: `timeout`, `dns`, `tls`, `connection_refused`, `connection_reset`, `bad_status`, `socks_error`, `unknown`.

Full list with types, buckets, and exporter-level metrics: [`docs/metrics.md`](./docs/metrics.md).

## Do not commit

- `config.yaml` — real config with secrets (gitignored).
- `.claude/` — local Claude Code state (gitignored).
- Binary `xray-health-exporter`, `coverage.out`, `*.test`.
