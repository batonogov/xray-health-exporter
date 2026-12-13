# Contributing

Thanks for helping to make xray-health-exporter better.

## Development setup

- Go 1.27 or newer
- `task install-hooks` installs the pre-commit hooks (gitleaks, private-key detection, `go fmt`, `go test`, `go build`)
- [golangci-lint](https://golangci-lint.run/welcome/install/) for `task lint`

## Everyday commands

| Task | Command |
| --- | --- |
| Build | `task build` |
| Test | `task test` |
| Test with the race detector | `task test-race` |
| Coverage | `task test-coverage` |
| Lint | `task lint` |
| Everything CI runs | `task ci-test` |

## Pull requests

- Open an issue first for new features or behavior changes.
- One topic per pull request, with a Conventional Commit title such as `feat:`, `fix:`, `docs:` or `ci:`. English everywhere: code comments, workflows, release notes, commit messages, pull request descriptions.
- Add or extend tests for the code you change. CI requires 80% total coverage and runs `golangci-lint` and `govulncheck`.
- Never commit `config.yaml` or real share links. Use the placeholders from `config.example.yaml`.
- Update `docs/` and the README mirrors `README.ru.md`, `README.fa.md`, and `README.zh-CN.md` when behavior changes.

## Share links and Xray-core upgrades

Share-link handling follows what current clients and panels emit (v2rayN, v2rayNG, 3x-ui) and the config schema of the pinned `github.com/xtls/xray-core`.

- When you add a query parameter, map it to that schema and keep rejecting unknown parameters instead of dropping them. A tunnel must never be monitored with a configuration that differs from what the client uses.
- After bumping xray-core run `TestShareLinksCarryTrafficThroughPinnedCore` in `internal/tunnel/e2e_test.go`. It starts the remote side of every supported transport on loopback and sends real traffic through the exporter tunnel.

## Reporting security issues

See [SECURITY.md](SECURITY.md).
