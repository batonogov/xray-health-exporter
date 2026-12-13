# Security Policy

## Supported versions

Only the latest release receives security fixes. CI runs `govulncheck` on every pull request and every Monday, and Dependabot security updates are enabled for the repository.

| Version | Supported |
| --- | --- |
| Latest release | Yes |
| Older releases | No |

Release binaries are published with a `.sha256` file each. The container image on `ghcr.io` carries SLSA provenance and an SBOM that can be verified with `cosign`:

```bash
sha256sum -c xray-health-exporter-linux-amd64.sha256
cosign download attestation ghcr.io/batonogov/xray-health-exporter:<version> \
  --type slsaprovenance | jq -r .payload | base64 -d | jq '.predicate.builder.id'
```

## What this exporter handles with care

- Share links and subscription URLs carry credentials. They are never used as metric labels and never appear in subscription error messages.
- The local SOCKS5 inbound of every tunnel listens on `127.0.0.1` only.
- TLS verification cannot be turned off through a share link: `allowInsecure` is rejected, use certificate pinning (`pcs`) or name verification (`vcn`) instead.
- `/metrics` can be protected with Basic Auth, `/health` is always open. Put the exporter behind a network policy or a service mesh when the cluster is not trusted.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub private vulnerability reporting: open the **Security** tab of the repository and choose **Report a vulnerability**. Include the affected version, the configuration shape needed to reproduce it without real credentials, and the impact. You can expect a first answer within a week.
