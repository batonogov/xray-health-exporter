# Xray Health Exporter

English | [Русский](README.ru.md) | [فارسی](README.fa.md) | [简体中文](README.zh-CN.md)

[![CI](https://github.com/batonogov/xray-health-exporter/actions/workflows/ci.yml/badge.svg)](https://github.com/batonogov/xray-health-exporter/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/batonogov/xray-health-exporter)](https://github.com/batonogov/xray-health-exporter/releases/latest)
[![Go Version](https://img.shields.io/github/go-mod/go-version/batonogov/xray-health-exporter)](https://go.dev/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

用于监控 Xray-core 隧道的 Prometheus exporter。

**功能特性：**

- 单实例支持多条隧道
- 当前支持的 VLESS URL：RAW/TCP（带 HTTP 头混淆）、XHTTP、gRPC、WebSocket、HTTPUpgrade 和 mKCP（带 seed 和 header 伪装）
- 原生 Xray JSON 配置（`xray_config_file`），适用于所固定的 Xray-core 已注册的协议和传输方式
- 分享链接：VLESS、VMess、Trojan、Shadowsocks、Hysteria2（`hysteria2://`、`hy2://`）和 WireGuard（`wireguard://`、`wg://`）
- 订阅：文本/Base64 分享链接、原生 Xray JSON 以及受支持的 Clash 代理列表
- HTTP、公网 IP 和下载健康检查，含 TTFB 延迟
- YAML 配置，支持热重载
- 自动分配 SOCKS 端口
- 按隧道进行设置
- 可选的 Pushgateway 推送、Kubernetes leader 选举以及一次性执行模式
- 订阅条目相互隔离：坏链接不会掩盖相邻服务器，并按原因单独计数
- `--version` 和 `--check-config`：查看构建信息、不运行即可检查配置

> `main` 分支上的文档描述的是当前源代码。对于已安装的二进制文件或 Docker 镜像，请使用其发布标签处的 README；新功能可能尚未包含在 `latest` 中。Helm chart 会单独更新其应用版本。

## 工作原理

Xray-core 以库的形式内嵌，没有 sidecar，也没有额外进程需要照看。每条隧道都有自己的 Xray 实例，并在 `127.0.0.1` 上开一个本地 SOCKS5 入站。检查器通过这个入站发送请求，因此只有真实流量经由代理返回时，隧道才算正常。

```mermaid
flowchart LR
  C["config.yaml<br/>分享链接与订阅"] --> P["配置接纳<br/>静态隧道快速失败，<br/>订阅条目相互隔离"]
  P --> X1["Xray 实例 1<br/>SOCKS5 127.0.0.1:1080"]
  P --> X2["Xray 实例 N<br/>SOCKS5 127.0.0.1:108N"]
  X1 --> K["检查器<br/>http、ip、download"]
  X2 --> K
  K --> M["/metrics 与 /health"]
```

## 安装

**下载预编译的二进制文件：**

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

每个二进制文件都附带 `.sha256` 校验文件：

```bash
wget https://github.com/batonogov/xray-health-exporter/releases/latest/download/xray-health-exporter-linux-amd64.sha256
sha256sum -c xray-health-exporter-linux-amd64.sha256
./xray-health-exporter-linux-amd64 --version
```

**Docker：**

```bash
# 拉取最新代码
docker pull ghcr.io/batonogov/xray-health-exporter:latest
```

> Docker 镜像以非特权用户 `xray`（UID 10001）运行

**Helm（Kubernetes）：**

```bash
helm repo add batonogov https://batonogov.github.io/helm-charts
helm install xray-health-exporter batonogov/xray-health-exporter -f values.yaml
```

参见 [`charts/xray-health-exporter`](https://github.com/batonogov/helm-charts/tree/main/charts/xray-health-exporter) —— 该 chart 包含领导者选举、用于 Lease 的 RBAC 以及可选的 `ServiceMonitor`。

## 快速开始

1. **创建配置文件** `config.yaml`：

```yaml
defaults:
  check_url: "https://www.google.com"
  check_interval: "30s"
  check_timeout: "30s"

# 订阅(可选)— 自动获取服务器
subscriptions:
  - url: "https://provider.example.com/api/v1/client/subscribe?token=xxx"
    update_interval: "1h"

tunnels:
  # 选项 1:VLESS URL
  - name: "Server 1"
    url: "vless://uuid@host1:443?type=tcp&security=reality&pbk=...&sni=google.com"

  # 选项 2:原生 Xray JSON 配置
  - name: "Server 2"
    xray_config_file: "/etc/xray/server2.json"
```

完整示例请参见 [config.example.yaml](config.example.yaml)。

2. **运行：**

```bash
# Docker
docker run --rm \
  --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  -v $(pwd)/config.yaml:/app/config.yaml:ro \
  -p 127.0.0.1:9273:9273 \
  ghcr.io/batonogov/xray-health-exporter:latest

# 下载的二进制文件
CONFIG_FILE=./config.yaml ./xray-health-exporter-linux-amd64

# 从源码构建(需要 Go 1.27+)
CONFIG_FILE=./config.yaml go run ./cmd/exporter
```

端口只发布在 loopback 上：`/metrics` 会列出你的服务器。如需进一步开放，请先在前方加上反向代理或网络策略。

<data>

</data>

## 指标

所有 `xray_tunnel_*` 指标都包含标签 `name`、`server`、`security` 和 `sni`。关键指标：

- `xray_tunnel_up{name, server, security, sni}` - 隧道状态（1=正常，0=不可用）
- `xray_tunnel_latency_seconds{name, server, security, sni}` - TTFB（首字节时间）延迟
- `xray_tunnel_latency_histogram_seconds{name, server, security, sni}` - TTFB 直方图
- `xray_tunnel_check_total{name, server, security, sni, result}` - 检测计数器
- `xray_tunnel_last_success_timestamp{name, server, security, sni}` - 最近一次成功检测的时间戳
- `xray_tunnel_http_status{name, server, security, sni}` - 检测返回的 HTTP 状态码
- `xray_tunnel_error_total{name, server, security, sni, reason}` - 按类别统计的错误计数器
- `xray_exporter_leader` - 若此实例正在主动探测隧道则为 1（主节点或已禁用主节点选举），否则为 0
- `xray_subscription_up{name}` - 来源已有接受的响应且最近一次刷新成功时为 1
- `xray_subscription_skipped_servers{name, reason}` - 导出器不监控的订阅条目数，按原因区分
- `xray_exporter_tunnels_configured` - 当前监控的隧道数量

权威的指标列表、类型、标签、桶和错误原因请参见 [`docs/metrics.md`](docs/metrics.md)。

**指标示例：**
```
xray_tunnel_up{name="Server 1",server="example.com:443",security="reality",sni="google.com"} 1
xray_tunnel_latency_seconds{name="Server 1",server="example.com:443",security="reality",sni="google.com"} 0.345
xray_tunnel_check_total{name="Server 1",server="example.com:443",security="reality",sni="google.com",result="success"} 42
xray_tunnel_last_success_timestamp{name="Server 1",server="example.com:443",security="reality",sni="google.com"} 1704117344
xray_tunnel_http_status{name="Server 1",server="example.com:443",security="reality",sni="google.com"} 200
```

> `name` 标签使用配置的名称、订阅元数据或自动生成的回退名称；命名规则请参见“配置”一节。标签用于标识各个隧道。

**端点：**

- `/metrics` - Prometheus 指标
- `/health` - HTTP 服务器存活状态：服务器运行时返回 `200`；不检查隧道/订阅的就绪状态，且从不要求 Basic Auth

在 Docker 中使用 `xray_config_file` 时，请将 JSON 文件单独挂载到其配置的路径。请移除未使用的演示隧道和订阅：初次拉取订阅失败将阻止启动。

## 配置

配置通过 YAML 文件指定。示例：

```yaml
# 全局默认值(可选)
defaults:
  check_url: "https://www.google.com"
  check_interval: "30s"
  check_timeout: "30s"

# 订阅 — 自动获取服务器(可选)
subscriptions:
  - url: "https://provider.example.com/subscribe?token=xxx"
    update_interval: "1h"  # how often to update (default: 1h)

# 要监控的隧道列表
tunnels:
  # 选项 1:VLESS URL
  - url: "vless://uuid@host:443?type=tcp&security=reality&pbk=...&sni=google.com"

  # 当前的 VLESS + XHTTP + Reality
  - url: "vless://uuid@host:443?type=xhttp&security=reality&pbk=...&sni=example.com&fp=chrome&path=%2Fapi&mode=stream-up&extra=%7B%7D"

  # 选项 2:原生 Xray JSON 配置
  - name: "VMess Server"
    xray_config_file: "/etc/xray/vmess.json"

  # 带覆盖参数
  - name: "Backup Server"
    url: "vless://uuid@host:443?..."
    check_url: "https://1.1.1.1"
    check_interval: "60s"
    check_timeout: "45s"

  # 使用自定义 SOCKS 端口(可选,默认自动分配)
  - name: "Server 3"
    url: "vless://uuid@host:443?..."
    socks_port: 2080
```

**隧道参数：**
- `name`（可选）- 用于日志和指标的隧道名称。静态隧道使用服务器端点，不可用时使用 `tunnel-port-N`；订阅使用响应元数据或生成的名称
- `url` - VLESS、VMess、Trojan、Shadowsocks、Hysteria2 或 WireGuard 分享链接（与 `xray_config_file` 互斥）
- `xray_config_file` - 原生 Xray JSON 配置的路径（与 `url` 互斥）。导出器会用其控制的设置替换其中的 `log` 和 `inbounds` 部分；其他顶层部分（包括 `outbounds`）将保留
- `check_url`（可选）- 用于可用性检查的 URL
- `check_interval`（可选）- 检查之间的间隔
- `check_timeout`（可选）- 检查超时
- `max_backoff`（可选）- 连续失败后的最大间隔（默认值：`5m`）
- `backoff_multiplier`（可选）- 失败退避增长系数，至少为 `1.0`（默认值：`2.0`）
- `check_method`（可选）- 健康检查方法：`http`（默认）、`ip` 或 `download`（见下文）
- `ip_check_url`（可选）- 用于 `ip` 方法的 IP 回显 URL（默认值：`https://api.ipify.org?format=text`）
- `download_url`（可选）- 用于 `download` 方法的文件 URL（默认值：`https://proof.ovh.net/files/1Mb.dat`）
- `download_timeout`（可选）- `download` 方法的超时（默认值：`60s`）
- `download_min_size`（可选）- `download` 方法需接收的最小字节数（默认值：`51200`）
- `socks_port`（可选）- 此隧道的自定义 SOCKS5 端口。必须在 1-65535 范围内。不允许在不同隧道间使用重复端口。如未指定，端口将从 1080 开始自动分配

**订阅参数：**
- `url`（必填）- 返回文本/Base64 链接、原生 Xray JSON 或受支持 Clash 代理列表的 HTTP(S) URL
- `name`（可选）- 在订阅指标中使用的稳定来源名称
- `update_interval`（可选）- 每个来源的正数刷新间隔（默认：`1h`）
- `timeout`（可选）- 正数请求超时时间（默认：`30s`）
- `format`（可选）- `auto`（默认）、`text`、`xray` 或 `clash`
- `max_servers`（可选）- 单个响应最多接受的服务器数量（默认 `500`）；超出的条目以 `limit` 为原因跳过
- `headers` / `user_agent`（可选）- 自定义请求头和 User-Agent

VLESS URL 遵循当前的 Xray 分享链接格式。支持的传输方式有 `tcp`/`raw`、`xhttp`/`splithttp`、`grpc`、`ws`/`websocket`、`httpupgrade` 和 `kcp`/`mkcp`。旧的 `type=http`、`h2` 和 `h3` 会被转换为 XHTTP `stream-one`。支持的参数包括 `encryption`、`flow`、TCP 的 `headerType`/`host`/`path`、XHTTP 的 `host`/`path`/`mode`/`extra`、gRPC 的 `serviceName`/`authority`/`mode`/`multiMode`、WebSocket 的 `host`/`path`/`heartbeatPeriod` 和 HTTPUpgrade 的 `host`/`path`、mKCP 的 `seed`/`headerType`/`mtu`/`tti`、`fm`（FinalMask）、TLS 的 `sni`/`fp`/`alpn`/`ech`/`pcs`/`vcn`/`cs`，以及 REALITY 的 `pbk`/`sid`/`pqv`/`spx`。3x-ui 和 Remnawave 导出的链接可直接使用。未知的查询参数会被拒绝，因此隧道绝不会在选项被静默丢弃的情况下被监控。Hysteria2 链接接受 `sni`、`alpn`、`fp`、`ech`、`vcn`、`pinSHA256`、`obfs`、`obfs-password`、`mport` 和 `fm`；WireGuard 链接接受 `publickey`、`presharedkey`、`address`、`allowedips`、`mtu`、`reserved`、`keepalive` 和 `dns`。验证规则和默认值请参阅 [`docs/configuration.md`](docs/configuration.md)。

**注意事项：**
- 必须指定至少一个隧道或订阅
- 订阅列表支持 `vless://`、`vmess://`、`trojan://`、`ss://`、`hysteria2://`、`hy2://`、`wireguard://` 和 `wg://`；受支持链接中不支持的参数会显式失败
- 订阅条目相互隔离：不受支持的协议（`tuic://`、`masque://`、`tg://` 等）、无法解析或启动的链接、已被占用的名称、超出 `max_servers` 的服务器都会被跳过，按来源记录一条警告，并以 `reason` 标签计入 `xray_subscription_skipped_servers`。同一来源的其余服务器继续受监控，链接失效的服务器会保留原有实例。不含任何可用服务器的响应视为错误。静态 `tunnels:` 条目仍会让整次重载失败
- VMess 支持 `auto`、`aes-128-gcm` 和 `chacha20-poly1305`；`none`、`zero` 及未知加密方式会被拒绝。VMess 的 `type` 和 `path` 字段映射到 TCP HTTP 头部混淆以及 mKCP 种子和头部伪装。订阅重定向从不发送 `Referer`
- 各来源独立刷新；新增订阅和间隔变更无需重启即可生效。刷新失败时在内存中保留上次可用的列表；未变更的隧道继续运行
- 空响应或无效响应绝不会移除服务器。要从 YAML 中移除其服务器，请移除对应订阅。RUN_ONCE 在出现任何订阅错误时失败
- `xray_subscription_*` 指标反映刷新健康状况、上次成功时间、服务器数量和错误；请参阅[配置](docs/configuration.md)和[指标](docs/metrics.md)。应用已保存的响应会保留较新的抓取失败记录和原始抓取时间戳。
- SOCKS 端口从 1080 开始自动分配（1080、1081、1082...），也可通过 `socks_port` 为每个隧道显式设置
- 时长格式："30s"、"1m"、"1h30m" —— 间隔、超时时间和 max_backoff 必须为正数；无效值会导致启动/重载被拒绝
- 配置优先级依次为：逐隧道的 YAML、YAML `defaults`、受支持的环境默认值，最后是内置默认值

### 检测方法

提供三种健康检测方法，可通过 `check_method` 按隧道配置（或通过 `defaults.check_method` 全局配置）：

- **`http`**（默认）- 对 `check_url` 发起 GET 请求；状态码为 `200`、`301`、`302` 或 `307` 即视为通过。
- **`ip`** - 通过代理以状态 `200` 请求 IP 回显服务，再将其响应与主机直连响应比较。两个响应都必须是 IP 地址；不是 IP 的响应会导致检查失败。
- **`download`** - 要求状态码 `200`，然后在 `download_timeout` 时间内通过代理下载至少 `download_min_size` 字节。

三种方法均以 TTFB（首字节时间）度量成功检测的延迟。确切的通过/失败行为请参阅 [`docs/check-methods.md`](docs/check-methods.md)。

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

The data is empty — there is no Markdown fragment to translate.

## 环境变量

| 变量 | 默认值 | 说明 |
|----------|---------|-------------|
| `CONFIG_FILE` | `/app/config.yaml` | YAML 配置文件路径 |
| `LISTEN_ADDR` | `:9273` | 默认监听所有网卡。HTTP 服务器地址 |
| `LOG_FORMAT` | `text` | 日志格式：`text` 或 `json` |
| `LOG_LEVEL` | `info` | 日志级别：`debug`、`info`、`warn`/`warning`、`error` |
| `XRAY_LOG_LEVEL` | `warning` | 内嵌 Xray 的日志级别（`debug`、`info`、`warning`、`error`、`none`）。其日志经导出器自身的 logger 输出 |
| `DEBUG` | `false` | （已弃用）详细输出，请改用 `LOG_LEVEL=debug` |
| `LEADER_ELECTION` | `false` | 启用 k8s 领导选举（见下文） |
| `LEADER_ELECTION_NAMESPACE` | pod 命名空间 | Lease 对象所在的命名空间 |
| `LEADER_ELECTION_NAME` | `xray-health-exporter` | Lease 名称 |
| `LEADER_ELECTION_IDENTITY` | `$HOSTNAME` | 唯一副本 ID |
| `CHECK_METHOD` | `http` | YAML 中未设置时的默认检查方法：`http`、`ip` 或 `download` |
| `IP_CHECK_URL` | `https://api.ipify.org?format=text` | `ip` 方法使用的 IP 回显 URL |
| `DOWNLOAD_URL` | `https://proof.ovh.net/files/1Mb.dat` | `download` 方法使用的文件 URL |
| `DOWNLOAD_TIMEOUT` | `60s` | `download` 方法的超时时间 |
| `DOWNLOAD_MIN_SIZE` | `51200` | `download` 方法的最小字节数 |
| `RUN_ONCE` | `false` | 若为 `true`，运行一次检查周期，将指标打印到 stdout 后退出（见下文） |
| `METRICS_PROTECTED` | `false` | 对 `/metrics` 启用 Basic Auth；`/health` 保持开放 |
| `METRICS_USERNAME` | `metricsUser` | `/metrics` 的 Basic Auth 用户名 |
| `METRICS_PASSWORD` | _（受保护时必填）_ | `/metrics` 的 Basic Auth 密码 |
| `METRICS_PUSH_URL` | _（空）_ | 完整的 Pushgateway URL；可包含 `user:pass@`。为空则禁用推送 |
| `METRICS_PUSH_INTERVAL` | 静态隧道的最小 `check_interval`，或 `30s` | 启动时设置；不包括订阅隧道 |
| `METRICS_INSTANCE` | `os.Hostname()` | 推送指标中 `instance` 分组标签的值 |

### 单次运行模式

设置 `RUN_ONCE=true` 可执行单次检查周期后退出——适用于 CI 流水线、脚本和调试。在此模式下，exporter 会：

1. 加载配置并解析订阅。
2. 为所有隧道启动 Xray 实例。
3. 对每个隧道执行恰好一次健康检查（并发执行）。
4. 以 Prometheus 文本暴露格式将所有指标打印到 **stdout**。
5. 停止所有隧道并退出。

**退出码：** 所有隧道正常时为 `0`，任一隧道不可用或发生错误时为 `1`。 stdout 只包含指标，日志写入 stderr。

```bash
RUN_ONCE=true CONFIG_FILE=./config.yaml go run ./cmd/exporter
```

**不运行即可检查配置：**

```bash
./xray-health-exporter --check-config -config ./config.yaml
# configuration OK: 3 tunnels (1 from subscriptions), 1 subscription entries skipped
```

它会加载 YAML、获取每个订阅一次，并用内嵌核心构建每条隧道的 Xray 配置，但不启动任何东西。静态隧道损坏时以 `1` 退出；损坏的订阅条目会被报告并跳过。

**命令行参数：** `-config <file>`（默认：`$CONFIG_FILE`，其次 `/app/config.yaml`）、`--check-config`、`--version`。

加载或初始化失败会在指标打印前使 RUN_ONCE 退出。订阅状态指标（`xray_subscription_*`）仅在守护进程模式下填充。

> **注意：** 在单次运行模式（run-once）下，HTTP 服务器、配置监视器和订阅监视器都**不会**启动。领导者选举将被忽略——检查始终在本地运行。

### Prometheus Pushgateway

当 exporter 运行在 NAT 之后，或运行在 Prometheus 无法抓取 `/metrics` 的网络中时，你可以改为将指标推送到 [Pushgateway](https://github.com/prometheus/pushgateway)：

```bash
METRICS_PUSH_URL=https://user:pass@pushgateway.example.com:9091
METRICS_PUSH_INTERVAL=30s
METRICS_INSTANCE=node-1
```

- 推送是**补充性**的——`/metrics` HTTP 端点仍然可用。
- 仅当此实例是**领导者**（或领导者选举已禁用）时才会进行推送。
- 嵌入在 URL 中的凭据（`user:pass@`）会被自动提取用于 HTTP Basic Auth。
- URL 的**路径会被忽略**——`prometheus/push` 会自行构建 `/metrics/job/xray-health-exporter`，因此不要在 `METRICS_PUSH_URL` 中包含反向代理路径前缀。
- 推送的是**完整的默认注册表**（包括 `go_*` 和 `process_*` 指标），而不仅仅是 `xray_tunnel_*` 序列。

Markdown 片段为空 —— `<data>` 标签内没有需要翻译的内容。

## 高可用性（Kubernetes）

> 现成的 Helm chart：**[`batonogov/xray-health-exporter`](https://github.com/batonogov/helm-charts/tree/main/charts/xray-health-exporter)** —— 开箱即用地部署 exporter，并包含以下全部内容（副本、leader 选举、Lease 的 RBAC、可选的 `ServiceMonitor` / `PrometheusRule`）。
>
> ```bash
> helm repo add batonogov https://batonogov.github.io/helm-charts
> helm install xray-health-exporter batonogov/xray-health-exporter \
>   -f values.yaml
> ```

当以 `replicas: >1` 运行并通过 `ServiceMonitor` 抓取时，Prometheus 会独立抓取每个 pod，导致隧道指标重复。要解决此问题，请启用 leader 选举：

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

行为：
- 只有 leader 初始化 Xray 隧道并发布 `xray_tunnel_*` 指标；`xray_exporter_leader=1`。
- Follower 响应 `/metrics` 和 `/health`，发布 `xray_exporter_leader=0`，并保留常规的进程/exporter 指标。原 leader 的 `xray_tunnel_*` 序列在其检查停止后被清除。
- 在 leader 优雅终止（SIGTERM）时，Lease 会立即释放（`ReleaseOnCancel`），follower 会在约 `RetryPeriod`（约 5 秒）内接管。在硬崩溃的情况下——则在 `LeaseDuration`（约 30 秒）内接管。

**警告：** 如果在同一命名空间中运行多个不同的 exporter 部署，你**必须**为每个部署设置唯一的 `LEADER_ELECTION_NAME` —— 否则它们会争用同一个 Lease。

**警告：** `LEADER_ELECTION=true` 要求在 Kubernetes pod 内运行（使用了 `InClusterConfig`）。在集群之外，exporter 将因配置加载错误而失败。

最小 RBAC（创建和更新 Lease）：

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

由于 follower 不发布任何 `xray_tunnel_*` 指标，标准告警（`xray_tunnel_up == 0`、`xray_tunnel_latency_seconds > X`）仅基于 leader 的数据触发——无需额外的 PromQL 过滤器即可排除重复项。

## Prometheus

添加到 `prometheus.yml`：

```yaml
scrape_configs:
  - job_name: 'xray-health'
    static_configs:
      - targets: ['localhost:9273']
```

告警示例：
现成的告警规则位于 [`examples/alerts/xray-health-exporter.yml`](examples/alerts/xray-health-exporter.yml)，并在 CI 中用 `promtool` 校验。在 Prometheus 中引用它们：

```yaml
rule_files:
  - /etc/prometheus/rules/*.yml
```

| 告警 | 触发条件 |
| --- | --- |
| `XrayTunnelDown` | 某条隧道不可用超过 5 分钟 |
| `XrayHighLatency` | TTFB 连续 10 分钟高于 2 秒 |
| `XraySubscriptionFailing` | 某个订阅 15 分钟没有新数据 |
| `XraySubscriptionSkippedServers` | 某个订阅存在导出器无法监控的条目 |
| `XrayExporterAbsent` | 10 分钟内没有任何导出器被抓取 |

想在同一个界面查看全部内容，`examples/docker-compose` 会一并启动导出器、Prometheus、告警规则以及预置了仪表盘的 Grafana：

```bash
cp examples/docker-compose/exporter/config.example.yaml examples/docker-compose/exporter/config.yaml
docker compose -f examples/docker-compose/docker-compose.yml up -d --build
```

The data is empty — there is no Markdown fragment to translate.

## Grafana 仪表盘

[`grafana/dashboard.json`](grafana/dashboard.json) 文件中提供了一个开箱即用的 Grafana 仪表盘。

**面板：**
- **Overview** — 隧道总数、UP/DOWN 数量、健康率、平均延迟
- **Tunnel Status** — 表格，显示每个隧道的当前状态、延迟、最后成功时间和 HTTP 状态码
- **Latency** — 每个隧道连接延迟的时间序列
- **Check Results** — 每个隧道的检查成功/失败率
- **HTTP Status Codes** — HTTP 响应码随时间的分布
- **Last Success** — 每个隧道自上次成功健康检查以来的时间
- **订阅与错误** — 正常和异常的来源、按原因统计的跳过服务器、重载错误、按原因统计的隧道错误

**导入：**

1. 打开 Grafana → Dashboards → Import
2. 上传 `grafana/dashboard.json` 或粘贴其内容
3. 选择你的 Prometheus 数据源
4. 点击 Import

## 开发

```bash
# 安装 pre-commit 钩子
task install-hooks

# 运行测试
task test
# or
go test -v -cover ./...

# 运行测试并生成覆盖率报告
go test -coverprofile=coverage.out ./...
go tool cover -html=coverage.out

# 本地构建
task build

# CI 运行的全部检查，包括 linter
task ci-test
```

### CI/CD

**Pull Request 中的自动化测试：**
- 每个 PR 都会运行所有测试
- 代码覆盖率检查（最低 80%）
- 代码检查（`golangci-lint`）和 `govulncheck`
- 用 `promtool` 校验告警规则
- 构建发布镜像并做冒烟测试
- 代码格式检查
- 构建检查
- 在 PR 中自动评论结果

**提交前检查：**
- Go 格式化（`go fmt`）
- 运行测试
- 构建检查
- **密钥保护**（gitleaks、detect-private-key）

## 许可证

MIT
