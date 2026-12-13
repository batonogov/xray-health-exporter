# Xray Health Exporter

English | [Русский](README.ru.md) | [فارسی](README.fa.md) | [简体中文](README.zh-CN.md)

[![CI](https://github.com/batonogov/xray-health-exporter/actions/workflows/ci.yml/badge.svg)](https://github.com/batonogov/xray-health-exporter/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/batonogov/xray-health-exporter)](https://github.com/batonogov/xray-health-exporter/releases/latest)
[![Go Version](https://img.shields.io/github/go-mod/go-version/batonogov/xray-health-exporter)](https://go.dev/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Exporter برای Prometheus جهت پایش تونل‌های Xray-core.

**ویژگی‌ها:**

- پشتیبانی از چندین تونل در یک نمونه واحد
- URLهای فعلی VLESS: RAW/TCP (با obfuscation از طریق HTTP header)، XHTTP، gRPC، WebSocket، HTTPUpgrade و mKCP (با seed و header disguise)
- پیکربندی native در قالب JSON برای Xray (`xray_config_file`) برای پروتکل‌ها و transportهای ثبت‌شده در نسخه ثابت‌شده Xray-core
- لینک‌های اشتراک: VLESS، VMess، Trojan، Shadowsocks، Hysteria2 (`hysteria2://`, `hy2://`) و WireGuard (`wireguard://`, `wg://`)
- اشتراک‌ها: لینک‌های اشتراک text/Base64، JSON بومی Xray و فهرست‌های proxy پشتیبانی‌شده Clash
- بررسی‌های سلامت HTTP، public-IP و دانلود همراه با تأخیر TTFB
- پیکربندی YAML با hot reload
- تخصیص خودکار پورت SOCKS
- تنظیمات جداگانه برای هر تونل
- ارسال اختیاری به Pushgateway، leader election در Kubernetes و اجرای یک‌باره (one-shot)
- ورودی‌های اشتراک ایزوله می‌شوند: یک لینک خراب سرورهای کنار خود را پنهان نمی‌کند و جداگانه بر اساس دلیل شمرده می‌شود
- `--version` و `--check-config` برای دیدن اطلاعات ساخت و بررسی پیکربندی بدون اجرا

> مستندات روی `main` نسخه فعلی سورس را توصیف می‌کند. برای باینری نصب‌شده یا Docker image، از README مربوط به release tag آن استفاده کنید؛ ممکن است ویژگی‌های جدید هنوز در `latest` موجود نباشند. نمودار Helm نسخه برنامه خود را جداگانه به‌روزرسانی می‌کند.

## نحوهٔ کار

Xray-core به‌صورت کتابخانه جاسازی شده است: نه sidecar هست و نه فرایند اضافه‌ای که باید نظارت شود. هر تونل نمونهٔ Xray خود را با یک inbound SOCKS5 محلی روی `127.0.0.1` دارد؛ checker درخواست را از همان inbound می‌فرستد، پس یک تونل فقط وقتی سالم شمرده می‌شود که ترافیک واقعی از طریق پروکسی برگردد.

```mermaid
flowchart LR
  C["config.yaml<br/>لینک‌ها و اشتراک‌ها"] --> P["پذیرش پیکربندی<br/>تونل‌های ثابت سخت‌گیرانه,<br/>ورودی‌های اشتراک ایزوله"]
  P --> X1["نمونهٔ Xray 1<br/>SOCKS5 127.0.0.1:1080"]
  P --> X2["نمونهٔ Xray N<br/>SOCKS5 127.0.0.1:108N"]
  X1 --> K["checker<br/>http، ip، download"]
  X2 --> K
  K --> M["/metrics و /health"]
```

## نصب

**دانلود باینری از پیش ساخته‌شده:**

```bash
# لینوکس amd64
wget https://github.com/batonogov/xray-health-exporter/releases/latest/download/xray-health-exporter-linux-amd64
chmod +x xray-health-exporter-linux-amd64

# لینوکس arm64
wget https://github.com/batonogov/xray-health-exporter/releases/latest/download/xray-health-exporter-linux-arm64
chmod +x xray-health-exporter-linux-arm64

# لینوکس arm (32 بیتی)
wget https://github.com/batonogov/xray-health-exporter/releases/latest/download/xray-health-exporter-linux-arm
chmod +x xray-health-exporter-linux-arm
```

هر باینری یک فایل `.sha256` دارد:

```bash
wget https://github.com/batonogov/xray-health-exporter/releases/latest/download/xray-health-exporter-linux-amd64.sha256
sha256sum -c xray-health-exporter-linux-amd64.sha256
./xray-health-exporter-linux-amd64 --version
```

**Docker:**

```bash
# دریافت آخرین نسخه
docker pull ghcr.io/batonogov/xray-health-exporter:latest
```

> ایمیج Docker با کاربر بدون دسترسی ویژه `xray` (UID 10001) اجرا می‌شود

**Helm (Kubernetes):**

```bash
helm repo add batonogov https://batonogov.github.io/helm-charts
helm install xray-health-exporter batonogov/xray-health-exporter -f values.yaml
```

به [`charts/xray-health-exporter`](https://github.com/batonogov/helm-charts/tree/main/charts/xray-health-exporter) مراجعه کنید — این chart شامل leader election، RBAC برای Lease و یک `ServiceMonitor` اختیاری است.

## شروع سریع

1. **یک فایل پیکربندی بسازید** `config.yaml`:

```yaml
defaults:
  check_url: "https://www.google.com"
  check_interval: "30s"
  check_timeout: "30s"

# اشتراک‌ها (اختیاری) — دریافت خودکار سرورها
subscriptions:
  - url: "https://provider.example.com/api/v1/client/subscribe?token=xxx"
    update_interval: "1h"

tunnels:
  # گزینه ۱: URL مربوط به VLESS
  - name: "Server 1"
    url: "vless://uuid@host1:443?type=tcp&security=reality&pbk=...&sni=google.com"

  # گزینه ۲: پیکربندی JSON بومی Xray
  - name: "Server 2"
    xray_config_file: "/etc/xray/server2.json"
```

برای مشاهده یک مثال کامل به [config.example.yaml](config.example.yaml) مراجعه کنید.

2. **اجرا:**

```bash
# داکر
docker run --rm \
  --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  -v $(pwd)/config.yaml:/app/config.yaml:ro \
  -p 127.0.0.1:9273:9273 \
  ghcr.io/batonogov/xray-health-exporter:latest

# باینری دانلود شده
CONFIG_FILE=./config.yaml ./xray-health-exporter-linux-amd64

# از سورس (نیازمند Go 1.27+)
CONFIG_FILE=./config.yaml go run ./cmd/exporter
```

پورت فقط روی loopback منتشر می‌شود: در `/metrics` فهرست سرورهای شما دیده می‌شود. پیش از باز کردن دسترسی بیشتر، یک reverse proxy یا network policy جلوی آن قرار دهید.

The data provided is empty — there is no Markdown fragment to translate.

## متریک‌ها

همه متریک‌های `xray_tunnel_*` شامل label‌های `name`، `server`، `security` و `sni` هستند. متریک‌های کلیدی:

- `xray_tunnel_up{name, server, security, sni}` - وضعیت تونل (1=up، 0=down)
- `xray_tunnel_latency_seconds{name, server, security, sni}` - تأخیر TTFB (زمان تا اولین بایت)
- `xray_tunnel_latency_histogram_seconds{name, server, security, sni}` - هیستوگرام TTFB
- `xray_tunnel_check_total{name, server, security, sni, result}` - شمارنده بررسی‌ها
- `xray_tunnel_last_success_timestamp{name, server, security, sni}` - مهر زمانی آخرین بررسی موفق
- `xray_tunnel_http_status{name, server, security, sni}` - کد وضعیت HTTP از بررسی
- `xray_tunnel_error_total{name, server, security, sni, reason}` - شمارنده خطاهای دسته‌بندی‌شده
- `xray_exporter_leader` - اگر این نمونه در حال probing فعال تونل‌ها باشد 1 (leader باشد یا انتخاب leader غیرفعال باشد)، در غیر این صورت 0
- `xray_subscription_up{name}` - تا زمانی که منبع پاسخ پذیرفته‌شده داشته باشد و آخرین refresh موفق بوده باشد 1
- `xray_subscription_skipped_servers{name, reason}` - ورودی‌های اشتراک که exporter پایش نمی‌کند، بر اساس دلیل
- `xray_exporter_tunnels_configured` - تعداد تونل‌هایی که در حال حاضر پایش می‌شوند

برای فهرست معتبر متریک‌ها، نوع‌ها، label‌ها، bucketها و دلایل خطا، به [`docs/metrics.md`](docs/metrics.md) مراجعه کنید.

**نمونه متریک‌ها:**
```
xray_tunnel_up{name="Server 1",server="example.com:443",security="reality",sni="google.com"} 1
xray_tunnel_latency_seconds{name="Server 1",server="example.com:443",security="reality",sni="google.com"} 0.345
xray_tunnel_check_total{name="Server 1",server="example.com:443",security="reality",sni="google.com",result="success"} 42
xray_tunnel_last_success_timestamp{name="Server 1",server="example.com:443",security="reality",sni="google.com"} 1704117344
xray_tunnel_http_status{name="Server 1",server="example.com:443",security="reality",sni="google.com"} 200
```

> label با نام `name` از نام پیکربندی‌شده، متادیتای اشتراک، یا یک مقدار جایگزین تولیدشده استفاده می‌کند؛ قواعد نام‌گذاری را در بخش پیکربندی (Configuration) ببینید. labelها هر تونل را به‌صورت جداگانه شناسایی می‌کنند.

**Endpointها:**

- `/metrics` - متریک‌های Prometheus
- `/health` - زنده بودن سرور HTTP: تا زمانی که سرور در حال اجراست `200` برمی‌گرداند؛ آماده بودن تونل/اشتراک را بررسی نمی‌کند و هرگز به Basic Auth نیاز ندارد

هنگام استفاده از `xray_config_file` در Docker، فایل JSON را جداگانه در مسیر پیکربندی‌شده آن mount کنید. تونل‌ها و اشتراک‌های نمایشی استفاده‌نشده را حذف کنید: شکست در دریافت اولیه اشتراک مانع از راه‌اندازی می‌شود.

## پیکربندی

پیکربندی از طریق یک فایل YAML مشخص می‌شود. مثال:

```yaml
# پیش‌فرض‌های سراسری (اختیاری)
defaults:
  check_url: "https://www.google.com"
  check_interval: "30s"
  check_timeout: "30s"

# اشتراک‌ها — دریافت خودکار سرورها (اختیاری)
subscriptions:
  - url: "https://provider.example.com/subscribe?token=xxx"
    update_interval: "1h"  # how often to update (default: 1h)

# فهرست تونل‌هایی که باید پایش شوند
tunnels:
  # گزینه ۱: URL مربوط به VLESS
  - url: "vless://uuid@host:443?type=tcp&security=reality&pbk=...&sni=google.com"

  # VLESS + XHTTP + Reality فعلی
  - url: "vless://uuid@host:443?type=xhttp&security=reality&pbk=...&sni=example.com&fp=chrome&path=%2Fapi&mode=stream-up&extra=%7B%7D"

  # گزینه ۲: پیکربندی JSON بومی Xray
  - name: "VMess Server"
    xray_config_file: "/etc/xray/vmess.json"

  # با پارامترهای بازنویسی شده
  - name: "Backup Server"
    url: "vless://uuid@host:443?..."
    check_url: "https://1.1.1.1"
    check_interval: "60s"
    check_timeout: "45s"

  # با پورت SOCKS سفارشی (اختیاری، به‌طور پیش‌فرض خودکار اختصاص می‌یابد)
  - name: "Server 3"
    url: "vless://uuid@host:443?..."
    socks_port: 2080
```

**پارامترهای تونل:**
- `name` (اختیاری) - نام تونل برای لاگ‌ها و متریک‌ها. تونل‌های استاتیک از endpoint سرور استفاده می‌کنند، یا در صورت عدم وجود از `tunnel-port-N`؛ اشتراک‌ها از متادیتای پاسخ یا نام‌های تولیدشده استفاده می‌کنند
- `url` - لینک اشتراک VLESS، VMess، Trojan، Shadowsocks، Hysteria2 یا WireGuard (همزمان با `xray_config_file` قابل استفاده نیست)
- `xray_config_file` - مسیر یک کانفیگ JSON بومی Xray (ناسازگار با `url`). exporter بخش‌های `log` و `inbounds` آن را با تنظیمات کنترل‌شده توسط exporter جایگزین می‌کند؛ سایر بخش‌های سطح بالا، از جمله `outbounds`، حفظ می‌شوند
- `check_url` (اختیاری) - URL برای بررسی دسترس‌پذیری
- `check_interval` (اختیاری) - فاصله بین بررسی‌ها
- `check_timeout` (اختیاری) - timeout بررسی
- `max_backoff` (اختیاری) - حداکثر فاصله پس از شکست‌های مکرر (پیش‌فرض: `5m`)
- `backoff_multiplier` (اختیاری) - ضریب رشد backoff شکست، حداقل `1.0` (پیش‌فرض: `2.0`)
- `check_method` (اختیاری) - روش health-check: `http` (پیش‌فرض)، `ip` یا `download` (پایین را ببینید)
- `ip_check_url` (اختیاری) - URL ایکو IP برای روش `ip` (پیش‌فرض: `https://api.ipify.org?format=text`)
- `download_url` (اختیاری) - URL فایل برای روش `download` (پیش‌فرض: `https://proof.ovh.net/files/1Mb.dat`)
- `download_timeout` (اختیاری) - timeout برای روش `download` (پیش‌فرض: `60s`)
- `download_min_size` (اختیاری) - حداقل بایت دریافتی برای روش `download` (پیش‌فرض: `51200`)
- `socks_port` (اختیاری) - پورت SOCKS5 سفارشی برای این تونل. باید در بازه 1-65535 باشد. پورت‌های تکراری بین تونل‌ها مجاز نیستند. در صورت عدم مشخص شدن، پورت‌ها به‌صورت خودکار از 1080 شروع و اختصاص داده می‌شوند

**پارامترهای اشتراک:**
- `url` (الزامی) - URL از نوع HTTP(S) که لینک‌های text/Base64، JSON بومی Xray یا یک لیست پروکسی Clash پشتیبانی‌شده برمی‌گرداند
- `name` (اختیاری) - نام پایدار منبع که در متریک‌های اشتراک استفاده می‌شود
- `update_interval` (اختیاری) - بازه به‌روزرسانی مثبت برای هر منبع (پیش‌فرض: `1h`)
- `timeout` (اختیاری) - مهلت درخواست مثبت (پیش‌فرض: `30s`)
- `format` (اختیاری) - `auto` (پیش‌فرض)، `text`، `xray` یا `clash`
- `max_servers` (اختیاری) - حداکثر تعداد سرورهایی که از یک پاسخ گرفته می‌شود (پیش‌فرض: `500`)؛ ورودی‌های بیشتر با دلیل `limit` رد می‌شوند
- `headers` / `user_agent` (اختیاری) - هدرهای سفارشی درخواست و User-Agent

URLهای VLESS از قالب فعلی share-link در Xray پیروی می‌کنند. transportهای پشتیبانی‌شده عبارت‌اند از `tcp`/`raw`، `xhttp`/`splithttp`، `grpc`، `ws`/`websocket`، `httpupgrade` و `kcp`/`mkcp`. موارد قدیمی `type=http`، `h2` و `h3` به XHTTP `stream-one` تبدیل می‌شوند. پارامترهای پشتیبانی‌شده شامل `encryption`، `flow`، `headerType`/`host`/`path` مربوط به TCP، `host`/`path`/`mode`/`extra` مربوط به XHTTP، `serviceName`/`authority`/`mode`/`multiMode` مربوط به gRPC، `host`/`path`/`heartbeatPeriod` مربوط به WebSocket و `host`/`path` مربوط به HTTPUpgrade، `seed`/`headerType`/`mtu`/`tti` مربوط به mKCP، `fm` (FinalMask)، `sni`/`fp`/`alpn`/`ech`/`pcs`/`vcn`/`cs` مربوط به TLS، و `pbk`/`sid`/`pqv`/`spx` مربوط به REALITY هستند. لینک‌های خروجی‌گرفته از 3x-ui و Remnawave بدون تغییر پذیرفته می‌شوند. پارامترهای query ناشناخده رد می‌شوند، بنابراین هرگز تونلی با گزینه‌هایی که بی‌صدا حذف شده‌اند پایش نمی‌شود. لینک‌های Hysteria2 موارد `sni`، `alpn`، `fp`، `ech`، `vcn`، `pinSHA256`، `obfs`، `obfs-password`، `mport` و `fm` را می‌پذیرند؛ لینک‌های WireGuard موارد `publickey`، `presharedkey`، `address`، `allowedips`، `mtu`، `reserved`، `keepalive` و `dns` را می‌پذیرند. برای قوانین اعتبارسنجی و مقادیر پیش‌فرض، [`docs/configuration.md`](docs/configuration.md) را ببینید.

**یادداشت‌ها:**
- حداقل باید یک تانل یا اشتراک مشخص شود
- لیست‌های اشتراک از `vless://`، `vmess://`، `trojan://`، `ss://`، `hysteria2://`، `hy2://`، `wireguard://` و `wg://` پشتیبانی می‌کنند؛ پارامترهای پشتیبانی‌نشده داخل یک لینک پشتیبانی‌شده با خطای صریح شکست می‌خورند
- ورودی‌های اشتراک ایزوله می‌شوند: پروتکل پشتیبانی‌نشده (`tuic://`، `masque://`، `tg://` و ...)، لینکی که تجزیه یا اجرا نمی‌شود، نامی که قبلاً گرفته شده، یا سروری بیش از `max_servers` رد می‌شود، در یک هشدار برای هر منبع ثبت می‌شود و در `xray_subscription_skipped_servers` با برچسب `reason` شمرده می‌شود. بقیهٔ سرورهای همان منبع پایش می‌شوند و سروری که لینکش از کار افتاده، نمونهٔ قبلی خود را نگه می‌دارد. پاسخی بدون حتی یک سرور قابل‌استفاده خطا است. ورودی‌های ثابت `tunnels:` همچنان کل بارگذاری مجدد را شکست می‌دهند
- VMess از `auto`، `aes-128-gcm` و `chacha20-poly1305` پشتیبانی می‌کند؛ `none`، `zero` و cipherهای ناشناخته رد می‌شوند. فیلدهای `type` و `path` در VMess به obfuscation هدر HTTP در TCP و به seed و header disguise در mKCP نگاشت می‌شوند. redirectهای اشتراک هرگز `Referer` ارسال نمی‌کنند
- منابع به‌صورت مستقل refresh می‌شوند؛ اشتراک‌های جدید و تغییرات interval بدون restart اعمال می‌شوند. refreshهای ناموفق آخرین لیست کارآمد را در حافظه نگه می‌دارند؛ تانل‌های بدون تغییر به کار خود ادامه می‌دهند
- پاسخ‌های خالی یا نامعتبر هرگز سرورها را حذف نمی‌کنند. برای حذف سرورهای یک اشتراک، آن را از YAML حذف کنید. RUN_ONCE در صورت هر خطای اشتراک شکست می‌خورد
- متریک‌های `xray_subscription_*` سلامت refresh، آخرین موفقیت، تعداد سرورها و خطاها را نشان می‌دهند؛ [configuration](docs/configuration.md) و [metrics](docs/metrics.md) را ببینید. اعمال یک پاسخ ذخیره‌شده، خطاهای fetch جدیدتر و timestamp اصلی fetch را حفظ می‌کند.
- پورت‌های SOCKS به‌صورت خودکار از 1080 شروع و اختصاص می‌یابند (1080، 1081، 1082...)، یا می‌توان آن‌ها را به‌صورت صریح از طریق `socks_port` برای هر تانل تنظیم کرد
- قالب مدت‌زمان: «30s»، «1m»، «1h30m» — intervalها، timeoutها و max_backoff باید مثبت باشند؛ مقادیر نامعتبر باعث رد startup/reload می‌شوند
- اولویت پیکربندی به این ترتیب است: YAML هر تانل، سپس `defaults` در YAML، پیش‌فرض‌های پشتیبانی‌شده محیط، و در نهایت پیش‌فرض‌های داخلی

### روش‌های بررسی

سه روش بررسی سلامت در دسترس است که برای هر تونل از طریق `check_method` (یا به‌صورت سراسری از طریق `defaults.check_method`) قابل پیکربندی است:

- **`http`** (پیش‌فرض) - یک درخواست GET به `check_url` ارسال می‌شود؛ وضعیت‌های `200`، `301`، `302` یا `307` قبول است.
- **`ip`** - یک سرویس IP-echo از طریق پروکسی با وضعیت `200` درخواست می‌شود و پاسخ آن با پاسخ مستقیم میزبان مقایسه می‌شود. هر دو پاسخ باید آدرس IP باشند؛ پاسخی که IP نیست بررسی را شکست می‌دهد.
- **`download`** - وضعیت `200` الزامی است، سپس حداقل `download_min_size` بایت باید در بازه `download_timeout` از طریق پروکسی دانلود شود.

هر سه روش، تأخیر بررسی موفق را به‌صورت TTFB (زمان تا اولین بایت) اندازه‌گیری می‌کنند. برای رفتار دقیق قبول/رد شدن، به [`docs/check-methods.md`](docs/check-methods.md) مراجعه کنید.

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

The data is empty — there is no Markdown fragment provided to translate.

## متغیرهای محیط

| متغیر | مقدار پیش‌فرض | توضیح |
|----------|---------|-------------|
| `CONFIG_FILE` | `/app/config.yaml` | مسیر پیکربندی YAML |
| `LISTEN_ADDR` | `:9273` | به‌طور پیش‌فرض روی همهٔ رابط‌ها گوش می‌دهد. آدرس سرور HTTP |
| `LOG_FORMAT` | `text` | قالب لاگ: `text` یا `json` |
| `LOG_LEVEL` | `info` | سطح لاگ: `debug`، `info`، `warn`/`warning`، `error` |
| `XRAY_LOG_LEVEL` | `warning` | سطح لاگ Xray داخلی (`debug`، `info`، `warning`، `error`، `none`). پیام‌های آن از طریق لاگر خود اکسپورتر ثبت می‌شوند |
| `DEBUG` | `false` | (منسوخ‌شده) خروجی پرمخاطب، به جای آن از `LOG_LEVEL=debug` استفاده کنید |
| `LEADER_ELECTION` | `false` | فعال‌سازی leader election در k8s (پایین را ببینید) |
| `LEADER_ELECTION_NAMESPACE` | pod namespace | Namespace برای شیء Lease |
| `LEADER_ELECTION_NAME` | `xray-health-exporter` | نام Lease |
| `LEADER_ELECTION_IDENTITY` | `$HOSTNAME` | شناسه یکتای replica |
| `CHECK_METHOD` | `http` | روش بررسی پیش‌فرض در صورت عدم تنظیم در YAML: `http`، `ip` یا `download` |
| `IP_CHECK_URL` | `https://api.ipify.org?format=text` | URL بازگرداندن IP برای روش `ip` |
| `DOWNLOAD_URL` | `https://proof.ovh.net/files/1Mb.dat` | URL فایل برای روش `download` |
| `DOWNLOAD_TIMEOUT` | `60s` | مهلت زمانی برای روش `download` |
| `DOWNLOAD_MIN_SIZE` | `51200` | حداقل بایت‌ها برای روش `download` |
| `RUN_ONCE` | `false` | اگر `true` باشد، یک چرخه بررسی اجرا می‌کند، متریک‌ها را در stdout چاپ کرده و خارج می‌شود (پایین را ببینید) |
| `METRICS_PROTECTED` | `false` | فعال‌سازی Basic Auth روی `/metrics`؛ `/health` باز باقی می‌ماند |
| `METRICS_USERNAME` | `metricsUser` | نام کاربری Basic Auth برای `/metrics` |
| `METRICS_PASSWORD` | _(در حالت محافظت‌شده الزامی است)_ | رمز عبور Basic Auth برای `/metrics` |
| `METRICS_PUSH_URL` | _(خالی)_ | URL کامل Pushgateway؛ می‌تواند شامل `user:pass@` باشد. خالی بودن، push را غیرفعال می‌کند |
| `METRICS_PUSH_INTERVAL` | کمینه `check_interval` تانل‌های static، یا `30s` | در زمان راه‌اندازی تنظیم می‌شود؛ تانل‌های subscription مستثنی هستند |
| `METRICS_INSTANCE` | `os.Hostname()` | مقدار لیبل گروه‌بندی `instance` برای متریک‌های push شده |

### حالت Run-Once

مقدار `RUN_ONCE=true` را تنظیم کنید تا یک چرخهٔ بررسی اجرا شود و برنامه خارج شود — این برای CI pipelines، اسکریپت‌ها و اشکال‌زدایی مفید است. در این حالت exporter:

1. پیکربندی را بارگذاری می‌کند و subscriptionها را resolve می‌کند.
2. نمونه‌های Xray را برای همهٔ تونل‌ها راه‌اندازی می‌کند.
3. دقیقاً یک health-check برای هر تونل (به‌صورت همزمان) انجام می‌دهد.
4. همهٔ metricها را با فرمت Prometheus text-exposition در **stdout** چاپ می‌کند.
5. همهٔ تونل‌ها را متوقف می‌کند و خارج می‌شود.

**Exit code:** `0` اگر همهٔ تونل‌ها فعال باشند، `1` اگر هر تونلی از دسترس خارج باشد یا خطایی رخ دهد. stdout فقط متریک‌ها را دارد؛ لاگ به stderr می‌رود.

```bash
RUN_ONCE=true CONFIG_FILE=./config.yaml go run ./cmd/exporter
```

**بررسی پیکربندی بدون اجرا:**

```bash
./xray-health-exporter --check-config -config ./config.yaml
# configuration OK: 3 tunnels (1 from subscriptions), 1 subscription entries skipped
```

این دستور YAML را بارگذاری می‌کند، هر اشتراک را یک بار دریافت می‌کند و پیکربندی Xray هر تونل را با هستهٔ داخلی می‌سازد، بدون اینکه چیزی اجرا شود. یک تونل ثابت خراب با کد `1` خارج می‌شود؛ ورودی خراب اشتراک گزارش و رد می‌شود.

**پرچم‌های خط فرمان:** `-config <file>` (پیش‌فرض: `$CONFIG_FILE` و سپس `/app/config.yaml`)، `--check-config`، `--version`.

خطاهای بارگذاری یا مقداردهی اولیه باعث خروج RUN_ONCE قبل از چاپ metricها می‌شوند. metricهای وضعیت subscription (`xray_subscription_*`) فقط در حالت daemon پر می‌شوند.

> **نکته:** در حالت run-once، سرور HTTP، پایش‌گر پیکربندی (config watcher) و پایش‌گر اشتراک (subscription watcher) راه‌اندازی **نمی‌شوند**. انتخاب leader نادیده گرفته می‌شود — بررسی همیشه به‌صورت محلی اجرا می‌شود.

### Prometheus Pushgateway

وقتی exporter پشت NAT یا در شبکه‌ای اجرا می‌شود که Prometheus نمی‌تواند `/metrics` را scrape کند، می‌توانید به‌جای آن متریک‌ها را به یک [Pushgateway](https://github.com/prometheus/pushgateway) ارسال (push) کنید:

```bash
METRICS_PUSH_URL=https://user:pass@pushgateway.example.com:9091
METRICS_PUSH_INTERVAL=30s
METRICS_INSTANCE=node-1
```

- ارسال (push) **مکمل** است — اندپوینت HTTP یعنی `/metrics` همچنان در دسترس باقی می‌ماند.
- ارسال (push) فقط زمانی انجام می‌شود که این نمونه، **leader** باشد (یا انتخاب leader غیرفعال شده باشد).
- اعتبارنامه‌های جاسازی‌شده در URL (`user:pass@`) به‌طور خودکار برای HTTP Basic Auth استخراج می‌شوند.
- **مسیر (path) URL نادیده گرفته می‌شود** — کتابخانه `prometheus/push` خودش مسیر `/metrics/job/xray-health-exporter` را می‌سازد، بنابراین پیشوند مسیر reverse-proxy را در `METRICS_PUSH_URL` قرار ندهید.
- **کامل رجیستری پیش‌فرض** ارسال می‌شود (شامل متریک‌های `go_*` و `process_*`)، نه فقط سری‌های `xray_tunnel_*`.

/data

## دسترس‌پذیری بالا (Kubernetes)

> Helm chart آماده: **[`batonogov/xray-health-exporter`](https://github.com/batonogov/helm-charts/tree/main/charts/xray-health-exporter)** — exporter را با تمام موارد زیر به‌صورت آماده مستقر می‌کند (replicas، leader election، RBAC برای Lease، `ServiceMonitor` / `PrometheusRule` اختیاری).
>
> ```bash
> helm repo add batonogov https://batonogov.github.io/helm-charts
> helm install xray-health-exporter batonogov/xray-health-exporter \
>   -f values.yaml
> ```

هنگام اجرا با `replicas: >1` و scrape از طریق `ServiceMonitor`، Prometheus به هر pod به‌طور مستقل دسترسی پیدا می‌کند و متریک‌های تونل تکرار می‌شوند. برای حل این مشکل، leader election را فعال کنید:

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

رفتار:
- فقط leader تونل‌های Xray را مقداردهی اولیه می‌کند و متریک‌های `xray_tunnel_*` را منتشر می‌کند؛ `xray_exporter_leader=1`.
- Followerها به `/metrics` و `/health` پاسخ می‌دهند، `xray_exporter_leader=0` را منتشر می‌کنند و متریک‌های عمومی process/exporter را نگه می‌دارند. سری‌های `xray_tunnel_*` مربوط به leader قبلی پس از توقف بررسی‌های آن پاک می‌شوند.
- در صورت خاتمه عادی leader (SIGTERM)، Lease بلافاصله آزاد می‌شود (`ReleaseOnCancel`) و یک follower طی حدود `RetryPeriod` (~5s) جای آن را می‌گیرد. در صورت crash سخت — طی `LeaseDuration` (~30s).

**هشدار:** اگر چند deployment متفاوت از exporter در یک namespace اجرا شوند، **باید** برای هر کدام یک `LEADER_ELECTION_NAME` یکتا تنظیم کنید — در غیر این صورت برای Lease یکسان رقابت خواهند کرد.

**هشدار:** `LEADER_ELECTION=true` نیازمند اجرا داخل یک pod در Kubernetes است (`InClusterConfig` استفاده می‌شود). خارج از cluster، exporter با خطای بارگذاری config شکست می‌خورد.

حداقل RBAC (Lease را ایجاد و به‌روزرسانی می‌کند):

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

از آنجا که followerها هیچ متریک `xray_tunnel_*` منتشر نمی‌کنند، alertهای استاندارد (`xray_tunnel_up == 0`، `xray_tunnel_latency_seconds > X`) فقط بر اساس داده‌های leader فعال می‌شوند — تکراری‌ها بدون فیلترهای اضافی PromQL حذف می‌شوند.

## Prometheus

به `prometheus.yml` اضافه کنید:

```yaml
scrape_configs:
  - job_name: 'xray-health'
    static_configs:
      - targets: ['localhost:9273']
```

نمونه‌های Alert:
قوانین آمادهٔ هشدار در [`examples/alerts/xray-health-exporter.yml`](examples/alerts/xray-health-exporter.yml) هستند و در CI با `promtool` بررسی می‌شوند. Prometheus را به آن‌ها وصل کنید:

```yaml
rule_files:
  - /etc/prometheus/rules/*.yml
```

| هشدار | زمانی که فعال می‌شود |
| --- | --- |
| `XrayTunnelDown` | یک تونل به مدت 5 دقیقه از دسترس خارج باشد |
| `XrayHighLatency` | زمان تا بایت اول به مدت 10 دقیقه بالای 2 ثانیه بماند |
| `XraySubscriptionFailing` | یک اشتراک به مدت 15 دقیقه دادهٔ تازه نداشته باشد |
| `XraySubscriptionSkippedServers` | اشتراک ورودی‌هایی داشته باشد که exporter پایش نمی‌کند |
| `XrayExporterAbsent` | به مدت 10 دقیقه هیچ exporterی scrape نشود |

برای دیدن همه‌چیز در یک صفحه، `examples/docker-compose` exporter را همراه با Prometheus، قوانین هشدار و Grafana با داشبورد از پیش بارگذاری‌شده اجرا می‌کند:

```bash
cp examples/docker-compose/exporter/config.example.yaml examples/docker-compose/exporter/config.yaml
docker compose -f examples/docker-compose/docker-compose.yml up -d --build
```

The data block is empty — there is no Markdown content to translate.

## داشبورد Grafana

یک داشبورد آمادهٔ Grafana در فایل [`grafana/dashboard.json`](grafana/dashboard.json) در دسترس است.

**پنل‌ها:**
- **Overview** — تعداد کل تونل‌ها، تعداد UP/DOWN، نرخ سلامت، میانگین تأخیر
- **Tunnel Status** — جدول شامل وضعیت فعلی، تأخیر، زمان آخرین موفقیت و کد وضعیت HTTP برای هر تونل
- **Latency** — سری زمانی تأخیر اتصال برای هر تونل
- **Check Results** — نرخ موفقیت/شکست بررسی برای هر تونل
- **HTTP Status Codes** — توزیع کد پاسخ HTTP در طول زمان
- **Last Success** — زمان سپری‌شده از آخرین بررسی سلامت موفق برای هر تونل
- **اشتراک‌ها و خطاها** — منابع سالم و مشکل‌دار، سرورهای ردشده بر اساس دلیل، خطاهای بارگذاری مجدد، خطاهای تونل بر اساس دلیل

**ایمپورت:**

1. Grafana را باز کنید → Dashboards → Import
2. فایل `grafana/dashboard.json` را آپلود کنید یا محتوای آن را جای‌گذاری کنید
3. منبع دادهٔ Prometheus خود را انتخاب کنید
4. روی Import کلیک کنید

## توسعه

```bash
# نصب هوک‌های pre-commit
task install-hooks

# اجرای تست‌ها
task test
# or
go test -v -cover ./...

# اجرای تست‌ها با گزارش پوشش
go test -coverprofile=coverage.out ./...
go tool cover -html=coverage.out

# ساخت محلی
task build

# هر چیزی که CI اجرا می‌کند، شامل linter
task ci-test
```

### CI/CD

**آزمون خودکار در Pull Requestها:**
- اجرای همه آزمون‌ها در هر PR
- بررسی پوشش کد (حداقل ۸۰٪)
- Lint با (`golangci-lint`) و `govulncheck`
- قوانین هشدار با `promtool` بررسی می‌شوند
- ایمیج release ساخته و smoke test می‌شود
- بررسی قالب‌بندی کد
- بررسی Build
- کامنت خودکار با نتایج در PR

**بررسی‌های pre-commit:**
- قالب‌بندی Go (`go fmt`)
- اجرای آزمون‌ها
- بررسی Build
- **محافظت از Secretها** (gitleaks, detect-private-key)

## مجوز

MIT
