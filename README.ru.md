# Xray Health Exporter

English | [Русский](README.ru.md) | [فارسی](README.fa.md) | [简体中文](README.zh-CN.md)

[![CI](https://github.com/batonogov/xray-health-exporter/actions/workflows/ci.yml/badge.svg)](https://github.com/batonogov/xray-health-exporter/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/batonogov/xray-health-exporter)](https://github.com/batonogov/xray-health-exporter/releases/latest)
[![Go Version](https://img.shields.io/github/go-mod/go-version/batonogov/xray-health-exporter)](https://go.dev/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Prometheus exporter для мониторинга туннелей Xray-core.

**Особенности:**

- Поддержка множественных туннелей в одном экземпляре
- Актуальные VLESS URL: RAW/TCP (с HTTP-маскировкой заголовка), XHTTP, gRPC, WebSocket, HTTPUpgrade и mKCP (с seed и маскировкой заголовка)
- Нативный Xray JSON-конфиг (`xray_config_file`) для протоколов и транспортов, зарегистрированных во встроенной закреплённой версии Xray-core
- Ссылки: VLESS, VMess, Trojan, Shadowsocks, Hysteria2 (`hysteria2://`, `hy2://`) и WireGuard (`wireguard://`, `wg://`)
- Подписки: текст/Base64 ссылки, нативный Xray JSON и поддерживаемые списки прокси Clash
- HTTP-, IP- и download-проверки с измерением TTFB
- Конфигурация через YAML файл с горячей перезагрузкой
- Автоматическое распределение SOCKS портов
- Индивидуальные настройки для каждого туннеля
- Опциональные Pushgateway, Kubernetes leader election и однократный запуск
- Записи подписок изолированы: битая ссылка не скрывает соседние серверы и учитывается отдельно по причинам
- `--version` и `--check-config`: посмотреть сборку и проверить конфигурацию без запуска

> Документация в `main` описывает текущий исходный код. Для установленного бинарного файла или Docker-образа используйте README соответствующего release tag; новые возможности могут ещё не входить в `latest`. Версия приложения в Helm chart обновляется отдельно.

## Как это работает

Xray-core встроен как библиотеку: нет sidecar и лишнего процесса, за которым надо следить. У каждого туннеля свой инстанс Xray с локальным SOCKS5 inbound на `127.0.0.1`. Чекер отправляет запрос через этот inbound, поэтому туннель считается рабочим, только когда реальный трафик вернулся через прокси.

```mermaid
flowchart LR
  C["config.yaml<br/>ссылки и подписки"] --> P["приём конфигурации<br/>статические туннели строгие,<br/>записи подписок изолированы"]
  P --> X1["Инстанс Xray 1<br/>SOCKS5 127.0.0.1:1080"]
  P --> X2["Инстанс Xray N<br/>SOCKS5 127.0.0.1:108N"]
  X1 --> K["чекер<br/>http, ip, download"]
  X2 --> K
  K --> M["/metrics и /health"]
```

## Установка

**Скачать готовый бинарник:**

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

К каждому бинарнику прилагается файл `.sha256`:

```bash
wget https://github.com/batonogov/xray-health-exporter/releases/latest/download/xray-health-exporter-linux-amd64.sha256
sha256sum -c xray-health-exporter-linux-amd64.sha256
./xray-health-exporter-linux-amd64 --version
```

**Docker:**

```bash
# Скачать latest
docker pull ghcr.io/batonogov/xray-health-exporter:latest
```

> 🔒 Docker образ запускается от непривилегированного пользователя `xray` (UID 10001)

**Helm (Kubernetes):**

```bash
helm repo add batonogov https://batonogov.github.io/helm-charts
helm install xray-health-exporter batonogov/xray-health-exporter -f values.yaml
```

См. [`charts/xray-health-exporter`](https://github.com/batonogov/helm-charts/tree/main/charts/xray-health-exporter) — чарт включает leader election, RBAC под Lease и опциональный `ServiceMonitor`.

## Быстрый старт

1. **Создайте конфигурационный файл** `config.yaml`:

```yaml
defaults:
  check_url: "https://www.google.com"
  check_interval: "30s"
  check_timeout: "30s"

# Подписки (опционально) — автоматическое получение серверов
subscriptions:
  - url: "https://provider.example.com/api/v1/client/subscribe?token=xxx"
    update_interval: "1h"

tunnels:
  # Вариант 1: VLESS URL
  - name: "Server 1"
    url: "vless://uuid@host1:443?type=tcp&security=reality&pbk=...&sni=google.com"

  # Вариант 2: нативный Xray JSON-конфиг
  - name: "Server 2"
    xray_config_file: "/etc/xray/server2.json"
```

См. [config.example.yaml](config.example.yaml) для полного примера.

2. **Запустите:**

```bash
# Docker
docker run --rm \
  --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  -v $(pwd)/config.yaml:/app/config.yaml:ro \
  -p 127.0.0.1:9273:9273 \
  ghcr.io/batonogov/xray-health-exporter:latest

# Скачанный бинарник
CONFIG_FILE=./config.yaml ./xray-health-exporter-linux-amd64

# Из исходников (требуется Go 1.27+)
CONFIG_FILE=./config.yaml go run ./cmd/exporter
```

Порт публикуется только на loopback: в `/metrics` виден список ваших серверов. Прежде чем открывать его дальше, поставьте reverse proxy или network policy.

## Метрики

Все метрики `xray_tunnel_*` содержат labels `name`, `server`, `security` и `sni`. Основные метрики:

- `xray_tunnel_up{name, server, security, sni}` - статус туннеля (1=работает, 0=не работает)
- `xray_tunnel_latency_seconds{name, server, security, sni}` - латентность TTFB (время до первого байта)
- `xray_tunnel_latency_histogram_seconds{name, server, security, sni}` - гистограмма TTFB
- `xray_tunnel_check_total{name, server, security, sni, result}` - счётчик проверок
- `xray_tunnel_last_success_timestamp{name, server, security, sni}` - timestamp последней успешной проверки
- `xray_tunnel_http_status{name, server, security, sni}` - HTTP статус код при проверке
- `xray_tunnel_error_total{name, server, security, sni, reason}` - счётчик ошибок по категориям
- `xray_exporter_leader` - 1 если этот инстанс активно опрашивает туннели (лидер или leader election выключен), 0 иначе
- `xray_subscription_up{name}` - 1, пока у источника есть принятый ответ и последний refresh прошёл успешно
- `xray_subscription_skipped_servers{name, reason}` - записи подписок, которые экспортер не наблюдает, по причинам
- `xray_exporter_tunnels_configured` - число туннелей под наблюдением

Полный список метрик, типов, labels, bucket-ов и причин ошибок приведён в [`docs/metrics.md`](docs/metrics.md).

**Пример метрик:**
```
xray_tunnel_up{name="Server 1",server="example.com:443",security="reality",sni="google.com"} 1
xray_tunnel_latency_seconds{name="Server 1",server="example.com:443",security="reality",sni="google.com"} 0.345
xray_tunnel_check_total{name="Server 1",server="example.com:443",security="reality",sni="google.com",result="success"} 42
xray_tunnel_last_success_timestamp{name="Server 1",server="example.com:443",security="reality",sni="google.com"} 1704117344
xray_tunnel_http_status{name="Server 1",server="example.com:443",security="reality",sni="google.com"} 200
```

> Label `name` содержит имя из конфига, метаданных подписки или автоматически сформированное значение; правила описаны в разделе «Конфигурация». Labels позволяют различать туннели.

**Endpoints:**

- `/metrics` - Prometheus метрики
- `/health` - проверка работы HTTP-сервера: всегда отвечает `200`, пока сервер запущен; не проверяет готовность туннелей или подписок и не требует Basic Auth

При использовании `xray_config_file` в Docker отдельно смонтируйте JSON-файл по указанному в конфигурации пути. Удалите неиспользуемые демонстрационные туннели и подписки: ошибка первой загрузки подписки блокирует запуск.

## Конфигурация

Конфигурация задается через YAML файл. Пример:

```yaml
# Глобальные настройки по умолчанию (опционально)
defaults:
  check_url: "https://www.google.com"
  check_interval: "30s"
  check_timeout: "30s"

# Подписки — автоматическое получение серверов (опционально)
subscriptions:
  - url: "https://provider.example.com/subscribe?token=xxx"
    update_interval: "1h"  # как часто обновлять (по умолчанию 1h)

# Список туннелей для мониторинга
tunnels:
  # Вариант 1: VLESS URL
  - url: "vless://uuid@host:443?type=tcp&security=reality&pbk=...&sni=google.com"

  # Современный VLESS + XHTTP + Reality
  - url: "vless://uuid@host:443?type=xhttp&security=reality&pbk=...&sni=example.com&fp=chrome&path=%2Fapi&mode=stream-up&extra=%7B%7D"

  # Вариант 2: нативный Xray JSON-конфиг
  - name: "VMess Server"
    xray_config_file: "/etc/xray/vmess.json"

  # С переопределением параметров
  - name: "Backup Server"
    url: "vless://uuid@host:443?..."
    check_url: "https://1.1.1.1"
    check_interval: "60s"
    check_timeout: "45s"

  # С кастомным SOCKS портом (опционально, по умолчанию — автоназначение)
  - name: "Server 3"
    url: "vless://uuid@host:443?..."
    socks_port: 2080
```

**Параметры туннеля:**
- `name` (опционально) - имя для логов и метрик. Для статических туннелей используется адрес сервера либо `tunnel-port-N`, если адрес недоступен; у подписок есть имена из ответа и генерируемые значения
- `url` - ссылка VLESS, VMess, Trojan, Shadowsocks, Hysteria2 или WireGuard (взаимоисключающе с `xray_config_file`)
- `xray_config_file` - путь к нативному Xray JSON-конфигу (взаимоисключающе с `url`). Экспортёр заменяет секции `log` и `inbounds` своими настройками; остальные секции верхнего уровня, включая `outbounds`, сохраняются
- `check_url` (опционально) - URL для проверки доступности
- `check_interval` (опционально) - интервал между проверками
- `check_timeout` (опционально) - таймаут проверки
- `max_backoff` (опционально) - максимальный интервал после повторных ошибок (по умолчанию `5m`)
- `backoff_multiplier` (опционально) - множитель роста интервала после ошибок, не меньше `1.0` (по умолчанию `2.0`)
- `check_method` (опционально) - метод проверки: `http` (по умолчанию), `ip` или `download` (см. ниже)
- `ip_check_url` (опционально) - URL сервиса определения IP для метода `ip` (по умолчанию: `https://api.ipify.org?format=text`)
- `download_url` (опционально) - URL файла для метода `download` (по умолчанию: `https://proof.ovh.net/files/1Mb.dat`)
- `download_timeout` (опционально) - таймаут для метода `download` (по умолчанию: `60s`)
- `download_min_size` (опционально) - минимум байт для метода `download` (по умолчанию: `51200`)
- `socks_port` (опционально) - кастомный SOCKS5 порт для туннеля. Должен быть в диапазоне 1-65535. Дублирование портов между туннелями не допускается. Если не указан, порты назначаются автоматически начиная с 1080

**Параметры подписки:**
- `url` (обязательно) - HTTP(S) URL: текстовые/Base64 ссылки, нативный Xray JSON или поддерживаемый список прокси Clash
- `name` (опционально) - постоянное имя источника для метрик подписки
- `update_interval` (опционально) - положительный интервал обновления каждого источника (по умолчанию `1h`)
- `timeout` (опционально) - положительный таймаут запроса (по умолчанию `30s`)
- `format` (опционально) - `auto` (по умолчанию), `text`, `xray` или `clash`
- `max_servers` (опционально) - максимум серверов из одного ответа (по умолчанию `500`); лишние пропускаются с причиной `limit`
- `headers` / `user_agent` (опционально) - заголовки запроса и User-Agent

VLESS URL разбираются по актуальному share-link формату Xray. Поддерживаются транспорты `tcp`/`raw`, `xhttp`/`splithttp`, `grpc`, `ws`/`websocket`, `httpupgrade` и `kcp`/`mkcp`. Старые `type=http`, `h2` и `h3` преобразуются в XHTTP `stream-one`. Поддерживаются параметры `encryption`, `flow`, TCP `headerType`/`host`/`path`, XHTTP `host`/`path`/`mode`/`extra`, gRPC `serviceName`/`authority`/`mode`/`multiMode`, WebSocket `host`/`path`/`heartbeatPeriod` и HTTPUpgrade `host`/`path`, mKCP `seed`/`headerType`/`mtu`/`tti`, `fm` (FinalMask), TLS `sni`/`fp`/`alpn`/`ech`/`pcs`/`vcn`/`cs` и REALITY `pbk`/`sid`/`pqv`/`spx`. Ссылки из 3x-ui и Remnawave принимаются как есть. Неизвестные параметры запроса отклоняются: туннель никогда не проверяется с молча отброшенными опциями. Ссылки Hysteria2 принимают `sni`, `alpn`, `fp`, `ech`, `vcn`, `pinSHA256`, `obfs`, `obfs-password`, `mport` и `fm`; ссылки WireGuard принимают `publickey`, `presharedkey`, `address`, `allowedips`, `mtu`, `reserved`, `keepalive` и `dns`. Правила валидации и значения по умолчанию приведены в [`docs/configuration.md`](docs/configuration.md).

**Примечания:**
- Должен быть указан хотя бы один туннель или подписка
- Поддерживаются списки `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `hy2://`, `wireguard://`, `wg://`; неподдерживаемые параметры внутри поддерживаемой ссылки приводят к явной ошибке
- Записи подписок изолированы: неподдерживаемый протокол (`tuic://`, `masque://`, `tg://`, ...), ссылка, которая не разбирается или не запускается, уже занятое имя или сервер сверх `max_servers` пропускается, попадает в одно предупреждение на источник и в `xray_subscription_skipped_servers` с меткой `reason`. Остальные серверы источника продолжают проверяться, а сервер с нерабочей ссылкой сохраняет прежний инстанс. Ответ без единого пригодного сервера считается ошибкой. Статические записи `tunnels:` по-прежнему проваливают всю перезагрузку
- Для VMess поддерживаются шифры `auto`, `aes-128-gcm`, `chacha20-poly1305`; `none`, `zero` и неизвестные значения отклоняются. Поля VMess `type` и `path` преобразуются в HTTP-маскировку заголовка TCP и в seed и маскировку заголовка mKCP. При редиректах подписки заголовок `Referer` не отправляется
- Источники обновляются независимо; добавление подписок и изменение интервалов не требуют перезапуска. При ошибке сохраняется последний рабочий список в памяти, неизменившиеся туннели продолжают работу
- Пустой или некорректный ответ не удаляет серверы. Для удаления серверов удалите подписку из YAML. RUN_ONCE завершается ошибкой при сбое любой подписки
- Метрики `xray_subscription_*` показывают состояние обновления, время последнего успеха, число серверов и ошибки; см. [конфигурацию](docs/configuration.md) и [метрики](docs/metrics.md). Применение сохранённого ответа не скрывает более свежую ошибку загрузки и не меняет исходное время успешного запроса.
- Кеш не переживает перезапуск. Clash-группы и маршрутизация не исполняются: поддерживаемые прокси преобразуются в отдельные Xray-туннели
- SOCKS порты назначаются автоматически начиная с 1080 (1080, 1081, 1082...), или можно задать явно через `socks_port` для каждого туннеля
- Формат duration: "30s", "1m", "1h30m" — интервалы, таймауты и max_backoff должны быть положительными; неверные значения отклоняют запуск/перезагрузку
- Приоритет настроек: значение туннеля в YAML, затем YAML `defaults`, поддерживаемые env defaults и встроенные значения

### Методы проверки

Доступны три метода проверки, настраиваемые для каждого туннеля через `check_method` (или глобально через `defaults.check_method`):

- **`http`** (по умолчанию) - GET-запрос к `check_url`; успешны статусы `200`, `301`, `302` и `307`.
- **`ip`** - запрос к IP-echo сервису через прокси со статусом `200`, затем ответ сравнивается с прямым ответом хоста. Оба ответа должны быть IP-адресами; тело без IP-адреса проваливает проверку.
- **`download`** - Ответ должен иметь статус `200`; затем через прокси загружается не менее `download_min_size` байт за `download_timeout`.

Все три метода измеряют latency успешной проверки как TTFB (time to first byte). Точное поведение описано в [`docs/check-methods.md`](docs/check-methods.md).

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

## Переменные окружения

| Переменная | По умолчанию | Описание |
|-----------|--------------|----------|
| `CONFIG_FILE` | `/app/config.yaml` | Путь к YAML конфигурации |
| `LISTEN_ADDR` | `:9273` | По умолчанию слушает все интерфейсы. Адрес HTTP сервера |
| `LOG_FORMAT` | `text` | Формат логов: `text` или `json` |
| `LOG_LEVEL` | `info` | Уровень логирования: `debug`, `info`, `warn`/`warning`, `error` |
| `XRAY_LOG_LEVEL` | `warning` | Уровень логов встроенного Xray (`debug`, `info`, `warning`, `error`, `none`). Его сообщения идут через логгер экспортера |
| `DEBUG` | `false` | (Deprecated) Детальный вывод, используйте `LOG_LEVEL=debug` |
| `LEADER_ELECTION` | `false` | Включить k8s leader election (см. ниже) |
| `LEADER_ELECTION_NAMESPACE` | namespace pod-а | Namespace для Lease объекта |
| `LEADER_ELECTION_NAME` | `xray-health-exporter` | Имя Lease |
| `LEADER_ELECTION_IDENTITY` | `$HOSTNAME` | Уникальный ID реплики |
| `CHECK_METHOD` | `http` | Метод проверки по умолчанию: `http`, `ip` или `download` |
| `IP_CHECK_URL` | `https://api.ipify.org?format=text` | URL сервиса определения IP для метода `ip` |
| `DOWNLOAD_URL` | `https://proof.ovh.net/files/1Mb.dat` | URL файла для метода `download` |
| `DOWNLOAD_TIMEOUT` | `60s` | Таймаут для метода `download` |
| `DOWNLOAD_MIN_SIZE` | `51200` | Минимум байт для метода `download` |
| `RUN_ONCE` | `false` | Если `true` — выполнить один цикл проверок, вывести метрики в stdout и завершиться (см. ниже) |
| `METRICS_PROTECTED` | `false` | Включить Basic Auth для `/metrics`; `/health` остаётся открытым |
| `METRICS_USERNAME` | `metricsUser` | Имя пользователя Basic Auth для `/metrics` |
| `METRICS_PASSWORD` | _(обязателен при защите)_ | Пароль Basic Auth для `/metrics` |
| `METRICS_PUSH_URL` | _(пусто)_ | Полный URL Pushgateway; может содержать `user:pass@`. Пустое значение отключает push |
| `METRICS_PUSH_INTERVAL` | мин. `check_interval` статических туннелей, или `30s` | Вычисляется при старте; туннели подписок не учитываются |
| `METRICS_INSTANCE` | `os.Hostname()` | Значение label-группировки `instance` для отправляемых метрик |

### Режим Run-Once

Установите `RUN_ONCE=true` для выполнения одного цикла проверок и выхода — удобно для CI, скриптов и отладки. В этом режиме экспортёр:

1. Загружает конфигурацию и резолвит подписки.
2. Запускает Xray-инстансы для всех туннелей.
3. Выполняет ровно одну проверку на каждый туннель (параллельно).
4. Выводит все метрики в **stdout** в Prometheus text-exposition формате.
5. Останавливает все туннели и завершается.

**Код выхода:** `0` если все туннели работают, `1` если хотя бы один недоступен или произошла ошибка. stdout содержит только метрики, журнал пишется в stderr.

```bash
RUN_ONCE=true CONFIG_FILE=./config.yaml go run ./cmd/exporter
```

**Проверить конфигурацию без запуска:**

```bash
./xray-health-exporter --check-config -config ./config.yaml
# configuration OK: 3 tunnels (1 from subscriptions), 1 subscription entries skipped
```

Команда загружает YAML, один раз скачивает каждую подписку и собирает Xray-конфигурацию каждого туннеля встроенным ядром, ничего не запуская. Битый статический туннель даёт код `1`; битая запись подписки сообщается и пропускается.

**Флаги командной строки:** `-config <file>` (по умолчанию `$CONFIG_FILE`, затем `/app/config.yaml`), `--check-config`, `--version`.

Ошибки загрузки или инициализации завершают RUN_ONCE до вывода метрик. Метрики состояния подписок `xray_subscription_*` заполняются только в daemon-режиме.

> **Примечание:** В режиме run-once HTTP-сервер, наблюдатель конфигурации и наблюдатель подписок **не запускаются**. Leader election игнорируется — проверка всегда выполняется локально.

### Prometheus Pushgateway

Если экспортёр запущен за NAT или в сети, где Prometheus не может скрейпить `/metrics`, можно отправлять метрики в [Pushgateway](https://github.com/prometheus/pushgateway):

```bash
METRICS_PUSH_URL=https://user:pass@pushgateway.example.com:9091
METRICS_PUSH_INTERVAL=30s
METRICS_INSTANCE=node-1
```

- Push — **дополнение**, HTTP-эндпоинт `/metrics` остаётся доступным.
- Отправка происходит только когда этот инстанс — **leader** (или leader election отключён).
- Учётные данные в URL (`user:pass@`) автоматически извлекаются для HTTP Basic Auth.
- **Путь в URL игнорируется** — `prometheus/push` сам строит `/metrics/job/xray-health-exporter`, поэтому не указывайте префикс reverse-proxy в `METRICS_PUSH_URL`.
- Отправляется **весь реестр по умолчанию** (включая метрики `go_*` и `process_*`), а не только серии `xray_tunnel_*`.

## Высокая доступность (Kubernetes)

> 📦 Готовый Helm-чарт: **[`batonogov/xray-health-exporter`](https://github.com/batonogov/helm-charts/tree/main/charts/xray-health-exporter)** — поднимает экспортёр со всем нижеописанным «из коробки» (replicas, leader election, RBAC под Lease, опциональные `ServiceMonitor` / `PrometheusRule`).
>
> ```bash
> helm repo add batonogov https://batonogov.github.io/helm-charts
> helm install xray-health-exporter batonogov/xray-health-exporter \
>   -f values.yaml
> ```

При запуске с `replicas: >1` и скрейпом через `ServiceMonitor` Prometheus попадёт на каждый pod независимо, и метрики туннелей задублируются. Чтобы решить это, включите leader election:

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

Поведение:
- Только лидер инициализирует Xray-туннели и публикует `xray_tunnel_*` метрики; `xray_exporter_leader=1`.
- Followers отвечают на `/metrics` и `/health`, публикуют `xray_exporter_leader=0` и общие метрики процесса/экспортёра. Серии `xray_tunnel_*` очищаются после остановки проверок прежнего лидера.
- При штатном завершении лидера (SIGTERM) Lease отпускается сразу (`ReleaseOnCancel`), и follower подхватывает за ~`RetryPeriod` (≈5s). При жёстком падении — за `LeaseDuration` (≈30s).

⚠️ Если в одном namespace запущено несколько разных деплоев экспортёра, **обязательно** задайте свой `LEADER_ELECTION_NAME` каждому — иначе они начнут драться за один и тот же Lease.

⚠️ `LEADER_ELECTION=true` требует запуска внутри Kubernetes pod-а (используется `InClusterConfig`). Вне кластера экспортёр упадёт с ошибкой загрузки конфига.

Минимальный RBAC (создаст и обновит Lease):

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

Поскольку followers вообще не публикуют `xray_tunnel_*`, стандартные алерты (`xray_tunnel_up == 0`, `xray_tunnel_latency_seconds > X`) автоматически срабатывают только на данных лидера — дубликаты исключены без дополнительных PromQL-фильтров.

## Prometheus

Добавьте в `prometheus.yml`:

```yaml
scrape_configs:
  - job_name: 'xray-health'
    static_configs:
      - targets: ['localhost:9273']
```

Примеры алертов:
Готовые правила алертов лежат в [`examples/alerts/xray-health-exporter.yml`](examples/alerts/xray-health-exporter.yml) и проверяются `promtool` в CI. Подключите их в Prometheus:

```yaml
rule_files:
  - /etc/prometheus/rules/*.yml
```

| Алерт | Когда срабатывает |
| --- | --- |
| `XrayTunnelDown` | туннель недоступен 5 минут |
| `XrayHighLatency` | TTFB выше 2 секунд 10 минут |
| `XraySubscriptionFailing` | у подписки 15 минут нет свежих данных |
| `XraySubscriptionSkippedServers` | в подписке есть записи, которые экспортер не наблюдает |
| `XrayExporterAbsent` | экспортер не опрашивается 10 минут |

Чтобы увидеть всё на одном экране, `examples/docker-compose` поднимает экспортер вместе с Prometheus, правилами алертов и Grafana с предзагруженным дашбордом:

```bash
cp examples/docker-compose/exporter/config.example.yaml examples/docker-compose/exporter/config.yaml
docker compose -f examples/docker-compose/docker-compose.yml up -d --build
```

## Grafana Dashboard

Готовый Grafana-дашборд доступен в файле [`grafana/dashboard.json`](grafana/dashboard.json).

**Панели:**
- **Overview** — общее количество туннелей, UP/DOWN, процент работающих, средняя латентность
- **Tunnel Status** — таблица с текущим статусом, латентностью, временем последней успешной проверки и HTTP-кодом для каждого туннеля
- **Latency** — график латентности по туннелям
- **Check Results** — частота успешных и неуспешных проверок по туннелям
- **HTTP Status Codes** — распределение HTTP-кодов ответов
- **Last Success** — время с последней успешной проверки по туннелям
- **Подписки и ошибки** — источники в строю и проблемные, пропущенные серверы по причинам, ошибки перезагрузки, ошибки туннелей по причинам

**Импорт:**

1. Откройте Grafana -> Dashboards -> Import
2. Загрузите `grafana/dashboard.json` или вставьте его содержимое
3. Выберите источник данных Prometheus
4. Нажмите Import

## Разработка

```bash
# Установить pre-commit хуки
task install-hooks

# Запустить тесты
task test
# или
go test -v -cover ./...

# Запустить тесты с отчетом о покрытии
go test -coverprofile=coverage.out ./...
go tool cover -html=coverage.out

# Локальная сборка
task build

# Всё, что запускает CI, включая линтер
task ci-test
```

### 🔄 CI/CD

**Автоматическое тестирование в Pull Requests:**
- 🧪 Запуск всех тестов при каждом PR
- 📊 Проверка покрытия кода (минимум 80%)
- 🔬 Линтинг (`golangci-lint`) и `govulncheck`
- Правила алертов проверяются `promtool`
- Релизный образ собирается и проходит дымовой тест
- 🔍 Проверка форматирования кода
- 🏗️ Проверка сборки
- 💬 Автоматический комментарий с результатами в PR

**Pre-commit проверки:**
- ✅ Go форматирование (`go fmt`)
- ✅ Запуск тестов
- ✅ Проверка сборки
- ✅ **Защита от секретов** (gitleaks, detect-private-key)

## Лицензия

MIT
