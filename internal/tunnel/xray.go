package tunnel

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/batonogov/xray-health-exporter/internal/safeurl"
	clog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
)

// ParseVLESSURL parses a VLESS URL into a VLESSConfig.
// ParseVLESSURL parses a VLESS URL into a VLESSConfig. Parameters the parser
// does not know are rejected: a link is never monitored with options dropped.
func ParseVLESSURL(vlessURL string) (*VLESSConfig, error) {
	u, err := url.Parse(vlessURL)
	if err != nil {
		return nil, fmt.Errorf("invalid VLESS URL: %w", safeurl.ParseError(err))
	}
	if u.Scheme != "vless" {
		return nil, fmt.Errorf("invalid vless URL")
	}
	if u.User == nil || u.User.Username() == "" {
		return nil, fmt.Errorf("VLESS UUID is required")
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("VLESS server address is required")
	}

	config := &VLESSConfig{
		UUID:    u.User.Username(),
		Address: u.Hostname(),
	}

	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return nil, fmt.Errorf("invalid port: %v", err)
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port: must be between 1 and 65535")
	}
	config.Port = port

	query := u.Query()
	for key, values := range query {
		if len(values) > 1 {
			return nil, fmt.Errorf("duplicate VLESS query parameter %q", key)
		}
		if !vlessQueryParameters[key] {
			return nil, fmt.Errorf("unsupported VLESS query parameter %q", key)
		}
	}
	if err := rejectInsecureTLS(query); err != nil {
		return nil, err
	}
	switch encoding := query.Get("packetEncoding"); encoding {
	case "", "packet", "xudp":
	default:
		return nil, fmt.Errorf("unsupported VLESS packetEncoding %q", encoding)
	}

	config.Type = query.Get("type")
	if config.Type == "" {
		config.Type = "tcp"
	}
	switch config.Type {
	case "raw":
		config.Type = "tcp"
	case "websocket":
		config.Type = "ws"
	case "mkcp":
		config.Type = "kcp"
	case "splithttp":
		config.Type = "xhttp"
	case "http", "h2", "h3":
		// Xray removed the legacy HTTP transport in favor of XHTTP
		// stream-one, which provides the equivalent HTTP/2 or HTTP/3 mode.
		config.Type = "xhttp"
		if query.Get("mode") == "" {
			config.Mode = "stream-one"
		}
	case "tcp", "kcp", "ws", "grpc", "httpupgrade", "xhttp":
	default:
		return nil, fmt.Errorf("unsupported VLESS transport %q", config.Type)
	}

	config.Encryption = query.Get("encryption")
	if config.Encryption == "" {
		config.Encryption = "none"
	}
	config.Flow = query.Get("flow")
	config.Security = query.Get("security")
	if config.Security == "" {
		config.Security = "none"
	}
	switch config.Security {
	case "none", "tls", "reality":
	default:
		return nil, fmt.Errorf("unsupported VLESS transport security %q", config.Security)
	}

	config.PBK = query.Get("pbk")
	config.SNI = query.Get("sni")
	config.FP = query.Get("fp")
	config.SID = query.Get("sid")
	config.PQV = query.Get("pqv")
	config.SPX = query.Get("spx")
	config.ALPN = splitCommaSeparated(query.Get("alpn"))
	config.ECHConfigList = query.Get("ech")
	config.PinnedPeerCertSHA256 = query.Get("pcs")
	config.VerifyPeerCertByName = query.Get("vcn")
	config.ServiceName = query.Get("serviceName")
	config.Authority = query.Get("authority")
	config.Host = query.Get("host")
	config.Path = query.Get("path")
	config.HeaderType = strings.ToLower(strings.TrimSpace(query.Get("headerType")))
	config.Seed = query.Get("seed")
	config.CipherSuites = query.Get("cs")

	if config.Security == "tls" || config.Security == "reality" {
		if config.SNI == "" {
			config.SNI = config.Address
		}
		if config.FP == "" {
			config.FP = "chrome"
		}
	}
	if config.Security == "reality" && config.PBK == "" {
		return nil, fmt.Errorf("pbk is required for reality security")
	}

	switch config.Type {
	case "grpc":
		config.Mode = query.Get("mode")
		switch config.Mode {
		case "", "gun", "guna":
		case "multi":
			config.MultiMode = true
		default:
			return nil, fmt.Errorf("unsupported gRPC mode %q", config.Mode)
		}
		if query.Get("multiMode") == "true" {
			config.MultiMode = true
		}
	case "xhttp":
		if config.Mode == "" {
			config.Mode = query.Get("mode")
		}
		switch config.Mode {
		case "", "auto", "packet-up", "stream-up", "stream-one":
		default:
			return nil, fmt.Errorf("unsupported XHTTP mode %q", config.Mode)
		}
		config.Extra, err = parseJSONObjectParameter(query, "extra")
		if err != nil {
			return nil, err
		}
	case "ws":
		config.WSHeartbeatPeriod, err = parseUint32Parameter(query, "heartbeatPeriod")
		if err != nil {
			return nil, err
		}
	case "kcp":
		switch config.HeaderType {
		case "", "none", "srtp", "utp", "wechat-video", "dtls", "wireguard", "dns":
		default:
			return nil, fmt.Errorf("unsupported VLESS headerType %q for kcp transport", config.HeaderType)
		}
		config.KCPMTU, err = parseUint32Parameter(query, "mtu")
		if err != nil {
			return nil, err
		}
		config.KCPTTI, err = parseUint32Parameter(query, "tti")
		if err != nil {
			return nil, err
		}
	case "tcp":
		switch config.HeaderType {
		case "", "none", "http":
		default:
			return nil, fmt.Errorf("unsupported VLESS headerType %q for tcp transport", config.HeaderType)
		}
	}
	if config.Seed != "" && config.Type != "kcp" {
		return nil, fmt.Errorf("seed is only supported for kcp transport")
	}
	if query.Has("heartbeatPeriod") && config.Type != "ws" {
		return nil, fmt.Errorf("heartbeatPeriod is only supported for ws transport")
	}
	if config.CipherSuites != "" && config.Security != "tls" {
		return nil, fmt.Errorf("cs is only supported for tls security")
	}
	if config.HeaderType != "" && config.HeaderType != "none" && config.Type != "tcp" && config.Type != "kcp" {
		return nil, fmt.Errorf("headerType is only supported for tcp and kcp transports")
	}

	config.FinalMask, err = parseJSONObjectParameter(query, "fm")
	if err != nil {
		return nil, err
	}

	return config, nil
}

// vlessQueryParameters lists every query parameter understood by the share-link
// parser. Unknown parameters are rejected instead of being silently dropped.
var vlessQueryParameters = map[string]bool{
	"type": true, "security": true, "encryption": true, "flow": true,
	"sni": true, "peer": true, "fp": true, "pbk": true, "sid": true, "pqv": true, "spx": true,
	"alpn": true, "ech": true, "pcs": true, "vcn": true, "cs": true,
	"serviceName": true, "authority": true, "host": true, "path": true,
	"mode": true, "multiMode": true, "extra": true, "heartbeatPeriod": true,
	"mtu": true, "tti": true, "seed": true, "headerType": true, "fm": true,
	"allowInsecure": true, "insecure": true, "allow_insecure": true, "packetEncoding": true,
}

// rejectInsecureTLS refuses links that ask for certificate verification to be
// turned off; the exporter never runs a weaker TLS stack than its users.
func rejectInsecureTLS(query url.Values) error {
	for _, key := range []string{"allowInsecure", "insecure", "allow_insecure"} {
		if !query.Has(key) {
			continue
		}
		enabled, err := strconv.ParseBool(query.Get(key))
		if err != nil {
			return fmt.Errorf("invalid %s boolean", key)
		}
		if enabled {
			return fmt.Errorf("insecure TLS is unsupported; use certificate pinning (pcs/vcn)")
		}
	}
	return nil
}

func splitCommaSeparated(value string) []string {
	if value == "" {
		return nil
	}

	var result []string
	for part := range strings.SplitSeq(value, ",") {
		if part = strings.TrimSpace(part); part != "" {
			result = append(result, part)
		}
	}
	return result
}

func parseJSONObjectParameter(query url.Values, key string) (json.RawMessage, error) {
	value := query.Get(key)
	if value == "" {
		return nil, nil
	}

	var object map[string]interface{}
	if err := json.Unmarshal([]byte(value), &object); err != nil {
		return nil, fmt.Errorf("invalid %s JSON: %w", key, err)
	}
	if object == nil {
		return nil, fmt.Errorf("invalid %s JSON: object is required", key)
	}
	return json.RawMessage(value), nil
}

func parseUint32Parameter(query url.Values, key string) (*uint32, error) {
	value := query.Get(key)
	if value == "" {
		return nil, nil
	}

	parsed, err := strconv.ParseUint(value, 10, 32)
	if err != nil || parsed == 0 {
		return nil, fmt.Errorf("invalid %s: must be a positive 32-bit integer", key)
	}
	result := uint32(parsed)
	return &result, nil
}

// CreateXrayConfig generates a complete Xray JSON config for a VLESS tunnel
// with a SOCKS5 inbound on the given port.
func CreateXrayConfig(vlessConfig *VLESSConfig, socksPort int) ([]byte, error) {
	logLevel := os.Getenv("XRAY_LOG_LEVEL")
	if logLevel == "" {
		logLevel = "warning"
	}

	encryption := vlessConfig.Encryption
	if encryption == "" {
		encryption = "none"
	}
	user := map[string]interface{}{
		"id":         vlessConfig.UUID,
		"encryption": encryption,
	}
	if vlessConfig.Flow != "" {
		user["flow"] = vlessConfig.Flow
	}

	config := map[string]interface{}{
		"log": map[string]interface{}{
			"loglevel": logLevel,
		},
		"inbounds": []map[string]interface{}{
			{
				"port":     socksPort,
				"listen":   "127.0.0.1",
				"protocol": "socks",
				"settings": map[string]interface{}{
					"auth": "noauth",
					"udp":  false,
				},
			},
		},
		"outbounds": []map[string]interface{}{
			{
				"protocol": "vless",
				"settings": map[string]interface{}{
					"vnext": []map[string]interface{}{
						{
							"address": vlessConfig.Address,
							"port":    vlessConfig.Port,
							"users": []map[string]interface{}{
								user,
							},
						},
					},
				},
				"streamSettings": CreateStreamSettings(vlessConfig),
			},
		},
	}

	return json.MarshalIndent(config, "", "  ")
}

// CreateStreamSettings builds the streamSettings map for a VLESS config.
// CreateStreamSettings builds the streamSettings map for a VLESS config.
func CreateStreamSettings(vlessConfig *VLESSConfig) map[string]interface{} {
	streamSettings := map[string]interface{}{
		"network": vlessConfig.Type,
	}

	if len(vlessConfig.FinalMask) > 0 {
		streamSettings["finalmask"] = vlessConfig.FinalMask
	}

	if vlessConfig.Type == "tcp" {
		streamSettings["rawSettings"] = map[string]interface{}{
			"header": tcpHeaderSettings(vlessConfig),
		}
	}

	if vlessConfig.Type == "grpc" {
		grpcSettings := map[string]interface{}{
			"serviceName": vlessConfig.ServiceName,
		}
		if vlessConfig.Authority != "" {
			grpcSettings["authority"] = vlessConfig.Authority
		} else if vlessConfig.SNI != "" {
			grpcSettings["authority"] = vlessConfig.SNI
		} else if vlessConfig.Address != "" {
			grpcSettings["authority"] = vlessConfig.Address
		}
		if vlessConfig.MultiMode {
			grpcSettings["multiMode"] = true
		}
		streamSettings["grpcSettings"] = grpcSettings
	}

	if vlessConfig.Type == "ws" {
		wsSettings := map[string]interface{}{}
		if vlessConfig.Path != "" {
			wsSettings["path"] = vlessConfig.Path
		}
		if vlessConfig.Host != "" {
			wsSettings["host"] = vlessConfig.Host
		}
		if vlessConfig.WSHeartbeatPeriod != nil {
			wsSettings["heartbeatPeriod"] = *vlessConfig.WSHeartbeatPeriod
		}
		streamSettings["wsSettings"] = wsSettings
	}

	if vlessConfig.Type == "httpupgrade" {
		httpUpgradeSettings := map[string]interface{}{}
		if vlessConfig.Path != "" {
			httpUpgradeSettings["path"] = vlessConfig.Path
		}
		if vlessConfig.Host != "" {
			httpUpgradeSettings["host"] = vlessConfig.Host
		}
		streamSettings["httpupgradeSettings"] = httpUpgradeSettings
	}

	if vlessConfig.Type == "xhttp" {
		xhttpSettings := map[string]interface{}{}
		if vlessConfig.Path != "" {
			xhttpSettings["path"] = vlessConfig.Path
		}
		if vlessConfig.Host != "" {
			xhttpSettings["host"] = vlessConfig.Host
		}
		if vlessConfig.Mode != "" {
			xhttpSettings["mode"] = vlessConfig.Mode
		}
		if len(vlessConfig.Extra) > 0 {
			xhttpSettings["extra"] = vlessConfig.Extra
		}
		streamSettings["xhttpSettings"] = xhttpSettings
	}

	if vlessConfig.Type == "kcp" {
		kcpSettings := map[string]interface{}{}
		if vlessConfig.KCPMTU != nil {
			kcpSettings["mtu"] = *vlessConfig.KCPMTU
		}
		if vlessConfig.KCPTTI != nil {
			kcpSettings["tti"] = *vlessConfig.KCPTTI
		}
		streamSettings["kcpSettings"] = kcpSettings
		if masks := withMkcpLegacyMasks(streamSettings["finalmask"], vlessConfig.Seed, vlessConfig.HeaderType); masks != nil {
			streamSettings["finalmask"] = masks
		}
	}

	if vlessConfig.Security == "reality" {
		streamSettings["security"] = "reality"

		realitySettings := map[string]interface{}{
			"show":        false,
			"fingerprint": vlessConfig.FP,
			"serverName":  vlessConfig.SNI,
			"password":    vlessConfig.PBK,
		}

		if vlessConfig.SID != "" {
			realitySettings["shortId"] = vlessConfig.SID
		}
		if vlessConfig.PQV != "" {
			realitySettings["mldsa65Verify"] = vlessConfig.PQV
		}
		if vlessConfig.SPX != "" {
			realitySettings["spiderX"] = vlessConfig.SPX
		}

		streamSettings["realitySettings"] = realitySettings
	} else if vlessConfig.Security == "tls" {
		streamSettings["security"] = "tls"
		tlsSettings := map[string]interface{}{
			"serverName":  vlessConfig.SNI,
			"fingerprint": vlessConfig.FP,
		}
		if len(vlessConfig.ALPN) > 0 {
			tlsSettings["alpn"] = vlessConfig.ALPN
		}
		if vlessConfig.CipherSuites != "" {
			tlsSettings["cipherSuites"] = vlessConfig.CipherSuites
		}
		if vlessConfig.ECHConfigList != "" {
			tlsSettings["echConfigList"] = vlessConfig.ECHConfigList
		}
		if vlessConfig.PinnedPeerCertSHA256 != "" {
			tlsSettings["pinnedPeerCertSha256"] = vlessConfig.PinnedPeerCertSHA256
		}
		if vlessConfig.VerifyPeerCertByName != "" {
			tlsSettings["verifyPeerCertByName"] = vlessConfig.VerifyPeerCertByName
		}
		streamSettings["tlsSettings"] = tlsSettings
	}

	return streamSettings
}

// tcpHeaderSettings builds the TCP header authenticator: an HTTP request
// obfuscation for headerType=http, otherwise the no-op header.
func tcpHeaderSettings(vlessConfig *VLESSConfig) map[string]interface{} {
	if vlessConfig.HeaderType != "http" {
		return map[string]interface{}{"type": "none"}
	}
	path := splitCommaSeparated(vlessConfig.Path)
	if len(path) == 0 {
		path = []string{"/"}
	}
	request := map[string]interface{}{
		"version": "1.1",
		"method":  "GET",
		"path":    path,
	}
	if host := splitCommaSeparated(vlessConfig.Host); len(host) > 0 {
		request["headers"] = map[string]interface{}{"Host": host}
	}
	return map[string]interface{}{"type": "http", "request": request}
}

// mkcpHeaderMasks maps a share-link headerType to the mkcp-legacy header name
// used by finalmask.
var mkcpHeaderMasks = map[string]string{
	"dns":          "dns",
	"dtls":         "dtls",
	"srtp":         "srtp",
	"utp":          "utp",
	"wechat-video": "wechat",
	"wireguard":    "wireguard",
}

// withMkcpLegacyMasks adds the mKCP seed and header disguise as UDP masks. The
// core ignores the legacy kcpSettings seed and header, finalmask carries them
// on the wire. A mask supplied through fm wins. It returns nil when there is
// nothing to add.
func withMkcpLegacyMasks(finalMask interface{}, seed, headerType string) interface{} {
	header := mkcpHeaderMasks[headerType]
	if seed == "" && header == "" {
		return nil
	}
	masks := map[string]interface{}{}
	if finalMask != nil {
		if err := json.Unmarshal(finalMask.(json.RawMessage), &masks); err != nil {
			return nil
		}
	}
	if hasUDPMask(masks, "mkcp-legacy") {
		return nil
	}
	// Seed first, header last: the last mask is the outermost on the wire.
	if seed != "" {
		appendUDPMask(masks, map[string]interface{}{"type": "mkcp-legacy", "settings": map[string]interface{}{"header": "", "value": seed}})
	}
	if header != "" {
		appendUDPMask(masks, map[string]interface{}{"type": "mkcp-legacy", "settings": map[string]interface{}{"header": header, "value": ""}})
	}
	return masks
}

func hasUDPMask(masks map[string]interface{}, kind string) bool {
	udp, _ := masks["udp"].([]interface{})
	for _, raw := range udp {
		if mask, ok := raw.(map[string]interface{}); ok && mask["type"] == kind {
			return true
		}
	}
	return false
}

func appendUDPMask(masks map[string]interface{}, mask map[string]interface{}) {
	udp, _ := masks["udp"].([]interface{})
	masks["udp"] = append(udp, mask)
}

// StartXray parses the JSON config and starts an Xray core instance.
// StartXray parses the JSON config and starts an Xray core instance. A panic
// inside the core becomes an error, so a third-party config cannot take the
// exporter down.
func StartXray(configJSON []byte) (*core.Instance, error) {
	return startGuarded(func() (*core.Instance, error) {
		var config conf.Config
		if err := json.Unmarshal(configJSON, &config); err != nil {
			return nil, fmt.Errorf("failed to parse config: %v", err)
		}

		// The core replaces its global log handler while an instance is created,
		// so the handler is installed around that call as well.
		clog.RegisterHandler(xrayLogHandler{})

		pbConfig, err := config.Build()
		if err != nil {
			return nil, fmt.Errorf("failed to build config: %v", err)
		}

		instance, err := core.New(pbConfig)
		if err != nil {
			return nil, fmt.Errorf("failed to create xray instance: %v", err)
		}
		clog.RegisterHandler(xrayLogHandler{})

		if err := instance.Start(); err != nil {
			instance.Close()
			return nil, fmt.Errorf("failed to start xray: %v", err)
		}

		return instance, nil
	})
}

// startGuarded turns a panic inside the core into an error and never returns a
// half-started instance.
func startGuarded(run func() (*core.Instance, error)) (instance *core.Instance, err error) {
	defer func() {
		if problem := recover(); problem != nil {
			instance = nil
			err = fmt.Errorf("xray panicked: %v", problem)
		}
	}()
	return run()
}

// LoadXrayConfigFile reads a native Xray JSON config file, injects a SOCKS5
// inbound on the given port, and returns the modified JSON along with the
// extracted metric labels.
func LoadXrayConfigFile(path string, socksPort int) ([]byte, MetricLabels, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, MetricLabels{}, fmt.Errorf("failed to read xray config file: %v", err)
	}
	return LoadXrayConfigJSON(data, socksPort)
}

// LoadXrayConfigJSON injects the exporter-controlled inbound into a native
// Xray configuration while preserving its outbound, routing, and DNS settings.
func LoadXrayConfigJSON(data []byte, socksPort int) ([]byte, MetricLabels, error) {
	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, MetricLabels{}, fmt.Errorf("failed to parse xray config JSON: %v", err)
	}
	if raw == nil {
		return nil, MetricLabels{}, fmt.Errorf("xray config must be an object")
	}
	outbounds, ok := raw["outbounds"].([]interface{})
	if !ok || len(outbounds) == 0 {
		return nil, MetricLabels{}, fmt.Errorf("xray config must contain outbounds")
	}
	for _, outbound := range outbounds {
		object, ok := outbound.(map[string]interface{})
		if !ok {
			return nil, MetricLabels{}, fmt.Errorf("xray outbound must be an object")
		}
		if protocol, ok := object["protocol"].(string); !ok || protocol == "" {
			return nil, MetricLabels{}, fmt.Errorf("xray outbound requires a protocol")
		}
	}
	if socksPort < 1 || socksPort > 65535 {
		return nil, MetricLabels{}, fmt.Errorf("SOCKS port must be between 1 and 65535")
	}

	labels := ExtractMetricLabelsFromXrayConfig(raw)

	logLevel := os.Getenv("XRAY_LOG_LEVEL")
	if logLevel == "" {
		logLevel = "warning"
	}

	// Inject log and SOCKS5 inbound, keep user's outbounds
	raw["log"] = map[string]interface{}{
		"loglevel": logLevel,
	}
	raw["inbounds"] = []map[string]interface{}{
		{
			"port":     socksPort,
			"listen":   "127.0.0.1",
			"protocol": "socks",
			"settings": map[string]interface{}{
				"auth": "noauth",
				"udp":  false,
			},
		},
	}

	result, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return nil, MetricLabels{}, fmt.Errorf("failed to marshal xray config: %v", err)
	}

	return result, labels, nil
}

// ExtractMetricLabelsFromXrayConfig extracts Prometheus metric labels from
// the first outbound of a raw Xray JSON config. Supports VLESS/VMess (vnext),
// Trojan/Shadowsocks (servers), Hysteria and MASQUE (flat address and port),
// and WireGuard (first peer endpoint).
func ExtractMetricLabelsFromXrayConfig(raw map[string]interface{}) MetricLabels {
	labels := MetricLabels{}

	outbounds, ok := raw["outbounds"].([]interface{})
	if !ok || len(outbounds) == 0 {
		return labels
	}

	ob, ok := outbounds[0].(map[string]interface{})
	if !ok {
		return labels
	}

	// Try to extract server address from settings
	if settings, ok := ob["settings"].(map[string]interface{}); ok {
		// VLESS/VMess: vnext[0].address:port
		if vnext, ok := settings["vnext"].([]interface{}); ok && len(vnext) > 0 {
			if server, ok := vnext[0].(map[string]interface{}); ok {
				addr, _ := server["address"].(string)
				port, _ := server["port"].(float64)
				if addr != "" && port > 0 {
					labels.Server = net.JoinHostPort(addr, strconv.Itoa(int(port)))
				}
			}
		}
		// Trojan/Shadowsocks: servers[0].address:port
		if labels.Server == "" {
			if servers, ok := settings["servers"].([]interface{}); ok && len(servers) > 0 {
				if server, ok := servers[0].(map[string]interface{}); ok {
					addr, _ := server["address"].(string)
					port, _ := server["port"].(float64)
					if addr != "" && port > 0 {
						labels.Server = net.JoinHostPort(addr, strconv.Itoa(int(port)))
					}
				}
			}
		}
		// Hysteria and MASQUE: flat address and port
		if labels.Server == "" {
			if addr, _ := settings["address"].(string); addr != "" {
				if port, _ := settings["port"].(float64); port > 0 {
					labels.Server = net.JoinHostPort(addr, strconv.Itoa(int(port)))
				}
			}
		}
		// WireGuard: peers[0].endpoint
		if labels.Server == "" {
			if peers, ok := settings["peers"].([]interface{}); ok && len(peers) > 0 {
				if peer, ok := peers[0].(map[string]interface{}); ok {
					labels.Server, _ = peer["endpoint"].(string)
				}
			}
		}
	}

	// Extract security and SNI from streamSettings
	if ss, ok := ob["streamSettings"].(map[string]interface{}); ok {
		if sec, ok := ss["security"].(string); ok {
			labels.Security = sec
		}
		if rs, ok := ss["realitySettings"].(map[string]interface{}); ok {
			if sni, ok := rs["serverName"].(string); ok {
				labels.SNI = sni
			}
		}
		if ts, ok := ss["tlsSettings"].(map[string]interface{}); ok {
			if sni, ok := ts["serverName"].(string); ok {
				labels.SNI = sni
			}
		}
	}

	return labels
}
