package tunnel

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// hysteria2QueryParameters lists the query parameters of a hysteria2:// link
// understood by the exporter.
var hysteria2QueryParameters = map[string]bool{
	"security": true, "sni": true, "alpn": true, "fp": true, "ech": true, "vcn": true, "pinSHA256": true,
	"insecure": true, "allowInsecure": true, "allow_insecure": true,
	"obfs": true, "obfs-password": true, "obfs_password": true, "obfsPassword": true,
	"minPacketSize": true, "maxPacketSize": true, "mport": true, "fm": true,
}

// wireguardQueryParameters lists the query parameters of a wireguard:// link
// understood by the exporter, including the aliases used by common clients.
var wireguardQueryParameters = map[string]bool{
	"publickey": true, "publicKey": true, "public_key": true, "peerPublicKey": true,
	"presharedkey": true, "preshared_key": true, "pre-shared-key": true, "psk": true,
	"address": true, "ip": true, "allowedips": true, "allowed_ips": true,
	"mtu": true, "reserved": true, "dns": true,
	"keepalive": true, "persistentkeepalive": true, "persistent_keepalive": true,
	"fm": true, "finalmask": true, "finalMask": true,
}

// parseHysteria2Link builds the Xray Hysteria outbound behind a hysteria2://
// (hy2://) link. The protocol settings carry the server, the hysteria transport
// carries the authentication.
func parseHysteria2Link(link string) (map[string]interface{}, error) {
	u, err := parseShareURL(link)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	for key := range q {
		if !hysteria2QueryParameters[key] {
			return nil, fmt.Errorf("unsupported Hysteria2 query option %q", key)
		}
	}
	switch security := q.Get("security"); security {
	case "", "tls":
	default:
		return nil, fmt.Errorf("Hysteria2 requires TLS, got security %q", security)
	}
	if err := rejectInsecureTLS(q); err != nil {
		return nil, err
	}

	sni := q.Get("sni")
	if sni == "" {
		sni = u.Hostname()
	}
	alpn := splitCommaOrDefault(q.Get("alpn"), []string{"h3"})
	tlsSettings := map[string]interface{}{"serverName": sni, "alpn": alpn}
	for param, key := range map[string]string{"fp": "fingerprint", "ech": "echConfigList", "vcn": "verifyPeerCertByName", "pinSHA256": "pinnedPeerCertSha256"} {
		if value := q.Get(param); value != "" {
			tlsSettings[key] = value
		}
	}

	port, _ := strconv.Atoi(u.Port())
	stream := map[string]interface{}{
		"network":          "hysteria",
		"security":         "tls",
		"hysteriaSettings": map[string]interface{}{"version": 2, "auth": u.User.Username(), "udpIdleTimeout": 60},
		"tlsSettings":      tlsSettings,
	}
	masks, err := hysteria2FinalMask(q)
	if err != nil {
		return nil, err
	}
	if masks != nil {
		stream["finalmask"] = masks
	}
	return map[string]interface{}{
		"protocol":       "hysteria",
		"settings":       map[string]interface{}{"address": u.Hostname(), "port": port, "version": 2},
		"streamSettings": stream,
	}, nil
}

// hysteria2FinalMask merges fm= with the salamander obfuscation (obfs,
// obfs-password, minPacketSize/maxPacketSize) and UDP port hopping (mport)
// into the stream's finalmask. Masks supplied through fm win.
func hysteria2FinalMask(q url.Values) (interface{}, error) {
	masks := map[string]interface{}{}
	if fm, err := parseJSONObjectParameter(q, "fm"); err != nil {
		return nil, err
	} else if fm != nil {
		if err := json.Unmarshal(fm, &masks); err != nil {
			return nil, fmt.Errorf("invalid fm JSON: %w", err)
		}
	}
	switch obfs := strings.ToLower(q.Get("obfs")); obfs {
	case "", "none":
	case "salamander", "gecko":
		password := firstQuery(q, "obfs-password", "obfs_password", "obfsPassword")
		if password == "" {
			return nil, fmt.Errorf("obfs-password is required when obfs is %q", obfs)
		}
		settings := map[string]interface{}{"password": password}
		if obfs == "gecko" {
			minSize, minErr := strconv.Atoi(q.Get("minPacketSize"))
			maxSize, maxErr := strconv.Atoi(q.Get("maxPacketSize"))
			if minErr != nil || maxErr != nil || minSize < 1 || maxSize < minSize || maxSize > 2048 {
				return nil, fmt.Errorf("gecko obfs requires minPacketSize and maxPacketSize in range 1-2048")
			}
			settings["packetSize"] = fmt.Sprintf("%d-%d", minSize, maxSize)
		}
		if !hasUDPMask(masks, "salamander") {
			appendUDPMask(masks, map[string]interface{}{"type": "salamander", "settings": settings})
		}
	default:
		return nil, fmt.Errorf("unsupported Hysteria2 obfs %q", obfs)
	}
	if ports := q.Get("mport"); ports != "" && !hasUDPMask(masks, "udphop") {
		appendUDPMask(masks, map[string]interface{}{
			"type":     "udphop",
			"settings": map[string]interface{}{"mode": "intervalremote", "interval": "5-10", "remotePorts": ports},
		})
	}
	if len(masks) == 0 {
		return nil, nil
	}
	return masks, nil
}

// parseWireguardLink builds the Xray WireGuard outbound behind a wireguard://
// (wg://) link. The embedded Xray core has no finalmask for WireGuard, so a
// link that asks for one is rejected instead of monitored unmasked.
func parseWireguardLink(link string) (map[string]interface{}, error) {
	u, err := parseShareURL(link)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	for key := range q {
		if !wireguardQueryParameters[key] {
			return nil, fmt.Errorf("unsupported WireGuard query option %q", key)
		}
	}
	publicKey := firstQuery(q, "publickey", "publicKey", "public_key", "peerPublicKey")
	if publicKey == "" {
		return nil, fmt.Errorf("WireGuard publicKey is required")
	}
	if firstQuery(q, "fm", "finalmask", "finalMask") != "" {
		return nil, fmt.Errorf("WireGuard finalmask is unsupported by the embedded Xray core")
	}

	peer := map[string]interface{}{
		"publicKey":  publicKey,
		"endpoint":   u.Host,
		"allowedIPs": splitCommaOrDefault(firstQuery(q, "allowedips", "allowed_ips"), []string{"0.0.0.0/0", "::/0"}),
	}
	if psk := firstQuery(q, "presharedkey", "preshared_key", "pre-shared-key", "psk"); psk != "" {
		peer["preSharedKey"] = psk
	}
	if keepAlive := firstQuery(q, "keepalive", "persistentkeepalive", "persistent_keepalive"); keepAlive != "" {
		n, err := strconv.ParseUint(keepAlive, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid WireGuard keepalive %q", keepAlive)
		}
		peer["keepAlive"] = n
	}
	settings := map[string]interface{}{
		"secretKey": u.User.Username(),
		"address":   splitCommaOrDefault(firstQuery(q, "address", "ip"), []string{"0.0.0.0/0", "::/0"}),
		"peers":     []interface{}{peer},
	}
	if mtu := q.Get("mtu"); mtu != "" {
		n, err := strconv.Atoi(mtu)
		if err != nil || n < 576 || n > 65535 {
			return nil, fmt.Errorf("invalid WireGuard mtu %q", mtu)
		}
		settings["mtu"] = n
	}
	if reserved := q.Get("reserved"); reserved != "" {
		parts := splitCommaSeparated(reserved)
		values := make([]interface{}, 0, len(parts))
		for _, part := range parts {
			n, err := strconv.Atoi(part)
			if err != nil || n < 0 || n > 255 {
				return nil, fmt.Errorf("invalid WireGuard reserved %q", reserved)
			}
			values = append(values, n)
		}
		if len(values) != 3 {
			return nil, fmt.Errorf("invalid WireGuard reserved %q", reserved)
		}
		settings["reserved"] = values
	}
	if dns := firstQuery(q, "dns"); dns != "" {
		settings["remoteDNS"] = splitCommaSeparated(dns)
	}
	return map[string]interface{}{"protocol": "wireguard", "settings": settings}, nil
}

func firstQuery(q url.Values, keys ...string) string {
	for _, key := range keys {
		if value := q.Get(key); value != "" {
			return value
		}
	}
	return ""
}

func splitCommaOrDefault(value string, fallback []string) []string {
	if parts := splitCommaSeparated(value); len(parts) > 0 {
		return parts
	}
	return fallback
}
