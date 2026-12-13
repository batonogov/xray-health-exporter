package tunnel

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
)

func tunnelStreamSettings(t *testing.T, link string) map[string]interface{} {
	t.Helper()
	data, _, err := CreateShareLinkConfig(link, 1080)
	if err != nil {
		t.Fatalf("CreateShareLinkConfig(%q): %v", link, err)
	}
	return outboundStreamSettings(t, data)
}

func outboundStreamSettings(t *testing.T, data []byte) map[string]interface{} {
	t.Helper()
	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	outbound := raw["outbounds"].([]interface{})[0].(map[string]interface{})
	stream, _ := outbound["streamSettings"].(map[string]interface{})
	return stream
}

func udpMasks(t *testing.T, stream map[string]interface{}) []map[string]interface{} {
	t.Helper()
	finalMask, _ := stream["finalmask"].(map[string]interface{})
	raw, _ := finalMask["udp"].([]interface{})
	masks := make([]map[string]interface{}, 0, len(raw))
	for _, item := range raw {
		masks = append(masks, item.(map[string]interface{}))
	}
	return masks
}

func assertJSONEqual(t *testing.T, got, want interface{}) {
	t.Helper()
	var normalized interface{}
	if gotJSON, err := json.Marshal(got); err != nil {
		t.Fatal(err)
	} else if err := json.Unmarshal(gotJSON, &normalized); err != nil {
		t.Fatal(err)
	}
	gotJSON, err := json.Marshal(normalized)
	if err != nil {
		t.Fatal(err)
	}
	wantJSON, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("got %s, want %s", gotJSON, wantJSON)
	}
}

func TestVLESSTCPHeaderObfuscation(t *testing.T) {
	config, err := ParseVLESSURL("vless://uuid@example.com:443?type=tcp&headerType=http&host=cdn.example.com%2Ccdn2.example.com&path=%2Fone%2C%2Ftwo")
	if err != nil {
		t.Fatal(err)
	}
	assertJSONEqual(t, CreateStreamSettings(config)["rawSettings"], map[string]interface{}{
		"header": map[string]interface{}{
			"type": "http",
			"request": map[string]interface{}{
				"version": "1.1",
				"method":  "GET",
				"path":    []interface{}{"/one", "/two"},
				"headers": map[string]interface{}{"Host": []interface{}{"cdn.example.com", "cdn2.example.com"}},
			},
		},
	})

	config, err = ParseVLESSURL("vless://uuid@example.com:443?type=tcp&headerType=http")
	if err != nil {
		t.Fatal(err)
	}
	assertJSONEqual(t, CreateStreamSettings(config)["rawSettings"], map[string]interface{}{
		"header": map[string]interface{}{
			"type":    "http",
			"request": map[string]interface{}{"version": "1.1", "method": "GET", "path": []interface{}{"/"}},
		},
	})

	config, err = ParseVLESSURL("vless://uuid@example.com:443?type=tcp&headerType=none")
	if err != nil {
		t.Fatal(err)
	}
	assertJSONEqual(t, CreateStreamSettings(config)["rawSettings"], map[string]interface{}{
		"header": map[string]interface{}{"type": "none"},
	})
}

func TestVLESSKCPSeedAndHeaderBecomeMasks(t *testing.T) {
	config, err := ParseVLESSURL("vless://uuid@example.com:443?type=kcp&seed=secret&headerType=wechat-video&mtu=1350")
	if err != nil {
		t.Fatal(err)
	}
	stream := CreateStreamSettings(config)
	assertJSONEqual(t, stream["kcpSettings"], map[string]interface{}{"mtu": 1350})
	assertJSONEqual(t, stream["finalmask"], map[string]interface{}{"udp": []interface{}{
		map[string]interface{}{"type": "mkcp-legacy", "settings": map[string]interface{}{"header": "", "value": "secret"}},
		map[string]interface{}{"type": "mkcp-legacy", "settings": map[string]interface{}{"header": "wechat", "value": ""}},
	}})

	fm := url.QueryEscape("{\"tcp\":[{\"type\":\"salamander\",\"settings\":{\"password\":\"p\"}}]}")
	config, err = ParseVLESSURL("vless://uuid@example.com:443?type=kcp&seed=secret&headerType=srtp&fm=" + fm)
	if err != nil {
		t.Fatal(err)
	}
	stream = CreateStreamSettings(config)
	assertJSONEqual(t, stream["finalmask"].(map[string]interface{})["tcp"], []interface{}{
		map[string]interface{}{"type": "salamander", "settings": map[string]interface{}{"password": "p"}},
	})
	if masks := udpMasks(t, stream); len(masks) != 2 || masks[1]["settings"].(map[string]interface{})["header"] != "srtp" {
		t.Fatalf("fm lost the header disguise: %v", masks)
	}

	own := url.QueryEscape("{\"udp\":[{\"type\":\"mkcp-legacy\",\"settings\":{\"header\":\"dtls\",\"value\":\"own\"}}]}")
	config, err = ParseVLESSURL("vless://uuid@example.com:443?type=kcp&seed=ignored&headerType=srtp&fm=" + own)
	if err != nil {
		t.Fatal(err)
	}
	assertJSONEqual(t, CreateStreamSettings(config)["finalmask"], map[string]interface{}{"udp": []interface{}{
		map[string]interface{}{"type": "mkcp-legacy", "settings": map[string]interface{}{"header": "dtls", "value": "own"}},
	}})

	stream = tunnelStreamSettings(t, "trojan://secret@example.com:443?type=kcp&seed=shared&headerType=utp")
	if masks := udpMasks(t, stream); len(masks) != 2 || masks[1]["settings"].(map[string]interface{})["header"] != "utp" {
		t.Fatalf("Trojan KCP disguise lost: %v", masks)
	}
}

func TestVLESSRejectsUnknownOrMisplacedParameters(t *testing.T) {
	for _, link := range []string{
		"vless://uuid@example.com:443?unknown=1",
		"vless://uuid@example.com:443?type=tcp&headerType=srtp",
		"vless://uuid@example.com:443?type=kcp&headerType=http",
		"vless://uuid@example.com:443?type=ws&seed=secret",
		"vless://uuid@example.com:443?type=ws&headerType=http",
		"vless://uuid@example.com:443?allow_insecure=1",
		"vless://uuid@example.com:443?allowInsecure=true",
		"vless://uuid@example.com:443?insecure=maybe",
		"vless://uuid@example.com:443?packetEncoding=legacy",
	} {
		if _, err := ParseVLESSURL(link); err == nil {
			t.Fatalf("accepted %s", link)
		}
	}
	accepted := "vless://uuid@example.com:443?type=tcp&headerType=none&insecure=0&allowInsecure=0&packetEncoding=xudp"
	if _, err := ParseVLESSURL(accepted); err != nil {
		t.Fatalf("rejected %s: %v", accepted, err)
	}
}

func TestVMessHeaderDisguiseAndSeed(t *testing.T) {
	const uuid = "00000000-0000-0000-0000-000000000001"
	stream := tunnelStreamSettings(t, vmessTestLink("{\"add\":\"example.com\",\"port\":443,\"id\":\""+uuid+"\",\"net\":\"tcp\",\"type\":\"http\",\"host\":\"cdn.example.com\",\"path\":\"/one\"}"))
	assertJSONEqual(t, stream["rawSettings"], map[string]interface{}{
		"header": map[string]interface{}{
			"type": "http",
			"request": map[string]interface{}{
				"version": "1.1", "method": "GET", "path": []interface{}{"/one"},
				"headers": map[string]interface{}{"Host": []interface{}{"cdn.example.com"}},
			},
		},
	})

	stream = tunnelStreamSettings(t, vmessTestLink("{\"add\":\"example.com\",\"port\":443,\"id\":\""+uuid+"\",\"net\":\"mkcp\",\"path\":\"seed\",\"type\":\"dtls\"}"))
	if masks := udpMasks(t, stream); len(masks) != 2 ||
		masks[0]["settings"].(map[string]interface{})["value"] != "seed" ||
		masks[1]["settings"].(map[string]interface{})["header"] != "dtls" {
		t.Fatalf("VMess KCP seed or disguise lost: %v", masks)
	}

	if _, _, err := CreateShareLinkConfig(vmessTestLink("{\"add\":\"example.com\",\"port\":443,\"id\":\""+uuid+"\",\"net\":\"ws\",\"type\":\"http\"}"), 1080); err == nil {
		t.Fatal("accepted an HTTP header disguise on WebSocket")
	}
}

func TestHysteria2Link(t *testing.T) {
	stream := tunnelStreamSettings(t, "hysteria2://auth-secret@example.com:443?sni=tls.example.com&alpn=h3&fp=chrome&obfs=salamander&obfs-password=ob&pinSHA256=pin&mport=20000-30000")
	assertJSONEqual(t, stream["hysteriaSettings"], map[string]interface{}{"version": 2, "auth": "auth-secret", "udpIdleTimeout": 60})
	assertJSONEqual(t, stream["tlsSettings"], map[string]interface{}{
		"serverName": "tls.example.com", "alpn": []interface{}{"h3"}, "fingerprint": "chrome", "pinnedPeerCertSha256": "pin",
	})
	assertJSONEqual(t, stream["finalmask"], map[string]interface{}{"udp": []interface{}{
		map[string]interface{}{"type": "salamander", "settings": map[string]interface{}{"password": "ob"}},
		map[string]interface{}{"type": "udphop", "settings": map[string]interface{}{"mode": "intervalremote", "interval": "5-10", "remotePorts": "20000-30000"}},
	}})
	if stream["network"] != "hysteria" || stream["security"] != "tls" {
		t.Fatalf("unexpected stream: %v", stream)
	}

	stream = tunnelStreamSettings(t, "hy2://secret@example.com:443?obfs=gecko&obfsPassword=pw&minPacketSize=100&maxPacketSize=400")
	assertJSONEqual(t, stream["tlsSettings"], map[string]interface{}{"serverName": "example.com", "alpn": []interface{}{"h3"}})
	if masks := udpMasks(t, stream); len(masks) != 1 || masks[0]["settings"].(map[string]interface{})["packetSize"] != "100-400" {
		t.Fatalf("gecko obfs lost: %v", masks)
	}
}

func TestHysteria2RejectsUnsupportedOptions(t *testing.T) {
	for _, link := range []string{
		"hysteria2://secret@example.com:443?unknown=1",
		"hysteria2://secret@example.com:443?insecure=1",
		"hysteria2://secret@example.com:443?obfs=salamander",
		"hysteria2://secret@example.com:443?obfs=unknown&obfs-password=x",
		"hysteria2://secret@example.com:443?obfs=gecko&obfs-password=x",
		"hysteria2://secret@example.com:443?security=none",
		"hysteria2://example.com:443",
	} {
		if _, _, err := CreateShareLinkConfig(link, 1080); err == nil {
			t.Fatalf("accepted %s", link)
		}
	}
}

func TestWireGuardLink(t *testing.T) {
	secretKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	publicKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{4}, 32))
	link := "wireguard://" + secretKey + "@example.com:51820?publicKey=" + publicKey + "&psk=shared&ip=10.0.0.2%2F32&allowed_ips=0.0.0.0%2F0&mtu=1280&reserved=1%2C2%2C3&keepalive=25&dns=1.1.1.1"
	data, labels, err := CreateShareLinkConfig(link, 1080)
	if err != nil {
		t.Fatal(err)
	}
	if labels.Server != "example.com:51820" || labels.Security != "" || labels.SNI != "" {
		t.Fatalf("unexpected labels: %+v", labels)
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	assertJSONEqual(t, raw["outbounds"].([]interface{})[0].(map[string]interface{})["settings"], map[string]interface{}{
		"secretKey": secretKey,
		"address":   []interface{}{"10.0.0.2/32"},
		"mtu":       1280,
		"reserved":  []interface{}{1, 2, 3},
		"remoteDNS": []interface{}{"1.1.1.1"},
		"peers": []interface{}{map[string]interface{}{
			"publicKey": publicKey, "preSharedKey": "shared", "endpoint": "example.com:51820",
			"allowedIPs": []interface{}{"0.0.0.0/0"}, "keepAlive": 25,
		}},
	})
}

func TestWireGuardRejectsUnsupportedOptions(t *testing.T) {
	secretKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	publicKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{4}, 32))
	for _, link := range []string{
		"wireguard://" + secretKey + "@example.com:51820",
		"wireguard://" + secretKey + "@example.com:51820?publickey=" + publicKey + "&fm=%7B%7D",
		"wireguard://" + secretKey + "@example.com:51820?publickey=" + publicKey + "&mtu=100",
		"wireguard://" + secretKey + "@example.com:51820?publickey=" + publicKey + "&reserved=1%2C2",
		"wireguard://" + secretKey + "@example.com:51820?publickey=" + publicKey + "&unknown=1",
	} {
		if _, _, err := CreateShareLinkConfig(link, 1080); err == nil {
			t.Fatalf("accepted %s", link)
		}
	}
}

// tunnelConfigData builds the exporter configuration for a share link the same
// way InitTunnel does, without starting anything.
func tunnelConfigData(t *testing.T, link string) []byte {
	t.Helper()
	if strings.HasPrefix(link, "vless://") {
		config, err := ParseVLESSURL(link)
		if err != nil {
			t.Fatalf("ParseVLESSURL(%q): %v", link, err)
		}
		data, err := CreateXrayConfig(config, 1080)
		if err != nil {
			t.Fatalf("CreateXrayConfig(%q): %v", link, err)
		}
		return data
	}
	data, _, err := CreateShareLinkConfig(link, 1080)
	if err != nil {
		t.Fatalf("CreateShareLinkConfig(%q): %v", link, err)
	}
	return data
}

// buildsWithPinnedCore runs the generated configuration through the pinned
// core without binding sockets or contacting the server.
func buildsWithPinnedCore(t *testing.T, data []byte) {
	t.Helper()
	var cfg conf.Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	built, err := cfg.Build()
	if err != nil {
		t.Fatalf("xray build: %v", err)
	}
	instance, err := core.New(built)
	if err != nil {
		t.Fatalf("xray core: %v", err)
	}
	instance.Close()
}

// TestRemnawaveShareLinks feeds the exporter links shaped exactly like the
// ones XrayGeneratorService of remnawave/backend serializes.
func TestRemnawaveShareLinks(t *testing.T) {
	const (
		uuid    = "11111111-2222-4333-8444-555555555555"
		pbk     = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"
		extra   = "%7B%22scMaxEachPostBytes%22%3A%221-1000000%22%7D"
		tcpMask = "%7B%22tcp%22%3A%5B%7B%22type%22%3A%22fragment%22%2C%22settings%22%3A%7B%22packets%22%3A%22tlshello%22%2C%22length%22%3A%2210-20%22%2C%22delay%22%3A%221-2%22%7D%7D%5D%7D"
		udpMask = "%7B%22udp%22%3A%5B%7B%22type%22%3A%22salamander%22%2C%22settings%22%3A%7B%22password%22%3A%22mask%22%7D%7D%5D%7D"
	)
	links := []string{
		"vless://" + uuid + "@edge.example.com:443?type=tcp&security=reality&encryption=none&flow=xtls-rprx-vision&sni=www.microsoft.com&fp=chrome&pbk=" + pbk + "&sid=0123456789abcdef&spx=%2F#Node",
		"vless://" + uuid + "@edge.example.com:443?type=xhttp&security=reality&encryption=none&flow=xtls-rprx-vision&host=cdn.example.com&path=%2F&mode=auto&extra=" + extra + "&sni=www.microsoft.com&fp=chrome&pbk=" + pbk + "&sid=0123456789abcdef#Node",
		"vless://" + uuid + "@ws.example.com:443?type=ws&security=tls&encryption=none&host=ws.example.com&path=%2Fws&heartbeatPeriod=10&sni=ws.example.com&fp=firefox&alpn=h2%2Chttp%2F1.1&cs=TLS_AES_128_GCM_SHA256#Node",
		"vless://" + uuid + "@grpc.example.com:443?type=grpc&security=tls&encryption=none&mode=gun&authority=grpc.example.com&sni=grpc.example.com&fp=chrome#Node",
		"vless://" + uuid + "@tcp.example.com:443?type=tcp&headerType=http&path=%2F&host=cdn.example.com&security=tls&encryption=none&sni=tcp.example.com&fp=chrome&fm=" + tcpMask + "#Node",
		"trojan://p%40ss@tj.example.com:443?type=httpupgrade&security=tls&path=%2Fup&host=tj.example.com&sni=tj.example.com&fp=chrome#Node",
		"ss://" + base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:secret")) + "@ss.example.com:8388#Node",
		"hysteria2://hy2-secret@hy2.example.com:443/?obfs=salamander&obfs-password=ob&fm=" + udpMask + "&sni=hy2.example.com&pinSHA256=abababababababababababababababababababababababababababababababab#Node",
	}
	for _, link := range links {
		buildsWithPinnedCore(t, tunnelConfigData(t, link))
	}

	stream := outboundStreamSettings(t, tunnelConfigData(t, links[2]))
	assertJSONEqual(t, stream["wsSettings"], map[string]interface{}{"host": "ws.example.com", "path": "/ws", "heartbeatPeriod": 10})
	assertJSONEqual(t, stream["tlsSettings"], map[string]interface{}{
		"serverName": "ws.example.com", "fingerprint": "firefox",
		"alpn": []interface{}{"h2", "http/1.1"}, "cipherSuites": "TLS_AES_128_GCM_SHA256",
	})

	for _, link := range []string{
		"vless://" + uuid + "@example.com:443?type=tcp&heartbeatPeriod=10",
		"vless://" + uuid + "@example.com:443?type=ws&heartbeatPeriod=soon",
		"vless://" + uuid + "@example.com:443?type=ws&security=reality&pbk=" + pbk + "&cs=TLS_AES_128_GCM_SHA256",
	} {
		if _, err := ParseVLESSURL(link); err == nil {
			t.Fatalf("accepted %s", link)
		}
	}
}
