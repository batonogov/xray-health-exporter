package tunnel

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/batonogov/xray-health-exporter/internal/socks"
)

const e2eUserID = "11111111-2222-4333-8444-555555555555"

func freePort(t *testing.T, network string) int {
	t.Helper()
	var port int
	switch network {
	case "udp":
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port = conn.LocalAddr().(*net.UDPAddr).Port
		conn.Close()
	default:
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port = listener.Addr().(*net.TCPAddr).Port
		listener.Close()
	}
	return port
}

// startTunnelServer runs the remote side of a tunnel on loopback: one inbound
// that terminates the share-link transport and a freedom outbound allowed to
// dial loopback.
func startTunnelServer(t *testing.T, inbound map[string]interface{}) {
	t.Helper()
	config := map[string]interface{}{
		"log":      map[string]interface{}{"loglevel": "none"},
		"inbounds": []interface{}{inbound},
		"outbounds": []interface{}{map[string]interface{}{
			"protocol": "freedom",
			"settings": map[string]interface{}{
				"finalRules": []interface{}{map[string]interface{}{"action": "allow", "ip": []string{"127.0.0.1"}}},
			},
		}},
	}
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := StartXray(data)
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	t.Cleanup(func() { instance.Close() })
}

// fetchThroughShareLink builds the exporter tunnel from a share link and fetches
// target through its SOCKS inbound: the same path a health check takes.
func fetchThroughShareLink(t *testing.T, link string, target string) error {
	t.Helper()
	port := freePort(t, "tcp")
	var data []byte
	var err error
	if vlessConfig, parseErr := ParseVLESSURL(link); parseErr == nil {
		data, err = CreateXrayConfig(vlessConfig, port)
	} else {
		data, _, err = CreateShareLinkConfig(link, port)
	}
	if err != nil {
		return err
	}
	instance, err := StartXray(data)
	if err != nil {
		return err
	}
	defer instance.Close()
	if err := WaitForSOCKSPort(port, 5*time.Second); err != nil {
		return err
	}
	client := &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			DialContext:       socks.NewSOCKS5Dialer(fmt.Sprintf("127.0.0.1:%d", port), 10*time.Second).DialContext,
			DisableKeepAlives: true,
		},
	}
	resp, err := client.Get(target)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK || string(body) != "tunnel-ok" {
		return fmt.Errorf("status %d, body %q", resp.StatusCode, body)
	}
	return nil
}

func TestShareLinksCarryTrafficThroughPinnedCore(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("tunnel-ok"))
	}))
	defer target.Close()

	vlessInbound := func(port int, stream map[string]interface{}) map[string]interface{} {
		inbound := map[string]interface{}{
			"listen":   "127.0.0.1",
			"port":     port,
			"protocol": "vless",
			"settings": map[string]interface{}{
				"clients":    []interface{}{map[string]interface{}{"id": e2eUserID}},
				"decryption": "none",
			},
		}
		if stream != nil {
			inbound["streamSettings"] = stream
		}
		return inbound
	}
	vlessLink := func(port int, query string) string {
		return fmt.Sprintf("vless://%s@127.0.0.1:%d?%s", e2eUserID, port, query)
	}
	settings := func(name string, options map[string]interface{}) map[string]interface{} {
		return map[string]interface{}{"network": name, name + "Settings": options}
	}

	cases := []struct {
		name    string
		network string
		inbound func(int) map[string]interface{}
		link    func(int) string
	}{
		{"tcp", "tcp",
			func(p int) map[string]interface{} { return vlessInbound(p, nil) },
			func(p int) string { return vlessLink(p, "type=tcp") }},
		{"tcp_http_header", "tcp",
			func(p int) map[string]interface{} {
				return vlessInbound(p, map[string]interface{}{"network": "tcp", "tcpSettings": map[string]interface{}{
					"header": map[string]interface{}{
						"type": "http",
						"request": map[string]interface{}{
							"version": "1.1", "method": "GET", "path": []interface{}{"/index.html"},
							"headers": map[string]interface{}{"Host": []interface{}{"cover.example.com"}},
						},
					},
				},
				})
			},
			func(p int) string {
				return vlessLink(p, "type=tcp&headerType=http&host=cover.example.com&path=%2Findex.html")
			}},
		{"ws", "tcp",
			func(p int) map[string]interface{} {
				return vlessInbound(p, settings("ws", map[string]interface{}{"path": "/ws"}))
			},
			func(p int) string { return vlessLink(p, "type=ws&host=ws.example.com&path=%2Fws&heartbeatPeriod=10") }},
		{"httpupgrade", "tcp",
			func(p int) map[string]interface{} {
				return vlessInbound(p, settings("httpupgrade", map[string]interface{}{"path": "/hu"}))
			},
			func(p int) string { return vlessLink(p, "type=httpupgrade&host=hu.example.com&path=%2Fhu") }},
		{"grpc", "tcp",
			func(p int) map[string]interface{} {
				return vlessInbound(p, settings("grpc", map[string]interface{}{"serviceName": "Probe"}))
			},
			func(p int) string { return vlessLink(p, "type=grpc&serviceName=Probe&mode=gun") }},
		{"xhttp", "tcp",
			func(p int) map[string]interface{} {
				return vlessInbound(p, settings("xhttp", map[string]interface{}{"path": "/xh"}))
			},
			func(p int) string { return vlessLink(p, "type=xhttp&host=127.0.0.1&path=%2Fxh&mode=packet-up") }},
		{"kcp_seed_header", "udp",
			func(p int) map[string]interface{} {
				return vlessInbound(p, map[string]interface{}{
					"network": "kcp",
					"finalmask": map[string]interface{}{"udp": []interface{}{
						map[string]interface{}{"type": "mkcp-legacy", "settings": map[string]interface{}{"header": "", "value": "kcp-secret"}},
						map[string]interface{}{"type": "mkcp-legacy", "settings": map[string]interface{}{"header": "srtp", "value": ""}},
					}},
				})
			},
			func(p int) string { return vlessLink(p, "type=kcp&seed=kcp-secret&headerType=srtp") }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			port := freePort(t, tc.network)
			startTunnelServer(t, tc.inbound(port))
			if err := fetchThroughShareLink(t, tc.link(port), target.URL); err != nil {
				t.Fatalf("traffic did not pass through the %s tunnel: %v", tc.name, err)
			}
		})
	}
}
