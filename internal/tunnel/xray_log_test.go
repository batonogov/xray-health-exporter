package tunnel

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	clog "github.com/xtls/xray-core/common/log"
)

func captureSlog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &buf
}

// The core installs its own stdout logger when an instance is created. Without
// the bridge, warnings such as the WebSocket deprecation notice bypass slog
// and land on stdout, which RUN_ONCE reserves for metrics.
func TestStartXrayRoutesCoreLogsThroughSlog(t *testing.T) {
	t.Setenv("XRAY_LOG_LEVEL", "warning")
	logs := captureSlog(t)

	config, err := ParseVLESSURL("vless://" + e2eUserID + "@127.0.0.1:1?type=ws&host=h.example.com&path=%2Fws")
	if err != nil {
		t.Fatal(err)
	}
	data, err := CreateXrayConfig(config, freePort(t, "tcp"))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := StartXray(data)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()

	if !strings.Contains(logs.String(), "deprecated") {
		t.Fatalf("the core warning did not reach slog, logs were:\n%s", logs.String())
	}

	logs.Reset()
	clog.Record(&clog.GeneralMessage{Severity: clog.Severity_Warning, Content: "probe from test"})
	if !strings.Contains(logs.String(), "probe from test") {
		t.Fatalf("the core still logs somewhere else after StartXray, slog saw:\n%s", logs.String())
	}

	t.Setenv("XRAY_LOG_LEVEL", "none")
	logs.Reset()
	clog.Record(&clog.GeneralMessage{Severity: clog.Severity_Error, Content: "silenced probe"})
	if strings.Contains(logs.String(), "silenced probe") {
		t.Fatalf("XRAY_LOG_LEVEL=none must silence the core, slog saw:\n%s", logs.String())
	}
}

func TestParseVLESSURLErrorHidesUUID(t *testing.T) {
	const uuid = "11111111-2222-4333-8444-555555555555"
	_, err := ParseVLESSURL("vless://" + uuid + "@edge.example.com:abc")
	if err == nil {
		t.Fatal("expected an error for an invalid port")
	}
	if strings.Contains(err.Error(), uuid) {
		t.Fatalf("error message quotes the share link with its UUID: %v", err)
	}
	if !strings.Contains(err.Error(), "invalid port") {
		t.Fatalf("error message lost the cause: %v", err)
	}
}
