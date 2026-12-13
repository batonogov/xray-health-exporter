package tunnel

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/batonogov/xray-health-exporter/internal/socks"
)

var metricLine = regexp.MustCompile(`^(#[A-Za-z ].*|[A-Za-z_:][A-Za-z0-9_:]*(\{[^}]*\})? +[-+0-9.eE]+|)$`)

type socksProber struct{ target string }

func (p socksProber) Check(ti *TunnelInstance) CheckResult {
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext:       socks.NewSOCKS5Dialer(fmt.Sprintf("127.0.0.1:%d", ti.SocksPort), 3*time.Second).DialContext,
			DisableKeepAlives: true,
		},
	}
	resp, err := client.Get(p.target)
	if err != nil {
		return CheckResult{Up: false, Err: err}
	}
	resp.Body.Close()
	return CheckResult{Up: resp.StatusCode == http.StatusOK}
}

// RUN_ONCE promises that stdout carries metrics only. The embedded core logs
// to stdout on its own, so a real RUN_ONCE runs in a child process here and
// every line it printed is checked.
func TestRunOnceStdoutHoldsOnlyMetrics(t *testing.T) {
	if os.Getenv("XHE_RUNONCE_CHILD") == "1" {
		os.Exit(runOnceChild())
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestRunOnceStdoutHoldsOnlyMetrics$")
	cmd.Env = append(os.Environ(), "XHE_RUNONCE_CHILD=1", "XRAY_LOG_LEVEL=warning")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()

	for i, line := range strings.Split(stdout.String(), "\n") {
		if !metricLine.MatchString(line) {
			t.Errorf("stdout line %d is not a metric sample: %q", i+1, line)
		}
	}
	if exitErr, ok := err.(*exec.ExitError); !ok || exitErr.ExitCode() != 1 {
		t.Fatalf("child exit = %v, want status 1 because the tunnel is down. stderr:\n%s", err, stderr.String())
	}
}

func runOnceChild() int {
	dir, err := os.MkdirTemp("", "xhe-runonce-stdout")
	if err != nil {
		return 2
	}
	defer os.RemoveAll(dir)
	config := "tunnels:\n" +
		"  - name: \"ws\"\n" +
		"    url: \"vless://" + e2eUserID + "@127.0.0.1:1?type=ws&host=h.example.com&path=%2Fws\"\n" +
		"    socks_port: 19590\n" +
		"    check_timeout: \"3s\"\n"
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		return 2
	}
	ok, err := RunOnce(path, socksProber{target: "http://127.0.0.1:1/"}, NewPrometheusMetrics(), os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "run-once:", err)
		return 2
	}
	if !ok {
		return 1
	}
	return 0
}
