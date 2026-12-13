package tunnel

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func checkConfigForTest(t *testing.T, body string) (string, error) {
	t.Helper()
	path := writeIsolationConfig(t, body)
	var out bytes.Buffer
	err := CheckConfig(path, &out)
	return out.String(), err
}

func TestCheckConfig(t *testing.T) {
	native := filepath.Join(t.TempDir(), "xray.json")
	if err := os.WriteFile(native, []byte(`{"outbounds":[{"protocol":"freedom"}]}`), 0600); err != nil {
		t.Fatal(err)
	}

	t.Run("valid candidate with a broken subscription entry", func(t *testing.T) {
		mixed := serveText(func() string { return isolationGood + "good\n" + isolationNoStart + "unknown\n" })
		defer mixed.Close()
		out, err := checkConfigForTest(t, fmt.Sprintf(
			"tunnels:\n  - name: mine\n    url: %q\n  - name: native\n    xray_config_file: %q\nsubscriptions:\n  - name: src\n    url: %q\n",
			isolationGood+"mine", native, mixed.URL))
		if err != nil {
			t.Fatal(err)
		}
		want := "configuration OK: 3 tunnels (1 from subscriptions), 1 subscription entries skipped\n"
		if out != want {
			t.Fatalf("summary = %q, want %q", out, want)
		}
	})

	t.Run("broken static link fails", func(t *testing.T) {
		_, err := checkConfigForTest(t, fmt.Sprintf("tunnels:\n  - name: mine\n    url: %q\n", isolationNoStart+"mine"))
		if err == nil || !strings.Contains(err.Error(), `tunnel "mine"`) {
			t.Fatalf("got %v, want the static tunnel to be named", err)
		}
	})

	t.Run("config the core rejects fails", func(t *testing.T) {
		rejected := filepath.Join(t.TempDir(), "rejected.json")
		if err := os.WriteFile(rejected, []byte(`{"outbounds":[{"protocol":"does-not-exist"}]}`), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := checkConfigForTest(t, fmt.Sprintf("tunnels:\n  - name: bad\n    xray_config_file: %q\n", rejected))
		if err == nil || !strings.Contains(err.Error(), "Xray rejected the config") {
			t.Fatalf("got %v, want the core's verdict", err)
		}
	})

	t.Run("nothing to monitor fails", func(t *testing.T) {
		if _, err := checkConfigForTest(t, "tunnels: []\n"); err == nil || !strings.Contains(err.Error(), "no tunnels") {
			t.Fatalf("got %v, want no tunnels to be reported", err)
		}
	})
}
