package config

import (
	"strings"
	"testing"
)

// A typo in a link must not print the link back: share links carry UUIDs and
// passwords.
func TestTunnelValidateHidesShareLinkCredentials(t *testing.T) {
	for _, link := range []string{
		"vless://11111111-2222-4333-8444-555555555555@edge.example.com:abc",
		"trojan://s3cret-password@edge.example.com:abc",
	} {
		tunnel := &Tunnel{Name: "typo", URL: link}
		err := tunnel.Validate()
		if err == nil {
			t.Fatalf("expected a validation error for %s", link)
		}
		for _, secret := range []string{"11111111-2222-4333-8444-555555555555", "s3cret-password"} {
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("validation error quotes the share link %q: %v", link, err)
			}
		}
		if !strings.Contains(err.Error(), "invalid port") {
			t.Fatalf("validation error lost the cause: %v", err)
		}
	}
}
