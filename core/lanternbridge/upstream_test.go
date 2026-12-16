package lanternbridge

import (
	"fmt"
	"strings"
	"testing"

	"github.com/getlantern/radiance/vpn"
)

func TestUpstreamConfigValidate(t *testing.T) {
	valid := []UpstreamConfig{
		{Type: "socks5", Host: "127.0.0.1", Port: 1080},
		{Type: "socks5", Host: "::1", Port: 1080},
		{Type: "http", Host: "proxy.internal", Port: 8080, Username: "u", Password: "p"},
		{Type: "socks5", Host: "localhost", Port: 65535},
		{Type: "socks5", Host: "my-proxy.example.net", Port: 1},
	}
	for _, c := range valid {
		if err := c.Validate(); err != nil {
			t.Errorf("Validate(%v) = %v, want nil", c, err)
		}
	}
	invalid := []UpstreamConfig{
		{Type: "", Host: "127.0.0.1", Port: 1080},
		{Type: "socks4", Host: "127.0.0.1", Port: 1080},
		{Type: "https", Host: "127.0.0.1", Port: 1080},
		{Type: "socks5", Host: "", Port: 1080},
		{Type: "socks5", Host: "127.0.0.1", Port: 0},
		{Type: "socks5", Host: "127.0.0.1", Port: 65536},
		{Type: "socks5", Host: "127.0.0.1", Port: -1},
		{Type: "socks5", Host: "127.0.0.1:1080", Port: 1080},
		{Type: "socks5", Host: "user@127.0.0.1", Port: 1080},
		{Type: "socks5", Host: "bad host", Port: 1080},
		{Type: "socks5", Host: "-bad.example", Port: 1080},
		{Type: "socks5", Host: "a..b", Port: 1080},
		{Type: "socks5", Host: "127.0.0.1", Port: 1080, Username: strings.Repeat("u", 256)},
	}
	for _, c := range invalid {
		if err := c.Validate(); err == nil {
			t.Errorf("Validate(%+v) = nil, want error", c)
		}
	}
}

func TestUpstreamConfigNeverPrintsSecrets(t *testing.T) {
	c := UpstreamConfig{Type: "socks5", Host: "127.0.0.1", Port: 1080, Username: "alice", Password: "hunter2-secret"}
	for _, rendered := range []string{
		c.String(),
		fmt.Sprintf("%v", c),
		fmt.Sprintf("%+v", c),
		fmt.Sprintf("%#v", c),
		fmt.Sprintf("%s", &c),
	} {
		if strings.Contains(rendered, "hunter2") || strings.Contains(rendered, "alice") {
			t.Fatalf("rendered config leaks credentials: %q", rendered)
		}
	}
	if !strings.Contains(c.String(), "127.0.0.1:1080") {
		t.Fatalf("String() should keep the address: %q", c.String())
	}
}

func TestSetUpstreamAppliesAndClears(t *testing.T) {
	t.Cleanup(func() { _ = SetUpstream(nil) })
	if err := SetUpstream(&UpstreamConfig{Type: "socks5", Host: "127.0.0.1", Port: 1080}); err != nil {
		t.Fatal(err)
	}
	// Invalid configs must not overwrite the valid one or be stored.
	if err := SetUpstream(&UpstreamConfig{Type: "socks5", Host: "", Port: 1080}); err == nil {
		t.Fatal("invalid upstream accepted")
	}
	if err := SetUpstream(nil); err != nil {
		t.Fatal(err)
	}
	// vpn has no getter; clearing must succeed and a second clear is a no-op.
	if err := vpn.SetUpstreamProxy(nil); err != nil {
		t.Fatal(err)
	}
}
