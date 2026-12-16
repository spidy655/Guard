package lanternbridge

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"

	"github.com/getlantern/radiance/vpn"
)

// Upstream proxy types accepted from the app.
const (
	UpstreamSOCKS5 = "socks5"
	UpstreamHTTP   = "http"
)

// UpstreamConfig is the upstream proxy that carries Radiance's connections to
// Lantern servers. It arrives in the token-protected /connect body, never on
// the command line, so the password does not show up in process listings.
type UpstreamConfig struct {
	Type     string `json:"type"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

// hostLabel matches one DNS label (letters, digits, hyphens; no leading or
// trailing hyphen). Hostnames are accepted for the upstream proxy, but an IP
// literal is the recommended form because resolving it uses the system
// resolver.
var hostLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// Validate checks the config without echoing any of its values into the error.
func (c UpstreamConfig) Validate() error {
	switch c.Type {
	case UpstreamSOCKS5, UpstreamHTTP:
	default:
		return fmt.Errorf("upstream proxy type must be %q or %q", UpstreamSOCKS5, UpstreamHTTP)
	}
	if err := validateUpstreamHost(c.Host); err != nil {
		return err
	}
	if c.Port < 1 || c.Port > 65535 {
		return errors.New("upstream proxy port must be between 1 and 65535")
	}
	if len(c.Username) > 255 || len(c.Password) > 255 {
		return errors.New("upstream proxy credentials must be at most 255 bytes each")
	}
	return nil
}

func validateUpstreamHost(host string) error {
	if host == "" {
		return errors.New("upstream proxy host is required")
	}
	if strings.ContainsAny(host, " \t\r\n/@:[]") && net.ParseIP(host) == nil {
		return errors.New("upstream proxy host is not a valid host name or IP address")
	}
	if net.ParseIP(host) != nil {
		return nil
	}
	if len(host) > 253 {
		return errors.New("upstream proxy host is too long")
	}
	for _, label := range strings.Split(host, ".") {
		if !hostLabel.MatchString(label) {
			return errors.New("upstream proxy host is not a valid host name or IP address")
		}
	}
	return nil
}

// String redacts credentials. Use it for logs and UI text.
func (c UpstreamConfig) String() string {
	auth := ""
	if c.Username != "" || c.Password != "" {
		auth = ", auth set"
	}
	return fmt.Sprintf("%s://%s:%d%s", c.Type, c.Host, c.Port, auth)
}

// GoString keeps %#v from printing the password.
func (c UpstreamConfig) GoString() string { return "lanternbridge.UpstreamConfig(" + c.String() + ")" }

// SetUpstream applies the upstream proxy to the next tunnel build. A nil config
// clears it, which restores the unmodified Lantern outbound layout. A
// non-nil config that fails validation is rejected and nothing is stored.
func SetUpstream(cfg *UpstreamConfig) error {
	if cfg == nil {
		return vpn.SetUpstreamProxy(nil)
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	return vpn.SetUpstreamProxy(&vpn.UpstreamProxy{
		Type:     cfg.Type,
		Host:     cfg.Host,
		Port:     uint16(cfg.Port),
		Username: cfg.Username,
		Password: cfg.Password,
	})
}
