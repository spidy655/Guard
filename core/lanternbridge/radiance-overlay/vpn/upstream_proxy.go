// Upstream proxy for Lantern server connections (MSN-GUARD overlay).
//
// This file is copied into the pinned Radiance source tree by
// core/lanternbridge/build-android.sh. It is not part of upstream Radiance.
//
// When an upstream proxy is set, every outbound that dials a Lantern server
// gets DialerOptions.Detour = UpstreamProxyTag, and that outbound is a SOCKS5
// or HTTP CONNECT client pointed at the user's proxy. sing-box treats an
// explicit detour as mandatory: if the upstream proxy is down the dial fails.
// It never falls back to a direct connection.
package vpn

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"

	C "github.com/sagernet/sing-box/constant"
	O "github.com/sagernet/sing-box/option"
)

// UpstreamProxyTag is the outbound tag that carries Lantern server traffic
// when an upstream proxy is configured. It is never selectable by the user.
const UpstreamProxyTag = "msn-upstream-proxy"

// Upstream proxy protocol names accepted by SetUpstreamProxy.
const (
	UpstreamProxySOCKS5 = "socks5"
	UpstreamProxyHTTP   = "http"
)

// UpstreamProxy describes the proxy that Lantern server connections must use.
type UpstreamProxy struct {
	Type     string
	Host     string
	Port     uint16
	Username string
	Password string
}

var upstreamProxy atomic.Pointer[UpstreamProxy]

// SetUpstreamProxy sets the upstream proxy used by the next tunnel build. A nil
// value clears it, which restores the unmodified Radiance outbound layout.
// Connections already running keep the options they were built with.
func SetUpstreamProxy(p *UpstreamProxy) error {
	if p == nil {
		upstreamProxy.Store(nil)
		return nil
	}
	if err := p.validate(); err != nil {
		return err
	}
	cp := *p
	upstreamProxy.Store(&cp)
	return nil
}

func (p UpstreamProxy) validate() error {
	switch p.Type {
	case UpstreamProxySOCKS5, UpstreamProxyHTTP:
	default:
		return fmt.Errorf("unsupported upstream proxy type %q", p.Type)
	}
	if strings.TrimSpace(p.Host) == "" {
		return errors.New("upstream proxy host is required")
	}
	if p.Port == 0 {
		return errors.New("upstream proxy port is required")
	}
	return nil
}

// upstreamSkipTypes are outbounds that never dial a Lantern server: local
// egress, DNS, and groups that only pick between other outbounds. Groups get
// their traffic through their members, which are detoured.
var upstreamSkipTypes = []string{
	C.TypeDirect,
	C.TypeBlock,
	C.TypeDNS,
	C.TypeSelector,
	C.TypeURLTest,
	"fallback",
	"hedge",
	"banditprobe",
	"mutableselector",
	"mutableurltest",
	"mutableautoselect",
}

// upstreamSkipTags are outbounds that reach sites directly by design, not
// through a Lantern server: the proxyless path and the proxyless hedge.
var upstreamSkipTags = []string{ProxylessTag, ProxylessHedgeTag}

// applyUpstreamProxy routes every Lantern server outbound in opts through the
// configured upstream proxy. It returns the non-selectable tag list with the
// upstream tag added.
//
// The outbounds in opts point at objects that Radiance also keeps (the server
// list and its cache). They are never changed in place. Each server outbound is
// replaced with a changed copy, so a later build, a retry, or the offline
// pre-warm still sees the original options. A detour that this function set on
// an earlier build is removed first, and it is removed even when no upstream is
// configured, so turning the setting off works.
//
// It fails closed. A server outbound that cannot take a detour, or that has a
// detour set by something other than this function, is an error, and the tunnel
// does not start. The alternative would be a silent direct connection.
func applyUpstreamProxy(opts *O.Options, nonSelectable []string) ([]string, error) {
	opts.Outbounds = slices.Clone(opts.Outbounds)
	clearOwnDetours(opts.Outbounds)
	cfg := upstreamProxy.Load()
	if cfg == nil {
		return nonSelectable, nil
	}
	if err := cfg.validate(); err != nil {
		return nonSelectable, err
	}
	upstream, err := upstreamOutbound(*cfg)
	if err != nil {
		return nonSelectable, err
	}
	if slices.ContainsFunc(opts.Outbounds, func(o O.Outbound) bool { return o.Tag == UpstreamProxyTag }) {
		return nonSelectable, fmt.Errorf("outbound tag %q is reserved for the upstream proxy", UpstreamProxyTag)
	}
	for i := range opts.Outbounds {
		ob := &opts.Outbounds[i]
		if slices.Contains(upstreamSkipTypes, ob.Type) || slices.Contains(upstreamSkipTags, ob.Tag) {
			continue
		}
		options, wrapper, ok := copyDialerOptions(ob.Options)
		if !ok {
			return nonSelectable, fmt.Errorf("outbound %q (%s) cannot be routed through the upstream proxy", ob.Tag, ob.Type)
		}
		dialer := wrapper.TakeDialerOptions()
		if dialer.Detour != "" {
			return nonSelectable, fmt.Errorf("outbound %q already uses detour %q; refusing to bypass the upstream proxy", ob.Tag, dialer.Detour)
		}
		dialer.Detour = UpstreamProxyTag
		wrapper.ReplaceDialerOptions(dialer)
		ob.Options = options
	}
	opts.Outbounds = append(opts.Outbounds, upstream)
	return append(slices.Clone(nonSelectable), UpstreamProxyTag), nil
}

// clearOwnDetours removes the detour that applyUpstreamProxy set in an earlier
// build. Each change goes to a copy, and the slice entry is replaced, so the
// caller's objects are not touched. Any other detour is left in place.
func clearOwnDetours(outbounds []O.Outbound) {
	for i := range outbounds {
		options, wrapper, ok := copyDialerOptions(outbounds[i].Options)
		if !ok {
			continue
		}
		dialer := wrapper.TakeDialerOptions()
		if dialer.Detour != UpstreamProxyTag {
			continue
		}
		dialer.Detour = ""
		wrapper.ReplaceDialerOptions(dialer)
		outbounds[i].Options = options
	}
}

// copyDialerOptions returns a shallow copy of a pointer-to-struct outbound
// option, and the copy's dialer wrapper. The copy holds its own DialerOptions
// value, so changing its detour does not reach the original. Nested pointers
// (TLS, transport) stay shared, and this code never changes them.
func copyDialerOptions(options any) (any, O.DialerOptionsWrapper, bool) {
	ptr := reflect.ValueOf(options)
	if ptr.Kind() != reflect.Pointer || ptr.IsNil() || ptr.Elem().Kind() != reflect.Struct {
		return nil, nil, false
	}
	cp := reflect.New(ptr.Elem().Type())
	cp.Elem().Set(ptr.Elem())
	wrapper, ok := cp.Interface().(O.DialerOptionsWrapper)
	if !ok {
		return nil, nil, false
	}
	return cp.Interface(), wrapper, true
}

// upstreamOutbound builds the client outbound for cfg. It has no detour, so
// its own connection to the proxy goes straight out. Because the MSN-GUARD app
// UID is excluded from its own TUN, that connection does not loop back.
func upstreamOutbound(cfg UpstreamProxy) (O.Outbound, error) {
	server := O.ServerOptions{Server: cfg.Host, ServerPort: cfg.Port}
	switch cfg.Type {
	case UpstreamProxySOCKS5:
		return O.Outbound{
			Type: C.TypeSOCKS,
			Tag:  UpstreamProxyTag,
			Options: &O.SOCKSOutboundOptions{
				ServerOptions: server,
				Version:       "5",
				Username:      cfg.Username,
				Password:      cfg.Password,
			},
		}, nil
	case UpstreamProxyHTTP:
		return O.Outbound{
			Type: C.TypeHTTP,
			Tag:  UpstreamProxyTag,
			Options: &O.HTTPOutboundOptions{
				ServerOptions: server,
				Username:      cfg.Username,
				Password:      cfg.Password,
			},
		}, nil
	}
	return O.Outbound{}, fmt.Errorf("unsupported upstream proxy type %q", cfg.Type)
}
