package vpn

import (
	"slices"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	O "github.com/sagernet/sing-box/option"
)

func lanternServer(tag string, host string, port uint16) O.Outbound {
	return O.Outbound{
		Type: C.TypeSOCKS,
		Tag:  tag,
		Options: &O.SOCKSOutboundOptions{
			ServerOptions: O.ServerOptions{Server: host, ServerPort: port},
			Version:       "5",
		},
	}
}

func detourOf(t *testing.T, ob O.Outbound) string {
	t.Helper()
	opts, ok := ob.Options.(*O.SOCKSOutboundOptions)
	if !ok {
		t.Fatalf("outbound %q has unexpected options type %T", ob.Tag, ob.Options)
	}
	return opts.Detour
}

func resetUpstream(t *testing.T) {
	t.Helper()
	if err := SetUpstreamProxy(nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = SetUpstreamProxy(nil) })
}

func TestApplyUpstreamProxyOffChangesNothing(t *testing.T) {
	resetUpstream(t)
	opts := O.Options{Outbounds: []O.Outbound{
		lanternServer("srv-a", "203.0.113.10", 443),
		{Type: C.TypeDirect, Tag: "direct"},
	}}
	before := slices.Clone(opts.Outbounds)
	nonSelectable := []string{"infra"}

	got, err := applyUpstreamProxy(&opts, nonSelectable)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"infra"}) {
		t.Fatalf("non-selectable changed while off: %v", got)
	}
	if len(opts.Outbounds) != len(before) {
		t.Fatalf("outbounds added while off: %d", len(opts.Outbounds))
	}
	if d := detourOf(t, opts.Outbounds[0]); d != "" {
		t.Fatalf("server detour set while off: %q", d)
	}
}

func TestApplyUpstreamProxySocksRoutesServerOutbounds(t *testing.T) {
	resetUpstream(t)
	if err := SetUpstreamProxy(&UpstreamProxy{Type: UpstreamProxySOCKS5, Host: "127.0.0.1", Port: 1080, Username: "u", Password: "p"}); err != nil {
		t.Fatal(err)
	}
	opts := O.Options{Outbounds: []O.Outbound{
		lanternServer("srv-a", "203.0.113.10", 443),
		lanternServer("srv-b", "203.0.113.11", 443),
		{Type: C.TypeDirect, Tag: "direct"},
		{Type: C.TypeURLTest, Tag: "auto"},
		{Type: C.TypeSelector, Tag: "manual"},
		{Type: "proxyless", Tag: ProxylessTag},
	}}

	got, err := applyUpstreamProxy(&opts, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(got, UpstreamProxyTag) {
		t.Fatalf("upstream tag not marked non-selectable: %v", got)
	}
	for _, tag := range []string{"srv-a", "srv-b"} {
		idx := slices.IndexFunc(opts.Outbounds, func(o O.Outbound) bool { return o.Tag == tag })
		if d := detourOf(t, opts.Outbounds[idx]); d != UpstreamProxyTag {
			t.Fatalf("%s detour = %q, want %q", tag, d, UpstreamProxyTag)
		}
	}
	direct := opts.Outbounds[slices.IndexFunc(opts.Outbounds, func(o O.Outbound) bool { return o.Tag == "direct" })]
	if _, ok := direct.Options.(*O.SOCKSOutboundOptions); ok {
		t.Fatal("direct outbound was replaced")
	}
	if ob := opts.Outbounds[slices.IndexFunc(opts.Outbounds, func(o O.Outbound) bool { return o.Tag == ProxylessTag })]; ob.Type != "proxyless" {
		t.Fatal("proxyless outbound was modified")
	}

	up := opts.Outbounds[len(opts.Outbounds)-1]
	if up.Tag != UpstreamProxyTag || up.Type != C.TypeSOCKS {
		t.Fatalf("upstream outbound = %+v", up)
	}
	upOpts := up.Options.(*O.SOCKSOutboundOptions)
	if upOpts.Server != "127.0.0.1" || upOpts.ServerPort != 1080 || upOpts.Username != "u" || upOpts.Password != "p" || upOpts.Version != "5" {
		t.Fatalf("upstream options = %+v", upOpts)
	}
	if upOpts.Detour != "" {
		t.Fatal("upstream outbound must dial directly, not through a detour (loop)")
	}
}

func TestApplyUpstreamProxyHTTPType(t *testing.T) {
	resetUpstream(t)
	if err := SetUpstreamProxy(&UpstreamProxy{Type: UpstreamProxyHTTP, Host: "10.0.0.5", Port: 8080}); err != nil {
		t.Fatal(err)
	}
	opts := O.Options{Outbounds: []O.Outbound{lanternServer("srv-a", "203.0.113.10", 443)}}
	if _, err := applyUpstreamProxy(&opts, nil); err != nil {
		t.Fatal(err)
	}
	up := opts.Outbounds[len(opts.Outbounds)-1]
	if up.Type != C.TypeHTTP {
		t.Fatalf("upstream type = %q, want http", up.Type)
	}
}

func TestApplyUpstreamProxyFailsClosedOnExistingDetour(t *testing.T) {
	resetUpstream(t)
	_ = SetUpstreamProxy(&UpstreamProxy{Type: UpstreamProxySOCKS5, Host: "127.0.0.1", Port: 1080})
	srv := lanternServer("srv-a", "203.0.113.10", 443)
	srv.Options.(*O.SOCKSOutboundOptions).Detour = "some-chain"
	opts := O.Options{Outbounds: []O.Outbound{srv}}
	if _, err := applyUpstreamProxy(&opts, nil); err == nil {
		t.Fatal("expected error for a server that already has a detour")
	}
}

func TestApplyUpstreamProxyFailsClosedOnUnroutableServerType(t *testing.T) {
	resetUpstream(t)
	_ = SetUpstreamProxy(&UpstreamProxy{Type: UpstreamProxySOCKS5, Host: "127.0.0.1", Port: 1080})
	opts := O.Options{Outbounds: []O.Outbound{{Type: "custom-server", Tag: "srv-x", Options: struct{}{}}}}
	if _, err := applyUpstreamProxy(&opts, nil); err == nil {
		t.Fatal("expected error for a server outbound that cannot take a detour")
	}
}

func TestApplyUpstreamProxyRejectsReservedTag(t *testing.T) {
	resetUpstream(t)
	_ = SetUpstreamProxy(&UpstreamProxy{Type: UpstreamProxySOCKS5, Host: "127.0.0.1", Port: 1080})
	opts := O.Options{Outbounds: []O.Outbound{lanternServer(UpstreamProxyTag, "203.0.113.10", 443)}}
	if _, err := applyUpstreamProxy(&opts, nil); err == nil {
		t.Fatal("expected error when a server already uses the reserved tag")
	}
}

func TestSetUpstreamProxyValidates(t *testing.T) {
	resetUpstream(t)
	bad := []UpstreamProxy{
		{Type: "ftp", Host: "127.0.0.1", Port: 1080},
		{Type: UpstreamProxySOCKS5, Host: "", Port: 1080},
		{Type: UpstreamProxySOCKS5, Host: "   ", Port: 1080},
		{Type: UpstreamProxySOCKS5, Host: "127.0.0.1", Port: 0},
	}
	for _, p := range bad {
		if err := SetUpstreamProxy(&p); err == nil {
			t.Fatalf("SetUpstreamProxy(%+v) accepted an invalid config", p)
		}
	}
	if upstreamProxy.Load() != nil {
		t.Fatal("invalid config must not be stored")
	}
}

// The regression behind the "already uses detour" failure: applying the upstream
// used to write the detour into the caller's option object, which Radiance also
// keeps. The caller's server must come back unchanged.
func TestApplyUpstreamProxyDoesNotMutateCallerOptions(t *testing.T) {
	resetUpstream(t)
	if err := SetUpstreamProxy(&UpstreamProxy{Type: UpstreamProxySOCKS5, Host: "127.0.0.1", Port: 1080}); err != nil {
		t.Fatal(err)
	}
	srv := lanternServer("srv-a", "203.0.113.10", 443)
	original := srv.Options.(*O.SOCKSOutboundOptions)
	opts := O.Options{Outbounds: []O.Outbound{srv}}
	if _, err := applyUpstreamProxy(&opts, nil); err != nil {
		t.Fatal(err)
	}
	if original.Detour != "" {
		t.Fatalf("caller's server was changed in place: detour = %q", original.Detour)
	}
	if d := detourOf(t, opts.Outbounds[0]); d != UpstreamProxyTag {
		t.Fatalf("built server detour = %q, want %q", d, UpstreamProxyTag)
	}
}

// Retries and reconnects build from the same server objects. Every build must
// succeed, and none may see a detour left by an earlier one.
func TestApplyUpstreamProxyRepeatedBuildsSucceed(t *testing.T) {
	resetUpstream(t)
	if err := SetUpstreamProxy(&UpstreamProxy{Type: UpstreamProxySOCKS5, Host: "127.0.0.1", Port: 1080}); err != nil {
		t.Fatal(err)
	}
	shared := lanternServer("srv-a", "203.0.113.10", 443)
	for i := 0; i < 3; i++ {
		opts := O.Options{Outbounds: []O.Outbound{shared}}
		if _, err := applyUpstreamProxy(&opts, nil); err != nil {
			t.Fatalf("build %d: %v", i, err)
		}
	}
	if d := shared.Options.(*O.SOCKSOutboundOptions).Detour; d != "" {
		t.Fatalf("shared server picked up a detour: %q", d)
	}
}

// A detour left in the server cache by an earlier build must not block a
// connect with the upstream turned off. That build must go direct, as before.
func TestApplyUpstreamProxyOffClearsLeftoverOwnDetour(t *testing.T) {
	resetUpstream(t)
	srv := lanternServer("srv-a", "203.0.113.10", 443)
	srv.Options.(*O.SOCKSOutboundOptions).Detour = UpstreamProxyTag
	opts := O.Options{Outbounds: []O.Outbound{srv}}
	if _, err := applyUpstreamProxy(&opts, nil); err != nil {
		t.Fatalf("off build failed on a leftover detour: %v", err)
	}
	if d := detourOf(t, opts.Outbounds[0]); d != "" {
		t.Fatalf("leftover detour survived an off build: %q", d)
	}
	if len(opts.Outbounds) != 1 {
		t.Fatalf("upstream outbound added while off")
	}
}

// With the upstream on, a leftover detour from an earlier build is replaced by
// the current one, and the build succeeds.
func TestApplyUpstreamProxyOnReplacesLeftoverOwnDetour(t *testing.T) {
	resetUpstream(t)
	if err := SetUpstreamProxy(&UpstreamProxy{Type: UpstreamProxySOCKS5, Host: "127.0.0.1", Port: 1080}); err != nil {
		t.Fatal(err)
	}
	srv := lanternServer("srv-a", "203.0.113.10", 443)
	srv.Options.(*O.SOCKSOutboundOptions).Detour = UpstreamProxyTag
	opts := O.Options{Outbounds: []O.Outbound{srv}}
	if _, err := applyUpstreamProxy(&opts, nil); err != nil {
		t.Fatalf("on build failed on a leftover detour: %v", err)
	}
	if d := detourOf(t, opts.Outbounds[0]); d != UpstreamProxyTag {
		t.Fatalf("detour = %q, want %q", d, UpstreamProxyTag)
	}
}

// A detour that is not ours still fails closed, even with the upstream off.
func TestApplyUpstreamProxyForeignDetourFailsClosedWhenOff(t *testing.T) {
	resetUpstream(t)
	srv := lanternServer("srv-a", "203.0.113.10", 443)
	srv.Options.(*O.SOCKSOutboundOptions).Detour = "some-chain"
	opts := O.Options{Outbounds: []O.Outbound{srv}}
	if _, err := applyUpstreamProxy(&opts, nil); err != nil {
		t.Fatalf("off build should not touch foreign detours: %v", err)
	}
	if d := detourOf(t, opts.Outbounds[0]); d != "some-chain" {
		t.Fatalf("foreign detour changed while off: %q", d)
	}
}

