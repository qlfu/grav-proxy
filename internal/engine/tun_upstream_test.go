package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"

	"github.com/qlfu/grav-proxy/internal/happ"
)

func writeUpstreamTestSRS(t *testing.T, path string, domains []string, cidrs []string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create srs %s: %v", path, err)
	}
	defer f.Close()
	rule := option.DefaultHeadlessRule{}
	if len(domains) > 0 {
		rule.DomainSuffix = domains
	}
	if len(cidrs) > 0 {
		rule.IPCIDR = cidrs
	}
	rs := option.PlainRuleSet{
		Rules: []option.HeadlessRule{
			{Type: "default", DefaultOptions: rule},
		},
	}
	if err := srs.Write(f, rs, 2); err != nil {
		t.Fatalf("write srs %s: %v", path, err)
	}
}

func seedUpstreamTestRuleSets(t *testing.T, dataDir string) {
	t.Helper()
	rsDir := RuleSetsDir(dataDir)
	writeUpstreamTestSRS(t, filepath.Join(rsDir, "refilter-domains.srs"), []string{"instagram.com", "discord.com"}, nil)
	writeUpstreamTestSRS(t, filepath.Join(rsDir, "refilter-ips.srs"), nil, []string{"157.240.0.0/16"})
	writeUpstreamTestSRS(t, filepath.Join(rsDir, "itdog-ru-inside.srs"), []string{"youtube.com"}, nil)
	writeUpstreamTestSRS(t, filepath.Join(rsDir, "geosite-ru.srs"), []string{"sberbank.ru", "gosuslugi.ru"}, nil)
	writeUpstreamTestSRS(t, filepath.Join(rsDir, "geoip-ru.srs"), nil, []string{"77.88.0.0/18"})
}

func TestIsLoopbackHost(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"127.0.0.1", true},
		{"127.0.1.1", true},
		{"127.255.255.254", true},
		{"  127.0.0.1  ", true},
		{"localhost", true},
		{"LOCALHOST", true},
		{"localhost.", true},
		{"sub.localhost", true},
		{"foo.bar.localhost.", true},
		{"::1", true},
		{"[::1]", true},
		{"::1%lo", true},
		{"::ffff:127.0.0.1", true},
		{"[::ffff:127.0.0.1]", true},
		{"0.0.0.0", true},
		{"::", true},
		{"[::]", true},
		{"::ffff:0.0.0.0", true},
		{"", false},
		{"   ", false},
		{"1.2.3.4", false},
		{"89.124.93.100", false},
		{"192.168.1.10", false},
		{"2001:db8::1", false},
		{"[2001:db8::1]", false},
		{"proxy.example.com", false},
		{"notlocalhost.com", false},
		{"localhost.example.com", false},
	}
	for _, tc := range cases {
		if got := isLoopbackHost(tc.host); got != tc.want {
			t.Errorf("isLoopbackHost(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestTUNUpstream_RejectsLoopbackInTUNAndAllowsNonTUN(t *testing.T) {
	parsedSocks, ok := happ.ParseUpstreamProxyURL("socks5://127.0.0.1:10808")
	if !ok {
		t.Fatalf("failed to parse socks5://127.0.0.1:10808")
	}
	parsedHTTP, ok := happ.ParseUpstreamProxyURL("http://127.0.0.1:10809")
	if !ok {
		t.Fatalf("failed to parse http://127.0.0.1:10809")
	}

	loopbackEndpoints := []struct {
		name           string
		ep             happ.Endpoint
		allowNonTUNBox bool
	}{
		{"parsed-socks5-127.0.0.1", parsedSocks, true},
		{"parsed-http-127.0.0.1", parsedHTTP, true},
		{"socks-127.0.1.1", happ.Endpoint{Kind: happ.KindUpstream, Protocol: "socks", Server: "127.0.1.1", Port: 10808}, true},
		{"socks-localhost", happ.Endpoint{Kind: happ.KindUpstream, Protocol: "socks", Server: "localhost", Port: 10808}, true},
		{"http-sub-localhost", happ.Endpoint{Kind: happ.KindUpstream, Protocol: "http", Server: "app.localhost", Port: 10809}, false},
		{"socks-ipv6-loopback", happ.Endpoint{Kind: happ.KindUpstream, Protocol: "socks", Server: "::1", Port: 10808}, true},
		{"socks-ipv6-loopback-brackets", happ.Endpoint{Kind: happ.KindUpstream, Protocol: "socks", Server: "[::1]", Port: 10808}, false},
		{"http-unspecified-v4", happ.Endpoint{Kind: happ.KindUpstream, Protocol: "http", Server: "0.0.0.0", Port: 10809}, true},
		{"socks-unspecified-v6", happ.Endpoint{Kind: happ.KindUpstream, Protocol: "socks", Server: "::", Port: 10808}, true},
	}

	tmp := t.TempDir()
	mgr := NewManager()

	for _, tc := range loopbackEndpoints {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := BuildSingBoxTUNConfig(tc.ep, 28080, VPNOptions{
				Enabled: true,
				Mode:    VPNModeRUBlocked,
				DataDir: tmp,
			}, 0, "warn"); err == nil {
				t.Fatalf("BuildSingBoxTUNConfig unexpectedly accepted loopback upstream %+v", tc.ep)
			} else if !strings.Contains(strings.ToLower(err.Error()), "routing loop") {
				t.Fatalf("expected routing loop explanation in error, got: %v", err)
			}

			plan, err := mgr.prepareEnginePlan(tc.ep, 28080, VPNOptions{
				Enabled: true,
				Mode:    VPNModeGlobal,
				DataDir: tmp,
			})
			if plan != nil {
				closeEngineResources(plan.boxInst, plan.xrayInst, plan.relay, plan.releaseDynBind)
			}
			if err == nil {
				t.Fatalf("prepareEnginePlan(TUN=true) unexpectedly accepted loopback upstream %+v", tc.ep)
			}

			if tc.allowNonTUNBox {
				plan, err := mgr.prepareEnginePlan(tc.ep, 28080, VPNOptions{
					Enabled: false,
				})
				if err != nil {
					t.Fatalf("prepareEnginePlan(TUN=false) must allow loopback upstream %+v, got err: %v", tc.ep, err)
				}
				closeEngineResources(plan.boxInst, plan.xrayInst, plan.relay, plan.releaseDynBind)
				if plan.wantTUN {
					t.Fatalf("prepareEnginePlan(TUN=false) returned wantTUN=true")
				}
			}
		})
	}
}

func TestTUNUpstream_RejectsHostnameResolvingToLoopbackOrUnspecified(t *testing.T) {
	orig := resolveServerDirectCIDRsFn
	t.Cleanup(func() { resolveServerDirectCIDRsFn = orig })

	tmp := t.TempDir()
	mgr := NewManager()

	for _, tc := range []struct {
		name      string
		cidrs     []string
		wantError bool
	}{
		{"resolves-only-127.0.0.1", []string{"127.0.0.1/32"}, true},
		{"resolves-only-0.0.0.0", []string{"0.0.0.0/32"}, true},
		{"resolves-only-ipv6-loopback", []string{"::1/128"}, true},
		{"resolves-first-loopback-mixed", []string{"127.0.0.1/32", "203.0.113.42/32"}, true},
		{"resolves-remote-ipv4", []string{"203.0.113.42/32"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolveServerDirectCIDRsFn = func(host string) []string {
				return tc.cidrs
			}
			ep := happ.Endpoint{
				Kind:     happ.KindUpstream,
				Protocol: "socks",
				Server:   "proxy.internal.test",
				Port:     10808,
			}
			cfgBytes, err := BuildSingBoxTUNConfig(ep, 28080, VPNOptions{
				Enabled: true,
				Mode:    VPNModeRUBlocked,
				DataDir: tmp,
			}, 0, "warn")
			if tc.wantError {
				if err == nil {
					t.Fatalf("BuildSingBoxTUNConfig unexpectedly accepted resolved loopback %v", tc.cidrs)
				}
				plan, pErr := mgr.prepareEnginePlan(ep, 28080, VPNOptions{
					Enabled: true,
					Mode:    VPNModeRUBlocked,
					DataDir: tmp,
				})
				if plan != nil {
					closeEngineResources(plan.boxInst, plan.xrayInst, plan.relay, plan.releaseDynBind)
				}
				if pErr == nil {
					t.Fatalf("prepareEnginePlan unexpectedly accepted resolved loopback %v", tc.cidrs)
				}
				return
			}
			if err != nil {
				t.Fatalf("BuildSingBoxTUNConfig failed for remote resolved IP %v: %v", tc.cidrs, err)
			}
			ctx, opts, err := ParseSingBoxOptions(cfgBytes)
			if err != nil {
				t.Fatalf("ParseSingBoxOptions failed: %v", err)
			}
			inst, err := box.New(box.Options{Context: ctx, Options: opts})
			if err != nil {
				t.Fatalf("box.New failed: %v", err)
			}
			_ = inst.Close()
		})
	}
}

func TestTUNUpstream_AcceptsRemoteSocksAndHTTP(t *testing.T) {
	socksEP, ok := happ.ParseUpstreamProxyURL("socks5://203.0.113.10:1080")
	if !ok {
		t.Fatalf("failed to parse remote socks5 URL")
	}
	httpEP, ok := happ.ParseUpstreamProxyURL("http://alice:secret@203.0.113.20:8080")
	if !ok {
		t.Fatalf("failed to parse remote http URL")
	}

	tmp := t.TempDir()
	seedUpstreamTestRuleSets(t, tmp)
	mgr := NewManager()

	for _, ep := range []happ.Endpoint{socksEP, httpEP} {
		for _, mode := range []string{VPNModeGlobal, VPNModeRUBlocked} {
			t.Run(ep.Protocol+"-"+mode, func(t *testing.T) {
				cfgBytes, err := BuildSingBoxTUNConfig(ep, 28080, VPNOptions{
					Enabled: true,
					Mode:    mode,
					DataDir: tmp,
				}, 0, "warn")
				if err != nil {
					t.Fatalf("BuildSingBoxTUNConfig(%s, %s) failed: %v", ep.Raw, mode, err)
				}
				ctx, opts, err := ParseSingBoxOptions(cfgBytes)
				if err != nil {
					t.Fatalf("ParseSingBoxOptions failed: %v\n%s", err, string(cfgBytes))
				}
				inst, err := box.New(box.Options{Context: ctx, Options: opts})
				if err != nil {
					t.Fatalf("box.New failed: %v", err)
				}
				_ = inst.Close()

				if ep.Protocol == "socks" {
					isUDP443Reject := func(d option.DefaultRule) bool {
						return d.Action == C.RuleActionTypeReject &&
							len(d.Network) == 1 && d.Network[0] == "udp" &&
							len(d.Port) == 1 && d.Port[0] == 443
					}
					lastDirectRUIdx := -1
					blanketRejectIdx := -1
					vpsRules := 0
					for i, r := range opts.Route.Rules {
						d := r.DefaultOptions
						if r.Type == C.RuleTypeDefault && d.Action == C.RuleActionTypeReject && !isUDP443Reject(d) {
							t.Fatalf("remote socks5 upstream reject rule[%d] must reject udp:443 only, got %+v", i, d)
						}
						if d.Action == C.RuleActionTypeRoute && d.RouteOptions.Outbound == "direct-out" && (len(d.RuleSet) > 0 || len(d.DomainSuffix) > 5) {
							lastDirectRUIdx = i
						}
						if isUDP443Reject(d) && len(d.Inbound) == 0 && len(d.DomainSuffix) == 0 && len(d.RuleSet) == 0 {
							blanketRejectIdx = i
						}
						if d.Action == C.RuleActionTypeRoute && d.RouteOptions.Outbound == "vps-out" {
							vpsRules++
							if i == 0 || !isUDP443Reject(opts.Route.Rules[i-1].DefaultOptions) {
								t.Fatalf("remote socks5 vps-out rule[%d] must be preceded by udp/443 reject", i)
							}
						}
					}
					if mode == VPNModeGlobal {
						if lastDirectRUIdx < 0 || blanketRejectIdx <= lastDirectRUIdx || blanketRejectIdx != len(opts.Route.Rules)-1 {
							t.Fatalf("remote socks5 global catch-all udp/443 reject (idx=%d) must be last rule after RU direct rules (idx=%d)", blanketRejectIdx, lastDirectRUIdx)
						}
					} else {
						if blanketRejectIdx >= 0 {
							t.Fatalf("remote socks5 ru-blocked must not contain blanket udp/443 reject (idx=%d)", blanketRejectIdx)
						}
						if vpsRules < 4 {
							t.Fatalf("remote socks5 ru-blocked expected at least 4 vps-out rules, got %d", vpsRules)
						}
					}
				}

				plan, err := mgr.prepareEnginePlan(ep, 28080, VPNOptions{
					Enabled: true,
					Mode:    mode,
					DataDir: tmp,
				})
				if plan != nil {
					closeEngineResources(plan.boxInst, plan.xrayInst, plan.relay, plan.releaseDynBind)
				}
				if err != nil {
					t.Fatalf("prepareEnginePlan(%s, %s) failed: %v", ep.Raw, mode, err)
				}
				if !plan.wantTUN {
					t.Fatalf("expected wantTUN=true for remote upstream %s", ep.Raw)
				}
			})
		}
	}
}

func TestTUNUpstream_HTTPRejectsProxiedUDPAndPreservesDNS(t *testing.T) {
	httpEP, ok := happ.ParseUpstreamProxyURL("http://203.0.113.20:8080")
	if !ok {
		t.Fatalf("failed to parse remote http URL")
	}

	tmp := t.TempDir()
	seedUpstreamTestRuleSets(t, tmp)

	hasNetworkUDP := func(r option.DefaultRule) bool {
		for _, n := range r.Network {
			if n == "udp" {
				return true
			}
		}
		return false
	}

	checkCommonDNS := func(t *testing.T, opts option.Options) {
		t.Helper()
		if len(opts.Route.Rules) < 2 {
			t.Fatalf("expected at least 2 route rules, got %d", len(opts.Route.Rules))
		}
		if opts.Route.Rules[0].DefaultOptions.Action != C.RuleActionTypeSniff {
			t.Fatalf("rule[0] action = %q, want sniff", opts.Route.Rules[0].DefaultOptions.Action)
		}
		dnsRule := opts.Route.Rules[1].DefaultOptions
		if dnsRule.Action != C.RuleActionTypeHijackDNS || len(dnsRule.Protocol) != 1 || dnsRule.Protocol[0] != "dns" {
			t.Fatalf("rule[1] must be hijack-dns for protocol dns before any UDP reject, got %+v", dnsRule)
		}

		var foundRemoteHTTPS bool
		for _, srv := range opts.DNS.Servers {
			if srv.Tag == "remote-dns" {
				if srv.Type != C.DNSTypeHTTPS {
					t.Fatalf("remote-dns type = %q, want https (TCP DoH)", srv.Type)
				}
				httpsOpts, ok := srv.Options.(*option.RemoteHTTPSDNSServerOptions)
				if !ok {
					t.Fatalf("remote-dns options type = %T, want *option.RemoteHTTPSDNSServerOptions", srv.Options)
				}
				if httpsOpts.Detour != "vps-out" {
					t.Fatalf("remote-dns detour = %q, want vps-out", httpsOpts.Detour)
				}
				foundRemoteHTTPS = true
			}
		}
		if !foundRemoteHTTPS {
			t.Fatalf("remote-dns HTTPS server not found in DNS config")
		}
	}

	t.Run("global-mode", func(t *testing.T) {
		cfgBytes, err := BuildSingBoxTUNConfig(httpEP, 28080, VPNOptions{
			Enabled: true,
			Mode:    VPNModeGlobal,
			DataDir: tmp,
		}, 0, "warn")
		if err != nil {
			t.Fatalf("BuildSingBoxTUNConfig(global) failed: %v", err)
		}
		ctx, opts, err := ParseSingBoxOptions(cfgBytes)
		if err != nil {
			t.Fatalf("ParseSingBoxOptions failed: %v\n%s", err, string(cfgBytes))
		}
		checkCommonDNS(t, opts)

		if opts.Route.Final != "vps-out" {
			t.Fatalf("route.final = %q, want vps-out", opts.Route.Final)
		}

		last := opts.Route.Rules[len(opts.Route.Rules)-1].DefaultOptions
		if last.Action != C.RuleActionTypeReject || !hasNetworkUDP(last) || len(last.Port) != 0 || len(last.DomainSuffix) != 0 || len(last.RuleSet) != 0 || len(last.Inbound) != 0 {
			t.Fatalf("last rule in global HTTP TUN mode must be catch-all all-UDP reject (no port restriction) before final vps-out, got %+v", last)
		}

		foundDirectRUBeforeReject := false
		foundAgInUDPRejectBeforeRoute := false
		for i, r := range opts.Route.Rules {
			d := r.DefaultOptions
			if d.Action == C.RuleActionTypeReject && (!hasNetworkUDP(d) || len(d.Port) != 0) {
				t.Fatalf("HTTP TUN reject rule[%d] must reject all UDP without port restriction, got %+v", i, d)
			}
			if i < len(opts.Route.Rules)-1 && d.Action == C.RuleActionTypeRoute && d.RouteOptions.Outbound == "direct-out" && len(d.RuleSet) > 0 {
				foundDirectRUBeforeReject = true
			}
			if d.Action == C.RuleActionTypeReject && hasNetworkUDP(d) && len(d.Port) == 0 && len(d.Inbound) == 1 && d.Inbound[0] == "ag-in" {
				if i+1 < len(opts.Route.Rules) {
					next := opts.Route.Rules[i+1].DefaultOptions
					if next.Action == C.RuleActionTypeRoute && next.RouteOptions.Outbound == "vps-out" && len(next.Inbound) == 1 && next.Inbound[0] == "ag-in" {
						foundAgInUDPRejectBeforeRoute = true
					}
				}
			}
		}
		if !foundDirectRUBeforeReject {
			t.Fatalf("expected direct-out RU rule-set rules before catch-all UDP reject")
		}
		if !foundAgInUDPRejectBeforeRoute {
			t.Fatalf("expected ag-in UDP reject immediately before ag-in -> vps-out rule")
		}

		inst, err := box.New(box.Options{Context: ctx, Options: opts})
		if err != nil {
			t.Fatalf("box.New(global) failed: %v", err)
		}
		_ = inst.Close()
	})

	t.Run("ru-blocked-mode", func(t *testing.T) {
		cfgBytes, err := BuildSingBoxTUNConfig(httpEP, 28080, VPNOptions{
			Enabled: true,
			Mode:    VPNModeRUBlocked,
			DataDir: tmp,
		}, 0, "warn")
		if err != nil {
			t.Fatalf("BuildSingBoxTUNConfig(ru-blocked) failed: %v", err)
		}
		ctx, opts, err := ParseSingBoxOptions(cfgBytes)
		if err != nil {
			t.Fatalf("ParseSingBoxOptions failed: %v\n%s", err, string(cfgBytes))
		}
		checkCommonDNS(t, opts)

		if opts.Route.Final != "direct-out" {
			t.Fatalf("route.final = %q, want direct-out", opts.Route.Final)
		}

		vpsRouteCount := 0
		for i, r := range opts.Route.Rules {
			d := r.DefaultOptions
			if d.Action == C.RuleActionTypeReject && (!hasNetworkUDP(d) || len(d.Port) != 0) {
				t.Fatalf("HTTP TUN ru-blocked reject rule[%d] must reject all UDP without port restriction, got %+v", i, d)
			}
			if d.Action == C.RuleActionTypeReject && hasNetworkUDP(d) && len(d.DomainSuffix) == 0 && len(d.RuleSet) == 0 && len(d.Inbound) == 0 {
				t.Fatalf("ru-blocked mode must not have a blanket UDP reject rule (would break direct UDP)")
			}
			if d.Action == C.RuleActionTypeRoute && d.RouteOptions.Outbound == "vps-out" {
				vpsRouteCount++
				if i == 0 {
					t.Fatalf("vps-out rule at index 0 has no preceding UDP reject rule")
				}
				prev := opts.Route.Rules[i-1].DefaultOptions
				if prev.Action != C.RuleActionTypeReject || !hasNetworkUDP(prev) || len(prev.Port) != 0 {
					t.Fatalf("vps-out rule[%d] must be preceded by matching all-UDP reject rule (no port restriction), got rule[%d]=%+v", i, i-1, prev)
				}
			}
		}
		if vpsRouteCount < 4 {
			t.Fatalf("expected at least 4 vps-out rules (ag-in, inlineBlocked, blockedDomainRS, blockedIPRS), got %d", vpsRouteCount)
		}

		inst, err := box.New(box.Options{Context: ctx, Options: opts})
		if err != nil {
			t.Fatalf("box.New(ru-blocked) failed: %v", err)
		}
		_ = inst.Close()
	})
}
