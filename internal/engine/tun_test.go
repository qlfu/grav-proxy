package engine

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/transport/internet/splithttp"

	"github.com/qlfu/grav-proxy/internal/happ"
)

func writeMinimalTestSRS(t *testing.T, path string, domains []string, cidrs []string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create srs: %v", err)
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

func sampleVlessEndpoint() happ.Endpoint {
	return happ.Endpoint{
		Kind:      happ.KindVLESS,
		Raw:       "vless://11111111-1111-1111-1111-111111111111@89.124.93.100:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.logitech.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=12345678#NL-Test",
		Name:      "NL-Test",
		Server:    "89.124.93.100",
		Port:      443,
		UUID:      "11111111-1111-1111-1111-111111111111",
		Flow:      "xtls-rprx-vision",
		Security:  "reality",
		SNI:       "www.logitech.com",
		FP:        "chrome",
		PBK:       "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		SID:       "12345678",
		Transport: "tcp",
	}
}

func TestBuildSingBoxTUNConfig_RUBlockedAndGlobal(t *testing.T) {
	tmp := t.TempDir()
	rsDir := RuleSetsDir(tmp)
	writeMinimalTestSRS(t, filepath.Join(rsDir, "refilter-domains.srs"), []string{"instagram.com", "discord.com"}, nil)
	writeMinimalTestSRS(t, filepath.Join(rsDir, "refilter-ips.srs"), nil, []string{"157.240.0.0/16"})
	writeMinimalTestSRS(t, filepath.Join(rsDir, "itdog-ru-inside.srs"), []string{"youtube.com"}, nil)
	writeMinimalTestSRS(t, filepath.Join(rsDir, "geosite-ru.srs"), []string{"sberbank.ru", "gosuslugi.ru"}, nil)
	writeMinimalTestSRS(t, filepath.Join(rsDir, "geoip-ru.srs"), nil, []string{"77.88.0.0/18"})

	ep := sampleVlessEndpoint()

	for _, tc := range []struct {
		name          string
		mode          string
		xraySocksPort int
		wantFinal     string
		wantDNSFinal  string
		wantRuleSets  []string
	}{
		{
			name:         "ru-blocked-direct-vless",
			mode:         VPNModeRUBlocked,
			wantFinal:    "direct-out",
			wantDNSFinal: "local-dns",
			wantRuleSets: []string{RuleSetRefilterDomains, RuleSetItdogRUInside, RuleSetRefilterIPs},
		},
		{
			name:          "ru-blocked-xhttp-socks-bridge",
			mode:          VPNModeRUBlocked,
			xraySocksPort: 38111,
			wantFinal:     "direct-out",
			wantDNSFinal:  "local-dns",
			wantRuleSets:  []string{RuleSetRefilterDomains, RuleSetItdogRUInside, RuleSetRefilterIPs},
		},
		{
			name:         "global-except-ru",
			mode:         VPNModeGlobal,
			wantFinal:    "vps-out",
			wantDNSFinal: "remote-dns",
			wantRuleSets: []string{RuleSetGeositeRU, RuleSetGeoIPRU},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgBytes, err := BuildSingBoxTUNConfig(ep, 28080, VPNOptions{
				Enabled: true,
				Mode:    tc.mode,
				DataDir: tmp,
			}, tc.xraySocksPort, "warn")
			if err != nil {
				t.Fatalf("BuildSingBoxTUNConfig failed: %v", err)
			}

			ctx, opts, err := ParseSingBoxOptions(cfgBytes)
			if err != nil {
				t.Fatalf("ParseSingBoxOptions failed: %v\nJSON:\n%s", err, string(cfgBytes))
			}

			if opts.Route == nil || opts.Route.Final != tc.wantFinal {
				t.Fatalf("route.final = %v, want %q", opts.Route, tc.wantFinal)
			}
			if !opts.Route.AutoDetectInterface {
				t.Fatalf("route.auto_detect_interface must be true")
			}
			if opts.DNS == nil || opts.DNS.Final != tc.wantDNSFinal {
				t.Fatalf("dns.final = %v, want %q", opts.DNS, tc.wantDNSFinal)
			}
			if opts.DNS.Strategy != option.DomainStrategy(C.DomainStrategyIPv4Only) {
				t.Fatalf("dns.strategy = %v, want ipv4_only", opts.DNS.Strategy)
			}
			if len(opts.Inbounds) != 2 {
				t.Fatalf("expected 2 inbounds (mixed + tun), got %d", len(opts.Inbounds))
			}
			var tunOpts *option.TunInboundOptions
			for _, in := range opts.Inbounds {
				if in.Type == C.TypeTun {
					tunOpts, _ = in.Options.(*option.TunInboundOptions)
				}
			}
			if tunOpts == nil {
				t.Fatalf("missing tun inbound options in parsed config")
			}
			if !tunOpts.AutoRoute || !tunOpts.StrictRoute {
				t.Fatalf("tun auto_route=%v strict_route=%v, want both true", tunOpts.AutoRoute, tunOpts.StrictRoute)
			}
			if tunOpts.DNSMode != "" && tunOpts.DNSMode != "hijack" {
				t.Fatalf("tun dns_mode = %q, want empty (default hijack) or hijack", tunOpts.DNSMode)
			}
			wantTUNPrefix := netip.MustParsePrefix(DefaultTUNAddress)
			if len(tunOpts.Address) != 1 || tunOpts.Address[0] != wantTUNPrefix {
				t.Fatalf("tun address = %v, want IPv4-only [%s]", tunOpts.Address, wantTUNPrefix)
			}
			excludes := make(map[netip.Prefix]bool, len(tunOpts.RouteExcludeAddress))
			for _, p := range tunOpts.RouteExcludeAddress {
				excludes[p] = true
			}
			for _, want := range []string{
				"127.0.0.0/8",
				"10.0.0.0/8",
				"172.16.0.0/12",
				"192.168.0.0/16",
				"89.124.93.100/32",
			} {
				if !excludes[netip.MustParsePrefix(want)] {
					t.Fatalf("tun route_exclude_address missing %s (got %v)", want, tunOpts.RouteExcludeAddress)
				}
			}

			var raw map[string]any
			if err := json.Unmarshal(cfgBytes, &raw); err != nil {
				t.Fatalf("json unmarshal: %v", err)
			}
			rawStr := string(cfgBytes)
			if !strings.Contains(rawStr, `"89.124.93.100/32"`) {
				t.Fatalf("expected VPS IP anti-loop exclusion 89.124.93.100/32 in TUN config")
			}
			if strings.Contains(rawStr, `"77.88.8.8"`) {
				t.Fatalf("TUN config must not hardcode UDP DNS 77.88.8.8")
			}
			if opts.Route.DefaultDomainResolver == nil || opts.Route.DefaultDomainResolver.Server != "local-dns" {
				t.Fatalf("expected route.default_domain_resolver=local-dns, got %+v", opts.Route.DefaultDomainResolver)
			}
			for _, srv := range opts.DNS.Servers {
				if srv.Tag == "direct-dns" {
					t.Fatalf("unexpected hardcoded direct-dns server in TUN config: %+v", opts.DNS.Servers)
				}
			}
			if tc.xraySocksPort == 0 {
				outs := raw["outbounds"].([]any)
				vps := outs[0].(map[string]any)
				dr, _ := vps["domain_resolver"].(map[string]any)
				if dr == nil || dr["server"] != "local-dns" {
					t.Fatalf("expected vpsOut domain_resolver=local-dns, got %+v", vps["domain_resolver"])
				}
			}
			for _, rsTag := range tc.wantRuleSets {
				if !strings.Contains(rawStr, `"`+rsTag+`"`) {
					t.Fatalf("expected rule_set tag %q in config", rsTag)
				}
			}

			// Verify full sing-box construction (loads local binary .srs files & validates all references without opening Wintun).
			inst, err := box.New(box.Options{Context: ctx, Options: opts})
			if err != nil {
				t.Fatalf("box.New with TUN + SRS failed: %v", err)
			}
			_ = inst.Close()
		})
	}
}

func TestBuildSingBoxTUNConfig_FallbackWithoutSRS(t *testing.T) {
	ep := sampleVlessEndpoint()
	cfgBytes, err := BuildSingBoxTUNConfig(ep, 28080, VPNOptions{
		Enabled: true,
		Mode:    VPNModeRUBlocked,
		DataDir: t.TempDir(),
	}, 0, "warn")
	if err != nil {
		t.Fatalf("BuildSingBoxTUNConfig without srs failed: %v", err)
	}
	ctx, opts, err := ParseSingBoxOptions(cfgBytes)
	if err != nil {
		t.Fatalf("ParseSingBoxOptions failed: %v", err)
	}
	if len(opts.Route.RuleSet) != 0 {
		t.Fatalf("expected 0 rule_sets when cache is empty, got %d", len(opts.Route.RuleSet))
	}
	inst, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("box.New without SRS failed: %v", err)
	}
	_ = inst.Close()
}

func TestBuildXraySocksConfig_Valid(t *testing.T) {
	origDefault := defaultPhysicalInterfaceFn
	origByName := interfaceByNameFn
	t.Cleanup(func() {
		defaultPhysicalInterfaceFn = origDefault
		interfaceByNameFn = origByName
	})
	defaultPhysicalInterfaceFn = func() (string, int) { return "Ethernet", 5 }
	interfaceByNameFn = func(name string) (*net.Interface, error) {
		return &net.Interface{Index: 5, Name: name, Flags: net.FlagUp}, nil
	}

	ep := sampleVlessEndpoint()
	ep.Transport = "xhttp"
	ep.Path = "/xhttp"
	ep.Flow = ""
	cfg, err := BuildXraySocksConfig(ep, 38123, "warning")
	if err != nil {
		t.Fatalf("BuildXraySocksConfig failed: %v", err)
	}
	if len(cfg.Inbound) != 1 || cfg.Inbound[0].Tag != "socks-in" {
		t.Fatalf("unexpected xray socks inbound: %+v", cfg.Inbound)
	}
}

func TestDefaultPhysicalInterfaceSkipsGravProxyTUN(t *testing.T) {
	name, idx := DefaultPhysicalInterface()
	if name == "" && idx == 0 {
		t.Skip("no default IPv4 route on host")
	}
	if strings.EqualFold(name, DefaultTUNInterfaceName) || strings.Contains(strings.ToLower(name), "wintun") {
		t.Fatalf("DefaultPhysicalInterface must skip TUN adapter, got %q (idx=%d)", name, idx)
	}
}

func TestBuildXrayOutboundPreservesHostWithResolvedIP(t *testing.T) {
	extractHost := func(t *testing.T, ep happ.Endpoint, resolvedIP string) string {
		t.Helper()
		ob, err := buildXrayOutboundWithOpts(ep, "vps-out", "Wi-Fi", resolvedIP)
		if err != nil {
			t.Fatalf("buildXrayOutboundWithOpts failed: %v", err)
		}
		if ob.Tag != "vps-out" {
			t.Fatalf("unexpected tag: %q", ob.Tag)
		}
		scInst, err := ob.SenderSettings.GetInstance()
		if err != nil {
			t.Fatalf("SenderSettings.GetInstance: %v", err)
		}
		sc := scInst.(*proxyman.SenderConfig)
		shInst, err := sc.StreamSettings.TransportSettings[0].Settings.GetInstance()
		if err != nil {
			t.Fatalf("TransportSettings[0].Settings.GetInstance: %v", err)
		}
		return shInst.(*splithttp.Config).Host
	}

	t.Run("no-host-no-sni-uses-server", func(t *testing.T) {
		ep := sampleVlessEndpoint()
		ep.Server = "se-arn-15.never-ever.auction"
		ep.SNI = ""
		ep.Host = ""
		ep.Security = "tls"
		ep.PBK = ""
		ep.SID = ""
		ep.Flow = ""
		ep.Transport = "xhttp"
		ep.Path = "/xhttp"

		if got := extractHost(t, ep, "84.32.106.35"); got != "se-arn-15.never-ever.auction" {
			t.Fatalf("splithttp.Config.Host = %q, want %q", got, "se-arn-15.never-ever.auction")
		}
	})

	t.Run("cdn-sni-preserved-over-edge-server", func(t *testing.T) {
		ep := sampleVlessEndpoint()
		ep.Server = "edge-01.cdn-node.net"
		ep.SNI = "app.cdn.example.com"
		ep.Host = ""
		ep.Security = "tls"
		ep.PBK = ""
		ep.SID = ""
		ep.Flow = ""
		ep.Transport = "xhttp"
		ep.Path = "/xhttp"

		if got := extractHost(t, ep, "84.32.106.35"); got != "app.cdn.example.com" {
			t.Fatalf("splithttp.Config.Host = %q, want CDN SNI %q", got, "app.cdn.example.com")
		}
	})

	t.Run("explicit-host-preserved", func(t *testing.T) {
		ep := sampleVlessEndpoint()
		ep.Server = "edge-01.cdn-node.net"
		ep.SNI = "sni.example.com"
		ep.Host = "custom.example.com"
		ep.Security = "tls"
		ep.PBK = ""
		ep.SID = ""
		ep.Flow = ""
		ep.Transport = "xhttp"
		ep.Path = "/xhttp"

		if got := extractHost(t, ep, "84.32.106.35"); got != "custom.example.com" {
			t.Fatalf("splithttp.Config.Host = %q, want explicit host %q", got, "custom.example.com")
		}
	})
}

func TestTUNConfig_ReverseMappingLocalDNSAndScopedXHTTPQUICReject(t *testing.T) {
	tmp := t.TempDir()
	rsDir := RuleSetsDir(tmp)
	writeMinimalTestSRS(t, filepath.Join(rsDir, "refilter-domains.srs"), []string{"instagram.com"}, nil)
	writeMinimalTestSRS(t, filepath.Join(rsDir, "refilter-ips.srs"), nil, []string{"157.240.0.0/16"})
	writeMinimalTestSRS(t, filepath.Join(rsDir, "itdog-ru-inside.srs"), []string{"youtube.com"}, nil)
	writeMinimalTestSRS(t, filepath.Join(rsDir, "geosite-ru.srs"), []string{"sberbank.ru"}, nil)
	writeMinimalTestSRS(t, filepath.Join(rsDir, "geoip-ru.srs"), nil, []string{"77.88.0.0/18"})

	ep := sampleVlessEndpoint()
	isUDP443Reject := func(d option.DefaultRule) bool {
		return d.Action == C.RuleActionTypeReject &&
			len(d.Network) == 1 && d.Network[0] == "udp" &&
			len(d.Port) == 1 && d.Port[0] == 443
	}
	sameProxiedMatch := func(a, b option.DefaultRule) bool {
		return slices.Equal(a.Inbound, b.Inbound) &&
			slices.Equal(a.DomainSuffix, b.DomainSuffix) &&
			slices.Equal(a.RuleSet, b.RuleSet) &&
			slices.Equal(a.IPCIDR, b.IPCIDR)
	}

	t.Run("ru-blocked-xhttp-scoped-quic-reject-and-dns", func(t *testing.T) {
		cfgBytes, err := BuildSingBoxTUNConfig(ep, 28080, VPNOptions{
			Enabled: true,
			Mode:    VPNModeRUBlocked,
			DataDir: tmp,
		}, 38111, "warn")
		if err != nil {
			t.Fatalf("BuildSingBoxTUNConfig: %v", err)
		}
		ctx, opts, err := ParseSingBoxOptions(cfgBytes)
		if err != nil {
			t.Fatalf("ParseSingBoxOptions: %v", err)
		}
		if !opts.DNS.ReverseMapping {
			t.Fatal("expected dns.reverse_mapping=true")
		}
		foundLocalDNS := false
		for _, srv := range opts.DNS.Servers {
			if srv.Tag == "local-dns" && srv.Type == C.DNSTypeLocal {
				foundLocalDNS = true
			}
		}
		if !foundLocalDNS {
			t.Fatalf("expected local-dns server with type=local in %+v", opts.DNS.Servers)
		}
		foundLocalRule := false
		for _, r := range opts.DNS.Rules {
			if r.Type == C.RuleTypeDefault && r.DefaultOptions.RouteOptions.Server == "local-dns" {
				for _, suf := range r.DefaultOptions.DomainSuffix {
					if suf == "home.arpa" {
						foundLocalRule = true
					}
				}
			}
		}
		if !foundLocalRule {
			t.Fatalf("expected local domains DNS rule targeting local-dns")
		}

		vpsRules := 0
		for i, r := range opts.Route.Rules {
			d := r.DefaultOptions
			if isUDP443Reject(d) && len(d.Inbound) == 0 && len(d.DomainSuffix) == 0 && len(d.RuleSet) == 0 && len(d.IPCIDR) == 0 {
				t.Fatalf("ru-blocked mode must not contain blanket udp/443 reject (index %d)", i)
			}
			if d.Action == C.RuleActionTypeRoute && d.RouteOptions.Outbound == "vps-out" {
				vpsRules++
				if i == 0 || !isUDP443Reject(opts.Route.Rules[i-1].DefaultOptions) {
					t.Fatalf("vps-out rule[%d] must be preceded by scoped udp/443 reject", i)
				}
			}
		}
		if vpsRules < 4 {
			t.Fatalf("expected at least 4 proxied vps-out rules, got %d", vpsRules)
		}

		inst, err := box.New(box.Options{Context: ctx, Options: opts})
		if err != nil {
			t.Fatalf("box.New: %v", err)
		}
		_ = inst.Close()
	})

	t.Run("global-xhttp-quic-reject-after-ru-direct", func(t *testing.T) {
		cfgBytes, err := BuildSingBoxTUNConfig(ep, 28080, VPNOptions{
			Enabled: true,
			Mode:    VPNModeGlobal,
			DataDir: tmp,
		}, 38111, "warn")
		if err != nil {
			t.Fatalf("BuildSingBoxTUNConfig: %v", err)
		}
		ctx, opts, err := ParseSingBoxOptions(cfgBytes)
		if err != nil {
			t.Fatalf("ParseSingBoxOptions: %v", err)
		}
		lastDirectRUIdx := -1
		blanketRejectIdx := -1
		for i, r := range opts.Route.Rules {
			d := r.DefaultOptions
			if d.Action == C.RuleActionTypeRoute && d.RouteOptions.Outbound == "direct-out" && (len(d.RuleSet) > 0 || len(d.DomainSuffix) > 5) {
				lastDirectRUIdx = i
			}
			if isUDP443Reject(d) && len(d.Inbound) == 0 && len(d.DomainSuffix) == 0 && len(d.RuleSet) == 0 && len(d.IPCIDR) == 0 {
				blanketRejectIdx = i
			}
		}
		if lastDirectRUIdx < 0 || blanketRejectIdx <= lastDirectRUIdx {
			t.Fatalf("global catch-all udp/443 reject (idx=%d) must come after RU direct rules (idx=%d)", blanketRejectIdx, lastDirectRUIdx)
		}
		inst, err := box.New(box.Options{Context: ctx, Options: opts})
		if err != nil {
			t.Fatalf("box.New: %v", err)
		}
		_ = inst.Close()
	})

	t.Run("ru-blocked-vless-scoped-quic-reject-preserves-other-udp", func(t *testing.T) {
		cfgBytes, err := BuildSingBoxTUNConfig(ep, 28080, VPNOptions{
			Enabled: true,
			Mode:    VPNModeRUBlocked,
			DataDir: tmp,
		}, 0, "warn")
		if err != nil {
			t.Fatalf("BuildSingBoxTUNConfig: %v", err)
		}
		ctx, opts, err := ParseSingBoxOptions(cfgBytes)
		if err != nil {
			t.Fatalf("ParseSingBoxOptions: %v", err)
		}
		if len(opts.Route.Rules) < 2 || opts.Route.Rules[1].DefaultOptions.Action != C.RuleActionTypeHijackDNS {
			t.Fatalf("expected hijack-dns at route.rules[1], got %+v", opts.Route.Rules)
		}

		vpsRules := 0
		for i, r := range opts.Route.Rules {
			d := r.DefaultOptions
			if d.Action == C.RuleActionTypeReject {
				if !isUDP443Reject(d) {
					t.Fatalf("regular VLESS ru-blocked reject rule[%d] must reject udp:443 only (never all UDP), got %+v", i, d)
				}
				if len(d.Inbound) == 0 && len(d.DomainSuffix) == 0 && len(d.RuleSet) == 0 && len(d.IPCIDR) == 0 {
					t.Fatalf("ru-blocked mode must not contain blanket udp/443 reject (index %d)", i)
				}
			}
			if d.Action == C.RuleActionTypeRoute && d.RouteOptions.Outbound == "vps-out" {
				vpsRules++
				if len(d.Network) != 0 || len(d.Port) != 0 {
					t.Fatalf("vps-out rule[%d] must keep non-443 UDP routed to vps-out, got network=%v port=%v", i, d.Network, d.Port)
				}
				if i == 0 || !isUDP443Reject(opts.Route.Rules[i-1].DefaultOptions) || !sameProxiedMatch(opts.Route.Rules[i-1].DefaultOptions, d) {
					t.Fatalf("vps-out rule[%d] must be preceded by matching scoped udp/443 reject, prev=%+v cur=%+v", i, opts.Route.Rules[i-1].DefaultOptions, d)
				}
			}
		}
		if vpsRules < 4 {
			t.Fatalf("expected at least 4 proxied vps-out rules (ag-in, inlineBlocked, blockedDomainRS, blockedIPRS), got %d", vpsRules)
		}

		inst, err := box.New(box.Options{Context: ctx, Options: opts})
		if err != nil {
			t.Fatalf("box.New: %v", err)
		}
		_ = inst.Close()
	})

	t.Run("global-vless-quic-reject-after-ru-direct", func(t *testing.T) {
		cfgBytes, err := BuildSingBoxTUNConfig(ep, 28080, VPNOptions{
			Enabled: true,
			Mode:    VPNModeGlobal,
			DataDir: tmp,
		}, 0, "warn")
		if err != nil {
			t.Fatalf("BuildSingBoxTUNConfig: %v", err)
		}
		ctx, opts, err := ParseSingBoxOptions(cfgBytes)
		if err != nil {
			t.Fatalf("ParseSingBoxOptions: %v", err)
		}
		if len(opts.Route.Rules) < 2 || opts.Route.Rules[1].DefaultOptions.Action != C.RuleActionTypeHijackDNS {
			t.Fatalf("expected hijack-dns at route.rules[1], got %+v", opts.Route.Rules)
		}

		lastDirectRUIdx := -1
		blanketRejectIdx := -1
		foundAgInQUICReject := false
		for i, r := range opts.Route.Rules {
			d := r.DefaultOptions
			if d.Action == C.RuleActionTypeReject && !isUDP443Reject(d) {
				t.Fatalf("regular VLESS global reject rule[%d] must reject udp:443 only (never all UDP), got %+v", i, d)
			}
			if d.Action == C.RuleActionTypeRoute && d.RouteOptions.Outbound == "direct-out" && (len(d.RuleSet) > 0 || len(d.DomainSuffix) > 5) {
				lastDirectRUIdx = i
			}
			if isUDP443Reject(d) && len(d.Inbound) == 1 && d.Inbound[0] == "ag-in" {
				if i+1 < len(opts.Route.Rules) {
					next := opts.Route.Rules[i+1].DefaultOptions
					if next.Action == C.RuleActionTypeRoute && next.RouteOptions.Outbound == "vps-out" && sameProxiedMatch(d, next) {
						foundAgInQUICReject = true
					}
				}
			}
			if isUDP443Reject(d) && len(d.Inbound) == 0 && len(d.DomainSuffix) == 0 && len(d.RuleSet) == 0 && len(d.IPCIDR) == 0 {
				blanketRejectIdx = i
			}
		}
		if !foundAgInQUICReject {
			t.Fatalf("expected ag-in udp/443 reject immediately before ag-in -> vps-out")
		}
		if lastDirectRUIdx < 0 || blanketRejectIdx <= lastDirectRUIdx {
			t.Fatalf("global catch-all udp/443 reject (idx=%d) must come after RU direct rules (idx=%d)", blanketRejectIdx, lastDirectRUIdx)
		}
		if blanketRejectIdx != len(opts.Route.Rules)-1 {
			t.Fatalf("expected global catch-all udp/443 reject at last rule index %d, got %d", len(opts.Route.Rules)-1, blanketRejectIdx)
		}

		inst, err := box.New(box.Options{Context: ctx, Options: opts})
		if err != nil {
			t.Fatalf("box.New: %v", err)
		}
		_ = inst.Close()
	})

	t.Run("tun-ws-cdn-host-uses-sni-not-server", func(t *testing.T) {
		wsEP := sampleVlessEndpoint()
		wsEP.Server = "edge-01.cdn-node.net"
		wsEP.SNI = "cdn.example.com"
		wsEP.Host = ""
		wsEP.Security = "tls"
		wsEP.PBK = ""
		wsEP.SID = ""
		wsEP.Flow = ""
		wsEP.Transport = "ws"
		wsEP.Path = "/ws"

		cfgBytes, err := buildSingBoxTUNConfigWithResolved(wsEP, 28080, VPNOptions{
			Enabled: true,
			Mode:    VPNModeRUBlocked,
			DataDir: tmp,
		}, 0, []string{"203.0.113.55"}, true, "warn")
		if err != nil {
			t.Fatalf("buildSingBoxTUNConfigWithResolved: %v", err)
		}
		var raw map[string]any
		if err := json.Unmarshal(cfgBytes, &raw); err != nil {
			t.Fatal(err)
		}
		outs := raw["outbounds"].([]any)
		vps := outs[0].(map[string]any)
		if vps["server"] != "203.0.113.55" {
			t.Fatalf("expected server=203.0.113.55, got %v", vps["server"])
		}
		tr := vps["transport"].(map[string]any)
		hdrs := tr["headers"].(map[string]any)
		if hdrs["Host"] != "cdn.example.com" {
			t.Fatalf("expected WS Host=cdn.example.com, got %v", hdrs["Host"])
		}
	})
}

func TestStartSingBoxBatchStartsCleanly(t *testing.T) {
	ports, err := ReserveLoopbackPorts(1)
	if err != nil {
		t.Fatalf("ReserveLoopbackPorts: %v", err)
	}
	stop, err := startSingBoxBatch([]happ.Endpoint{sampleVlessEndpoint()}, ports)
	if err != nil {
		t.Fatalf("startSingBoxBatch failed: %v", err)
	}
	defer stop()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := waitPortsReady(ctx, ports, 3*time.Second); err != nil {
		t.Fatalf("waitPortsReady failed: %v", err)
	}
}

func TestEnsureRuleSets_DownloadAndValidateSRS(t *testing.T) {
	srcDir := t.TempDir()
	validPath := filepath.Join(srcDir, "sample.srs")
	writeMinimalTestSRS(t, validPath, []string{"example.org"}, nil)
	validBytes, err := os.ReadFile(validPath)
	if err != nil {
		t.Fatalf("read sample srs: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/good.srs":
			_, _ = w.Write(validBytes)
		case "/bad.srs":
			_, _ = w.Write([]byte("not an srs file, maybe html error page"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dstDir := t.TempDir()
	specs := []RuleSetSpec{
		{Tag: RuleSetRefilterDomains, FileName: "refilter-domains.srs", URL: srv.URL + "/good.srs", Mode: VPNModeRUBlocked},
		{Tag: RuleSetRefilterIPs, FileName: "refilter-ips.srs", URL: srv.URL + "/bad.srs", Mode: VPNModeRUBlocked},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sum := ensureRuleSetsWithSpecs(ctx, dstDir, "", true, specs)
	if sum.Ready != 1 || sum.Updated != 1 {
		t.Fatalf("expected 1 ready/updated, got ready=%d updated=%d files=%+v", sum.Ready, sum.Updated, sum.Files)
	}
	avail := AvailableRuleSets(dstDir)
	if _, ok := avail[RuleSetRefilterDomains]; !ok {
		t.Fatalf("expected valid refilter-domains.srs in AvailableRuleSets")
	}
	if _, ok := avail[RuleSetRefilterIPs]; ok {
		t.Fatalf("invalid SRS file must not be accepted into AvailableRuleSets")
	}

	// Second call without force must reuse cache without re-downloading.
	sum2 := ensureRuleSetsWithSpecs(ctx, dstDir, "", false, specs[:1])
	if sum2.Ready != 1 || sum2.Updated != 0 {
		t.Fatalf("expected cache hit (ready=1, updated=0), got ready=%d updated=%d", sum2.Ready, sum2.Updated)
	}
}

func TestLiveRuleSetsDownloadAndSingBoxLoad(t *testing.T) {
	if testing.Short() || os.Getenv("GRAVPROXY_LIVE_TESTS") != "1" {
		t.Skip("set GRAVPROXY_LIVE_TESTS=1 to run live GitHub rule-set download test")
	}
	tmp := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	sum := EnsureRuleSets(ctx, tmp, "http://127.0.0.1:28080", true)
	if sum.Ready != len(BuiltinRuleSets) {
		t.Fatalf("expected all %d live .srs rule-sets ready, got %d: %+v", len(BuiltinRuleSets), sum.Ready, sum.Files)
	}
	for _, f := range sum.Files {
		t.Logf("SRS %-18s size=%d B err=%q", f.Tag, f.SizeBytes, f.Error)
	}

	ep := sampleVlessEndpoint()
	for _, mode := range []string{VPNModeRUBlocked, VPNModeGlobal} {
		cfgBytes, err := BuildSingBoxTUNConfig(ep, 28080, VPNOptions{
			Enabled: true,
			Mode:    mode,
			DataDir: tmp,
		}, 0, "warn")
		if err != nil {
			t.Fatalf("BuildSingBoxTUNConfig(%s): %v", mode, err)
		}
		sbCtx, opts, err := ParseSingBoxOptions(cfgBytes)
		if err != nil {
			t.Fatalf("ParseSingBoxOptions(%s): %v", mode, err)
		}
		inst, err := box.New(box.Options{Context: sbCtx, Options: opts})
		if err != nil {
			t.Fatalf("box.New(%s) with REAL GitHub .srs failed: %v", mode, err)
		}
		_ = inst.Close()
	}
}

func TestBuildOutboundMapConnectTimeoutAndLogSink(t *testing.T) {
	ep := sampleVlessEndpoint()
	out := BuildOutboundMap(ep, "vps-out")
	if out["connect_timeout"] != "10s" {
		t.Fatalf("expected connect_timeout=10s, got %v", out["connect_timeout"])
	}
	cfgBytes, err := BuildSingBoxTUNConfig(ep, 28080, VPNOptions{Enabled: true, Mode: VPNModeGlobal, DataDir: t.TempDir()}, 0, "warn")
	if err != nil {
		t.Fatalf("BuildSingBoxTUNConfig: %v", err)
	}
	sbCtx, opts, err := ParseSingBoxOptions(cfgBytes)
	if err != nil {
		t.Fatalf("ParseSingBoxOptions: %v", err)
	}
	inst, err := box.New(box.Options{Context: sbCtx, Options: opts})
	if err != nil {
		t.Fatalf("box.New: %v", err)
	}
	defer inst.Close()

	mgr := NewManager()
	var gotLevel, gotMsg string
	mgr.SetLogSink(func(level, msg string) {
		gotLevel, gotMsg = level, msg
	})
	mgr.attachLogSink(inst)

	adapter := &singBoxLogAdapter{sink: mgr.logSink}
	adapter.WriteMessage(2, "dial tcp 77.90.36.77:443: i/o timeout")
	if gotLevel != "CORE" || !strings.Contains(gotMsg, "i/o timeout") {
		t.Fatalf("unexpected log sink output: level=%q msg=%q", gotLevel, gotMsg)
	}
}

func TestBuildSingBoxTUNConfig_LocalDomainsUseLocalOutWithLocalDNS(t *testing.T) {
	ep := sampleVlessEndpoint()
	tmp := t.TempDir()

	for _, mode := range []string{VPNModeRUBlocked, VPNModeGlobal} {
		t.Run(mode, func(t *testing.T) {
			cfgBytes, err := BuildSingBoxTUNConfig(ep, 28080, VPNOptions{
				Enabled: true,
				Mode:    mode,
				DataDir: tmp,
			}, 0, "warn")
			if err != nil {
				t.Fatalf("BuildSingBoxTUNConfig(%s): %v", mode, err)
			}

			var raw map[string]any
			if err := json.Unmarshal(cfgBytes, &raw); err != nil {
				t.Fatalf("json.Unmarshal: %v", err)
			}

			outs := raw["outbounds"].([]any)
			var localOut map[string]any
			for _, item := range outs {
				m := item.(map[string]any)
				if m["tag"] == "local-out" {
					localOut = m
					break
				}
			}
			if localOut == nil {
				t.Fatalf("missing local-out outbound in TUN config")
			}
			if localOut["type"] != "direct" {
				t.Fatalf("local-out type = %v, want direct", localOut["type"])
			}
			dr, _ := localOut["domain_resolver"].(map[string]any)
			if dr == nil || dr["server"] != "local-dns" || dr["strategy"] != "ipv4_only" {
				t.Fatalf("local-out domain_resolver = %+v, want {server:local-dns strategy:ipv4_only}", localOut["domain_resolver"])
			}

			ctx, opts, err := ParseSingBoxOptions(cfgBytes)
			if err != nil {
				t.Fatalf("ParseSingBoxOptions(%s): %v", mode, err)
			}
			if len(opts.Route.Rules) < 3 {
				t.Fatalf("expected at least 3 route rules, got %d", len(opts.Route.Rules))
			}
			localRule := opts.Route.Rules[2].DefaultOptions
			if localRule.Action != C.RuleActionTypeRoute || localRule.RouteOptions.Outbound != "local-out" {
				t.Fatalf("route.rules[2] = %+v, want route -> local-out", localRule)
			}
			gotSuffixes := make(map[string]bool, len(localRule.DomainSuffix))
			for _, s := range localRule.DomainSuffix {
				gotSuffixes[s] = true
			}
			for _, want := range []string{"localhost", "local", "lan", "home.arpa"} {
				if !gotSuffixes[want] {
					t.Fatalf("route.rules[2] missing domain_suffix %q (got %v)", want, localRule.DomainSuffix)
				}
			}

			inst, err := box.New(box.Options{Context: ctx, Options: opts})
			if err != nil {
				t.Fatalf("box.New(%s) failed: %v", mode, err)
			}
			_ = inst.Close()
		})
	}
}

func TestTUNConfigIPv6BracketStripping(t *testing.T) {
	ep := sampleVlessEndpoint()
	ep.Server = "[2001:db8::1]"

	cidrs := resolveServerDirectCIDRs(ep.Server)
	if len(cidrs) != 1 || cidrs[0] != "2001:db8::1/128" {
		t.Fatalf("resolveServerDirectCIDRs([2001:db8::1]) = %v, want [2001:db8::1/128]", cidrs)
	}

	cfgBytes, err := BuildSingBoxTUNConfig(ep, 28080, VPNOptions{
		Enabled: true,
		Mode:    VPNModeRUBlocked,
		DataDir: t.TempDir(),
	}, 0, "warn")
	if err != nil {
		t.Fatalf("BuildSingBoxTUNConfig([2001:db8::1]): %v", err)
	}
	_, opts, err := ParseSingBoxOptions(cfgBytes)
	if err != nil {
		t.Fatalf("ParseSingBoxOptions: %v", err)
	}
	for _, r := range opts.DNS.Rules {
		for _, d := range r.DefaultOptions.Domain {
			if strings.Contains(d, "2001:db8::1") {
				t.Fatalf("bracketed IPv6 literal must not be added to DNS domain rule: %+v", r.DefaultOptions)
			}
		}
	}
	for _, r := range opts.Route.Rules {
		for _, d := range r.DefaultOptions.Domain {
			if strings.Contains(d, "2001:db8::1") {
				t.Fatalf("bracketed IPv6 literal must not be added to route domain rule: %+v", r.DefaultOptions)
			}
		}
	}
}

func TestBuildSingBoxTUNConfig_DisableColorAndTelegramCIDRs(t *testing.T) {
	tgIP := netip.MustParseAddr("149.154.167.220")
	covered := false
	for _, c := range VPNTelegramCIDRs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			t.Fatalf("invalid CIDR in VPNTelegramCIDRs %q: %v", c, err)
		}
		if p.Contains(tgIP) {
			covered = true
		}
	}
	if !covered {
		t.Fatalf("expected VPNTelegramCIDRs to cover %s", tgIP)
	}

	tmp := t.TempDir()
	rsDir := RuleSetsDir(tmp)
	writeMinimalTestSRS(t, filepath.Join(rsDir, "refilter-domains.srs"), []string{"instagram.com"}, nil)
	writeMinimalTestSRS(t, filepath.Join(rsDir, "refilter-ips.srs"), nil, []string{"157.240.0.0/16"})
	writeMinimalTestSRS(t, filepath.Join(rsDir, "itdog-ru-inside.srs"), []string{"youtube.com"}, nil)
	writeMinimalTestSRS(t, filepath.Join(rsDir, "geosite-ru.srs"), []string{"sberbank.ru"}, nil)
	writeMinimalTestSRS(t, filepath.Join(rsDir, "geoip-ru.srs"), nil, []string{"77.88.0.0/18", "149.154.160.0/20"})

	ep := sampleVlessEndpoint()

	t.Run("global-telegram-before-geoip-ru", func(t *testing.T) {
		cfgBytes, err := BuildSingBoxTUNConfig(ep, 28080, VPNOptions{
			Enabled: true,
			Mode:    VPNModeGlobal,
			DataDir: tmp,
		}, 0, "warn")
		if err != nil {
			t.Fatalf("BuildSingBoxTUNConfig(global): %v", err)
		}
		ctx, opts, err := ParseSingBoxOptions(cfgBytes)
		if err != nil {
			t.Fatalf("ParseSingBoxOptions(global): %v", err)
		}
		if opts.Log == nil || !opts.Log.DisableColor {
			t.Fatalf("expected TUN global opts.Log.DisableColor=true, got %+v", opts.Log)
		}

		privateIdx := -1
		serverDirectIdx := -1
		tgRouteIdx := -1
		geoipRUIdx := -1
		for i, r := range opts.Route.Rules {
			d := r.DefaultOptions
			if d.IPIsPrivate && d.RouteOptions.Outbound == "direct-out" {
				privateIdx = i
			}
			if d.Action == C.RuleActionTypeRoute && d.RouteOptions.Outbound == "direct-out" && slices.Contains(d.IPCIDR, "89.124.93.100/32") {
				serverDirectIdx = i
			}
			if d.Action == C.RuleActionTypeRoute && d.RouteOptions.Outbound == "vps-out" && slices.Equal(d.IPCIDR, VPNTelegramCIDRs) {
				tgRouteIdx = i
			}
			if d.Action == C.RuleActionTypeRoute && d.RouteOptions.Outbound == "direct-out" && slices.Contains(d.RuleSet, RuleSetGeoIPRU) {
				geoipRUIdx = i
			}
		}
		if privateIdx < 0 || serverDirectIdx < 0 || tgRouteIdx < 0 || geoipRUIdx < 0 {
			t.Fatalf("missing expected rules: private=%d serverDirect=%d telegram=%d geoipRU=%d", privateIdx, serverDirectIdx, tgRouteIdx, geoipRUIdx)
		}
		if tgRouteIdx <= privateIdx || tgRouteIdx <= serverDirectIdx {
			t.Fatalf("telegram rule (idx=%d) must appear after ip_is_private (%d) and serverDirectCIDRs (%d)", tgRouteIdx, privateIdx, serverDirectIdx)
		}
		if tgRouteIdx >= geoipRUIdx {
			t.Fatalf("telegram rule (idx=%d) must appear before geoip-ru direct-out rule (idx=%d)", tgRouteIdx, geoipRUIdx)
		}

		inst, err := box.New(box.Options{Context: ctx, Options: opts})
		if err != nil {
			t.Fatalf("box.New(global): %v", err)
		}
		_ = inst.Close()
	})

	for _, tc := range []struct {
		name    string
		dataDir string
	}{
		{name: "ru-blocked-with-srs", dataDir: tmp},
		{name: "ru-blocked-offline-no-srs", dataDir: t.TempDir()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgBytes, err := BuildSingBoxTUNConfig(ep, 28080, VPNOptions{
				Enabled: true,
				Mode:    VPNModeRUBlocked,
				DataDir: tc.dataDir,
			}, 0, "warn")
			if err != nil {
				t.Fatalf("BuildSingBoxTUNConfig(%s): %v", tc.name, err)
			}
			ctx, opts, err := ParseSingBoxOptions(cfgBytes)
			if err != nil {
				t.Fatalf("ParseSingBoxOptions(%s): %v", tc.name, err)
			}
			if opts.Log == nil || !opts.Log.DisableColor {
				t.Fatalf("expected TUN ru-blocked opts.Log.DisableColor=true, got %+v", opts.Log)
			}

			foundTG := false
			for _, r := range opts.Route.Rules {
				d := r.DefaultOptions
				if d.Action == C.RuleActionTypeRoute && d.RouteOptions.Outbound == "vps-out" && slices.Equal(d.IPCIDR, VPNTelegramCIDRs) {
					foundTG = true
					break
				}
			}
			if !foundTG {
				t.Fatalf("expected VPNTelegramCIDRs -> vps-out rule in %s", tc.name)
			}

			inst, err := box.New(box.Options{Context: ctx, Options: opts})
			if err != nil {
				t.Fatalf("box.New(%s): %v", tc.name, err)
			}
			_ = inst.Close()
		})
	}
}

func TestMergedInlineBlockedDomainsIncludesMuseAI(t *testing.T) {
	merged := mergedInlineBlockedDomains()
	for _, want := range []string{
		"opencode.ai", "muse.ai", "meta.ai", "api.meta.ai", "meta.com", "llama.com", "api.llama.com",
		"drive.google.com", "c.drive.google.com", "drive.usercontent.google.com", "docs.googleusercontent.com",
	} {
		if !slices.Contains(merged, want) {
			t.Fatalf("mergedInlineBlockedDomains missing %q", want)
		}
	}
}
