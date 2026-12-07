package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/common/srs"
	"github.com/sagernet/sing-box/option"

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
			wantDNSFinal: "direct-dns",
			wantRuleSets: []string{RuleSetRefilterDomains, RuleSetItdogRUInside, RuleSetRefilterIPs},
		},
		{
			name:          "ru-blocked-xhttp-socks-bridge",
			mode:          VPNModeRUBlocked,
			xraySocksPort: 38111,
			wantFinal:     "direct-out",
			wantDNSFinal:  "direct-dns",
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
			if len(opts.Inbounds) != 2 {
				t.Fatalf("expected 2 inbounds (mixed + tun), got %d", len(opts.Inbounds))
			}

			var raw map[string]any
			if err := json.Unmarshal(cfgBytes, &raw); err != nil {
				t.Fatalf("json unmarshal: %v", err)
			}
			rawStr := string(cfgBytes)
			if !strings.Contains(rawStr, `"89.124.93.100/32"`) {
				t.Fatalf("expected VPS IP anti-loop exclusion 89.124.93.100/32 in TUN config")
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
	if testing.Short() {
		t.Skip("skipping live GitHub rule-set download in -short mode")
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
