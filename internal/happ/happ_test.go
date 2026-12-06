package happ

import (
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseVlessRealityGRPC(t *testing.T) {
	raw := `"vless://11111111-2222-3333-4444-555555555555@nl.example.com:8443?type=grpc&security=reality&pbk=PUBKEY123&fp=chrome&sni=google.com&sid=abcd&serviceName=grpc.svc#NL%20Node"`
	ep, ok := ParseVlessURL(raw)
	if !ok {
		t.Fatalf("expected valid VLESS URL")
	}
	if ep.Kind != KindVLESS || ep.Server != "nl.example.com" || ep.Port != 8443 {
		t.Fatalf("unexpected parsed endpoint: %+v", ep)
	}
	if ep.Security != "reality" || ep.PBK != "PUBKEY123" || ep.Transport != "grpc" || ep.ServiceName != "grpc.svc" {
		t.Fatalf("missing reality/grpc fields: %+v", ep)
	}
	if ep.Name != "NL Node" {
		t.Fatalf("expected fragment 'NL Node', got %q", ep.Name)
	}
}

func TestParseSmartDNSVariants(t *testing.T) {
	cases := []struct {
		in      string
		wantOK  bool
		isAuto  bool
		dnsType string
		server  string
		port    int
	}{
		{"smartdns://auto", true, true, "https", "auto", 443},
		{"smartdns://https://eu.geohide.ru/dns-query", true, false, "https", "eu.geohide.ru", 443},
		{"smartdns://tls://dns.malw.link:853", true, false, "tls", "dns.malw.link", 853},
		{"1.1.1.1", true, false, "udp", "1.1.1.1", 53},
		{"smartdns://127.0.0.1", false, false, "", "", 0},
		{"smartdns://localhost", false, false, "", "", 0},
	}
	for _, tc := range cases {
		ep, ok := ParseSmartDNSURL(tc.in)
		if ok != tc.wantOK {
			t.Fatalf("ParseSmartDNSURL(%q): ok=%v want %v", tc.in, ok, tc.wantOK)
		}
		if !ok {
			continue
		}
		if ep.IsAuto != tc.isAuto || ep.DNSType != tc.dnsType || ep.Server != tc.server || ep.Port != tc.port {
			t.Fatalf("ParseSmartDNSURL(%q) = %+v", tc.in, ep)
		}
	}
}

func TestParseUpstreamGuards(t *testing.T) {
	if _, ok := ParseUpstreamProxyURL("socks5://127.0.0.1:28080"); ok {
		t.Fatal("must reject self-loop :28080")
	}
	ep, ok := ParseUpstreamProxyURL("socks5://127.0.0.1:10808")
	if !ok || ep.Protocol != "socks" || ep.Port != 10808 {
		t.Fatalf("unexpected socks5 parse: %v %+v", ok, ep)
	}
}

func TestExtractBase64AndFilterFakeIP(t *testing.T) {
	raw := "vless://11111111-2222-3333-4444-555555555555@198.18.0.1:443?security=tls#Fake\n" +
		"vless://11111111-2222-3333-4444-555555555555@45.10.20.30:443?security=tls#Real"
	b64 := base64.RawURLEncoding.EncodeToString([]byte(raw))
	nodes := ExtractAllVless(b64)
	if len(nodes) != 2 {
		t.Fatalf("expected 2 extracted nodes, got %d", len(nodes))
	}
	if !IsFakeIP(net.ParseIP("198.18.0.1")) {
		t.Fatal("198.18.0.1 must be detected as FakeIP")
	}
	if IsUsableNode(nodes[0]) {
		t.Fatal("198.18.0.1 node must not be usable")
	}
	if !IsUsableNode(nodes[1]) {
		t.Fatal("45.10.20.30 node must be usable")
	}
}

func TestFetchSubscriptionDetailed(t *testing.T) {
	raw := "vless://11111111-2222-3333-4444-555555555555@de.example.com:443?security=tls#DE\n" +
		"vless://11111111-2222-3333-4444-555555555555@nl.example.com:443?security=tls#NL"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(raw))))
	}))
	defer srv.Close()

	res := FetchSubscriptionDetailed(context.Background(), srv.URL)
	if res.Error != "" || len(res.Nodes) != 2 {
		t.Fatalf("unexpected subscription result: %+v", res)
	}
}

func TestFetchSubscriptionCookieRedirect(t *testing.T) {
	raw := "vless://11111111-2222-3333-4444-555555555555@de.example.com:443?security=tls#DE\n" +
		"vless://11111111-2222-3333-4444-555555555555@nl.example.com:443?security=tls#NL"
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("__check")
		if err != nil || c.Value != "ok" {
			http.SetCookie(w, &http.Cookie{Name: "__check", Value: "ok", Path: "/"})
			http.Redirect(w, r, srv.URL+"/sub", http.StatusTemporaryRedirect)
			return
		}
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(raw))))
	}))
	defer srv.Close()

	res := FetchSubscriptionDetailed(context.Background(), srv.URL+"/sub")
	if res.Error != "" || len(res.Nodes) != 2 {
		t.Fatalf("cookie redirect fetch failed: %+v", res)
	}

	if liveURL := os.Getenv("GRAV_LIVE_SUB_URL"); liveURL != "" {
		liveRes := FetchSubscriptionDetailed(context.Background(), liveURL)
		if liveRes.Error != "" || len(liveRes.Nodes) == 0 {
			t.Fatalf("live subscription fetch failed: %+v", liveRes)
		}
		t.Logf("live subscription via=%s nodes=%d", liveRes.Via, len(liveRes.Nodes))
	}
}

func TestSharedHelpersFormatHostParsePortAndAppDataDirs(t *testing.T) {
	if got := formatHostURI("de.example.com"); got != "de.example.com" {
		t.Fatalf("formatHostURI domain = %q", got)
	}
	if got := formatHostURI("2001:db8::1"); got != "[2001:db8::1]" {
		t.Fatalf("formatHostURI ipv6 = %q", got)
	}
	if got := formatHostURI("[2001:db8::1]"); got != "[2001:db8::1]" {
		t.Fatalf("formatHostURI bracketed ipv6 = %q", got)
	}

	if p, ok := parsePort("", 443); !ok || p != 443 {
		t.Fatalf("parsePort empty default = (%d, %v)", p, ok)
	}
	if _, ok := parsePort("", 0); ok {
		t.Fatal("parsePort empty with invalid default must fail")
	}
	if p, ok := parsePort("8443", 443); !ok || p != 8443 {
		t.Fatalf("parsePort explicit = (%d, %v)", p, ok)
	}
	if _, ok := parsePort("70000", 443); ok {
		t.Fatal("parsePort out of range must fail")
	}

	d1 := filepath.Join(t.TempDir(), "Local")
	t.Setenv("LOCALAPPDATA", d1)
	t.Setenv("APPDATA", d1)
	dirs := appDataDirs()
	if len(dirs) != 1 || dirs[0] != d1 {
		t.Fatalf("expected deduplicated appDataDirs [%q], got %v", d1, dirs)
	}
}

func TestFetchSubscriptionDetailedSingleNodeFast(t *testing.T) {
	raw := "vless://11111111-2222-3333-4444-555555555555@de.example.com:443?security=tls#SingleNode"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(raw))
	}))
	defer srv.Close()

	start := time.Now()
	res := FetchSubscriptionDetailed(context.Background(), srv.URL)
	if res.Error != "" || len(res.Nodes) != 1 || res.Nodes[0].Server != "de.example.com" {
		t.Fatalf("unexpected single-node subscription result: %+v", res)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("expected concurrent port probing + fast fetch <2s, took %v", elapsed)
	}
}

func TestSplitSourcesAndIsMultiSource(t *testing.T) {
	singleKey := "vless://11111111-2222-3333-4444-555555555555@vps.example.com:443?security=reality#My VPS Node"
	if IsMultiSource(singleKey) {
		t.Fatal("single vless:// key must not be treated as multi-source")
	}
	if !IsMultiSource("blook://auto") {
		t.Fatal("blook://auto must be multi-source")
	}
	if !IsMultiSource("https://sub.example.com/abc") {
		t.Fatal("https subscription must be multi-source")
	}

	raw := "\n# comment\n" + singleKey + "\nBLOOK://AUTO\nblook://auto; https://sub1.example.com/a https://sub2.example.com/b\n"
	got := SplitSources(raw)
	if len(got) != 4 {
		t.Fatalf("expected 4 deduplicated sources, got %d: %v", len(got), got)
	}
	if got[0] != singleKey || got[1] != BlookAutoURL || got[2] != "https://sub1.example.com/a" || got[3] != "https://sub2.example.com/b" {
		t.Fatalf("unexpected SplitSources order/values: %v", got)
	}
	if !IsMultiSource(raw) {
		t.Fatal("combined sources must be multi-source")
	}
	if !HasRemoteSource(raw) {
		t.Fatal("expected HasRemoteSource=true")
	}
	if HasRemoteSource(singleKey + "\nblook://auto") {
		t.Fatal("expected HasRemoteSource=false for local-only sources")
	}
}

func TestFetchSubscriptionDetailedMultiSourceMerge(t *testing.T) {
	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Join([]string{
			"vless://11111111-1111-1111-1111-111111111111@s1a.example.com:443?security=tls#Sub1-A",
			"vless://11111111-1111-1111-1111-111111111112@s1b.example.com:443?security=tls#Sub1-B",
		}, "\n")))
	}))
	defer srv1.Close()

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Join([]string{
			"vless://22222222-2222-2222-2222-222222222221@s2a.example.com:443?security=tls#Sub2-A",
			"vless://11111111-1111-1111-1111-111111111111@s1a.example.com:443?security=tls#DuplicateOfS1A",
			"vless://22222222-2222-2222-2222-222222222222@s2b.example.com:443?security=tls#Sub2-B",
		}, "\n")))
	}))
	defer srv2.Close()

	manualKey := "vless://99999999-9999-9999-9999-999999999999@vps.example.com:443?security=reality#NL-VPS"
	combined := JoinSources([]string{manualKey, srv1.URL, srv2.URL})

	res := FetchSubscriptionDetailed(context.Background(), combined)
	if res.Error != "" {
		t.Fatalf("unexpected error: %s", res.Error)
	}
	if len(res.Nodes) != 5 {
		t.Fatalf("expected 5 unique merged nodes (1 manual + 2 sub1 + 2 sub2), got %d: %+v", len(res.Nodes), res.Nodes)
	}
	if res.Nodes[0].Server != "vps.example.com" {
		t.Fatalf("expected manual VPS key first, got %s", res.Nodes[0].Server)
	}
	if res.Nodes[1].Server != "s1a.example.com" || res.Nodes[2].Server != "s2a.example.com" {
		t.Fatalf("expected round-robin interleave [s1a, s2a], got [%s, %s]", res.Nodes[1].Server, res.Nodes[2].Server)
	}
	if !strings.HasPrefix(res.Nodes[1].Name, "[") {
		t.Fatalf("expected source tag prefix on merged subscription node, got %q", res.Nodes[1].Name)
	}

	partial := JoinSources([]string{"http://127.0.0.1:1/dead", srv1.URL})
	resPartial := FetchSubscriptionDetailed(context.Background(), partial)
	if resPartial.Error != "" || len(resPartial.Nodes) != 2 {
		t.Fatalf("expected partial failure resilience returning 2 nodes, got err=%q len=%d", resPartial.Error, len(resPartial.Nodes))
	}
}
