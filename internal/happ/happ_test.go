package happ

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	localProxyCandidates = nil
	subscriptionFallbackDNS = ""
	subscriptionDirectResolver = nil
	systemProxyFunc = nil
	allowPrivateRedirects = false
	os.Exit(m.Run())
}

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
		{"2606:4700:4700::1111", true, false, "udp", "2606:4700:4700::1111", 53},
		{"smartdns://2606:4700:4700::1111", true, false, "udp", "2606:4700:4700::1111", 53},
		{"smartdns://udp://2606:4700:4700::1111", true, false, "udp", "2606:4700:4700::1111", 53},
		{"smartdns://udp://[2606:4700:4700::1111]:5353", true, false, "udp", "2606:4700:4700::1111", 5353},
		{"smartdns://127.0.0.1", false, false, "", "", 0},
		{"smartdns://localhost", false, false, "", "", 0},
		{"::1", false, false, "", "", 0},
		{"::", false, false, "", "", 0},
		{"smartdns://udp://1.1.1.1:53?foo=bar", false, false, "", "", 0},
		{"smartdns://udp://1.1.1.1/path", false, false, "", "", 0},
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

func allowPrivateForTest(t *testing.T) {
	t.Helper()
	prev := allowPrivateRedirects
	allowPrivateRedirects = true
	t.Cleanup(func() { allowPrivateRedirects = prev })
}

func TestFetchSubscriptionDetailed(t *testing.T) {
	allowPrivateForTest(t)
	raw := "vless://11111111-2222-3333-4444-555555555555@de.example.com:443?security=tls#DE\n" +
		"vless://11111111-2222-3333-4444-555555555555@nl.example.com:443?security=tls#NL"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(raw))))
	}))
	defer srv.Close()

	res := FetchSubscriptionDetailed(context.Background(), srv.URL+"/sub")
	if res.Error != "" || len(res.Nodes) != 2 {
		t.Fatalf("unexpected subscription result: %+v", res)
	}
}

func TestFetchSubscriptionCookieRedirect(t *testing.T) {
	prev := allowPrivateRedirects
	allowPrivateRedirects = true
	t.Cleanup(func() { allowPrivateRedirects = prev })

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
}

func TestLiveSubscriptionFetch(t *testing.T) {
	liveURL := os.Getenv("GRAV_LIVE_SUB_URL")
	if liveURL == "" {
		t.Skip("set GRAV_LIVE_SUB_URL to run live subscription fetch")
	}
	prevLocal := localProxyCandidates
	prevDNS := subscriptionFallbackDNS
	prevSys := systemProxyFunc
	localProxyCandidates = defaultLocalProxyCandidates()
	subscriptionFallbackDNS = "77.88.8.8:53"
	systemProxyFunc = http.ProxyFromEnvironment
	t.Cleanup(func() {
		localProxyCandidates = prevLocal
		subscriptionFallbackDNS = prevDNS
		systemProxyFunc = prevSys
	})

	liveRes := FetchSubscriptionDetailed(context.Background(), liveURL)
	if liveRes.Error != "" || len(liveRes.Nodes) == 0 {
		t.Fatalf("live subscription fetch failed: %+v", liveRes)
	}
	t.Logf("live subscription via=%s nodes=%d", liveRes.Via, len(liveRes.Nodes))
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
	allowPrivateForTest(t)
	raw := "vless://11111111-2222-3333-4444-555555555555@de.example.com:443?security=tls#SingleNode"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(raw))
	}))
	defer srv.Close()

	start := time.Now()
	res := FetchSubscriptionDetailed(context.Background(), srv.URL+"/sub")
	if res.Error != "" || len(res.Nodes) != 1 || res.Nodes[0].Server != "de.example.com" {
		t.Fatalf("unexpected single-node subscription result: %+v", res)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("expected fast fetch <2s, took %v", elapsed)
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
	allowPrivateForTest(t)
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
	combined := JoinSources([]string{manualKey, srv1.URL + "/sub", srv2.URL + "/sub"})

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

	partial := JoinSources([]string{"http://127.0.0.1:1/dead", srv1.URL + "/sub"})
	resPartial := FetchSubscriptionDetailed(context.Background(), partial)
	if resPartial.Error != "" || len(resPartial.Nodes) != 2 {
		t.Fatalf("expected partial failure resilience returning 2 nodes, got err=%q len=%d", resPartial.Error, len(resPartial.Nodes))
	}
}

func TestExtractAllVlessIPv6AndSpacesInFragment(t *testing.T) {
	payload := strings.Join([]string{
		"vless://11111111-2222-3333-4444-555555555555@[2001:db8::1]:443?security=tls#IPv6 NL Node",
		"vless://11111111-2222-3333-4444-555555555555@wl.example.com:443?security=tls#Швеция — Белый список #8",
		"vless://11111111-2222-3333-4444-555555555555@stub.example.com:443?security=tls#Только TG бот",
		"2026-04-01 INFO dial vless://11111111-2222-3333-4444-555555555555@[2001:db8::2]:8443?security=reality&pbk=ABC#LogIPv6, ok",
	}, "\n")

	nodes := ExtractAllVless(payload)
	if len(nodes) != 4 {
		t.Fatalf("expected 4 extracted nodes, got %d: %+v", len(nodes), nodes)
	}
	if nodes[0].Server != "2001:db8::1" || nodes[0].Port != 443 || nodes[0].Name != "IPv6 NL Node" || !IsUsableNode(nodes[0]) {
		t.Fatalf("unexpected ipv6 node: %+v", nodes[0])
	}
	if nodes[1].Name != "Швеция — Белый список #8" || IsUsableNode(nodes[1]) {
		t.Fatalf("whitelist node with spaces in fragment must be preserved and rejected: %+v", nodes[1])
	}
	if nodes[2].Name != "Только TG бот" || IsUsableNode(nodes[2]) {
		t.Fatalf("multi-word fake stub must be preserved and rejected: %+v", nodes[2])
	}
	if nodes[3].Server != "2001:db8::2" || nodes[3].Port != 8443 || nodes[3].Name != "LogIPv6" {
		t.Fatalf("unstructured log IPv6 node failed: %+v", nodes[3])
	}

	m := httpURLRe.FindAllString("fetch https://[2001:db8::1]:8443/sub?k=1 and http://u:p@[::1]:8080/a ok", -1)
	if len(m) != 2 || m[0] != "https://[2001:db8::1]:8443/sub?k=1" || m[1] != "http://u:p@[::1]:8080/a" {
		t.Fatalf("httpURLRe failed on IPv6 URLs: %v", m)
	}
}

func TestFakeStubReAllowsUnlimitedAndRejectsExceeded(t *testing.T) {
	allowed := []string{
		"Netherlands Unlimited #1",
		"DE Безлимит",
		"NoLimit US",
		"Безлимит трафика EU",
	}
	for _, name := range allowed {
		ep := Endpoint{Kind: KindVLESS, Server: "nl.example.com", Port: 443, Name: name}
		if !IsUsableNode(ep) {
			t.Fatalf("valid unlimited node %q must remain usable", name)
		}
	}

	rejected := []string{
		"Лимит исчерпан",
		"Превышен лимит",
		"Лимит трафика",
		"Traffic limit",
		"Over limit",
		"Data limit",
		"Limit exceeded",
		"Limit reached",
		"Только TG бот",
		"Используйте Happ",
		"Expired subscription",
	}
	for _, name := range rejected {
		ep := Endpoint{Kind: KindVLESS, Server: "nl.example.com", Port: 443, Name: name}
		if IsUsableNode(ep) {
			t.Fatalf("stub node %q must be rejected", name)
		}
	}
}

func TestDefaultLocalProxySchemes(t *testing.T) {
	want := map[int]string{
		10809: "http",
		10808: "socks5",
		2080:  "socks5",
		2081:  "http",
		7890:  "http",
		28080: "http",
	}
	got := make(map[int]string)
	for _, c := range defaultLocalProxyCandidates() {
		got[c.port] = c.scheme
	}
	for port, scheme := range want {
		if got[port] != scheme {
			t.Fatalf("port %d scheme = %q, want %q", port, got[port], scheme)
		}
	}
}

func TestFetchSubscriptionDoesNotEarlyReturnOnStubOnly(t *testing.T) {
	allowPrivateForTest(t)
	stubRaw := "vless://11111111-2222-3333-4444-555555555555@stub.example.com:443?security=tls#Используйте Happ"
	realRaw := "vless://11111111-2222-3333-4444-555555555555@real.example.com:443?security=tls#Netherlands Unlimited #1"

	directSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(stubRaw))
	}))
	defer directSrv.Close()

	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(realRaw))
	}))
	defer proxySrv.Close()

	proxyURL, err := url.Parse(proxySrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	prevSys := systemProxyFunc
	systemProxyFunc = http.ProxyURL(proxyURL)
	t.Cleanup(func() { systemProxyFunc = prevSys })

	res := FetchSubscriptionDetailed(context.Background(), directSrv.URL+"/sub")
	if res.Error != "" || len(res.Nodes) != 1 || res.Nodes[0].Server != "real.example.com" {
		t.Fatalf("expected fallback route to return real node instead of direct stub: %+v", res)
	}
	if !strings.Contains(res.Via, "system proxy") {
		t.Fatalf("expected via system proxy, got %q", res.Via)
	}

	systemProxyFunc = nil
	proxyPort, err := strconv.Atoi(proxyURL.Port())
	if err != nil {
		t.Fatal(err)
	}
	prevLocal := localProxyCandidates
	localProxyCandidates = []localProxyCandidate{{scheme: "http", port: proxyPort}}
	t.Cleanup(func() { localProxyCandidates = prevLocal })

	resLocal := FetchSubscriptionDetailed(context.Background(), directSrv.URL+"/sub")
	if resLocal.Error != "" || len(resLocal.Nodes) != 1 || resLocal.Nodes[0].Server != "real.example.com" {
		t.Fatalf("expected local proxy fallback to return real node instead of direct stub: %+v", resLocal)
	}
	if !strings.Contains(resLocal.Via, "local http proxy") {
		t.Fatalf("expected via local http proxy, got %q", resLocal.Via)
	}
}

func TestExtractVlessFromXrayJSON(t *testing.T) {
	payload := `{
		"outbounds": [
			{
				"tag": "DE TLS WS",
				"protocol": "vless",
				"settings": {
					"vnext": [{
						"address": "de.example.com",
						"port": "8443",
						"users": [{"id": "11111111-2222-3333-4444-555555555555", "flow": "xtls-rprx-vision"}]
					}]
				},
				"streamSettings": {
					"network": "ws",
					"security": "tls",
					"realitySettings": {},
					"tlsSettings": {
						"serverName": "sni.example.com",
						"fingerprint": "chrome",
						"alpn": ["h2", "http/1.1"]
					},
					"wsSettings": {
						"path": "/ws",
						"headers": {"Host": "ws-host.example.com"}
					}
				}
			},
			{
				"tag": "NL XHTTP",
				"protocol": "vless",
				"settings": {
					"vnext": [{
						"address": "nl.example.com",
						"port": 443,
						"users": [{"id": "22222222-2222-3333-4444-555555555555"}]
					}]
				},
				"streamSettings": {
					"network": "xhttp",
					"security": "reality",
					"realitySettings": {
						"serverName": "real.example.com",
						"fingerprint": "firefox",
						"publicKey": "PUB+KEY/123=",
						"shortId": "abcd"
					},
					"xhttpSettings": {
						"path": "/x",
						"host": "cdn.example.com",
						"mode": "stream-one",
						"extra": "{\"noGRPCHeader\":true}"
					}
				}
			},
			{
				"tag": "BadPortZero",
				"protocol": "vless",
				"settings": {
					"vnext": [{
						"address": "bad.example.com",
						"port": 0,
						"users": [{"id": "33333333-2222-3333-4444-555555555555"}]
					}]
				}
			}
		]
	}`

	nodes := ExtractAllVless(payload)
	if len(nodes) != 2 {
		t.Fatalf("expected 2 valid nodes (port 0 rejected), got %d: %+v", len(nodes), nodes)
	}
	n0 := nodes[0]
	if n0.Name != "DE TLS WS" || n0.Port != 8443 || n0.Security != "tls" || n0.SNI != "sni.example.com" ||
		n0.FP != "chrome" || n0.ALPN != "h2,http/1.1" || n0.Host != "ws-host.example.com" || n0.Path != "/ws" {
		t.Fatalf("unexpected TLS+WS Xray node: %+v", n0)
	}
	n1 := nodes[1]
	if n1.Name != "NL XHTTP" || n1.Security != "reality" || n1.PBK != "PUB+KEY/123=" ||
		n1.SID != "abcd" || n1.XHTTPExtra != `{"noGRPCHeader":true}` {
		t.Fatalf("unexpected Reality+XHTTP Xray node: %+v", n1)
	}
}

func TestEndpointDedupKeyIncludesAllTransportAndAuthFields(t *testing.T) {
	base := Endpoint{
		Kind: KindVLESS, Server: "de.example.com", Port: 443, UUID: "u1",
		Security: "reality", SNI: "s.com", Transport: "xhttp", Path: "/x",
		PBK: "pbk1", SID: "aa", Host: "h1.com", Flow: "f1", ALPN: "h2",
		XHTTPMode: "stream-one", XHTTPExtra: `{"a":1}`,
	}
	baseKey := endpointDedupKey(base)
	mutations := []struct {
		name string
		fn   func(*Endpoint)
	}{
		{"pbk", func(e *Endpoint) { e.PBK = "pbk2" }},
		{"sid", func(e *Endpoint) { e.SID = "bb" }},
		{"host", func(e *Endpoint) { e.Host = "h2.com" }},
		{"flow", func(e *Endpoint) { e.Flow = "f2" }},
		{"alpn", func(e *Endpoint) { e.ALPN = "h3" }},
		{"mode", func(e *Endpoint) { e.XHTTPMode = "packet-up" }},
		{"extra", func(e *Endpoint) { e.XHTTPExtra = `{"a":2}` }},
		{"user", func(e *Endpoint) { e.Username = "alice" }},
		{"pass", func(e *Endpoint) { e.Password = "secret" }},
	}
	for _, tc := range mutations {
		cp := base
		tc.fn(&cp)
		if endpointDedupKey(cp) == baseKey {
			t.Fatalf("endpointDedupKey collided when changing %s", tc.name)
		}
	}
}

func TestHTTPProxyVsSubscriptionClassification(t *testing.T) {
	proxies := []string{
		"http://alice:secret@proxy.example.com",
		"http://proxy.example.com:8080",
		"http://127.0.0.1:10809",
		"http://203.0.113.20:8080",
	}
	for _, u := range proxies {
		if _, ok := ParseUpstreamProxyURL(u); !ok {
			t.Fatalf("expected %q to parse as upstream proxy", u)
		}
		if IsMultiSource(u) {
			t.Fatalf("expected %q not to be multi-source subscription", u)
		}
		if HasRemoteSource(u) {
			t.Fatalf("expected %q not to be remote subscription", u)
		}
	}

	subs := []string{
		"http://sub.example.com/sub",
		"http://sub.example.com:8080/sub",
		"http://sub.example.com/?token=123",
		"http://sub.example.com:443",
		"http://sub.example.com:80",
		"http://alice:secret@sub.example.com/sub",
	}
	for _, u := range subs {
		if _, ok := ParseUpstreamProxyURL(u); ok {
			t.Fatalf("expected %q NOT to parse as upstream proxy", u)
		}
		if !IsMultiSource(u) || !HasRemoteSource(u) {
			t.Fatalf("expected %q to be classified as HTTP subscription", u)
		}
	}
}

func TestSplitSourcesSemicolonAndSchemes(t *testing.T) {
	vlessSemi := `vless://11111111-2222-3333-4444-555555555555@de.example.com:443?type=xhttp&extra={"headers":{"Cookie":"a=1;b=2"}}#DE;Node`
	socksSemi := `socks5://user:p;ss@203.0.113.10:1080`
	happEnc := `happ://crypt4/abc123`
	smart := `smartdns://https://dns.dns-ai.ru/dns-query`

	line := vlessSemi + "; " + socksSemi + ";" + happEnc + "; " + smart
	got := SplitSources(line)
	if len(got) != 4 {
		t.Fatalf("expected 4 sources without splitting inside fragment/password/extra, got %d: %v", len(got), got)
	}
	if got[0] != vlessSemi || got[1] != socksSemi || got[2] != happEnc || got[3] != smart {
		t.Fatalf("unexpected SplitSources result: %#v", got)
	}
}

func TestParseVlessURLFragmentAndPlusPreservation(t *testing.T) {
	ep1, ok := ParseVlessURL("vless://11111111-2222-3333-4444-555555555555@de.example.com:443?security=reality&pbk=abc+def/123=&extra={\"k\":\"a+b\"}#100% Fast NL")
	if !ok {
		t.Fatal("raw % in fragment must not break ParseVlessURL")
	}
	if ep1.Name != "100% Fast NL" {
		t.Fatalf("got name %q, want '100%% Fast NL'", ep1.Name)
	}
	if ep1.PBK != "abc+def/123=" {
		t.Fatalf("literal + in pbk was corrupted: %q", ep1.PBK)
	}
	if ep1.XHTTPExtra != `{"k":"a+b"}` {
		t.Fatalf("literal + in extra was corrupted: %q", ep1.XHTTPExtra)
	}

	ep2, ok := ParseVlessURL("vless://11111111-2222-3333-4444-555555555555@de.example.com:443?security=tls#Foo%2520Bar")
	if !ok {
		t.Fatal("expected valid URL")
	}
	if ep2.Name != "Foo%20Bar" {
		t.Fatalf("fragment was double-unescaped: got %q, want 'Foo%%20Bar'", ep2.Name)
	}
}

func TestParseUpstreamProxyURLPasswordEncoding(t *testing.T) {
	ep, ok := ParseUpstreamProxyURL("http://alice:my%20pass+1@203.0.113.20:8080")
	if !ok {
		t.Fatal("expected valid upstream proxy URL")
	}
	if ep.Username != "alice" || ep.Password != "my pass+1" {
		t.Fatalf("unexpected credentials: user=%q pass=%q", ep.Username, ep.Password)
	}
	if strings.Contains(ep.Raw, "my+pass") {
		t.Fatalf("space in password was encoded as +: %q", ep.Raw)
	}
	rt, ok := ParseUpstreamProxyURL(ep.Raw)
	if !ok || rt.Username != "alice" || rt.Password != "my pass+1" {
		t.Fatalf("round-trip corrupted credentials: %+v (raw=%q)", rt, ep.Raw)
	}
}

func TestHappCryptoRe(t *testing.T) {
	for _, s := range []string{"happ://crypt/abc", "happ://crypt3/abc", "happ://crypt4/abc", "happ://crypt5/abc", "happ://crypto/abc", "HAPP://CRYPT3/XYZ"} {
		if !happCryptoRe.MatchString(s) {
			t.Fatalf("happCryptoRe must match %q", s)
		}
	}
}

func TestSubscriptionDNSFallbackOnlyOnDNSErrorNotHTTP403OrIP(t *testing.T) {
	allowPrivateForTest(t)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	var dnsHits atomic.Int32
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			dnsHits.Add(1)
			if n >= 12 {
				resp := make([]byte, n)
				copy(resp, buf[:n])
				resp[2] = 0x81
				resp[3] = 0x83
				_, _ = pc.WriteTo(resp, addr)
			}
		}
	}()

	prevDNS := subscriptionFallbackDNS
	subscriptionFallbackDNS = pc.LocalAddr().String()
	t.Cleanup(func() { subscriptionFallbackDNS = prevDNS })

	directDNSAddr := startFakeDNSServer(t, map[string][][4]byte{
		"localhost": {{127, 0, 0, 1}},
	})
	prevDirect := subscriptionDirectResolver
	subscriptionDirectResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(dCtx context.Context, network, _ string) (net.Conn, error) {
			if network == "" {
				network = "udp"
			}
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(dCtx, network, directDNSAddr)
		},
	}
	t.Cleanup(func() { subscriptionDirectResolver = prevDirect })

	srv403 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer srv403.Close()

	_ = FetchSubscriptionDetailed(context.Background(), srv403.URL+"/sub")
	if dnsHits.Load() != 0 {
		t.Fatalf("fallback DNS must not be queried for IP literal on HTTP 403, hits=%d", dnsHits.Load())
	}

	localhostURL := strings.Replace(srv403.URL, "127.0.0.1", "localhost", 1) + "/sub"
	_ = FetchSubscriptionDetailed(context.Background(), localhostURL)
	if dnsHits.Load() != 0 {
		t.Fatalf("fallback DNS must not be queried for hostname on HTTP 403, hits=%d", dnsHits.Load())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = FetchSubscriptionDetailed(ctx, "http://nonexistent.invalid/sub")
	if dnsHits.Load() == 0 {
		t.Fatal("fallback DNS must be queried when direct route fails with DNS lookup error")
	}
}

func TestFetchSubscriptionRespectsContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := FetchSubscriptionDetailed(ctx, "https://sub.example.com/abc")
	if res.Error == "" {
		t.Fatal("expected error for canceled context")
	}
}

func TestCheckSubscriptionRedirectPolicy(t *testing.T) {
	mkReq := func(rawURL string) *http.Request {
		r, err := http.NewRequest(http.MethodGet, rawURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	if err := checkSubscriptionRedirect(mkReq("http://sub.example.com/b"), []*http.Request{mkReq("https://sub.example.com/a")}, "UA"); err == nil {
		t.Fatal("must reject HTTPS -> HTTP downgrade")
	}

	for _, blocked := range []string{
		"https://127.0.0.1/b",
		"https://[::1]/b",
		"https://localhost/b",
		"https://app.localhost/b",
		"https://10.0.0.1/b",
		"https://172.16.0.1/b",
		"https://192.168.1.1/b",
		"https://169.254.169.254/latest",
		"https://[fc00::1]/b",
	} {
		if err := checkSubscriptionRedirect(mkReq(blocked), []*http.Request{mkReq("https://sub.example.com/a")}, "UA"); err == nil {
			t.Fatalf("must reject redirect to %q", blocked)
		}
	}

	next := mkReq("https://cdn.example.com/b")
	if err := checkSubscriptionRedirect(next, []*http.Request{mkReq("http://sub.example.com/a")}, "Happ/2.0"); err != nil {
		t.Fatalf("unexpected error on public HTTP->HTTPS redirect: %v", err)
	}
	if next.Header.Get("User-Agent") != "Happ/2.0" {
		t.Fatalf("User-Agent not propagated on redirect: %q", next.Header.Get("User-Agent"))
	}

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/target", http.StatusFound)
	}))
	defer srv.Close()
	if _, err := httpGetTextWithDNS(context.Background(), srv.URL+"/start", "Happ/2.0", nil, ""); err == nil {
		t.Fatal("expected redirect to loopback 127.0.0.1 to be blocked by default")
	}
}

func TestFindHappConfigSkipsStubAndFiltersNonSubURLs(t *testing.T) {
	root := t.TempDir()
	logsDir := filepath.Join(root, "logs")
	if err := os.MkdirAll(logsDir, 0755); err != nil {
		t.Fatal(err)
	}

	stubCfg := "vless://11111111-2222-3333-4444-555555555555@stub.example.com:443?security=tls#Используйте Happ\n"
	if err := os.WriteFile(filepath.Join(root, "config.txt"), []byte(stubCfg), 0644); err != nil {
		t.Fatal(err)
	}

	subLog := strings.Join([]string{
		"open https://t.me/my_vpn_bot",
		"repo https://github.com/Happ-proxy/happ-desktop",
		"issue https://github.com/Happ-proxy/happ-desktop/issues/12",
		"img https://cdn.example.com/logo.png?v=1",
		"jpg https://cdn.example.com/bg.jpg",
		"svg https://cdn.example.com/icon.svg",
		"ico https://cdn.example.com/favicon.ico",
		"css https://cdn.example.com/style.css",
		"js https://cdn.example.com/app.js",
		"sub1 https://sub.example.com/client/sub1",
		"sub2 https://[2001:db8::1]:8443/sub2",
	}, "\n")
	if err := os.WriteFile(filepath.Join(logsDir, "subscription_log.txt"), []byte(subLog), 0644); err != nil {
		t.Fatal(err)
	}

	disc := FindHappConfig(root)
	if disc.EndpointURL != "" {
		t.Fatalf("must not return fake stub endpoint when subscription_log.txt has real URLs: %+v", disc)
	}
	if len(disc.SubURLs) != 2 || disc.SubURLs[0] != "https://[2001:db8::1]:8443/sub2" || disc.SubURLs[1] != "https://sub.example.com/client/sub1" {
		t.Fatalf("unexpected filtered subscription URLs: %+v", disc.SubURLs)
	}
}

func TestFindHappSubscriptionURLsCapsLargeFile(t *testing.T) {
	root := t.TempDir()
	logPath := filepath.Join(root, "subscription_log.txt")
	f, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("old https://old.example.com/should-be-truncated\n")
	chunk := strings.Repeat("a", 64*1024) + "\n"
	for i := 0; i < 40; i++ {
		_, _ = f.WriteString(chunk)
	}
	_, _ = f.WriteString("new https://fresh.example.com/sub\n")
	_ = f.Close()

	urls := findHappSubscriptionURLs([]string{root}, false)
	if len(urls) != 1 || urls[0] != "https://fresh.example.com/sub" {
		t.Fatalf("expected only tail URL within 2 MiB cap, got %v", urls)
	}
}

func TestFindHappConfigIsolatedWithExtraRoots(t *testing.T) {
	emptyRoot := t.TempDir()
	disc := FindHappConfig(emptyRoot)
	if disc.EndpointURL != "" || disc.SubURL != "" || len(disc.SubURLs) != 0 || disc.BlookAvailable {
		t.Fatalf("isolated FindHappConfig(emptyDir) leaked system data: %+v", disc)
	}
}

func TestTryDecodeBase64WithUTF8BOM(t *testing.T) {
	raw := "vless://11111111-2222-3333-4444-555555555555@de.example.com:443?security=tls#DE"
	bomB64 := "\xEF\xBB\xBF" + base64.StdEncoding.EncodeToString([]byte(raw))
	nodes := ExtractAllVless(bomB64)
	if len(nodes) != 1 || nodes[0].Server != "de.example.com" {
		t.Fatalf("failed to decode base64 with UTF-8 BOM: %+v", nodes)
	}
}

func TestBytesToPrintableUTF8StripsBinaryAndKeepsValidUTF8(t *testing.T) {
	raw := append([]byte("\xEF\xBB\xBF\x00\x7F\x80\xFFvless://11111111-2222-3333-4444-555555555555@de.example.com:443?security=tls#Берлин"), 0xFE, 0x7F, 0x01)
	text := bytesToPrintableUTF8(raw)
	if strings.ContainsRune(text, '\uFEFF') || strings.ContainsRune(text, 0x7F) {
		t.Fatalf("BOM or DEL leaked into printable text: %q", text)
	}
	nodes := ExtractAllVless(text)
	if len(nodes) != 1 || nodes[0].Name != "Берлин" {
		t.Fatalf("expected clean Cyrillic node name after stripping binary garbage, got %+v", nodes)
	}
}

func TestHappNameReTightened(t *testing.T) {
	for _, match := range []string{"Happ", "happ-desktop", "com.happ.app", "HappProxy", "HappVPN", "happ_2"} {
		if !happNameRe.MatchString(match) {
			t.Fatalf("happNameRe should match %q", match)
		}
	}
	for _, skip := range []string{"HappyMod", "Happy", "Happiness", "unhappy", "WhatsApp"} {
		if happNameRe.MatchString(skip) {
			t.Fatalf("happNameRe must NOT match %q", skip)
		}
	}
}

func TestFetchSubscriptionMultiSourceDedupBeforeCapAndDirectCount(t *testing.T) {
	allowPrivateForTest(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("vless://22222222-2222-2222-2222-222222222222@remote.example.com:443?security=tls#Remote"))
	}))
	defer srv.Close()

	var srcs []string
	for i := 0; i < 20; i++ {
		srcs = append(srcs, "vless://11111111-1111-1111-1111-111111111111@dup.example.com:443?security=tls#Dup"+string(rune('A'+i)))
	}
	srcs = append(srcs, srv.URL+"/sub")

	res := FetchSubscriptionDetailed(context.Background(), strings.Join(srcs, "\n"))
	if res.Error != "" {
		t.Fatalf("unexpected error: %s", res.Error)
	}
	if len(res.Nodes) != 2 {
		t.Fatalf("expected 2 nodes (1 deduped direct + 1 remote), got %d: %+v", len(res.Nodes), res.Nodes)
	}
	if !strings.Contains(res.Via, "ключи (1)") {
		t.Fatalf("expected direct count to be 1 without counting duplicates, got via=%q", res.Via)
	}
}

func TestEndpointSummaryIPv6(t *testing.T) {
	vlessEP := Endpoint{Kind: KindVLESS, Server: "2001:db8::1", Port: 443, Security: "reality", Transport: "xhttp"}
	if got := vlessEP.Summary(); got != "[2001:db8::1]:443 (reality/xhttp)" {
		t.Fatalf("VLESS IPv6 Summary = %q", got)
	}
	upEP := Endpoint{Kind: KindUpstream, Server: "2001:db8::2", Port: 10808, Protocol: "socks"}
	if got := upEP.Summary(); got != "[2001:db8::2]:10808 (socks5 proxy)" {
		t.Fatalf("Upstream IPv6 Summary = %q", got)
	}
}

func startFakeDNSServer(t *testing.T, answers map[string][][4]byte) string {
	t.Helper()
	return startFakeDualStackDNSServer(t, answers, nil)
}

func startFakeDualStackDNSServer(t *testing.T, aAnswers map[string][][4]byte, aaaaAnswers map[string][][16]byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := buildFakeDNSResponse(buf[:n], aAnswers, aaaaAnswers, false)
			if len(resp) > 0 {
				_, _ = pc.WriteTo(resp, addr)
			}
		}
	}()

	return pc.LocalAddr().String()
}

func buildFakeDNSResponse(req []byte, aAnswers map[string][][4]byte, aaaaAnswers map[string][][16]byte, truncated bool) []byte {
	n := len(req)
	if n < 17 {
		return nil
	}
	off := 12
	var labels []string
	for off < n {
		l := int(req[off])
		off++
		if l == 0 {
			break
		}
		if off+l > n {
			off = n
			break
		}
		labels = append(labels, strings.ToLower(string(req[off:off+l])))
		off += l
	}
	if off+4 > n {
		return nil
	}
	qtype := uint16(req[off])<<8 | uint16(req[off+1])
	qEnd := off + 4
	qname := strings.Join(labels, ".")

	resp := make([]byte, 0, qEnd+128)
	resp = append(resp, req[:qEnd]...)
	resp[2] = 0x81
	if truncated {
		resp[2] |= 0x02
	}
	resp[3] = 0x80
	resp[4], resp[5] = 0, 1
	resp[6], resp[7] = 0, 0
	resp[8], resp[9] = 0, 0
	resp[10], resp[11] = 0, 0
	if truncated {
		return resp
	}

	_, hasA := aAnswers[qname]
	_, hasAAAA := aaaaAnswers[qname]
	if !hasA && !hasAAAA {
		resp[3] = 0x83
		return resp
	}
	if qtype == 1 && hasA {
		ips := aAnswers[qname]
		resp[7] = byte(len(ips))
		for _, ip4 := range ips {
			resp = append(resp,
				0xC0, 0x0C,
				0x00, 0x01,
				0x00, 0x01,
				0x00, 0x00, 0x00, 0x3C,
				0x00, 0x04,
				ip4[0], ip4[1], ip4[2], ip4[3],
			)
		}
	} else if qtype == 28 && hasAAAA {
		ips := aaaaAnswers[qname]
		resp[7] = byte(len(ips))
		for _, ip6 := range ips {
			resp = append(resp,
				0xC0, 0x0C,
				0x00, 0x1C,
				0x00, 0x01,
				0x00, 0x00, 0x00, 0x3C,
				0x00, 0x10,
			)
			resp = append(resp, ip6[:]...)
		}
	}
	return resp
}

func TestIsBlockedPrivateIPAndAlternateIPv4SSRF(t *testing.T) {
	blockedIPs := []string{
		"127.0.0.1", "127.255.255.254", "::1",
		"10.0.0.1", "172.16.0.1", "192.168.1.1", "fc00::1", "fd12::1",
		"169.254.169.254", "fe80::1",
		"0.0.0.0", "0.1.2.3", "::",
		"224.0.0.1", "ff02::1",
		"100.64.0.1", "100.127.255.254",
		"::ffff:127.0.0.1", "::ffff:100.64.0.1", "::ffff:10.0.0.1",
		"255.255.255.255",
	}
	for _, s := range blockedIPs {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("failed to parse test IP %q", s)
		}
		if !isBlockedPrivateIP(ip) {
			t.Fatalf("isBlockedPrivateIP(%q) = false, want true", s)
		}
	}

	publicIPs := []string{
		"1.1.1.1", "8.8.8.8", "93.184.216.34",
		"100.63.255.255", "100.128.0.1",
		"2001:db8::1", "2606:4700:4700::1111",
		"::ffff:93.184.216.34",
	}
	for _, s := range publicIPs {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("failed to parse public IP %q", s)
		}
		if isBlockedPrivateIP(ip) {
			t.Fatalf("isBlockedPrivateIP(%q) = true, want false", s)
		}
	}

	blockedHosts := []string{
		"127.1", "2130706433", "0x7f000001", "0X7F000001", "0177.0.0.1",
		"0x7f.0.0.1", "100.64.0.1", "100.127.255.254",
		"::ffff:127.0.0.1", "[::ffff:127.0.0.1]", "fe80::1%eth0",
	}
	for _, h := range blockedHosts {
		if !isLoopbackOrPrivateHost(h) {
			t.Fatalf("isLoopbackOrPrivateHost(%q) = false, want true", h)
		}
	}
	for _, h := range []string{"sub.example.com", "1.1.1.1", "100.63.255.255", "100.128.0.1", "2001:db8::1"} {
		if isLoopbackOrPrivateHost(h) {
			t.Fatalf("isLoopbackOrPrivateHost(%q) = true, want false", h)
		}
	}

	mkReq := func(rawURL string) *http.Request {
		r, err := http.NewRequest(http.MethodGet, rawURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, u := range []string{
		"https://127.1/secret",
		"https://2130706433/secret",
		"https://0x7f000001/secret",
		"https://0177.0.0.1/secret",
		"https://100.64.0.1/secret",
		"https://100.127.255.254/secret",
		"https://[::ffff:127.0.0.1]/secret",
	} {
		if err := checkSubscriptionRedirect(mkReq(u), []*http.Request{mkReq("https://sub.example.com/a")}, "UA"); err == nil {
			t.Fatalf("checkSubscriptionRedirect must reject %q", u)
		}
	}

	var targetHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		_, _ = w.Write([]byte("secret"))
	}))
	defer targetSrv.Close()
	targetParsed, err := url.Parse(targetSrv.URL)
	if err != nil {
		t.Fatal(err)
	}

	dnsAddr := startFakeDualStackDNSServer(t,
		map[string][][4]byte{
			"rebind-loopback.example": {{127, 0, 0, 1}},
			"rebind-cgnat.example":    {{100, 64, 0, 1}},
			"rebind-mixed.example":    {{10, 0, 0, 1}, {127, 0, 0, 1}},
			"rebind-dual.example":     {{127, 0, 0, 1}},
		},
		map[string][][16]byte{
			"rebind-ipv6-loopback.example":  {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}},
			"rebind-ipv6-linklocal.example": {{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}},
			"rebind-dual.example":           {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}},
		},
	)

	for _, host := range []string{
		"rebind-loopback.example",
		"rebind-cgnat.example",
		"rebind-mixed.example",
		"rebind-ipv6-loopback.example",
		"rebind-ipv6-linklocal.example",
		"rebind-dual.example",
	} {
		u := "http://" + net.JoinHostPort(host, targetParsed.Port()) + "/sub"
		_, err := httpGetTextWithDNS(context.Background(), u, "Happ/2.0", nil, dnsAddr)
		if err == nil {
			t.Fatalf("expected DialContext to block DNS resolution of %q to private/loopback IP", host)
		}
		if !strings.Contains(err.Error(), "private or loopback") {
			t.Fatalf("unexpected error for %q: %v", host, err)
		}
	}
	if targetHits.Load() != 0 {
		t.Fatalf("loopback HTTP server must not be reached via DNS rebinding, hits=%d", targetHits.Load())
	}

	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redir-alt" {
			http.Redirect(w, r, "http://127.1/secret", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("proxied-ok"))
	}))
	defer proxySrv.Close()
	proxyURL, err := url.Parse(proxySrv.URL)
	if err != nil {
		t.Fatal(err)
	}

	body, err := httpGetTextWithDNS(context.Background(), "http://sub.example.com/ok", "Happ/2.0", http.ProxyURL(proxyURL), "")
	if err != nil || body != "proxied-ok" {
		t.Fatalf("explicit local proxy must still work when allowPrivateRedirects=false: body=%q err=%v", body, err)
	}
	if _, err := httpGetTextWithDNS(context.Background(), "http://sub.example.com/redir-alt", "Happ/2.0", http.ProxyURL(proxyURL), ""); err == nil {
		t.Fatal("redirect to alternate loopback 127.1 via proxy must still be rejected")
	}
}

func TestVlessFromXrayMapDoesNotClobberWSWithSiblingXHTTPAndSetsTLS(t *testing.T) {
	payload := `{
		"outbounds": [
			{
				"tag": "WS With Sibling XHTTP",
				"protocol": "vless",
				"settings": {
					"vnext": [{
						"address": "ws.example.com",
						"port": 443,
						"users": [{"id": "11111111-2222-3333-4444-555555555555"}]
					}]
				},
				"streamSettings": {
					"network": "ws",
					"security": "tls",
					"tlsSettings": {
						"serverName": "ws-sni.example.com",
						"fingerprint": "chrome"
					},
					"grpcSettings": {
						"serviceName": "wrong.grpc"
					},
					"wsSettings": {
						"path": "/ws-real",
						"headers": {"Host": "ws-host.example.com"}
					},
					"xhttpSettings": {
						"path": "/xhttp-wrong",
						"host": "xhttp-wrong.example.com",
						"mode": "packet-up",
						"extra": "{\"bad\":true}"
					}
				}
			},
			{
				"tag": "Implicit TLS WS",
				"protocol": "vless",
				"settings": {
					"vnext": [{
						"address": "tls.example.com",
						"port": 443,
						"users": [{"id": "22222222-2222-3333-4444-555555555555"}]
					}]
				},
				"streamSettings": {
					"network": "ws",
					"realitySettings": {},
					"tlsSettings": {
						"serverName": "implicit-tls.example.com",
						"fingerprint": "safari",
						"alpn": ["h2"]
					},
					"wsSettings": {
						"path": "/tls-ws",
						"host": "tls-host.example.com"
					}
				}
			},
			{
				"tag": "Implicit Reality",
				"protocol": "vless",
				"settings": {
					"vnext": [{
						"address": "real.example.com",
						"port": 443,
						"users": [{"id": "33333333-2222-3333-4444-555555555555"}]
					}]
				},
				"streamSettings": {
					"realitySettings": {
						"serverName": "real-sni.example.com",
						"fingerprint": "firefox",
						"publicKey": "PUBKEY999",
						"shortId": "ab"
					}
				}
			},
			{
				"tag": "Unspecified Network WS No Clobber",
				"protocol": "vless",
				"settings": {
					"vnext": [{
						"address": "unspec.example.com",
						"port": 443,
						"users": [{"id": "44444444-2222-3333-4444-555555555555"}]
					}]
				},
				"streamSettings": {
					"security": "tls",
					"wsSettings": {
						"path": "/ws-keep",
						"host": "ws-keep.example.com"
					},
					"xhttpSettings": {
						"path": "/xhttp-clobber",
						"host": "xhttp-clobber.example.com",
						"mode": "stream-one"
					}
				}
			},
			{
				"tag": "Explicit XHTTP Ignores WS",
				"protocol": "vless",
				"settings": {
					"vnext": [{
						"address": "xhttp.example.com",
						"port": 443,
						"users": [{"id": "55555555-2222-3333-4444-555555555555"}]
					}]
				},
				"streamSettings": {
					"network": "xhttp",
					"security": "tls",
					"wsSettings": {
						"path": "/ws-wrong",
						"host": "ws-wrong.example.com"
					},
					"xhttpSettings": {
						"path": "/x-ok",
						"host": "x-ok.example.com",
						"mode": "stream-one"
					}
				}
			}
		]
	}`

	nodes := ExtractAllVless(payload)
	if len(nodes) != 5 {
		t.Fatalf("expected 5 parsed Xray nodes, got %d: %+v", len(nodes), nodes)
	}

	wsNode := nodes[0]
	if wsNode.Transport != "ws" || wsNode.Path != "/ws-real" || wsNode.Host != "ws-host.example.com" ||
		wsNode.XHTTPMode != "" || wsNode.XHTTPExtra != "" || wsNode.ServiceName != "" || wsNode.Security != "tls" {
		t.Fatalf("wsSettings was clobbered by sibling settings: %+v", wsNode)
	}

	implicitTLS := nodes[1]
	if implicitTLS.Security != "tls" || implicitTLS.SNI != "implicit-tls.example.com" ||
		implicitTLS.FP != "safari" || implicitTLS.ALPN != "h2" || implicitTLS.Path != "/tls-ws" || implicitTLS.Host != "tls-host.example.com" {
		t.Fatalf("implicit tlsSettings must set security=tls: %+v", implicitTLS)
	}

	implicitReal := nodes[2]
	if implicitReal.Security != "reality" || implicitReal.SNI != "real-sni.example.com" || implicitReal.PBK != "PUBKEY999" {
		t.Fatalf("implicit realitySettings must set security=reality: %+v", implicitReal)
	}

	unspec := nodes[3]
	if unspec.Path != "/ws-keep" || unspec.Host != "ws-keep.example.com" || unspec.XHTTPMode != "" {
		t.Fatalf("unspecified network clobbered wsSettings with xhttpSettings: %+v", unspec)
	}

	xhttpNode := nodes[4]
	if xhttpNode.Transport != "xhttp" || xhttpNode.Path != "/x-ok" || xhttpNode.Host != "x-ok.example.com" || xhttpNode.XHTTPMode != "stream-one" {
		t.Fatalf("explicit xhttpSettings failed: %+v", xhttpNode)
	}
}

func TestSplitSourcesPreservesURLInsideVlessFragment(t *testing.T) {
	vlessWithHTTPS := "vless://11111111-2222-3333-4444-555555555555@de.example.com:443?security=tls#DE Support https://t.me/mybot"
	got := SplitSources(vlessWithHTTPS)
	if len(got) != 1 || got[0] != vlessWithHTTPS {
		t.Fatalf("SplitSources split inside vless https fragment: %#v", got)
	}
	if IsMultiSource(vlessWithHTTPS) || HasRemoteSource(vlessWithHTTPS) {
		t.Fatalf("single vless with https in fragment must not be multi/remote source")
	}

	vlessWithHTTP := "vless://11111111-2222-3333-4444-555555555555@de.example.com:443?security=tls#DE Support http://t.me/mybot"
	gotHTTP := SplitSources(vlessWithHTTP)
	if len(gotHTTP) != 1 || gotHTTP[0] != vlessWithHTTP {
		t.Fatalf("SplitSources split inside vless http fragment: %#v", gotHTTP)
	}

	vless2 := "vless://22222222-2222-3333-4444-555555555555@nl.example.com:443?security=tls#NL"
	gotTwoVless := SplitSources(vlessWithHTTPS + " " + vless2)
	if len(gotTwoVless) != 2 || gotTwoVless[0] != vlessWithHTTPS || gotTwoVless[1] != vless2 {
		t.Fatalf("expected whitespace-separated second vless to split cleanly: %#v", gotTwoVless)
	}

	gotSemiSub := SplitSources(vlessWithHTTPS + ";https://sub.example.com/list;" + vless2)
	if len(gotSemiSub) != 3 || gotSemiSub[0] != vlessWithHTTPS || gotSemiSub[1] != "https://sub.example.com/list" || gotSemiSub[2] != vless2 {
		t.Fatalf("expected semicolon-delimited https and vless to split cleanly: %#v", gotSemiSub)
	}

	gotSubs := SplitSources("https://sub1.example.com/a https://sub2.example.com/b")
	if len(gotSubs) != 2 || gotSubs[0] != "https://sub1.example.com/a" || gotSubs[1] != "https://sub2.example.com/b" {
		t.Fatalf("multi-source https line must still split cleanly: %#v", gotSubs)
	}
}

func TestScanTextPreservesSpacesInQuotedVlessAndFakeStubYo(t *testing.T) {
	for _, name := range []string{"Срок истёк", "СРОК ИСТЁК", "Срок истек"} {
		ep := Endpoint{Kind: KindVLESS, Server: "de.example.com", Port: 443, Name: name}
		if IsUsableNode(ep) {
			t.Fatalf("expired stub name %q must be rejected by fakeStubRe", name)
		}
	}

	jsonPayload := `{"items":[` +
		`{"url":"vless://11111111-2222-3333-4444-555555555555@stub.example.com:443?security=tls#Только TG бот"},` +
		`{"url":"vless://22222222-2222-3333-4444-555555555555@exp.example.com:443?security=tls#Срок истёк"},` +
		`{"url":"vless://33333333-2222-3333-4444-555555555555@wl.example.com:443?security=tls#Швеция — Белый список #8"},` +
		`{"url":"vless://44444444-2222-3333-4444-555555555555@ok.example.com:443?security=tls#DE Unlimited Node"}` +
		`]}`
	nodes := ExtractAllVless(jsonPayload)
	if len(nodes) != 4 {
		t.Fatalf("expected 4 embedded JSON nodes, got %d: %+v", len(nodes), nodes)
	}
	if nodes[0].Name != "Только TG бот" || IsUsableNode(nodes[0]) {
		t.Fatalf("quoted fake stub fragment truncated or accepted: %+v", nodes[0])
	}
	if nodes[1].Name != "Срок истёк" || IsUsableNode(nodes[1]) {
		t.Fatalf("quoted Cyrillic yo stub fragment truncated or accepted: %+v", nodes[1])
	}
	if nodes[2].Name != "Швеция — Белый список #8" || IsUsableNode(nodes[2]) {
		t.Fatalf("quoted whitelist fragment truncated or accepted: %+v", nodes[2])
	}
	if nodes[3].Name != "DE Unlimited Node" || !IsUsableNode(nodes[3]) {
		t.Fatalf("quoted usable node corrupted: %+v", nodes[3])
	}

	escapedPayload := `sqlite_row {\"link\":\"vless:\/\/55555555-2222-3333-4444-555555555555@esc.example.com:443?security=tls\u0026sni=a.com#Только TG бот\"} end`
	escNodes := ExtractAllVless(escapedPayload)
	if len(escNodes) != 1 || escNodes[0].SNI != "a.com" || escNodes[0].Name != "Только TG бот" || IsUsableNode(escNodes[0]) {
		t.Fatalf("escaped quoted VLESS not preserved intact: %+v", escNodes)
	}

	singleQuoted := `INSERT INTO t VALUES ('vless://66666666-2222-3333-4444-555555555555@sq.example.com:443?security=tls#Срок истёк');`
	sqNodes := ExtractAllVless(singleQuoted)
	if len(sqNodes) != 1 || sqNodes[0].Name != "Срок истёк" || IsUsableNode(sqNodes[0]) {
		t.Fatalf("single-quoted VLESS not preserved intact: %+v", sqNodes)
	}
}

func TestScanTextPreservesJSONEscapedQuotesInExtraAndFragment(t *testing.T) {
	jsonWL := `{"link":"vless://11111111-2222-3333-4444-555555555555@wl.example.com:443?type=xhttp&extra={\"noGRPCHeader\":true}#Швеция — Белый список #8"}`
	wlNodes := ExtractAllVless(jsonWL)
	if len(wlNodes) != 1 {
		t.Fatalf("expected exactly 1 node without truncated phantom, got %d: %+v", len(wlNodes), wlNodes)
	}
	if wlNodes[0].XHTTPExtra != `{"noGRPCHeader":true}` {
		t.Fatalf("XHTTPExtra corrupted: %q", wlNodes[0].XHTTPExtra)
	}
	if wlNodes[0].Name != "Швеция — Белый список #8" {
		t.Fatalf("fragment truncated: %q", wlNodes[0].Name)
	}
	if !IsWhitelistNode(wlNodes[0]) || IsUsableNode(wlNodes[0]) {
		t.Fatalf("whitelist node must be detected and excluded: %+v", wlNodes[0])
	}

	jsonStub := `{"link":"vless://22222222-2222-3333-4444-555555555555@stub.example.com:443?type=xhttp&extra={\"noGRPCHeader\":true}#Только TG бот"}`
	stubNodes := ExtractAllVless(jsonStub)
	if len(stubNodes) != 1 || stubNodes[0].XHTTPExtra != `{"noGRPCHeader":true}` || stubNodes[0].Name != "Только TG бот" || IsUsableNode(stubNodes[0]) {
		t.Fatalf("fake stub with escaped quotes in extra not preserved/excluded: %+v", stubNodes)
	}

	jsonOK := `{"link":"vless:\/\/33333333-2222-3333-4444-555555555555@ok.example.com:443?type=xhttp\u0026extra={\"noGRPCHeader\":true,\"path\":\"\/x\"}#DE Unlimited Node"}`
	okNodes := ExtractAllVless(jsonOK)
	if len(okNodes) != 1 || okNodes[0].XHTTPExtra != `{"noGRPCHeader":true,"path":"/x"}` || okNodes[0].Name != "DE Unlimited Node" || !IsUsableNode(okNodes[0]) {
		t.Fatalf("usable JSON node with escaped quotes/slashes corrupted: %+v", okNodes)
	}

	doublyEscaped := `row {\"link\":\"vless://44444444-2222-3333-4444-555555555555@wl2.example.com:443?type=xhttp&extra={\\\"noGRPCHeader\\\":true}#Швеция — Белый список #8\"} tail`
	deNodes := ExtractAllVless(doublyEscaped)
	if len(deNodes) != 1 || deNodes[0].XHTTPExtra != `{"noGRPCHeader":true}` || deNodes[0].Name != "Швеция — Белый список #8" || IsUsableNode(deNodes[0]) {
		t.Fatalf("doubly-escaped JSON VLESS not preserved intact: %+v", deNodes)
	}
}

func TestScanTextIniKeyPrefixPreservesFragmentSpaces(t *testing.T) {
	iniPayload := strings.Join([]string{
		`[profile]`,
		`url=vless://11111111-2222-3333-4444-555555555555@stub.example.com:443?security=tls#Только TG бот`,
		`node.wl-1 = vless://22222222-2222-3333-4444-555555555555@wl.example.com:443?security=tls#Швеция — Белый список #8`,
		`active_node = vless://33333333-2222-3333-4444-555555555555@ok.example.com:443?security=tls#DE Unlimited Node`,
		`quoted_extra = "vless://44444444-2222-3333-4444-555555555555@wl2.example.com:443?type=xhttp&extra={\"noGRPCHeader\":true}#Швеция — Белый список #8"`,
	}, "\n")

	nodes := ExtractAllVless(iniPayload)
	if len(nodes) != 4 {
		t.Fatalf("expected 4 INI nodes, got %d: %+v", len(nodes), nodes)
	}
	if nodes[0].Name != "Только TG бот" || IsUsableNode(nodes[0]) {
		t.Fatalf("INI fake stub truncated or accepted: %+v", nodes[0])
	}
	if nodes[1].Name != "Швеция — Белый список #8" || IsUsableNode(nodes[1]) {
		t.Fatalf("INI whitelist node truncated or accepted: %+v", nodes[1])
	}
	if nodes[2].Name != "DE Unlimited Node" || !IsUsableNode(nodes[2]) {
		t.Fatalf("INI usable node corrupted: %+v", nodes[2])
	}
	if nodes[3].XHTTPExtra != `{"noGRPCHeader":true}` || nodes[3].Name != "Швеция — Белый список #8" || IsUsableNode(nodes[3]) {
		t.Fatalf("INI quoted extra node corrupted: %+v", nodes[3])
	}
}

func TestSafeSubscriptionDialContextControlHappyEyeballsAndIPv6Block(t *testing.T) {
	dnsAddr := startFakeDualStackDNSServer(t,
		map[string][][4]byte{
			"dualstack.example":   {{198, 51, 100, 1}},
			"mixed-ssrf.example":  {{198, 51, 100, 2}, {127, 0, 0, 1}},
			"v4-loopback.example": {{127, 0, 0, 1}},
		},
		map[string][][16]byte{
			"dualstack.example":   {{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}},
			"v6-loopback.example": {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}},
		},
	)
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(dCtx context.Context, network, _ string) (net.Conn, error) {
			if network == "" {
				network = "udp"
			}
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(dCtx, network, dnsAddr)
		},
	}

	secondStarted := make(chan struct{})
	var firstEntered atomic.Bool
	var secondEntered atomic.Bool
	var sawParallel atomic.Bool
	var firstHost, secondHost atomic.Value
	baseDialer := &net.Dialer{
		Timeout:       3 * time.Second,
		FallbackDelay: 40 * time.Millisecond,
		Control: func(network, address string, _ syscall.RawConn) error {
			host, _, _ := net.SplitHostPort(address)
			if host != "2001:db8::1" && host != "198.51.100.1" {
				return errors.New("unexpected-control-host-" + host)
			}
			if firstEntered.CompareAndSwap(false, true) {
				firstHost.Store(host)
				select {
				case <-secondStarted:
					sawParallel.Store(true)
				case <-time.After(1 * time.Second):
				}
				return errors.New("mock-primary-blackhole")
			}
			if secondEntered.CompareAndSwap(false, true) {
				secondHost.Store(host)
				close(secondStarted)
			}
			return errors.New("mock-fallback-stop")
		},
	}

	safeDial := safeSubscriptionDialContext(baseDialer, resolver)
	start := time.Now()
	_, err := safeDial(context.Background(), "tcp", "dualstack.example:443")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected mock control error")
	}
	if !secondEntered.Load() || !sawParallel.Load() || firstHost.Load() == secondHost.Load() {
		t.Fatalf("expected Happy Eyeballs parallel dual-stack fallback while primary stalled: first=%v second=%v sawParallel=%v elapsed=%v err=%v", firstHost.Load(), secondHost.Load(), sawParallel.Load(), elapsed, err)
	}
	if elapsed > 800*time.Millisecond {
		t.Fatalf("Happy Eyeballs fallback took too long (%v), suggests sequential dial", elapsed)
	}

	var innerSawLoopback atomic.Bool
	mixedDial := safeSubscriptionDialContext(&net.Dialer{
		Timeout: 2 * time.Second,
		Control: func(network, address string, _ syscall.RawConn) error {
			host, _, _ := net.SplitHostPort(address)
			if host == "127.0.0.1" {
				innerSawLoopback.Store(true)
			}
			return errors.New("mock-public-refused")
		},
	}, resolver)
	if _, err := mixedDial(context.Background(), "tcp", "mixed-ssrf.example:443"); err == nil {
		t.Fatal("expected mixed-ssrf.example dial to fail")
	}
	if innerSawLoopback.Load() {
		t.Fatal("inner Control must never be reached for 127.0.0.1; SSRF Control must reject first")
	}

	ln4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln4.Close()
	var accept4 atomic.Int32
	go func() {
		for {
			c, err := ln4.Accept()
			if err != nil {
				return
			}
			accept4.Add(1)
			_ = c.Close()
		}
	}()
	_, port4, _ := net.SplitHostPort(ln4.Addr().String())
	realSafeDial := safeSubscriptionDialContext(&net.Dialer{Timeout: 2 * time.Second}, resolver)
	if _, err := realSafeDial(context.Background(), "tcp", net.JoinHostPort("v4-loopback.example", port4)); err == nil || !strings.Contains(err.Error(), "private or loopback") {
		t.Fatalf("expected Control to block IPv4 loopback, got %v", err)
	}
	if accept4.Load() != 0 {
		t.Fatalf("IPv4 loopback listener accepted %d connections", accept4.Load())
	}

	if ln6, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		defer ln6.Close()
		var accept6 atomic.Int32
		go func() {
			for {
				c, err := ln6.Accept()
				if err != nil {
					return
				}
				accept6.Add(1)
				_ = c.Close()
			}
		}()
		_, port6, _ := net.SplitHostPort(ln6.Addr().String())
		if _, err := realSafeDial(context.Background(), "tcp", net.JoinHostPort("v6-loopback.example", port6)); err == nil || !strings.Contains(err.Error(), "private or loopback") {
			t.Fatalf("expected Control to block IPv6 loopback, got %v", err)
		}
		if accept6.Load() != 0 {
			t.Fatalf("IPv6 loopback listener accepted %d connections", accept6.Load())
		}
	}
}

func TestFallbackDNSRespectsTCPOnTruncatedResponse(t *testing.T) {
	allowPrivateForTest(t)

	var ln net.Listener
	var pc net.PacketConn
	var err error
	for i := 0; i < 8; i++ {
		ln, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		pc, err = net.ListenPacket("udp4", ln.Addr().String())
		if err == nil {
			break
		}
		_ = ln.Close()
	}
	if err != nil {
		t.Fatalf("failed to bind matching UDP+TCP test DNS port: %v", err)
	}
	defer ln.Close()
	defer pc.Close()

	answers := map[string][][4]byte{
		"tc-fallback.example": {{127, 0, 0, 1}},
	}
	var udpHits, tcpHits atomic.Int32

	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			udpHits.Add(1)
			resp := buildFakeDNSResponse(buf[:n], answers, nil, true)
			if len(resp) > 0 {
				_, _ = pc.WriteTo(resp, addr)
			}
		}
	}()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lenBuf [2]byte
				if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
					return
				}
				qLen := int(binary.BigEndian.Uint16(lenBuf[:]))
				qBuf := make([]byte, qLen)
				if _, err := io.ReadFull(conn, qBuf); err != nil {
					return
				}
				tcpHits.Add(1)
				resp := buildFakeDNSResponse(qBuf, answers, nil, false)
				if len(resp) == 0 {
					return
				}
				binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
				_, _ = conn.Write(lenBuf[:])
				_, _ = conn.Write(resp)
			}(c)
		}
	}()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("tcp-dns-ok"))
	}))
	defer srv.Close()
	srvURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	target := "http://" + net.JoinHostPort("tc-fallback.example", srvURL.Port()) + "/sub"
	body, err := httpGetTextWithDNS(context.Background(), target, "Happ/2.0", nil, ln.Addr().String())
	if err != nil || body != "tcp-dns-ok" {
		t.Fatalf("expected TCP DNS fallback to succeed: body=%q err=%v", body, err)
	}
	if udpHits.Load() == 0 || tcpHits.Load() == 0 {
		t.Fatalf("expected UDP TC=1 followed by TCP DNS query, got udp=%d tcp=%d", udpHits.Load(), tcpHits.Load())
	}
}

func TestIsLikelySubscriptionURLRejectsPrivateLoopbackAndUnspecified(t *testing.T) {
	rejected := []string{
		"http://127.0.0.1/sub",
		"https://127.0.0.1:8443/sub",
		"http://[::1]/sub",
		"https://localhost/sub",
		"https://app.localhost/sub",
		"http://0.0.0.0/sub",
		"http://[::]/sub",
		"https://10.0.0.1/sub",
		"https://192.168.1.1/sub",
		"https://169.254.169.254/latest/meta-data",
		"https://100.64.0.1/sub",
		"https://127.1/sub",
		"https://0x7f000001/sub",
	}
	for _, u := range rejected {
		if isLikelySubscriptionURL(u) {
			t.Fatalf("isLikelySubscriptionURL(%q) = true, want false", u)
		}
	}

	allowed := []string{
		"https://sub.example.com/client/sub1",
		"https://[2001:db8::1]:8443/sub2",
		"https://raw.githubusercontent.com/user/repo/main/sub.txt",
		"https://github.com/user/repo/raw/main/sub.txt",
	}
	for _, u := range allowed {
		if !isLikelySubscriptionURL(u) {
			t.Fatalf("isLikelySubscriptionURL(%q) = false, want true", u)
		}
	}
}

func TestSplitSourcesTrailingSemicolonAndVlessBoundary(t *testing.T) {
	if got := SplitSources("blook://auto;"); len(got) != 1 || got[0] != BlookAutoURL {
		t.Fatalf("SplitSources('blook://auto;') = %#v, want [%q]", got, BlookAutoURL)
	}
	if got := SplitSources("https://sub.example.com/a;; "); len(got) != 1 || got[0] != "https://sub.example.com/a" {
		t.Fatalf("SplitSources trailing semicolons = %#v", got)
	}

	line := `vless://11111111-2222-3333-4444-555555555555@a.example.com:443?type=xhttp&extra={"headers":{"Cookie":"a=1;b=2"}}#DE;Node 1;vless://22222222-2222-3333-4444-555555555555@b.example.com:443?security=tls#NL;Node 2`
	nodes := ExtractAllVless(line)
	if len(nodes) != 2 {
		t.Fatalf("expected 2 semicolon-separated VLESS nodes, got %d: %+v", len(nodes), nodes)
	}
	if nodes[0].Server != "a.example.com" || nodes[0].XHTTPExtra != `{"headers":{"Cookie":"a=1;b=2"}}` || nodes[0].Name != "DE;Node 1" {
		t.Fatalf("first semicolon-separated node corrupted: %+v", nodes[0])
	}
	if nodes[1].Server != "b.example.com" || nodes[1].Name != "NL;Node 2" {
		t.Fatalf("second semicolon-separated node corrupted: %+v", nodes[1])
	}
}

func TestParseUpstreamProxyURLRejectsUnspecifiedIPs(t *testing.T) {
	for _, raw := range []string{
		"socks5://0.0.0.0:1080",
		"http://0.0.0.0:8080",
		"socks5://[::]:1080",
		"http://[::]:8080",
		"socks5://[::ffff:0.0.0.0]:1080",
	} {
		if ep, ok := ParseUpstreamProxyURL(raw); ok {
			t.Fatalf("ParseUpstreamProxyURL(%q) must reject unspecified IP, got %+v", raw, ep)
		}
	}
}
