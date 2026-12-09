package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/miekg/dns"
	box "github.com/sagernet/sing-box"
	sblog "github.com/sagernet/sing-box/log"

	"github.com/qlfu/grav-proxy/internal/happ"
)

func TestBuildAndParseSingBoxConfigs(t *testing.T) {
	endpoints := []string{
		"vless://11111111-2222-3333-4444-555555555555@nl.example.com:443?type=grpc&security=reality&pbk=PUBKEY&fp=chrome&sni=google.com&sid=abcd&serviceName=grpc.svc",
		"socks5://127.0.0.1:10808",
		"smartdns://https://eu.geohide.ru/dns-query",
		"smartdns://tls://dns.malw.link:853",
		"smartdns://1.1.1.1",
	}
	for _, raw := range endpoints {
		ep, ok := happ.ParseProxyEndpointURL(raw)
		if !ok {
			ep, ok = happ.ParseSmartDNSURL(raw)
		}
		if !ok {
			t.Fatalf("failed to parse %s", raw)
		}
		data, err := BuildConfigJSON(ep, 28900, "error")
		if err != nil {
			t.Fatalf("BuildConfigJSON(%s): %v", raw, err)
		}
		if _, _, err := ParseSingBoxOptions(data); err != nil {
			t.Fatalf("ParseSingBoxOptions(%s): %v", raw, err)
		}
	}
}

func TestVlessConfigHasIPv4OutboundResolver(t *testing.T) {
	ep, ok := happ.ParseProxyEndpointURL("vless://11111111-2222-3333-4444-555555555555@nl.example.com:443?security=reality&pbk=PUBKEY&fp=chrome&sni=google.com")
	if !ok {
		t.Fatal("ParseProxyEndpointURL failed")
	}
	raw, err := BuildConfigJSON(ep, 28900, "warn")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	dnsMap, _ := m["dns"].(map[string]any)
	if dnsMap == nil || dnsMap["strategy"] != "ipv4_only" {
		t.Fatalf("expected dns.strategy=ipv4_only, got %+v", m["dns"])
	}
	outs, _ := m["outbounds"].([]any)
	if len(outs) == 0 {
		t.Fatal("missing outbounds")
	}
	firstOut, _ := outs[0].(map[string]any)
	dr, _ := firstOut["domain_resolver"].(map[string]any)
	if dr == nil || dr["server"] != "local-dns" || dr["strategy"] != "ipv4_only" {
		t.Fatalf("expected outbound domain_resolver={local-dns, ipv4_only}, got %+v", firstOut["domain_resolver"])
	}
	routeMap, _ := m["route"].(map[string]any)
	if _, hasDefault := routeMap["default_domain_resolver"]; hasDefault {
		t.Fatalf("did not expect route.default_domain_resolver in VLESS config: %+v", routeMap)
	}
}

func TestVlessProbeRankPrefersReachableOverFastError(t *testing.T) {
	deadFast := VlessProbeResult{Reachable: false, LatencyMs: 90}
	cleanSlow := VlessProbeResult{Reachable: true, GoogleClean: true, NotebookOk: true, LatencyMs: 550}
	reachableOnly := VlessProbeResult{Reachable: true, LatencyMs: 420}
	if vlessProbeRank(cleanSlow) <= vlessProbeRank(deadFast) {
		t.Fatalf("clean node rank (%d) must exceed dead node rank (%d)", vlessProbeRank(cleanSlow), vlessProbeRank(deadFast))
	}
	if vlessProbeRank(reachableOnly) <= vlessProbeRank(deadFast) {
		t.Fatalf("reachable node rank (%d) must exceed dead node rank (%d)", vlessProbeRank(reachableOnly), vlessProbeRank(deadFast))
	}
}

func TestGoogleGeoAndSorryMatching(t *testing.T) {
	sample := `<p>Country version:</a> Netherlands</p>`
	m := googleRegionMatch.FindStringSubmatch(sample)
	if len(m) < 2 || m[1] != "Netherlands" {
		t.Fatalf("expected Netherlands from googleRegionMatch, got %v", m)
	}
	if !sorryLocationRe.MatchString("https://www.google.com/sorry/index?continue=https://gemini.google.com/app") {
		t.Fatal("expected sorryLocationRe to match Google /sorry redirect")
	}
	if ctry := "Russia"; !blockedCountryRe.MatchString(ctry) {
		t.Fatal("expected Russia to be blocked")
	}
}

func TestProbeURLReadsLargeBodyBeyond256KB(t *testing.T) {
	pad := bytes.Repeat([]byte("a"), 460*1024)
	payload := append(pad, []byte(`Country version:</a> Netherlands</p>`)...)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	res := probeURL(context.Background(), srv.Client(), http.MethodGet, srv.URL, "")
	if res.code != 200 {
		t.Fatalf("expected 200, got %d err=%s", res.code, res.err)
	}
	m := googleRegionMatch.FindStringSubmatch(res.body)
	if len(m) < 2 || m[1] != "Netherlands" {
		t.Fatalf("expected Netherlands at >450KB offset, got %v (bodyLen=%d)", m, len(res.body))
	}
}

func TestLiveInProcessSmartDNSProbe(t *testing.T) {
	if testing.Short() || os.Getenv("GRAVPROXY_LIVE_TESTS") != "1" {
		t.Skip("set GRAVPROXY_LIVE_TESTS=1 to run live SmartDNS network test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ep, results, err := ResolveSmartDNSAuto(ctx, "")
	t.Logf("SmartDNS auto: chosen=%s err=%v", ep.Raw, err)
	for _, r := range results {
		t.Logf("  %s score=%d ag=%v nb=%v gem=%v anth=%v ms=%d err=%s", r.Name, r.Score, r.AgOk, r.NotebookOk, r.GeminiOk, r.AnthOk, r.LatencyMs, r.Error)
	}
	if err != nil {
		t.Fatalf("ResolveSmartDNSAuto failed: %v", err)
	}
	if ep.Kind != happ.KindSmartDNS {
		t.Fatalf("expected SmartDNS endpoint, got %+v", ep)
	}
}

func TestSmartDNSRelayFiltersDeadIPs(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mockPort := pc.LocalAddr().(*net.UDPAddr).Port
	started := make(chan struct{})
	srv := &dns.Server{
		PacketConn: pc,
		NotifyStartedFunc: func() {
			close(started)
		},
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetReply(r)
			if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
				qname := r.Question[0].Name
				var ips []string
				if qname == "ipinfo.io." {
					ips = []string{"34.117.59.81"}
				} else {
					ips = []string{"198.51.100.1", "203.0.113.10", "198.51.100.2"}
				}
				for _, s := range ips {
					resp.Answer = append(resp.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
						A:   net.ParseIP(s).To4(),
					})
				}
			}
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	defer srv.Shutdown()
	<-started

	ep := happ.Endpoint{
		Kind:    happ.KindSmartDNS,
		Raw:     fmt.Sprintf("smartdns://udp://127.0.0.1:%d", mockPort),
		Name:    "MockDNS",
		Server:  "127.0.0.1",
		Port:    mockPort,
		DNSType: "udp",
		IsIP:    true,
	}

	probeFn := func(_ context.Context, ip, _ string) (time.Duration, error) {
		switch ip {
		case "203.0.113.10":
			return 25 * time.Millisecond, nil
		default:
			return time.Second, errors.New("simulated blocked IP")
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	relay, err := startSmartDNSRelay(ctx, ep, probeFn)
	if err != nil {
		t.Fatalf("startSmartDNSRelay failed: %v", err)
	}
	defer relay.Close()

	live := relay.LiveIPs()
	if len(live) != 1 || live[0] != "203.0.113.10" {
		t.Fatalf("expected live=[203.0.113.10], got %v", live)
	}
	if relay.DeadIPCount() != 2 {
		t.Fatalf("expected 2 dead IPs, got %d", relay.DeadIPCount())
	}

	c := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
	q1 := new(dns.Msg)
	q1.SetQuestion("notebook.google.com.", dns.TypeA)
	ans1, _, err := c.Exchange(q1, fmt.Sprintf("127.0.0.1:%d", relay.Port()))
	if err != nil || len(ans1.Answer) != 1 {
		t.Fatalf("expected 1 filtered A record for notebook.google.com, got %v err=%v", ans1, err)
	}
	if gotIP := ans1.Answer[0].(*dns.A).A.String(); gotIP != "203.0.113.10" {
		t.Fatalf("expected filtered IP 203.0.113.10, got %s", gotIP)
	}

	q2 := new(dns.Msg)
	q2.SetQuestion("ipinfo.io.", dns.TypeA)
	ans2, _, err := c.Exchange(q2, fmt.Sprintf("127.0.0.1:%d", relay.Port()))
	if err != nil || len(ans2.Answer) != 1 {
		t.Fatalf("expected 1 passthrough A record for ipinfo.io, got %v err=%v", ans2, err)
	}
	if gotIP := ans2.Answer[0].(*dns.A).A.String(); gotIP != "34.117.59.81" {
		t.Fatalf("expected passthrough IP 34.117.59.81, got %s", gotIP)
	}
}

func TestSmartDNSLiveManagerConnectivity(t *testing.T) {
	if testing.Short() || os.Getenv("GRAVPROXY_LIVE_TESTS") != "1" {
		t.Skip("set GRAVPROXY_LIVE_TESTS=1 to run live SmartDNS manager test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	ep, _, err := ResolveSmartDNSAuto(ctx, "")
	if err != nil {
		t.Fatalf("ResolveSmartDNSAuto failed: %v", err)
	}

	ports, err := ReserveLoopbackPorts(1)
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager()
	if err := mgr.Start(ep, ports[0]); err != nil {
		t.Fatalf("Manager.Start(%s) failed: %v", ep.Raw, err)
	}
	defer mgr.Stop()

	items := TestConnectivity(ctx, fmt.Sprintf("http://127.0.0.1:%d", ports[0]), true)
	byName := make(map[string]ConnectivityCheckItem)
	for _, it := range items {
		t.Logf("  [%v optional=%v] %-24s %s (%d ms)", it.OK, it.Optional, it.Name, it.Detail, it.LatencyMs)
		byName[it.Name] = it
	}
	for _, req := range []string{"Antigravity 2.0", "NotebookLM", "Claude / Anthropic API"} {
		it, ok := byName[req]
		if !ok || !it.OK {
			t.Fatalf("expected %s to succeed in SmartDNS mode, got %+v", req, it)
		}
	}
}

func TestNormalizeVLESSAndResolveTLSParams(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"CHROME", "chrome"},
		{"Edge", "edge"},
		{"firefox", "firefox"},
		{"safari", "safari"},
		{"ios", "ios"},
		{"android", "android"},
		{"360", "360"},
		{"qq", "qq"},
		{"random", "random"},
		{"randomized", "randomized"},
		{"chrome120", "chrome"},
		{"unknown-fp", "chrome"},
		{"", "chrome"},
	} {
		if got := normalizeSingBoxUTLSFingerprint(tc.in); got != tc.want {
			t.Errorf("normalizeSingBoxUTLSFingerprint(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	ep := happ.Endpoint{
		Kind:      happ.KindVLESS,
		Server:    "edge.example.com",
		Port:      443,
		UUID:      "11111111-2222-3333-4444-555555555555",
		Security:  "reality",
		PBK:       "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		SID:       "abcd",
		FP:        "SAFARI",
		Flow:      "xtls-rprx-vision-udp443",
		Transport: "tcp",
		SNI:       "www.google.com",
	}
	out := BuildOutboundMap(ep, "vps-out")
	if out["flow"] != "xtls-rprx-vision" {
		t.Fatalf("expected stripped flow xtls-rprx-vision, got %v", out["flow"])
	}
	tlsObj := out["tls"].(map[string]any)
	utlsObj := tlsObj["utls"].(map[string]any)
	if utlsObj["fingerprint"] != "safari" {
		t.Fatalf("expected normalized fp=safari, got %v", utlsObj["fingerprint"])
	}
	realObj := tlsObj["reality"].(map[string]any)
	if realObj["public_key"] != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" {
		t.Fatalf("expected trimmed pbk without '=', got %v", realObj["public_key"])
	}

	wsEp := ep
	wsEp.Transport = "ws"
	wsOut := BuildOutboundMap(wsEp, "vps-out")
	if _, hasFlow := wsOut["flow"]; hasFlow {
		t.Fatalf("expected flow cleared on ws transport, got %v", wsOut["flow"])
	}

	tlsEp := happ.Endpoint{
		Kind:     happ.KindVLESS,
		Security: "tls",
		Server:   "edge.example.com",
		Host:     "cdn.example.com:8443",
		SNI:      "",
		FP:       "bogus",
	}
	sni, fp := resolveTLSParams(tlsEp)
	if sni != "cdn.example.com" || fp != "chrome" {
		t.Fatalf("TLS resolveTLSParams = (%q, %q), want (cdn.example.com, chrome)", sni, fp)
	}
	tlsEp.Host = "[2001:db8::1]:8443"
	sni, _ = resolveTLSParams(tlsEp)
	if sni != "2001:db8::1" {
		t.Fatalf("TLS resolveTLSParams IPv6 host:port = %q, want 2001:db8::1", sni)
	}
	tlsEp.Host = ""
	sni, _ = resolveTLSParams(tlsEp)
	if sni != "edge.example.com" {
		t.Fatalf("TLS resolveTLSParams server fallback = %q, want edge.example.com", sni)
	}
	realEp := happ.Endpoint{
		Kind:     happ.KindVLESS,
		Security: "reality",
		PBK:      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		Server:   "edge.example.com",
		Host:     "cdn.example.com",
		SNI:      "",
	}
	sni, _ = resolveTLSParams(realEp)
	if sni != "edge.example.com" {
		t.Fatalf("Reality resolveTLSParams must not fall back to Host, got %q", sni)
	}

	padded := happ.Endpoint{
		Kind:      happ.KindVLESS,
		Server:    "  edge.example.com  ",
		Port:      443,
		UUID:      "  11111111-2222-3333-4444-555555555555  ",
		Security:  "tls",
		SNI:       "edge.example.com",
		Transport: "tcp",
	}
	norm := normalizeVLESSEndpoint(padded)
	if norm.Server != "edge.example.com" || norm.UUID != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("normalizeVLESSEndpoint did not trim Server/UUID: server=%q uuid=%q", norm.Server, norm.UUID)
	}
	if err := validateSingBoxNode(padded); err != nil {
		t.Fatalf("validateSingBoxNode(padded) failed: %v", err)
	}
	paddedOut := BuildOutboundMap(padded, "vps-out")
	if paddedOut["server"] != "edge.example.com" || paddedOut["uuid"] != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("BuildOutboundMap(padded) emitted untrimmed server/uuid: server=%q uuid=%q", paddedOut["server"], paddedOut["uuid"])
	}
}

func TestSmartDNSConfigDirectOutUsesBootstrapResolver(t *testing.T) {
	ep, ok := happ.ParseSmartDNSURL("smartdns://https://eu.geohide.ru/dns-query")
	if !ok {
		t.Fatal("ParseSmartDNSURL failed")
	}
	for _, localPort := range []int{0, 53535} {
		cfgBytes, err := BuildConfigJSONWithLocalDNS(ep, 28901, localPort, "error")
		if err != nil {
			t.Fatalf("BuildConfigJSONWithLocalDNS(localPort=%d): %v", localPort, err)
		}
		var raw map[string]any
		if err := json.Unmarshal(cfgBytes, &raw); err != nil {
			t.Fatal(err)
		}
		outs := raw["outbounds"].([]any)
		foundDirect := false
		for _, item := range outs {
			m := item.(map[string]any)
			if m["tag"] == "direct-out" {
				foundDirect = true
				if m["domain_resolver"] != "bootstrap" {
					t.Fatalf("localPort=%d: direct-out domain_resolver=%v, want bootstrap", localPort, m["domain_resolver"])
				}
			}
		}
		if !foundDirect {
			t.Fatalf("localPort=%d: direct-out not found", localPort)
		}
		ctx, opts, err := ParseSingBoxOptions(cfgBytes)
		if err != nil {
			t.Fatalf("ParseSingBoxOptions(localPort=%d): %v", localPort, err)
		}
		inst, err := box.New(box.Options{Context: ctx, Options: opts})
		if err != nil {
			t.Fatalf("box.New(localPort=%d): %v", localPort, err)
		}
		_ = inst.Close()
	}
}

func TestStartSingBoxBatchRejectsNilOutboundAndFiltersInvalidNodes(t *testing.T) {
	bad := happ.Endpoint{Kind: happ.KindDirect, Name: "bad"}
	if _, err := startSingBoxBatch([]happ.Endpoint{bad}, []int{28999}); err == nil {
		t.Fatal("expected error when BuildOutboundMap returns nil")
	}

	invalidNode := happ.Endpoint{
		Kind:      happ.KindVLESS,
		Server:    "example.com",
		Port:      443,
		UUID:      "not-a-uuid",
		Security:  "reality",
		PBK:       "short",
		Transport: "tcp",
	}
	res, err := probeVlessBatch(context.Background(), []happ.Endpoint{invalidNode}, 0)
	if err != nil {
		t.Fatalf("probeVlessBatch should return diagnostic without batch error: %v", err)
	}
	if len(res) != 1 || res[0].Reachable || res[0].Diagnostics == "" {
		t.Fatalf("expected 1 failed diagnostic result, got %+v", res)
	}
}

func TestTruncateRunesAndLogAdapterPerKeyThrottle(t *testing.T) {
	cyr := strings.Repeat("ПриветМир", 40)
	trunc := truncateRunes(cyr, 240)
	if !utf8.ValidString(trunc) {
		t.Fatalf("truncateRunes produced invalid UTF-8: %q", trunc)
	}
	if got := utf8.RuneCountInString(trunc); got != 241 {
		t.Fatalf("truncateRunes rune count = %d, want 241", got)
	}

	var mu sync.Mutex
	var got []string
	adapter := &singBoxLogAdapter{
		sink: func(_, msg string) {
			mu.Lock()
			got = append(got, msg)
			mu.Unlock()
		},
	}
	adapter.WriteMessage(sblog.LevelError, "[101 2ms] dial tcp 1.2.3.4:443: i/o timeout")
	adapter.WriteMessage(sblog.LevelError, "[102 5ms] dial tcp 1.2.3.4:443: i/o timeout")
	adapter.WriteMessage(sblog.LevelError, "[103 1ms] tls: handshake failure")
	if len(got) != 2 {
		t.Fatalf("expected 2 distinct errors emitted (and duplicate throttled), got %d: %v", len(got), got)
	}
}

func TestProbeURLRedirectFinalURLAndGemini302AndIpifyFallback(t *testing.T) {
	var sorrySrv *httptest.Server
	sorrySrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, sorrySrv.URL+"/sorry/index?continue=x", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<p>Country version:</a> Netherlands</p>`))
	}))
	defer sorrySrv.Close()

	res := probeURLWithLimit(context.Background(), sorrySrv.Client(), http.MethodGet, sorrySrv.URL+"/start", "", 64*1024)
	if !strings.Contains(res.finalURL, "/sorry/index") {
		t.Fatalf("expected finalURL to contain /sorry/index, got %q", res.finalURL)
	}
	if allowed, _, _ := EvalGoogleGeo(res.code, res.redirectOrFinalURL(), res.body); allowed {
		t.Fatalf("expected EvalGoogleGeo to reject redirected /sorry URL (finalURL=%q)", res.finalURL)
	}

	if !isGeminiProbeOK(httpProbeOut{code: 302, loc: "https://gemini.google.com/app"}) {
		t.Fatal("expected 302 -> /app without /sorry to be accepted for Gemini")
	}
	if !isGeminiProbeOK(httpProbeOut{code: 200, body: `<script>const unsupportedBrowser = false;</script>`}) {
		t.Fatal("expected benign JS containing 'unsupported' not to false-negative Gemini probe")
	}
	if isGeminiProbeOK(httpProbeOut{code: 200, body: `Gemini isn't currently supported in your country`}) {
		t.Fatal("expected Gemini geo-block body phrase to be rejected")
	}
	if isGeminiProbeOK(httpProbeOut{code: 302, loc: "https://www.google.com/sorry/index"}) {
		t.Fatal("expected 302 -> /sorry to be rejected for Gemini")
	}
	if isGeminiProbeOK(httpProbeOut{code: 200, finalURL: "https://www.google.com/sorry/index"}) {
		t.Fatal("expected 200 with finalURL /sorry to be rejected for Gemini")
	}

	origConnTr := newConnectivityTransportFn
	t.Cleanup(func() { newConnectivityTransportFn = origConnTr })

	var gemBody atomic.Value
	gemBody.Store(`<html><body>Gemini isn't currently supported in your country</body></html>`)
	newConnectivityTransportFn = func(string) (http.RoundTripper, func(), error) {
		return roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch req.URL.Host {
			case "ipinfo.io":
				time.Sleep(60 * time.Millisecond)
				return nil, errors.New("ipinfo reset")
			case "api.ipify.org":
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{},
					Body:       io.NopCloser(strings.NewReader(`{"ip":"198.51.100.77"}`)),
					Request:    req,
				}, nil
			case "gemini.google.com":
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{},
					Body:       io.NopCloser(strings.NewReader(gemBody.Load().(string))),
					Request:    req,
				}, nil
			case "policies.google.com":
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{},
					Body:       io.NopCloser(strings.NewReader(`<p>Country version:</a> Netherlands</p>`)),
					Request:    req,
				}, nil
			default:
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{},
					Body:       io.NopCloser(strings.NewReader("ok")),
					Request:    req,
				}, nil
			}
		}), func() {}, nil
	}

	items := TestConnectivity(context.Background(), "http://127.0.0.1:28080", false)
	byName := make(map[string]ConnectivityCheckItem, len(items))
	for _, it := range items {
		byName[it.Name] = it
	}
	ipItem := byName["Внешний IP (ipinfo.io)"]
	if !ipItem.OK || ipItem.StatusCode != 200 || ipItem.Detail != "198.51.100.77 (ipify)" {
		t.Fatalf("expected ipify fallback success, got %+v", ipItem)
	}
	if ipItem.LatencyMs >= 50 {
		t.Fatalf("expected LatencyMs updated to fast ipify fallback (<50ms, not 60ms ipinfo), got %d ms", ipItem.LatencyMs)
	}
	gemItem := byName["Gemini"]
	if gemItem.OK {
		t.Fatalf("expected Gemini geo-blocked body to fail TestConnectivity, got %+v", gemItem)
	}

	gemBody.Store(`<html><script>var unsupportedFeature = 1;</script></html>`)
	items2 := TestConnectivity(context.Background(), "http://127.0.0.1:28080", false)
	for _, it := range items2 {
		if it.Name == "Gemini" && !it.OK {
			t.Fatalf("expected benign 'unsupported' in Gemini JS to pass TestConnectivity, got %+v", it)
		}
	}

	errCli := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{},
				Body:       io.NopCloser(errReader{err: io.ErrUnexpectedEOF}),
				Request:    req,
			}, nil
		}),
	}
	readOut := probeURLWithLimit(context.Background(), errCli, http.MethodGet, "https://example.test/", "", 64*1024)
	if readOut.code != 0 || !errors.Is(readOut.rawErr, io.ErrUnexpectedEOF) {
		t.Fatalf("expected probeURLWithLimit to report io.ReadAll error (code=0), got %+v", readOut)
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestProbeNodeBatchOmitsEarlyStopCanceledAndGroupDecrementsRemaining(t *testing.T) {
	origProbe := probeSingleVlessNodeFn
	t.Cleanup(func() { probeSingleVlessNodeFn = origProbe })

	nodes := []happ.Endpoint{
		{Kind: happ.KindVLESS, Server: "fast.example.com", Port: 443, Name: "fast"},
		{Kind: happ.KindVLESS, Server: "slow.example.com", Port: 443, Name: "slow"},
		{Kind: happ.KindVLESS, Server: "dead.example.com", Port: 443, Name: "dead"},
	}

	deadDone := make(chan struct{})
	probeSingleVlessNodeFn = func(ctx context.Context, ep happ.Endpoint, port int) (VlessProbeResult, bool) {
		switch ep.Name {
		case "dead":
			close(deadDone)
			return VlessProbeResult{Endpoint: ep, Reachable: false, Diagnostics: "connection refused"}, false
		case "fast":
			<-deadDone
			return VlessProbeResult{
				Endpoint:    ep,
				Reachable:   true,
				GoogleClean: true,
				GeminiClean: true,
				NotebookOk:  true,
				Country:     "Netherlands",
				LatencyMs:   50,
			}, false
		default:
			<-ctx.Done()
			return VlessProbeResult{Endpoint: ep, Diagnostics: ctx.Err().Error()}, errors.Is(ctx.Err(), context.Canceled)
		}
	}

	res, err := probeNodeBatch(context.Background(), nodes, 1, func(ports []int) (func(), error) {
		lns := make([]net.Listener, 0, len(ports))
		for _, p := range ports {
			l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
			if err != nil {
				for _, prev := range lns {
					_ = prev.Close()
				}
				return nil, err
			}
			lns = append(lns, l)
		}
		return func() {
			for _, l := range lns {
				_ = l.Close()
			}
		}, nil
	})
	if err != nil {
		t.Fatalf("probeNodeBatch failed: %v", err)
	}
	for _, r := range res {
		if r.Endpoint.Name == "slow" {
			t.Fatalf("expected early-stop canceled node 'slow' to be omitted from results, got %+v", res)
		}
	}
	if len(res) != 2 {
		t.Fatalf("expected 2 results (fast + dead, omitting canceled slow), got %d: %+v", len(res), res)
	}

	batchNodes := make([]happ.Endpoint, 0, 22)
	for i := 0; i < 22; i++ {
		ep := happ.Endpoint{
			Kind:      happ.KindVLESS,
			Raw:       fmt.Sprintf("vless://11111111-2222-3333-4444-555555555555@node-%02d.example.com:443?security=tls&sni=node-%02d.example.com#N%02d", i, i, i),
			Name:      fmt.Sprintf("N%02d", i),
			Server:    fmt.Sprintf("node-%02d.example.com", i),
			Port:      443,
			UUID:      "11111111-2222-3333-4444-555555555555",
			Security:  "tls",
			SNI:       fmt.Sprintf("node-%02d.example.com", i),
			Transport: "tcp",
		}
		if i == 0 {
			ep.UUID = "not-a-valid-uuid-at-all-exceeding-30-bytes"
		}
		batchNodes = append(batchNodes, ep)
	}

	var b2Hit atomic.Int32
	var n00Probed atomic.Int32
	probeSingleVlessNodeFn = func(ctx context.Context, ep happ.Endpoint, port int) (VlessProbeResult, bool) {
		switch ep.Name {
		case "N00":
			n00Probed.Add(1)
			return VlessProbeResult{Endpoint: ep, Reachable: false, Diagnostics: "should have been filtered"}, false
		case "N01", "N02":
			return VlessProbeResult{
				Endpoint: ep, Reachable: true, GoogleClean: true, GeminiClean: true, NotebookOk: true, Country: "Germany", LatencyMs: 40,
			}, false
		case "N20":
			b2Hit.Add(1)
			return VlessProbeResult{
				Endpoint: ep, Reachable: true, GoogleClean: true, GeminiClean: true, NotebookOk: true, Country: "Netherlands", LatencyMs: 30,
			}, false
		case "N21":
			<-ctx.Done()
			return VlessProbeResult{Endpoint: ep, Diagnostics: ctx.Err().Error()}, errors.Is(ctx.Err(), context.Canceled)
		default:
			return VlessProbeResult{Endpoint: ep, Reachable: false, Diagnostics: "timeout"}, false
		}
	}

	allRes, err := ProbeVlessNodesWithOptions(context.Background(), batchNodes, nil, 3)
	if err != nil {
		t.Fatalf("ProbeVlessNodesWithOptions failed: %v", err)
	}
	if n00Probed.Load() != 0 {
		t.Fatalf("expected invalid UUID node N00 to be filtered before probing, probed=%d", n00Probed.Load())
	}
	if b2Hit.Load() != 1 {
		t.Fatalf("expected batch 2 node N20 to be probed after invalid N00 in batch 1, b2Hit=%d", b2Hit.Load())
	}
	topCount := 0
	foundInvalidN00 := false
	for _, r := range allRes {
		if r.Endpoint.Name == "N00" && !r.Reachable && strings.Contains(r.Diagnostics, "UUID") {
			foundInvalidN00 = true
		}
		if r.Endpoint.Name == "N21" {
			t.Fatalf("expected N21 canceled by decremented earlyStopTopHits (remaining=1) to be omitted")
		}
		if vlessProbeRank(r) >= 5 {
			topCount++
		}
	}
	if !foundInvalidN00 {
		t.Fatalf("expected N00 invalid UUID diagnostic result in allRes")
	}
	if topCount != 3 {
		t.Fatalf("expected exactly 3 top-rank hits across 2 batches, got %d", topCount)
	}
}

func TestLoopbackAddrInUseDetectionAndRetry(t *testing.T) {
	if !isAddrInUseError(syscall.Errno(10048)) {
		t.Fatal("expected WSAEADDRINUSE (10048) to be detected")
	}
	if !isAddrInUseError(errors.New("listen tcp 127.0.0.1:28080: bind: address already in use")) {
		t.Fatal("expected address already in use text to be detected")
	}
	if isAddrInUseError(errors.New("permission denied")) {
		t.Fatal("did not expect permission denied to match addr-in-use")
	}

	var attempts atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, err := probeNodeBatch(ctx, []happ.Endpoint{{Kind: happ.KindVLESS}}, 0, func(ports []int) (func(), error) {
		if attempts.Add(1) == 1 {
			return nil, fmt.Errorf("bind: %w", syscall.Errno(10048))
		}
		cancel()
		return func() {}, nil
	})
	if attempts.Load() != 2 {
		t.Fatalf("expected probeNodeBatch to retry once on WSAEADDRINUSE, got attempts=%d err=%v", attempts.Load(), err)
	}

	preCanceled, preCancel := context.WithCancel(context.Background())
	preCancel()
	var preCalls atomic.Int32
	_, err = probeNodeBatch(preCanceled, []happ.Endpoint{{Kind: happ.KindVLESS}}, 0, func(ports []int) (func(), error) {
		preCalls.Add(1)
		return func() {}, nil
	})
	if !errors.Is(err, context.Canceled) || preCalls.Load() != 0 {
		t.Fatalf("expected pre-canceled probeNodeBatch to return context.Canceled without starting batch, calls=%d err=%v", preCalls.Load(), err)
	}
}

func TestSingBoxBatchUsesLocalDNSAndReserveTCPUDPPorts(t *testing.T) {
	ep := sampleVlessEndpoint()
	cfgBytes, err := buildSingBoxBatchConfig([]happ.Endpoint{ep}, []int{28991})
	if err != nil {
		t.Fatalf("buildSingBoxBatchConfig failed: %v", err)
	}
	if strings.Contains(string(cfgBytes), "77.88.8.8") {
		t.Fatalf("sing-box batch config must not hardcode 77.88.8.8: %s", string(cfgBytes))
	}
	_, opts, err := ParseSingBoxOptions(cfgBytes)
	if err != nil {
		t.Fatalf("ParseSingBoxOptions failed: %v", err)
	}
	if opts.DNS == nil || opts.DNS.Final != "local-dns" || len(opts.DNS.Servers) != 1 || opts.DNS.Servers[0].Type != "local" {
		t.Fatalf("expected sing-box batch DNS to use local-dns type=local, got %+v", opts.DNS)
	}

	ports, err := reserveLoopbackTCPUDPPorts(2)
	if err != nil {
		t.Fatalf("reserveLoopbackTCPUDPPorts failed: %v", err)
	}
	if len(ports) != 2 || ports[0] == ports[1] {
		t.Fatalf("expected 2 distinct TCP+UDP ports, got %v", ports)
	}
	for _, p := range ports {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			t.Fatalf("reserved port %d TCP bind failed: %v", p, err)
		}
		pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", p))
		_ = ln.Close()
		if err != nil {
			t.Fatalf("reserved port %d UDP bind failed: %v", p, err)
		}
		_ = pc.Close()
	}
}

func TestStartWithOptionsContextRespectsCancel(t *testing.T) {
	mgr := NewManager()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ep := happ.Endpoint{
		Kind:   happ.KindSmartDNS,
		Server: "198.51.100.1",
		Raw:    "smartdns://198.51.100.1",
	}
	if err := mgr.StartWithOptionsContext(ctx, ep, 28995, VPNOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if mgr.Running() {
		t.Fatal("manager must not be running after canceled StartWithOptionsContext")
	}
}

func TestSingBoxDisableColorAndStripANSI(t *testing.T) {
	vlessEP := sampleVlessEndpoint()
	directEP := happ.Endpoint{Kind: happ.KindDirect, Raw: "direct://", Name: "Direct"}
	smartEP, ok := happ.ParseSmartDNSURL("smartdns://1.1.1.1")
	if !ok {
		t.Fatal("ParseSmartDNSURL failed")
	}
	for _, ep := range []happ.Endpoint{directEP, smartEP, vlessEP} {
		cfgBytes, err := BuildConfigJSONWithLocalDNS(ep, 28910, 0, "warn")
		if err != nil {
			t.Fatalf("BuildConfigJSONWithLocalDNS(%s): %v", ep.Kind, err)
		}
		_, opts, err := ParseSingBoxOptions(cfgBytes)
		if err != nil {
			t.Fatalf("ParseSingBoxOptions(%s): %v", ep.Kind, err)
		}
		if opts.Log == nil || !opts.Log.DisableColor {
			t.Fatalf("expected opts.Log.DisableColor=true for %s, got %+v", ep.Kind, opts.Log)
		}
	}

	batchBytes, err := buildSingBoxBatchConfig([]happ.Endpoint{vlessEP}, []int{28911})
	if err != nil {
		t.Fatalf("buildSingBoxBatchConfig: %v", err)
	}
	_, batchOpts, err := ParseSingBoxOptions(batchBytes)
	if err != nil {
		t.Fatalf("ParseSingBoxOptions(batch): %v", err)
	}
	if batchOpts.Log == nil || !batchOpts.Log.DisableColor {
		t.Fatalf("expected batch opts.Log.DisableColor=true, got %+v", batchOpts.Log)
	}

	colored := "\x1b[31mERROR\x1b[0m[0905] [\x1b[38;5;49m42\x1b[0m 1.25s] dial tcp 149.154.167.220:443: i/o timeout"
	want := "ERROR[0905] [42 1.25s] dial tcp 149.154.167.220:443: i/o timeout"
	if got := stripANSI(colored); got != want {
		t.Fatalf("stripANSI(%q) = %q, want %q", colored, got, want)
	}
	if got := stripANSI("\x1b[31mERROR\x1b[0m[0905]"); got != "ERROR[0905]" {
		t.Fatalf("stripANSI level tag = %q, want %q", got, "ERROR[0905]")
	}

	var mu sync.Mutex
	var lines []string
	adapter := &singBoxLogAdapter{
		sink: func(_, msg string) {
			mu.Lock()
			lines = append(lines, msg)
			mu.Unlock()
		},
	}
	adapter.WriteMessage(sblog.LevelError, colored)
	adapter.WriteMessage(sblog.LevelError, "\x1b[31mERROR\x1b[0m[0906] [\x1b[38;5;120m43\x1b[0m 2.50s] dial tcp 149.154.167.220:443: i/o timeout")
	if len(lines) != 1 {
		t.Fatalf("expected duplicate colored error across seconds to throttle to 1 line, got %d: %v", len(lines), lines)
	}
	if lines[0] != want || strings.Contains(lines[0], "\x1b") || strings.Contains(lines[0], "[31m") || strings.Contains(lines[0], "[38;5;") {
		t.Fatalf("log adapter leaked ANSI codes: %q", lines[0])
	}

	cfgBytes, err := BuildConfigJSON(vlessEP, 28912, "fatal")
	if err != nil {
		t.Fatalf("BuildConfigJSON: %v", err)
	}
	sbCtx, sbOpts, err := ParseSingBoxOptions(cfgBytes)
	if err != nil {
		t.Fatalf("ParseSingBoxOptions: %v", err)
	}
	inst, err := box.New(box.Options{Context: sbCtx, Options: sbOpts})
	if err != nil {
		t.Fatalf("box.New: %v", err)
	}
	defer inst.Close()

	mgr := NewManager()
	var sinkLines []string
	mgr.SetLogSink(func(_, msg string) {
		mu.Lock()
		sinkLines = append(sinkLines, msg)
		mu.Unlock()
	})
	mgr.attachLogSink(inst)
	if err := inst.LogFactory().Start(); err != nil {
		t.Fatalf("LogFactory.Start: %v", err)
	}
	idCtx := sblog.ContextWithID(context.Background(), sblog.ID{ID: 77, CreatedAt: time.Now()})
	inst.LogFactory().NewLogger("outbound/direct").ErrorContext(idCtx, "dial tcp 149.154.167.220:443: i/o timeout")

	mu.Lock()
	defer mu.Unlock()
	if len(sinkLines) != 1 {
		t.Fatalf("expected 1 platform log line from sing-box, got %d: %v", len(sinkLines), sinkLines)
	}
	if strings.Contains(sinkLines[0], "\x1b") || strings.Contains(sinkLines[0], "[31m") || strings.Contains(sinkLines[0], "[0m") || strings.Contains(sinkLines[0], "[38;5;") {
		t.Fatalf("sing-box platform log line still contained ANSI escape sequences: %q", sinkLines[0])
	}
	if !strings.Contains(sinkLines[0], "149.154.167.220:443") {
		t.Fatalf("expected original error text in platform log line, got %q", sinkLines[0])
	}
}
