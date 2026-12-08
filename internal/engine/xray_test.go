package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	applog "github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	xraycore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/proxy/vless"
	vlessout "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	xtls "github.com/xtls/xray-core/transport/internet/tls"

	box "github.com/sagernet/sing-box"
	"github.com/qlfu/grav-proxy/internal/happ"
)

func TestBuildAndParseXrayConfigs(t *testing.T) {
	raws := []string{
		`vless://11111111-2222-3333-4444-555555555555@de.example.com:443?type=xhttp&security=tls&sni=cdn.example.com&fp=edge&alpn=h2%2Chttp%2F1.1&mode=stream-one&path=%2Fx&extra=%7B%22scMinPostsIntervalMs%22%3A%2230%22%2C%22xPaddingBytes%22%3A%22100-1000%22%2C%22noGRPCHeader%22%3Atrue%2C%22headers%22%3A%7B%22Host%22%3A%22edge.example.com%22%2C%22X-Test%22%3A%221%22%7D%7D`,
		`vless://11111111-2222-3333-4444-555555555555@nl.example.com:443?type=xhttp&security=reality&pbk=1234567890123456789012345678901234567890123&sid=abcd&fp=chrome&sni=google.com&mode=packet-up&path=%2Fapi`,
	}
	for _, raw := range raws {
		ep, ok := happ.ParseVlessURL(raw)
		if !ok {
			t.Fatalf("ParseVlessURL failed for %s", raw)
		}
		if !NeedsXray(ep) {
			t.Fatalf("expected NeedsXray=true for %s", raw)
		}
		pbCfg, err := BuildXrayConfig(ep, 28950, "error")
		if err != nil {
			t.Fatalf("BuildXrayConfig failed: %v", err)
		}
		inst, err := xraycore.New(pbCfg)
		if err != nil {
			t.Fatalf("xraycore.New failed: %v", err)
		}
		_ = inst.Close()
	}
}

func TestManagerStartXrayAndSwitchOnSamePort(t *testing.T) {
	ports, err := ReserveLoopbackPorts(1)
	if err != nil {
		t.Fatal(err)
	}
	port := ports[0]

	xEp, ok := happ.ParseVlessURL(`vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=xhttp&security=tls&sni=cdn.example.com&fp=edge&alpn=h2%2Chttp%2F1.1&mode=stream-one&path=%2Fx`)
	if !ok {
		t.Fatal("failed to parse xhttp url")
	}
	xEp2, ok := happ.ParseVlessURL(`vless://11111111-2222-3333-4444-555555555555@203.0.113.11:443?type=xhttp&security=tls&sni=cdn2.example.com&fp=chrome&alpn=h2&mode=packet-up&path=%2Fy`)
	if !ok {
		t.Fatal("failed to parse second xhttp url")
	}
	sbEp, ok := happ.ParseProxyEndpointURL(`socks5://127.0.0.1:10808`)
	if !ok {
		t.Fatal("failed to parse socks5 url")
	}

	mgr := NewManager()
	defer mgr.Stop()

	if err := mgr.Start(xEp, port); err != nil {
		t.Fatalf("Manager.Start(xray) failed: %v", err)
	}
	if !mgr.Running() {
		t.Fatal("expected Running()=true after xray start")
	}
	if err := waitPortsReady(context.Background(), []int{port}, 2*time.Second); err != nil {
		t.Fatalf("xray port not listening: %v", err)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("pong"))
	}))
	defer ts.Close()

	tr, err := newProxyTransport(fmt.Sprintf("http://127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer tr.CloseIdleConnections()
	cli := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	resp, err := cli.Get(ts.URL)
	if err != nil {
		t.Fatalf("HTTP proxy request through xray mixed inbound failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP 200 through xray mixed inbound, got %d", resp.StatusCode)
	}

	if err := mgr.Start(sbEp, port); err != nil {
		t.Fatalf("Manager.Start(sing-box) switch on same port failed: %v", err)
	}
	if !mgr.Running() {
		t.Fatal("expected Running()=true after switching to sing-box")
	}

	if err := mgr.Start(xEp, port); err != nil {
		t.Fatalf("Manager.Start(xray) switch back on same port failed: %v", err)
	}
	if !mgr.Running() {
		t.Fatal("expected Running()=true after switching back to xray")
	}

	if err := mgr.Start(xEp2, port); err != nil {
		t.Fatalf("Manager.Start(xray->xray) switch on same port failed: %v", err)
	}
	if !mgr.Running() {
		t.Fatal("expected Running()=true after xray->xray switch")
	}
}

func TestEvalGoogleGeoBlockedAndAllowed(t *testing.T) {
	ok, ctry, detail := evalGoogleGeo(200, "", `<p>Country version:</a> Russia</p>`)
	if ok || ctry != "Russia" || detail != "Russia (region blocked)" {
		t.Fatalf("expected Russia blocked, got ok=%v ctry=%q detail=%q", ok, ctry, detail)
	}

	ok, ctry, detail = evalGoogleGeo(200, "", `<p>Country version:</a> Germany</p>`)
	if !ok || ctry != "Germany" || detail != "Germany (allowed)" {
		t.Fatalf("expected Germany allowed, got ok=%v ctry=%q detail=%q", ok, ctry, detail)
	}

	ok, ctry, detail = evalGoogleGeo(200, "", `Your region is not supported`)
	if ok || detail != "region unsupported" {
		t.Fatalf("expected unsupported, got ok=%v ctry=%q detail=%q", ok, ctry, detail)
	}
}

func TestSmartDNSRelayNoDirectLeakOnUpstreamFailure(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mockPort := pc.LocalAddr().(*net.UDPAddr).Port
	var dropQueries atomic.Bool
	started := make(chan struct{})
	srv := &dns.Server{
		PacketConn:        pc,
		NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			if dropQueries.Load() {
				resp := new(dns.Msg)
				resp.SetRcode(r, dns.RcodeServerFailure)
				_ = w.WriteMsg(resp)
				return
			}
			resp := new(dns.Msg)
			resp.SetReply(r)
			if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("203.0.113.10").To4(),
				})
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
		if ip == "203.0.113.10" {
			return 10 * time.Millisecond, nil
		}
		return time.Second, errors.New("dead")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	relay, err := startSmartDNSRelay(ctx, ep, probeFn)
	if err != nil {
		t.Fatalf("startSmartDNSRelay failed: %v", err)
	}
	defer relay.Close()

	dropQueries.Store(true)

	c := &dns.Client{Net: "udp", Timeout: 5 * time.Second}
	q := new(dns.Msg)
	q.SetQuestion("daily-cloudcode-pa.googleapis.com.", dns.TypeA)
	ans, _, err := c.Exchange(q, fmt.Sprintf("127.0.0.1:%d", relay.Port()))
	if err != nil || len(ans.Answer) != 1 {
		t.Fatalf("expected fallback to verified livePool IP, got ans=%v err=%v", ans, err)
	}
	gotIP := ans.Answer[0].(*dns.A).A.String()
	if gotIP != "203.0.113.10" {
		t.Fatalf("leaked non-proxy IP %s instead of verified SNI-proxy 203.0.113.10", gotIP)
	}
}

func TestManagerConcurrentStartStopAndRollback(t *testing.T) {
	ports, err := ReserveLoopbackPorts(1)
	if err != nil {
		t.Fatal(err)
	}
	port := ports[0]

	sbEp, ok := happ.ParseProxyEndpointURL(`socks5://127.0.0.1:10808`)
	if !ok {
		t.Fatal("failed to parse socks5 url")
	}
	badEp := happ.Endpoint{Kind: happ.KindSmartDNS, IsAuto: true}

	mgr := NewManager()
	defer mgr.Stop()

	if err := mgr.Start(sbEp, port); err != nil {
		t.Fatalf("initial Start failed: %v", err)
	}
	if err := mgr.Start(badEp, port); err == nil {
		t.Fatal("expected error for unresolved smartdns://auto")
	}
	ep, gotPort, running, _ := mgr.Active()
	if !running || gotPort != port || ep.Raw != sbEp.Raw {
		t.Fatalf("expected active endpoint preserved after failed Start, got running=%v port=%d ep=%q", running, gotPort, ep.Raw)
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%2 == 0 {
				_ = mgr.Start(sbEp, port)
			} else {
				mgr.Stop()
			}
		}(i)
	}
	wg.Wait()
	mgr.Stop()
	if mgr.Running() {
		t.Fatal("expected Running()=false after final Stop")
	}
}

func TestSmartDNSRelayPostCloseSafetyAndBoundedCache(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r := &SmartDNSRelay{
		ep:         happ.Endpoint{Kind: happ.KindSmartDNS, Server: "dns.example.com", Port: 443, DNSType: "https"},
		ctx:        ctx,
		cancel:     cancel,
		closed:     make(chan struct{}),
		deadIPs:    make(map[string]struct{}),
		cache:      make(map[string]dnsCacheEntry),
		dohClients: make(map[string]*http.Client),
	}

	sampleIP := []net.IP{net.ParseIP("203.0.113.10").To4()}
	for i := 0; i < maxRelayCacheEntries+50; i++ {
		r.putCache(fmt.Sprintf("d%d.example.com", i), sampleIP)
	}
	r.mu.RLock()
	cacheLen := len(r.cache)
	r.mu.RUnlock()
	if cacheLen > maxRelayCacheEntries {
		t.Fatalf("expected cache bounded at %d, got %d", maxRelayCacheEntries, cacheLen)
	}

	_ = r.Close()
	_ = r.Close()

	if c := r.dohClientForIP("203.0.113.10"); c != nil {
		t.Fatal("expected nil DoH client after Close")
	}
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	if _, err := r.queryDoH(context.Background(), "203.0.113.10", q); err == nil {
		t.Fatal("expected error from queryDoH after Close")
	}
}

func TestWaitPortsReadyContextCancel(t *testing.T) {
	ports, err := ReserveLoopbackPorts(1)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	err = waitPortsReady(ctx, ports, 3*time.Second)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("waitPortsReady took too long on cancelled ctx: %v", time.Since(start))
	}
}

func TestXrayKeepAliveAndPolicyDefaults(t *testing.T) {
	raw := `vless://11111111-2222-3333-4444-555555555555@de.example.com:443?type=xhttp&security=tls&sni=de.example.com&fp=chrome&alpn=h2%2Chttp%2F1.1&mode=stream-one&path=%2Fx&extra=%7B%22xmux%22%3A%7B%22maxConnections%22%3A%223-3%22%7D%7D`
	ep, ok := happ.ParseVlessURL(raw)
	if !ok {
		t.Fatal("ParseVlessURL failed")
	}
	pbCfg, err := BuildXrayConfig(ep, 28955, "warning")
	if err != nil {
		t.Fatalf("BuildXrayConfig failed: %v", err)
	}

	var foundPolicy bool
	for _, app := range pbCfg.App {
		inst, err := app.GetInstance()
		if err != nil {
			continue
		}
		if pc, ok := inst.(*policy.Config); ok {
			foundPolicy = true
			lv := pc.Level[0]
			if lv == nil || lv.Timeout == nil || lv.Timeout.ConnectionIdle == nil || lv.Timeout.ConnectionIdle.Value < 900 {
				t.Fatalf("expected ConnectionIdle >= 900s, got %+v", lv)
			}
		}
	}
	if !foundPolicy {
		t.Fatal("expected policy.Config in Xray config")
	}

	scInst, err := pbCfg.Outbound[0].SenderSettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	sc := scInst.(*proxyman.SenderConfig)
	sock := sc.StreamSettings.SocketSettings
	if sock.TcpKeepAliveIdle != 15 || sock.TcpKeepAliveInterval != 10 {
		t.Fatalf("expected TCP keepalive 15/10, got %d/%d", sock.TcpKeepAliveIdle, sock.TcpKeepAliveInterval)
	}
	shInst, err := sc.StreamSettings.TransportSettings[0].Settings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	sh := shInst.(*splithttp.Config)
	if sh.Xmux == nil || sh.Xmux.HKeepAlivePeriod != 15 {
		t.Fatalf("expected Xmux HKeepAlivePeriod=15, got %+v", sh.Xmux)
	}
	if sh.Xmux.MaxConnections == nil || sh.Xmux.MaxConnections.From != 4 || sh.Xmux.MaxConnections.To != 6 {
		t.Fatalf("expected Xmux MaxConnections raised from 3-3 to 4-6, got %+v", sh.Xmux.MaxConnections)
	}
}

func TestDirectKindSingBoxConfigAndStart(t *testing.T) {
	ep := happ.Endpoint{Kind: happ.KindDirect, Raw: "direct://system-vpn", Name: "Blook"}
	cfgJSON, err := BuildConfigJSON(ep, 28960, "error")
	if err != nil {
		t.Fatalf("BuildConfigJSON(KindDirect) failed: %v", err)
	}
	if !strings.Contains(string(cfgJSON), `"tcp_keep_alive": "15s"`) {
		t.Fatalf("expected tcp_keep_alive in KindDirect config:\n%s", string(cfgJSON))
	}

	ports, err := ReserveLoopbackPorts(1)
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager()
	defer mgr.Stop()
	if err := mgr.Start(ep, ports[0]); err != nil {
		t.Fatalf("Manager.Start(KindDirect) failed: %v", err)
	}
	if err := waitPortsReady(context.Background(), ports, 2*time.Second); err != nil {
		t.Fatalf("KindDirect port not ready: %v", err)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("direct-ok"))
	}))
	defer ts.Close()

	tr, err := newProxyTransport(fmt.Sprintf("http://127.0.0.1:%d", ports[0]))
	if err != nil {
		t.Fatal(err)
	}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 3 * time.Second}).Get(ts.URL)
	if err != nil {
		t.Fatalf("HTTP proxy request through KindDirect failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP 200, got %d", resp.StatusCode)
	}
}

func TestLiveBlookXHTTPProbeAndManager(t *testing.T) {
	if os.Getenv("GRAV_LIVE_BLOOK") != "1" {
		t.Skip("set GRAV_LIVE_BLOOK=1 to run live Blook VPN XHTTP test")
	}
	nodes, src, err := happ.LoadBlookNodes()
	if err != nil {
		t.Fatalf("LoadBlookNodes failed: %v", err)
	}
	t.Logf("Loaded %d Blook nodes from %s", len(nodes), src)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	probes, err := ProbeVlessNodes(ctx, nodes)
	if err != nil {
		t.Fatalf("ProbeVlessNodes failed: %v", err)
	}
	cleanCnt, gemCnt, nbCnt := 0, 0, 0
	for _, p := range probes {
		if p.GoogleClean {
			cleanCnt++
		}
		if p.GeminiClean {
			gemCnt++
		}
		if p.NotebookOk {
			nbCnt++
		}
	}
	t.Logf("Probed %d nodes: clean=%d gemini=%d notebook=%d", len(probes), cleanCnt, gemCnt, nbCnt)
	for i := 0; i < len(probes) && i < 5; i++ {
		p := probes[i]
		t.Logf("  #%d %s country=%s ms=%d clean=%v gem=%v nb=%v err=%s",
			i+1, p.Endpoint.Name, p.Country, p.LatencyMs, p.GoogleClean, p.GeminiClean, p.NotebookOk, p.Diagnostics)
	}
	if len(probes) == 0 || !probes[0].Reachable || !probes[0].GoogleClean {
		t.Fatalf("expected at least one clean Blook XHTTP node")
	}

	ports, err := ReserveLoopbackPorts(1)
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager()
	if err := mgr.Start(probes[0].Endpoint, ports[0]); err != nil {
		t.Fatalf("Manager.Start(blook xhttp) failed: %v", err)
	}
	defer mgr.Stop()

	items := TestConnectivity(ctx, fmt.Sprintf("http://127.0.0.1:%d", ports[0]), false)
	byName := make(map[string]ConnectivityCheckItem)
	for _, it := range items {
		t.Logf("  [%v] %-24s %s (%d ms)", it.OK, it.Name, it.Detail, it.LatencyMs)
		byName[it.Name] = it
	}
	for _, req := range []string{"Google GeoIP", "Antigravity 2.0", "NotebookLM", "Claude / Anthropic API"} {
		it, ok := byName[req]
		if !ok || !it.OK {
			t.Fatalf("expected %s to succeed via Blook XHTTP, got %+v", req, it)
		}
	}
}

func sampleXHTTPEndpoint() happ.Endpoint {
	return happ.Endpoint{
		Kind:      happ.KindVLESS,
		Server:    "127.0.0.1",
		Port:      443,
		UUID:      "11111111-2222-3333-4444-555555555555",
		Security:  "tls",
		SNI:       "cdn.example.com",
		FP:        "chrome",
		ALPN:      "h2,http/1.1",
		Transport: "xhttp",
		Path:      "/x",
		XHTTPMode: "packet-up",
	}
}

func extractSplitHTTPConfig(t *testing.T, pbCfg *xraycore.Config) *splithttp.Config {
	t.Helper()
	scInst, err := pbCfg.Outbound[0].SenderSettings.GetInstance()
	if err != nil {
		t.Fatalf("SenderSettings.GetInstance failed: %v", err)
	}
	sc := scInst.(*proxyman.SenderConfig)
	shInst, err := sc.StreamSettings.TransportSettings[0].Settings.GetInstance()
	if err != nil {
		t.Fatalf("TransportSettings[0].Settings.GetInstance failed: %v", err)
	}
	return shInst.(*splithttp.Config)
}

func TestParseXrayRange(t *testing.T) {
	posRule := xrayRangeRule{minVal: 1, maxVal: 1000}
	zeroRule := xrayRangeRule{allowZero: true, minVal: 1, maxVal: 1000}

	validPos := []struct {
		raw      string
		wantFrom int32
		wantTo   int32
	}{
		{``, 0, 0},
		{`null`, 0, 0},
		{`""`, 0, 0},
		{`"   "`, 0, 0},
		{`1`, 1, 1},
		{`"1"`, 1, 1},
		{`500`, 500, 500},
		{`"100-1000"`, 100, 1000},
		{`"100 - 200"`, 100, 200},
		{`"500-500"`, 500, 500},
	}
	for _, tc := range validPos {
		got, err := parseXrayRange(json.RawMessage(tc.raw), "test", posRule)
		if err != nil {
			t.Fatalf("parseXrayRange(%s) unexpected error: %v", tc.raw, err)
		}
		if got.From != tc.wantFrom || got.To != tc.wantTo {
			t.Fatalf("parseXrayRange(%s) = {%d,%d}, want {%d,%d}", tc.raw, got.From, got.To, tc.wantFrom, tc.wantTo)
		}
	}

	invalidPos := []string{
		`0`, `"0"`, `"0-0"`, `"0-1000"`,
		`-1`, `-5`, `"-1"`, `"-5"`, `"-10--1"`, `"-0"`, `"-0-10"`, `"10--5"`,
		`"100-50"`, `"1001"`, `1001`, `"100-1001"`,
		`999999999999`, `"999999999999"`, `"99999999999999999999999"`,
		`"abc"`, `"100-abc"`, `"100-"`, `"-100"`, `"1-2-3"`,
		`true`, `false`, `{}`, `[]`, `1.5`,
	}
	for _, raw := range invalidPos {
		if got, err := parseXrayRange(json.RawMessage(raw), "test", posRule); err == nil {
			t.Fatalf("parseXrayRange(%s) with positive-only rule succeeded with %+v, want error", raw, got)
		}
	}

	for _, raw := range []string{`0`, `"0"`, `"0-0"`} {
		got, err := parseXrayRange(json.RawMessage(raw), "xmux", zeroRule)
		if err != nil {
			t.Fatalf("parseXrayRange(%s) with allowZero rule failed: %v", raw, err)
		}
		if got.From != 0 || got.To != 0 {
			t.Fatalf("parseXrayRange(%s) = %+v, want {0,0}", raw, got)
		}
	}
	for _, raw := range []string{`"0-1000"`, `-1`, `"-5"`, `"-10--1"`, `"100-50"`, `"999999999999"`, `999999999999`} {
		if got, err := parseXrayRange(json.RawMessage(raw), "xmux", zeroRule); err == nil {
			t.Fatalf("parseXrayRange(%s) with allowZero rule succeeded with %+v, want error", raw, got)
		}
	}
}

func TestBuildXHTTPExtraMalformedJSON(t *testing.T) {
	badExtras := []string{
		`{`,
		`{invalid}`,
		`{"scMaxEachPostBytes":`,
		`[1,2,3]`,
		`"not-an-object"`,
		`123`,
		`true`,
		`null`,
		`{} trailing`,
		`{"noGRPCHeader":"yes"}`,
		`{"xmux":"bad"}`,
		`{"scMaxBufferedPosts":"30"}`,
		`{"serverMaxHeaderBytes":999999999999}`,
		`{"headers":["a","b"]}`,
	}
	for _, raw := range badExtras {
		ep := sampleXHTTPEndpoint()
		ep.XHTTPExtra = raw
		if _, err := BuildXrayConfig(ep, 28961, "error"); err == nil {
			t.Fatalf("BuildXrayConfig(%s): expected error, got nil", raw)
		}
		if _, err := BuildXraySocksConfig(ep, 28962, "error"); err == nil {
			t.Fatalf("BuildXraySocksConfig(%s): expected error, got nil", raw)
		}
	}
}

func TestBuildXHTTPExtraRejectsInvalidRangesAndBounds(t *testing.T) {
	badPositiveRanges := []string{
		`"0-1000"`, `"-5"`, `-5`, `"-10--1"`, `"0"`, `0`, `-1`, `"100-50"`, `"999999999999"`, `999999999999`, `"abc"`, `true`,
	}
	posFields := []string{
		"scMaxEachPostBytes",
		"xPaddingBytes",
		"scMinPostsIntervalMs",
		"scStreamUpServerSecs",
		"uplinkChunkSize",
	}
	for _, field := range posFields {
		for _, val := range badPositiveRanges {
			ep := sampleXHTTPEndpoint()
			ep.XHTTPExtra = fmt.Sprintf(`{%q:%s}`, field, val)
			if _, err := BuildXrayConfig(ep, 28963, "error"); err == nil {
				t.Fatalf("field %s=%s: expected error, got nil", field, val)
			}
		}
	}

	badXmuxRanges := []string{
		`"0-1000"`, `"-5"`, `-5`, `"-10--1"`, `-1`, `"100-50"`, `"999999999999"`, `999999999999`, `"abc"`, `true`,
	}
	xmuxFields := []string{
		"maxConcurrency",
		"maxConnections",
		"cMaxReuseTimes",
		"hMaxRequestTimes",
		"hMaxReusableSecs",
	}
	for _, field := range xmuxFields {
		for _, val := range badXmuxRanges {
			ep := sampleXHTTPEndpoint()
			ep.XHTTPExtra = fmt.Sprintf(`{"xmux":{%q:%s}}`, field, val)
			if _, err := BuildXrayConfig(ep, 28964, "error"); err == nil {
				t.Fatalf("xmux.%s=%s: expected error, got nil", field, val)
			}
		}
	}

	excessiveCases := []string{
		`{"xPaddingBytes":100000}`,
		`{"scMaxEachPostBytes":200000000}`,
		`{"scMinPostsIntervalMs":120000}`,
		`{"scStreamUpServerSecs":100000}`,
		`{"uplinkChunkSize":200000000}`,
		`{"scMaxBufferedPosts":-1}`,
		`{"scMaxBufferedPosts":100000}`,
		`{"serverMaxHeaderBytes":-1}`,
		`{"serverMaxHeaderBytes":2000000}`,
		`{"xmux":{"maxConcurrency":2000}}`,
		`{"xmux":{"maxConnections":500}}`,
		`{"xmux":{"cMaxReuseTimes":2000000}}`,
		`{"xmux":{"hMaxRequestTimes":2000000}}`,
		`{"xmux":{"hMaxReusableSecs":100000}}`,
		`{"xmux":{"hKeepAlivePeriod":-2}}`,
		`{"xmux":{"hKeepAlivePeriod":100000}}`,
		`{"xmux":{"maxConcurrency":"4-8","maxConnections":"4-6"}}`,
	}
	for _, extra := range excessiveCases {
		ep := sampleXHTTPEndpoint()
		ep.XHTTPExtra = extra
		if _, err := BuildXrayConfig(ep, 28965, "error"); err == nil {
			t.Fatalf("extra %s: expected bounds/validation error, got nil", extra)
		}
	}
}

func TestBuildXHTTPExtraEnumsHeadersAndDownloadSettings(t *testing.T) {
	rejectCases := []struct {
		name   string
		mutate func(*happ.Endpoint)
	}{
		{"bad-mode", func(ep *happ.Endpoint) { ep.XHTTPMode = "bogus" }},
		{"bad-xPaddingPlacement", func(ep *happ.Endpoint) { ep.XHTTPExtra = `{"xPaddingPlacement":"body"}` }},
		{"bad-xPaddingMethod", func(ep *happ.Endpoint) { ep.XHTTPExtra = `{"xPaddingMethod":"random"}` }},
		{"bad-uplinkDataPlacement", func(ep *happ.Endpoint) { ep.XHTTPExtra = `{"uplinkDataPlacement":"path"}` }},
		{"cookie-uplink-not-packet-up", func(ep *happ.Endpoint) {
			ep.XHTTPMode = "stream-one"
			ep.XHTTPExtra = `{"uplinkDataPlacement":"cookie"}`
		}},
		{"header-uplink-not-packet-up", func(ep *happ.Endpoint) {
			ep.XHTTPMode = "auto"
			ep.XHTTPExtra = `{"uplinkDataPlacement":"header"}`
		}},
		{"get-method-not-packet-up", func(ep *happ.Endpoint) {
			ep.XHTTPMode = "stream-up"
			ep.XHTTPExtra = `{"uplinkHTTPMethod":"GET"}`
		}},
		{"invalid-http-method-space", func(ep *happ.Endpoint) { ep.XHTTPExtra = `{"uplinkHTTPMethod":"POST / HTTP/1.1"}` }},
		{"invalid-http-method-crlf", func(ep *happ.Endpoint) { ep.XHTTPExtra = `{"uplinkHTTPMethod":"POST\r\n"}` }},
		{"bad-sessionPlacement", func(ep *happ.Endpoint) { ep.XHTTPExtra = `{"sessionPlacement":"body"}` }},
		{"bad-seqPlacement", func(ep *happ.Endpoint) { ep.XHTTPExtra = `{"seqPlacement":"body"}` }},
		{"header-name-space", func(ep *happ.Endpoint) { ep.XHTTPExtra = `{"headers":{"Bad Header":"1"}}` }},
		{"header-value-crlf", func(ep *happ.Endpoint) { ep.XHTTPExtra = `{"headers":{"X-Test":"a\r\nb"}}` }},
		{"host-space", func(ep *happ.Endpoint) { ep.Host = "bad host" }},
		{"host-from-header-crlf", func(ep *happ.Endpoint) { ep.XHTTPExtra = `{"headers":{"Host":"evil.com\r\n"}}` }},
		{"host-bad-port", func(ep *happ.Endpoint) { ep.Host = "example.com:notaport" }},
		{"path-crlf", func(ep *happ.Endpoint) { ep.Path = "/x\r\n" }},
		{"sni-space", func(ep *happ.Endpoint) { ep.SNI = "bad sni" }},
		{"downloadSettings-stream-one", func(ep *happ.Endpoint) {
			ep.XHTTPMode = "stream-one"
			ep.XHTTPExtra = `{"downloadSettings":{"address":"1.1.1.1"}}`
		}},
		{"downloadSettings-packet-up", func(ep *happ.Endpoint) {
			ep.XHTTPMode = "packet-up"
			ep.XHTTPExtra = `{"downloadSettings":{}}`
		}},
		{"port-zero", func(ep *happ.Endpoint) { ep.Port = 0 }},
		{"port-overflow", func(ep *happ.Endpoint) { ep.Port = 70000 }},
		{"empty-server", func(ep *happ.Endpoint) { ep.Server = "" }},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			ep := sampleXHTTPEndpoint()
			tc.mutate(&ep)
			if _, err := BuildXrayConfig(ep, 28966, "error"); err == nil {
				t.Fatalf("case %s: expected error, got nil", tc.name)
			}
		})
	}
}

func TestBuildXrayStripsFlowOnSplitHTTP(t *testing.T) {
	for _, flow := range []string{"xtls-rprx-vision", "xtls-rprx-vision-udp443"} {
		ep := sampleXHTTPEndpoint()
		ep.Flow = flow
		pbCfg, err := BuildXrayConfig(ep, 28967, "error")
		if err != nil {
			t.Fatalf("BuildXrayConfig(flow=%s) failed: %v", flow, err)
		}
		psInst, err := pbCfg.Outbound[0].ProxySettings.GetInstance()
		if err != nil {
			t.Fatalf("ProxySettings.GetInstance failed: %v", err)
		}
		vc := psInst.(*vlessout.Config)
		accInst, err := vc.Vnext.User.Account.GetInstance()
		if err != nil {
			t.Fatalf("Account.GetInstance failed: %v", err)
		}
		acc := accInst.(*vless.Account)
		if acc.Flow != "" {
			t.Fatalf("expected splithttp flow stripped to empty, got %q", acc.Flow)
		}
		inst, err := xraycore.New(pbCfg)
		if err != nil {
			t.Fatalf("xraycore.New failed: %v", err)
		}
		_ = inst.Close()
	}
}

func TestBuildXrayValidXHTTPExtraAndRuntimeNoPanic(t *testing.T) {
	validCases := []struct {
		name  string
		mode  string
		extra string
	}{
		{
			name:  "xray-template-with-zero-xmux-limits",
			mode:  "packet-up",
			extra: `{"xPaddingBytes":"100-1000","noGRPCHeader":false,"noSSEHeader":false,"scMaxEachPostBytes":1000000,"scMinPostsIntervalMs":30,"scMaxBufferedPosts":30,"scStreamUpServerSecs":"20-80","downloadSettings":null,"xmux":{"maxConcurrency":"16-32","maxConnections":0,"cMaxReuseTimes":0,"hMaxRequestTimes":"600-900","hMaxReusableSecs":"1800-3000","hKeepAlivePeriod":0}}`,
		},
		{
			name:  "empty-xmux-uses-defaults",
			mode:  "stream-one",
			extra: `{"xmux":{}}`,
		},
		{
			name:  "xmux-disable-keepalive",
			mode:  "auto",
			extra: `{"xmux":{"maxConcurrency":2,"hKeepAlivePeriod":-1}}`,
		},
		{
			name:  "packet-up-header-get-tokenish",
			mode:  "packet-up",
			extra: `{"xPaddingBytes":"16-32","xPaddingObfsMode":true,"xPaddingPlacement":"cookie","xPaddingMethod":"tokenish","uplinkDataPlacement":"header","uplinkHTTPMethod":"GET","uplinkChunkSize":"128-256","sessionPlacement":"header","seqPlacement":"query","noGRPCHeader":true,"noSSEHeader":true,"serverMaxHeaderBytes":16384}`,
		},
		{
			name:  "min-edge-positive-values",
			mode:  "packet-up",
			extra: `{"scMaxEachPostBytes":"1","xPaddingBytes":"1","scMinPostsIntervalMs":"1","uplinkChunkSize":"1","scStreamUpServerSecs":"1"}`,
		},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			ep := sampleXHTTPEndpoint()
			ep.XHTTPMode = tc.mode
			ep.XHTTPExtra = tc.extra

			pbCfg, err := BuildXrayConfig(ep, 28968, "error")
			if err != nil {
				t.Fatalf("BuildXrayConfig failed: %v", err)
			}
			inst, err := xraycore.New(pbCfg)
			if err != nil {
				t.Fatalf("xraycore.New failed: %v", err)
			}
			_ = inst.Close()

			sh := extractSplitHTTPConfig(t, pbCfg)
			if postBytes := sh.GetNormalizedScMaxEachPostBytes(); postBytes.From <= 0 {
				t.Fatalf("GetNormalizedScMaxEachPostBytes().From = %d, would panic in splithttp/dialer.go:500", postBytes.From)
			}

			req, err := http.NewRequest(sh.GetNormalizedUplinkHTTPMethod(), "https://cdn.example.com"+sh.GetNormalizedPath(), nil)
			if err != nil {
				t.Fatalf("http.NewRequest failed: %v", err)
			}
			sh.FillStreamRequest(req, "sess-1", "0")
			if err := sh.FillPacketRequest(req, "sess-1", "0", buf.MultiBuffer{buf.FromBytes([]byte("hello"))}); err != nil {
				t.Fatalf("FillPacketRequest failed: %v", err)
			}

			if tc.name == "empty-xmux-uses-defaults" {
				if sh.Xmux.MaxConcurrency.From != 1 || sh.Xmux.MaxConcurrency.To != 1 || sh.Xmux.HKeepAlivePeriod != 15 {
					t.Fatalf("expected default xmux for {}, got %+v", sh.Xmux)
				}
			}
			if tc.name == "xmux-disable-keepalive" && sh.Xmux.HKeepAlivePeriod != -1 {
				t.Fatalf("expected hKeepAlivePeriod=-1 preserved, got %d", sh.Xmux.HKeepAlivePeriod)
			}
		})
	}
}

func TestSplitHTTPDialPacketUpValidEdgeConfigNoPanic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	var port int
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	ep := sampleXHTTPEndpoint()
	ep.Server = host
	ep.Port = port
	ep.Security = "none"
	ep.XHTTPMode = "packet-up"
	ep.XHTTPExtra = `{"scMaxEachPostBytes":"64-128","scMinPostsIntervalMs":"1-2","xPaddingBytes":"8-16","uplinkDataPlacement":"header","uplinkHTTPMethod":"GET","uplinkChunkSize":"64-128"}`

	shCfg, err := buildSplitHTTPConfig(ep)
	if err != nil {
		t.Fatalf("buildSplitHTTPConfig failed: %v", err)
	}
	memStream, err := internet.ToMemoryStreamConfig(&internet.StreamConfig{
		ProtocolName: "splithttp",
		TransportSettings: []*internet.TransportConfig{
			{
				ProtocolName: "splithttp",
				Settings:     serial.ToTypedMessage(shCfg),
			},
		},
	})
	if err != nil {
		t.Fatalf("ToMemoryStreamConfig failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := splithttp.Dial(ctx, xnet.TCPDestination(xnet.ParseAddress(host), xnet.Port(port)), memStream)
	if err != nil {
		t.Fatalf("splithttp.Dial failed: %v", err)
	}
	_ = conn.Close()
}

func TestBuildXrayUntrustedExtraNeverPanics(t *testing.T) {
	payloads := []string{
		`{"scMaxEachPostBytes":"0-1000"}`,
		`{"scMaxEachPostBytes":-5}`,
		`{"scMaxEachPostBytes":"-5"}`,
		`{"scMaxEachPostBytes":"-10--1"}`,
		`{"scMaxEachPostBytes":0}`,
		`{"scMaxEachPostBytes":"0"}`,
		`{"scMaxEachPostBytes":"100-50"}`,
		`{"scMaxEachPostBytes":"999999999999"}`,
		`{"xPaddingBytes":"0-1000"}`,
		`{"xPaddingBytes":-1}`,
		`{"xPaddingBytes":"0"}`,
		`{"scMinPostsIntervalMs":"0-1000"}`,
		`{"scBufferedPosts":-1}`,
		`{"scMaxBufferedPosts":-10}`,
		`{"serverMaxHeaderBytes":-1}`,
		`{"uplinkHTTPMethod":"POST / HTTP/1.1"}`,
		`{"downloadSettings":{}}`,
		`{"xmux":{"maxConnections":"0-5"}}`,
		`{"xmux":{"maxConcurrency":"-1"}}`,
		`{"xmux":{"hKeepAlivePeriod":-999999999999}}`,
		`{not-json`,
		`{"headers":{"Host":"bad host\r\n"}}`,
		`{"unknownField":123,"scMaxEachPostBytes":"512-1024"}`,
	}

	for _, payload := range payloads {
		ep := sampleXHTTPEndpoint()
		ep.XHTTPExtra = payload

		pbCfg, err := BuildXrayConfig(ep, 28969, "error")
		if err == nil {
			inst, newErr := xraycore.New(pbCfg)
			if newErr != nil {
				t.Fatalf("payload %s accepted by BuildXrayConfig but failed xraycore.New: %v", payload, newErr)
			}
			_ = inst.Close()
			sh := extractSplitHTTPConfig(t, pbCfg)
			if sh.GetNormalizedScMaxEachPostBytes().From <= 0 {
				t.Fatalf("payload %s produced unsafe scMaxEachPostBytes: %+v", payload, sh.ScMaxEachPostBytes)
			}
		}

		socksCfg, sErr := BuildXraySocksConfig(ep, 28970, "error")
		if sErr == nil {
			inst, newErr := xraycore.New(socksCfg)
			if newErr != nil {
				t.Fatalf("payload %s accepted by BuildXraySocksConfig but failed xraycore.New: %v", payload, newErr)
			}
			_ = inst.Close()
		}
	}
}

func TestManagerStartPreparedFailureRollback(t *testing.T) {
	ports, err := ReserveLoopbackPorts(1)
	if err != nil {
		t.Fatal(err)
	}
	port := ports[0]

	epA, ok := happ.ParseProxyEndpointURL(`socks5://127.0.0.1:10808`)
	if !ok {
		t.Fatal("failed to parse epA")
	}
	epB, ok := happ.ParseProxyEndpointURL(`http://127.0.0.1:10809`)
	if !ok {
		t.Fatal("failed to parse epB")
	}

	mgr := NewManager()
	defer mgr.Stop()

	if err := mgr.Start(epA, port); err != nil {
		t.Fatalf("initial Start(epA) failed: %v", err)
	}

	var calls atomic.Int32
	mgr.startPreparedFn = func(b *box.Box, x *xraycore.Instance) error {
		if calls.Add(1) == 1 {
			return errors.New("simulated startPrepared failure")
		}
		return mgr.startPrepared(b, x)
	}

	if err := mgr.Start(epB, port); err == nil {
		t.Fatal("expected Start(epB) to return startPrepared error")
	}
	gotEp, gotPort, running, lastErr := mgr.Active()
	if !running || gotPort != port || gotEp.Raw != epA.Raw || !strings.Contains(lastErr, "simulated startPrepared failure") {
		t.Fatalf("expected rollback to epA, got running=%v port=%d ep=%q lastErr=%q", running, gotPort, gotEp.Raw, lastErr)
	}

	mgr.startPreparedFn = func(b *box.Box, x *xraycore.Instance) error {
		return errors.New("persistent startPrepared failure")
	}
	if err := mgr.Start(epB, port); err == nil {
		t.Fatal("expected Start(epB) to fail")
	}
	gotEp, _, running, lastErr = mgr.Active()
	if running || mgr.TUNActive() || mgr.ActivePhysicalIface() != "" || gotEp.Kind != "" || !strings.Contains(lastErr, "persistent startPrepared failure") {
		t.Fatalf("expected clean stopped state on rollback failure, got running=%v tun=%v iface=%q ep=%+v lastErr=%q",
			running, mgr.TUNActive(), mgr.ActivePhysicalIface(), gotEp, lastErr)
	}
}

func TestManagerStartWithOptionsClosesOldTUNBeforePrepare(t *testing.T) {
	ports, err := ReserveLoopbackPorts(2)
	if err != nil {
		t.Fatal(err)
	}
	portA, portB := ports[0], ports[1]

	epA, _ := happ.ParseProxyEndpointURL(`socks5://127.0.0.1:10808`)
	mgr := NewManager()
	defer mgr.Stop()

	if err := mgr.Start(epA, portA); err != nil {
		t.Fatalf("Start(epA): %v", err)
	}
	if err := waitPortsReady(context.Background(), []int{portA}, 2*time.Second); err != nil {
		t.Fatalf("portA not ready: %v", err)
	}

	mgr.mu.Lock()
	mgr.tunActive = true
	mgr.physIface = "Ethernet"
	mgr.mu.Unlock()

	origResolve := resolveServerDirectCIDRsFn
	t.Cleanup(func() { resolveServerDirectCIDRsFn = origResolve })

	portAClosedDuringPrepare := false
	resolveServerDirectCIDRsFn = func(host string) []string {
		c, dialErr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", portA), 150*time.Millisecond)
		if dialErr != nil {
			portAClosedDuringPrepare = true
		} else {
			_ = c.Close()
		}
		return []string{"203.0.113.10/32"}
	}

	mgr.startPreparedFn = func(b *box.Box, x *xraycore.Instance) error {
		return errors.New("skip wintun open in unit test")
	}
	epB := sampleVlessEndpoint()
	epB.Server = "tun-test.example.com"
	_ = mgr.StartWithOptions(epB, portB, VPNOptions{Enabled: true, Mode: VPNModeRUBlocked, DataDir: t.TempDir()})
	if !portAClosedDuringPrepare {
		t.Fatal("expected active TUN instance to be closed BEFORE prepareEnginePlan runs")
	}
	if mgr.TUNActive() || mgr.ActivePhysicalIface() != "" {
		t.Fatalf("expected TUNActive=false and physIface='' after failed TUN start, got tun=%v iface=%q", mgr.TUNActive(), mgr.ActivePhysicalIface())
	}
}

func TestBuildXraySocksConfigValidatesInterfaceBindingAndSharedDNS(t *testing.T) {
	origDefault := defaultPhysicalInterfaceFn
	origByName := interfaceByNameFn
	origResolve := resolveServerDirectCIDRsFn
	t.Cleanup(func() {
		defaultPhysicalInterfaceFn = origDefault
		interfaceByNameFn = origByName
		resolveServerDirectCIDRsFn = origResolve
	})

	ep := sampleXHTTPEndpoint()
	ep.Server = "cdn-node.example.com"

	defaultPhysicalInterfaceFn = func() (string, int) { return "", 0 }
	if _, err := BuildXraySocksConfig(ep, 38124, "error"); err == nil {
		t.Fatal("expected error when no physical interface is found for remote Xray TUN bridge")
	}

	defaultPhysicalInterfaceFn = func() (string, int) { return "GravProxy", 9 }
	if _, err := BuildXraySocksConfig(ep, 38124, "error"); err == nil {
		t.Fatal("expected error when physical interface resolves to virtual TUN adapter")
	}

	defaultPhysicalInterfaceFn = func() (string, int) { return "Ethernet", 5 }
	interfaceByNameFn = func(name string) (*net.Interface, error) {
		return &net.Interface{Index: 5, Name: name, Flags: net.FlagUp}, nil
	}

	var resolveCalls atomic.Int32
	resolveServerDirectCIDRsFn = func(host string) []string {
		resolveCalls.Add(1)
		return []string{"203.0.113.88/32"}
	}

	mgr := NewManager()
	plan, err := mgr.prepareEnginePlan(ep, 28080, VPNOptions{Enabled: true, Mode: VPNModeRUBlocked, DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("prepareEnginePlan(TUN+Xray): %v", err)
	}
	if resolveCalls.Load() != 1 {
		t.Fatalf("expected ep.Server to be resolved ONCE in prepareEnginePlan, got %d calls", resolveCalls.Load())
	}
	if plan.bindIface != "Ethernet" || len(plan.resolvedIPs) != 1 || plan.resolvedIPs[0] != "203.0.113.88" {
		t.Fatalf("unexpected plan binding/resolution: iface=%q ips=%v", plan.bindIface, plan.resolvedIPs)
	}

	// Verify #60: if xray start fails, startEnginePlan returns without ever constructing/starting sing-box.
	boxStartCalled := false
	mgr.startPreparedFn = func(b *box.Box, x *xraycore.Instance) error {
		if x != nil {
			return errors.New("simulated xray start failure")
		}
		if b != nil {
			boxStartCalled = true
		}
		return nil
	}
	if err := mgr.startEnginePlan(plan); err == nil {
		t.Fatal("expected startEnginePlan to return xray start error")
	}
	if boxStartCalled || plan.boxInst != nil {
		t.Fatal("sing-box must not be created or started when xray start fails")
	}
}

func TestXrayMixedInboundUDPAndProbeXmuxAndConcurrentNew(t *testing.T) {
	inCfg := buildXrayMixedInbound("ag-in", 28971)
	psInst, err := inCfg.ProxySettings.GetInstance()
	if err != nil {
		t.Fatalf("ProxySettings.GetInstance: %v", err)
	}
	sc := psInst.(*socks.ServerConfig)
	if !sc.UdpEnabled {
		t.Fatal("expected buildXrayMixedInbound to set UdpEnabled=true")
	}

	ep := sampleXHTTPEndpoint()
	ob, err := buildXrayOutboundInternal(ep, "out-0", "", "", true)
	if err != nil {
		t.Fatalf("buildXrayOutboundInternal(forProbe=true): %v", err)
	}
	scInst, err := ob.SenderSettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	shInst, err := scInst.(*proxyman.SenderConfig).StreamSettings.TransportSettings[0].Settings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	sh := shInst.(*splithttp.Config)
	if sh.Xmux == nil || sh.Xmux.HKeepAlivePeriod != -1 {
		t.Fatalf("expected ephemeral probe xmux HKeepAlivePeriod=-1, got %+v", sh.Xmux)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			pbCfg, err := BuildXrayConfig(ep, 28972+idx, "none")
			if err != nil {
				errCh <- err
				return
			}
			inst, err := newXrayInstance(pbCfg)
			if err != nil {
				errCh <- err
				return
			}
			_ = inst.Close()
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent newXrayInstance failed: %v", err)
	}
}

func TestBuildXrayIPv6XHTTPNoPanicAndEffectiveHost(t *testing.T) {
	pbk := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	cases := []struct {
		name     string
		server   string
		security string
		pbk      string
		sni      string
		wantHost string
		wantSchm string
	}{
		{"bare-ipv6-tls", "2001:db8::1", "tls", "", "", "[2001:db8::1]", "https"},
		{"bracketed-ipv6-tls", "[2001:db8::1]", "tls", "", "", "[2001:db8::1]", "https"},
		{"bare-ipv6-reality", "2001:db8::1", "reality", pbk, "", "[2001:db8::1]", "https"},
		{"bare-ipv6-none", "2001:db8::1", "none", "", "", "[2001:db8::1]", "http"},
		{"bare-ipv6-tls-with-sni", "2001:db8::1", "tls", "", "cdn.example.com", "cdn.example.com", "https"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ep := sampleXHTTPEndpoint()
			ep.Server = tc.server
			ep.Security = tc.security
			ep.PBK = tc.pbk
			ep.SNI = tc.sni
			ep.Host = ""

			pbCfg, err := BuildXrayConfig(ep, 28977, "error")
			if err != nil {
				t.Fatalf("BuildXrayConfig(%s) failed: %v", tc.name, err)
			}
			inst, err := newXrayInstance(pbCfg)
			if err != nil {
				t.Fatalf("newXrayInstance(%s) failed: %v", tc.name, err)
			}
			_ = inst.Close()

			scInst, err := pbCfg.Outbound[0].SenderSettings.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			sc := scInst.(*proxyman.SenderConfig)
			shInst, err := sc.StreamSettings.TransportSettings[0].Settings.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			sh := shInst.(*splithttp.Config)

			// Mirror xray-core splithttp/dialer.go:360-377 requestURL resolution.
			effectiveHost := sh.Host
			scheme := "http"
			if len(sc.StreamSettings.SecuritySettings) > 0 {
				scheme = "https"
				secInst, err := sc.StreamSettings.SecuritySettings[0].GetInstance()
				if err != nil {
					t.Fatal(err)
				}
				switch s := secInst.(type) {
				case *xtls.Config:
					if effectiveHost == "" {
						effectiveHost = s.ServerName
					}
				case *reality.Config:
					if effectiveHost == "" {
						effectiveHost = s.ServerName
					}
				}
			}
			if effectiveHost != tc.wantHost || scheme != tc.wantSchm {
				t.Fatalf("effective URL host/scheme = (%q, %q), want (%q, %q)", effectiveHost, scheme, tc.wantHost, tc.wantSchm)
			}
			u := url.URL{
				Scheme:   scheme,
				Host:     effectiveHost,
				Path:     sh.GetNormalizedPath(),
				RawQuery: sh.GetNormalizedQuery(),
			}
			req, err := http.NewRequest(sh.GetNormalizedUplinkHTTPMethod(), u.String(), nil)
			if err != nil {
				t.Fatalf("http.NewRequest(%s) failed: %v", u.String(), err)
			}
			sh.FillStreamRequest(req, "sess-ipv6", "0")
			if err := sh.FillPacketRequest(req, "sess-ipv6", "0", buf.MultiBuffer{buf.FromBytes([]byte("ping"))}); err != nil {
				t.Fatalf("FillPacketRequest failed: %v", err)
			}
		})
	}

	loopV6 := sampleXHTTPEndpoint()
	loopV6.Server = "::1"
	loopV6.SNI = ""
	loopV6.Host = ""
	socksCfg, err := BuildXraySocksConfig(loopV6, 28978, "error")
	if err != nil {
		t.Fatalf("BuildXraySocksConfig(::1) failed: %v", err)
	}
	if sh := extractSplitHTTPConfig(t, socksCfg); sh.Host != "[::1]" {
		t.Fatalf("expected bracketed [::1] host, got %q", sh.Host)
	}
}

func TestBuildXrayRejectsUntrustedSNIAndServerHostPort(t *testing.T) {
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

	cases := []struct {
		name   string
		mutate func(*happ.Endpoint)
	}{
		{"sni-badport-tls", func(ep *happ.Endpoint) {
			ep.Security = "tls"
			ep.SNI = "evil.com:badport"
			ep.Host = ""
		}},
		{"sni-badport-reality", func(ep *happ.Endpoint) {
			ep.Security = "reality"
			ep.PBK = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
			ep.SNI = "evil.com:badport"
			ep.Host = ""
		}},
		{"sni-badport-with-host", func(ep *happ.Endpoint) {
			ep.Security = "tls"
			ep.SNI = "evil.com:badport"
			ep.Host = "good.example.com"
		}},
		{"sni-control-char", func(ep *happ.Endpoint) {
			ep.SNI = "evil.com\r\n"
		}},
		{"sni-unicode-space", func(ep *happ.Endpoint) {
			ep.SNI = "evil.com\u00a0"
		}},
		{"none-server-badport", func(ep *happ.Endpoint) {
			ep.Security = "none"
			ep.SNI = ""
			ep.Host = ""
			ep.Server = "evil.com:badport"
		}},
		{"tls-server-badport", func(ep *happ.Endpoint) {
			ep.Security = "tls"
			ep.SNI = "cdn.example.com"
			ep.Server = "evil.com:badport"
		}},
		{"server-leading-control", func(ep *happ.Endpoint) {
			ep.Server = "\n127.0.0.1"
		}},
		{"server-whitespace", func(ep *happ.Endpoint) {
			ep.Server = "evil.com\u00a0"
		}},
		{"host-unicode-space", func(ep *happ.Endpoint) {
			ep.Host = "evil.com\u00a0"
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ep := sampleXHTTPEndpoint()
			tc.mutate(&ep)
			if _, err := BuildXrayConfig(ep, 28979, "error"); err == nil {
				t.Fatalf("BuildXrayConfig(%s): expected error, got nil", tc.name)
			}
			if _, err := BuildXraySocksConfig(ep, 28980, "error"); err == nil {
				t.Fatalf("BuildXraySocksConfig(%s): expected error, got nil", tc.name)
			}
		})
	}
}

func TestNonTUNXrayDialsDomainDirectlyAndProbeXrayBatchHonorsCancel(t *testing.T) {
	ep := sampleXHTTPEndpoint()
	ep.Server = "edge.cdn-node.example"
	ep.SNI = "app.cdn.example"
	ep.Host = ""

	mgr := NewManager()
	plan, err := mgr.prepareEnginePlan(ep, 28981, VPNOptions{Enabled: false})
	if err != nil {
		t.Fatalf("prepareEnginePlan(non-TUN xray) failed: %v", err)
	}
	if plan.xrayInst != nil || plan.xrayCfg == nil {
		t.Fatalf("expected non-TUN Xray prepareEnginePlan to defer xraycore.New until after old Xray closes")
	}
	psInst, err := plan.xrayCfg.Outbound[0].ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	vnext := psInst.(*vlessout.Config).Vnext
	if gotAddr := vnext.Address.AsAddress().String(); gotAddr != "edge.cdn-node.example" {
		t.Fatalf("expected non-TUN Xray to dial domain directly (no static IPv4 pin), got %q", gotAddr)
	}
	scInst, err := plan.xrayCfg.Outbound[0].SenderSettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	sc := scInst.(*proxyman.SenderConfig)
	if sc.StreamSettings.SocketSettings.DomainStrategy != internet.DomainStrategy_AS_IS {
		t.Fatalf("expected DomainStrategy_AS_IS, got %v", sc.StreamSettings.SocketSettings.DomainStrategy)
	}
	if sc.StreamSettings.SocketSettings.Interface != "" {
		t.Fatalf("expected empty static SocketConfig.Interface, got %q", sc.StreamSettings.SocketSettings.Interface)
	}

	origDefault := defaultPhysicalInterfaceFn
	origResolve := resolveIPv4BypassTUNFn
	t.Cleanup(func() {
		defaultPhysicalInterfaceFn = origDefault
		resolveIPv4BypassTUNFn = origResolve
	})
	defaultPhysicalInterfaceFn = func() (string, int) { return "Ethernet", 5 }
	var dnsCalled atomic.Int32
	resolveIPv4BypassTUNFn = func(ctx context.Context, host string) []string {
		dnsCalled.Add(1)
		<-ctx.Done()
		return nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if _, err := probeXrayBatch(ctx, []happ.Endpoint{ep}, 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from probeXrayBatch, got %v", err)
	}
	if time.Since(start) > 250*time.Millisecond || dnsCalled.Load() != 0 {
		t.Fatalf("probeXrayBatch blocked or ran DNS on canceled ctx (elapsed=%v dnsCalled=%d)", time.Since(start), dnsCalled.Load())
	}
}

func TestBuildXrayRejectsInvalidIDNAAndUTF8ForHTTP11PostPacket(t *testing.T) {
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

	invalidUTF8 := string([]byte{'a', 0xff, 0xfe, '.', 'c', 'o', 'm'})
	cases := []struct {
		name   string
		mutate func(*happ.Endpoint)
	}{
		{"host-invalid-idna-http11", func(ep *happ.Endpoint) {
			ep.Security = "none"
			ep.Host = "é.xn---"
		}},
		{"host-invalid-idna-tls-http11", func(ep *happ.Endpoint) {
			ep.Security = "tls"
			ep.ALPN = "http/1.1"
			ep.Host = "é.xn---"
		}},
		{"host-percent-fffd", func(ep *happ.Endpoint) {
			ep.Security = "none"
			ep.Host = "%EF%BF%BD.com"
		}},
		{"host-literal-fffd", func(ep *happ.Endpoint) {
			ep.Security = "none"
			ep.Host = "\uFFFD.com"
		}},
		{"host-invalid-utf8", func(ep *happ.Endpoint) {
			ep.Host = invalidUTF8
		}},
		{"sni-invalid-idna", func(ep *happ.Endpoint) {
			ep.Security = "tls"
			ep.ALPN = "http/1.1"
			ep.Host = ""
			ep.SNI = "é.xn---"
		}},
		{"sni-invalid-utf8", func(ep *happ.Endpoint) {
			ep.SNI = invalidUTF8
		}},
		{"server-invalid-idna-none", func(ep *happ.Endpoint) {
			ep.Security = "none"
			ep.Host = ""
			ep.SNI = ""
			ep.Server = "é.xn---"
		}},
		{"server-invalid-utf8", func(ep *happ.Endpoint) {
			ep.Server = invalidUTF8
		}},
		{"path-invalid-utf8", func(ep *happ.Endpoint) {
			ep.Path = "/" + invalidUTF8
		}},
		{"mode-invalid-utf8", func(ep *happ.Endpoint) {
			ep.XHTTPMode = "auto" + invalidUTF8
		}},
		{"header-host-invalid-idna", func(ep *happ.Endpoint) {
			ep.Security = "none"
			ep.Host = ""
			ep.XHTTPExtra = `{"headers":{"Host":"é.xn---"}}`
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ep := sampleXHTTPEndpoint()
			tc.mutate(&ep)
			if _, err := BuildXrayConfig(ep, 28983, "error"); err == nil {
				t.Fatalf("BuildXrayConfig(%s): expected error for unsafe IDNA/UTF-8, got nil", tc.name)
			}
			if _, err := BuildXraySocksConfig(ep, 28984, "error"); err == nil {
				t.Fatalf("BuildXraySocksConfig(%s): expected error for unsafe IDNA/UTF-8, got nil", tc.name)
			}
		})
	}
}

func TestXrayBatchConfigDisablesUDPAndOmitsGlobalLogger(t *testing.T) {
	ep := sampleXHTTPEndpoint()
	pbCfg, err := buildXrayBatchConfig([]happ.Endpoint{ep}, []int{28985}, "Ethernet", nil, true)
	if err != nil {
		t.Fatalf("buildXrayBatchConfig failed: %v", err)
	}
	if len(pbCfg.Inbound) != 1 {
		t.Fatalf("expected 1 inbound, got %d", len(pbCfg.Inbound))
	}
	psInst, err := pbCfg.Inbound[0].ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	sc := psInst.(*socks.ServerConfig)
	if sc.UdpEnabled {
		t.Fatal("expected probe batch SOCKS inbound to set UdpEnabled=false")
	}
	logType := serial.GetMessageType(&applog.Config{})
	for _, app := range pbCfg.App {
		if app != nil && app.Type == logType {
			t.Fatal("probe batch config must omit applog.Config to avoid clobbering live Xray logger")
		}
	}
	senderInst, err := pbCfg.Outbound[0].SenderSettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	sockCfg := senderInst.(*proxyman.SenderConfig).StreamSettings.SocketSettings
	if sockCfg.Interface != "" {
		t.Fatalf("expected dynamic binding (empty static SocketConfig.Interface), got %q", sockCfg.Interface)
	}
}

type noopRawConn struct {
	controlCalls atomic.Int32
}

func (n *noopRawConn) Control(func(fd uintptr)) error {
	n.controlCalls.Add(1)
	return nil
}
func (n *noopRawConn) Read(func(fd uintptr) bool) error  { return nil }
func (n *noopRawConn) Write(func(fd uintptr) bool) error { return nil }

func TestXrayDynamicPhysicalBindControlTracksInterfaceChanges(t *testing.T) {
	origDefault := defaultPhysicalInterfaceFn
	t.Cleanup(func() { defaultPhysicalInterfaceFn = origDefault })

	var ifaceIdx atomic.Int32
	var lookups atomic.Int32
	ifaceIdx.Store(11)
	defaultPhysicalInterfaceFn = func() (string, int) {
		lookups.Add(1)
		return "NIC", int(ifaceIdx.Load())
	}

	rc := &noopRawConn{}
	if err := xrayDynamicPhysicalBindControl("tcp4", "203.0.113.10:443", rc); err != nil {
		t.Fatalf("inactive control returned err: %v", err)
	}
	if lookups.Load() != 0 || rc.controlCalls.Load() != 0 {
		t.Fatalf("expected no-op when dynamic bind inactive, lookups=%d control=%d", lookups.Load(), rc.controlCalls.Load())
	}

	release := acquireXrayDynamicPhysBind()
	defer release()

	if err := xrayDynamicPhysicalBindControl("tcp4", "127.0.0.1:28080", rc); err != nil {
		t.Fatalf("loopback control returned err: %v", err)
	}
	if lookups.Load() != 0 || rc.controlCalls.Load() != 0 {
		t.Fatalf("expected loopback dial skipped, lookups=%d control=%d", lookups.Load(), rc.controlCalls.Load())
	}

	var _ syscall.RawConn = rc
	if err := xrayDynamicPhysicalBindControl("tcp4", "203.0.113.10:443", rc); err != nil {
		t.Fatalf("active control dial 1 returned err: %v", err)
	}
	ifaceIdx.Store(22)
	if err := xrayDynamicPhysicalBindControl("tcp4", "203.0.113.10:443", rc); err != nil {
		t.Fatalf("active control dial 2 returned err: %v", err)
	}
	if lookups.Load() != 2 || rc.controlCalls.Load() != 2 {
		t.Fatalf("expected dynamic lookup on every non-loopback dial, lookups=%d control=%d", lookups.Load(), rc.controlCalls.Load())
	}

	release()
	release() // idempotent
	if err := xrayDynamicPhysicalBindControl("tcp4", "203.0.113.10:443", rc); err != nil {
		t.Fatalf("post-release control returned err: %v", err)
	}
	if lookups.Load() != 2 {
		t.Fatalf("expected dynamic bind inactive after release, lookups=%d", lookups.Load())
	}
}
