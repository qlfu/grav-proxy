package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	xraycore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet/splithttp"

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

	xEp, ok := happ.ParseVlessURL(`vless://11111111-2222-3333-4444-555555555555@de.example.com:443?type=xhttp&security=tls&sni=de.example.com&fp=edge&alpn=h2%2Chttp%2F1.1&mode=stream-one&path=%2Fx`)
	if !ok {
		t.Fatal("failed to parse xhttp url")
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
