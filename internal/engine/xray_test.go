package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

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
		cfgBytes, err := BuildXrayConfigJSON(ep, 28950, "error")
		if err != nil {
			t.Fatalf("BuildXrayConfigJSON failed: %v", err)
		}
		if _, err := ParseXrayConfig(cfgBytes); err != nil {
			t.Fatalf("ParseXrayConfig failed: %v\nconfig:\n%s", err, string(cfgBytes))
		}
		var doc map[string]any
		if err := json.Unmarshal(cfgBytes, &doc); err != nil {
			t.Fatal(err)
		}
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
	if err := waitPortsReady([]int{port}, 2*time.Second); err != nil {
		t.Fatalf("xray port not listening: %v", err)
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
