package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/qlfu/grav-proxy/internal/happ"
)

func startMockUDPDNS(t *testing.T, handler dns.HandlerFunc) (int, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	started := make(chan struct{})
	srv := &dns.Server{
		PacketConn:        pc,
		NotifyStartedFunc: func() { close(started) },
		Handler:           handler,
	}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	stop := func() { _ = srv.Shutdown() }
	t.Cleanup(stop)
	return port, stop
}

func TestSmartDNSRelayReturnsServfailOnUpstreamFailure(t *testing.T) {
	var failUpstream atomic.Bool
	port, _ := startMockUDPDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		if failUpstream.Load() {
			resp.SetRcode(r, dns.RcodeServerFailure)
			_ = w.WriteMsg(resp)
			return
		}
		resp.SetReply(r)
		if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
			if r.Question[0].Name == "nodata.example.test." {
				_ = w.WriteMsg(resp)
				return
			}
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("203.0.113.10").To4(),
			})
		}
		_ = w.WriteMsg(resp)
	})

	ep := happ.Endpoint{
		Kind:    happ.KindSmartDNS,
		Raw:     fmt.Sprintf("smartdns://udp://127.0.0.1:%d", port),
		Server:  "127.0.0.1",
		Port:    port,
		DNSType: "udp",
		IsIP:    true,
	}
	probeFn := func(_ context.Context, ip, _ string) (time.Duration, error) {
		if ip == "203.0.113.10" {
			return 5 * time.Millisecond, nil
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

	relay.sysResolve = func(context.Context, string) ([]net.IP, error) {
		return nil, errors.New("system resolver disabled")
	}

	client := &dns.Client{Net: "udp", Timeout: 3 * time.Second}
	addr := fmt.Sprintf("127.0.0.1:%d", relay.Port())

	qNoData := new(dns.Msg)
	qNoData.SetQuestion("nodata.example.test.", dns.TypeA)
	ansNoData, _, err := client.Exchange(qNoData, addr)
	if err != nil {
		t.Fatalf("nodata query failed: %v", err)
	}
	if ansNoData.Rcode != dns.RcodeSuccess || len(ansNoData.Answer) != 0 {
		t.Fatalf("expected NOERROR with 0 answers for genuine NODATA, got rcode=%s answers=%d", dns.RcodeToString[ansNoData.Rcode], len(ansNoData.Answer))
	}

	relay.mu.Lock()
	relay.liveIPs = nil
	relay.mu.Unlock()
	failUpstream.Store(true)

	for _, dom := range []string{"daily-cloudcode-pa.googleapis.com.", "broken.example.test."} {
		q := new(dns.Msg)
		q.SetQuestion(dom, dns.TypeA)
		ans, _, err := client.Exchange(q, addr)
		if err != nil {
			t.Fatalf("query %s failed: %v", dom, err)
		}
		if ans.Rcode != dns.RcodeServerFailure {
			t.Fatalf("expected SERVFAIL for %s on upstream failure, got %s", dom, dns.RcodeToString[ans.Rcode])
		}
		if len(ans.Answer) != 0 {
			t.Fatalf("expected 0 answers on SERVFAIL for %s, got %d", dom, len(ans.Answer))
		}
	}
}

func TestSmartDNSRelayUDPTCRetriesOverTCP(t *testing.T) {
	var pc net.PacketConn
	var ln net.Listener
	var port int
	var err error

	for i := 0; i < 16; i++ {
		pc, err = net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port = pc.LocalAddr().(*net.UDPAddr).Port
		ln, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			break
		}
		_ = pc.Close()
	}
	if ln == nil {
		t.Fatalf("failed to bind matching UDP+TCP loopback port: %v", err)
	}

	var udpHits, tcpHits atomic.Int32
	udpStarted := make(chan struct{})
	udpSrv := &dns.Server{
		PacketConn:        pc,
		NotifyStartedFunc: func() { close(udpStarted) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			udpHits.Add(1)
			resp := new(dns.Msg)
			resp.SetReply(r)
			resp.Truncated = true
			_ = w.WriteMsg(resp)
		}),
	}
	tcpStarted := make(chan struct{})
	tcpSrv := &dns.Server{
		Listener:          ln,
		NotifyStartedFunc: func() { close(tcpStarted) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			tcpHits.Add(1)
			resp := new(dns.Msg)
			resp.SetReply(r)
			if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("203.0.113.42").To4(),
				})
			}
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = udpSrv.ActivateAndServe() }()
	go func() { _ = tcpSrv.ActivateAndServe() }()
	t.Cleanup(func() {
		_ = udpSrv.Shutdown()
		_ = tcpSrv.Shutdown()
	})
	<-udpStarted
	<-tcpStarted

	r := &SmartDNSRelay{
		ep: happ.Endpoint{
			Kind:    happ.KindSmartDNS,
			Server:  "127.0.0.1",
			Port:    port,
			DNSType: "udp",
			IsIP:    true,
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := r.queryUpstreamIP(ctx, "127.0.0.1", "big.example.test")
	if err != nil {
		t.Fatalf("queryUpstreamIP failed: %v", err)
	}
	if len(ips) != 1 || ips[0].String() != "203.0.113.42" {
		t.Fatalf("expected [203.0.113.42] from TCP retry, got %v", ips)
	}
	if udpHits.Load() < 1 || tcpHits.Load() < 1 {
		t.Fatalf("expected both UDP and TCP hits, got udp=%d tcp=%d", udpHits.Load(), tcpHits.Load())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestSmartDNSRelayDoHIPv6URLFormatting(t *testing.T) {
	cases := []struct {
		server string
		port   int
		path   string
		want   string
	}{
		{"2606:4700:4700::1111", 443, "/dns-query", "https://[2606:4700:4700::1111]/dns-query"},
		{"[2606:4700:4700::1111]", 443, "", "https://[2606:4700:4700::1111]/dns-query"},
		{"2606:4700:4700::1111", 0, "/dns-query", "https://[2606:4700:4700::1111]/dns-query"},
		{"2606:4700:4700::1111", 8443, "dns-query", "https://[2606:4700:4700::1111]:8443/dns-query"},
		{"1.1.1.1", 443, "/dns-query", "https://1.1.1.1/dns-query"},
		{"dns.google", 443, "/dns-query", "https://dns.google/dns-query"},
	}
	for _, tc := range cases {
		if got := formatDoHEndpointURL(tc.server, tc.port, tc.path); got != tc.want {
			t.Fatalf("formatDoHEndpointURL(%q, %d, %q) = %q, want %q", tc.server, tc.port, tc.path, got, tc.want)
		}
	}

	var capturedURL string
	r := &SmartDNSRelay{
		ep: happ.Endpoint{
			Kind:    happ.KindSmartDNS,
			Server:  "2606:4700:4700::1111",
			Port:    443,
			Path:    "/dns-query",
			DNSType: "https",
			IsIP:    true,
		},
		closed: make(chan struct{}),
		dohClients: map[string]*http.Client{
			"2606:4700:4700::1111": {
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					capturedURL = req.URL.String()
					body, err := io.ReadAll(req.Body)
					if err != nil {
						return nil, err
					}
					q := new(dns.Msg)
					if err := q.Unpack(body); err != nil {
						return nil, err
					}
					ans := new(dns.Msg)
					ans.SetReply(q)
					ans.Answer = append(ans.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
						A:   net.ParseIP("203.0.113.55").To4(),
					})
					wire, err := ans.Pack()
					if err != nil {
						return nil, err
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/dns-message"}},
						Body:       io.NopCloser(netBytesReader(wire)),
					}, nil
				}),
			},
		},
	}

	q := new(dns.Msg)
	q.SetQuestion("ipv6doh.example.test.", dns.TypeA)
	resp, err := r.queryDoH(context.Background(), "2606:4700:4700::1111", q)
	if err != nil {
		t.Fatalf("queryDoH IPv6 failed: %v", err)
	}
	if capturedURL != "https://[2606:4700:4700::1111]/dns-query" {
		t.Fatalf("unexpected DoH URL %q", capturedURL)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "203.0.113.55" {
		t.Fatalf("unexpected DoH answer: %v", resp.Answer)
	}
}

func netBytesReader(b []byte) io.Reader {
	return &byteSliceReader{b: b}
}

type byteSliceReader struct {
	b []byte
}

func (r *byteSliceReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}

func TestSmartDNSRelaySingleflightCoalescesConcurrentMisses(t *testing.T) {
	var upstreamHits atomic.Int32
	port, _ := startMockUDPDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		if len(r.Question) > 0 && r.Question[0].Name == "stampede.example.test." {
			upstreamHits.Add(1)
			time.Sleep(60 * time.Millisecond)
		}
		resp := new(dns.Msg)
		resp.SetReply(r)
		if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("203.0.113.88").To4(),
			})
		}
		_ = w.WriteMsg(resp)
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &SmartDNSRelay{
		ep: happ.Endpoint{
			Kind:    happ.KindSmartDNS,
			Server:  "127.0.0.1",
			Port:    port,
			DNSType: "udp",
			IsIP:    true,
		},
		ctx:            ctx,
		cancel:         cancel,
		closed:         make(chan struct{}),
		upstreamIPs:    []string{"127.0.0.1"},
		pinnedUpstream: "127.0.0.1",
		liveIPs:        []string{"203.0.113.88"},
		deadIPs:        make(map[string]struct{}),
		cache: map[string]dnsCacheEntry{
			"stampede.example.test": {
				ips:     []net.IP{net.ParseIP("203.0.113.1").To4()},
				expires: time.Now().Add(-time.Second),
			},
		},
		dohClients: make(map[string]*http.Client),
	}

	const workers = 20
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ips, err := r.lookupFilteredA("stampede.example.test")
			if err != nil {
				errs <- err
				return
			}
			if len(ips) != 1 || ips[0].String() != "203.0.113.88" {
				errs <- fmt.Errorf("unexpected ips: %v", ips)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if hits := upstreamHits.Load(); hits != 1 {
		t.Fatalf("expected 1 coalesced upstream query, got %d", hits)
	}
}

func TestSmartDNSRelayTriggerPoolRefreshReResolvesUpstreamIP(t *testing.T) {
	port, _ := startMockUDPDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("203.0.113.77").To4(),
			})
		}
		_ = w.WriteMsg(resp)
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var resolveCalls atomic.Int32
	r := &SmartDNSRelay{
		ep: happ.Endpoint{
			Kind:    happ.KindSmartDNS,
			Server:  "rotated.smartdns.test",
			Port:    port,
			DNSType: "udp",
			IsIP:    false,
		},
		ctx:            ctx,
		cancel:         cancel,
		closed:         make(chan struct{}),
		upstreamIPs:    []string{"198.51.100.99"},
		pinnedUpstream: "198.51.100.99",
		deadIPs:        make(map[string]struct{}),
		cache:          make(map[string]dnsCacheEntry),
		dohClients:     make(map[string]*http.Client),
		tlsProbe: func(_ context.Context, ip, _ string) (time.Duration, error) {
			if ip == "203.0.113.77" {
				return 5 * time.Millisecond, nil
			}
			return time.Second, errors.New("unreachable")
		},
		resolveUpstream: func(_ context.Context, ep happ.Endpoint) ([]string, error) {
			resolveCalls.Add(1)
			return []string{"127.0.0.1"}, nil
		},
	}

	r.triggerPoolRefresh()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !r.refreshing.Load() && len(r.LiveIPs()) > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	if resolveCalls.Load() < 1 {
		t.Fatal("expected triggerPoolRefresh to re-resolve upstream IPs")
	}
	r.mu.RLock()
	pinned := r.pinnedUpstream
	upstreams := append([]string(nil), r.upstreamIPs...)
	r.mu.RUnlock()
	if pinned != "127.0.0.1" {
		t.Fatalf("expected pinnedUpstream rotated to 127.0.0.1, got %q", pinned)
	}
	if len(upstreams) != 1 || upstreams[0] != "127.0.0.1" {
		t.Fatalf("expected upstreamIPs=[127.0.0.1], got %v", upstreams)
	}
	live := r.LiveIPs()
	if len(live) != 1 || live[0] != "203.0.113.77" {
		t.Fatalf("expected live pool [203.0.113.77], got %v", live)
	}
}

func TestSmartDNSRelayProbeTLSHTTPCancelsPromptly(t *testing.T) {
	cert := makeSelfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	unblock := make(chan struct{})
	t.Cleanup(func() { close(unblock) })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 256)
				_, _ = conn.Read(buf)
				<-unblock
			}(c)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = probeTLSHTTPAddr(ctx, ln.Addr().String(), "127.0.0.1", true)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected error when probeTLSHTTPAddr context is cancelled")
	}
	if elapsed > 800*time.Millisecond {
		t.Fatalf("probeTLSHTTPAddr hung %v instead of unblocking promptly on cancel", elapsed)
	}
}

func TestSmartDNSRelayAuthoritativeNXDOMAINReturnsNXDOMAINWithoutFakeAOrRefresh(t *testing.T) {
	var wpadHits, missingHits, raceHits atomic.Int32
	port, _ := startMockUDPDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		if len(r.Question) > 0 {
			switch r.Question[0].Name {
			case "wpad.google.com.":
				wpadHits.Add(1)
				resp.SetRcode(r, dns.RcodeNameError)
				_ = w.WriteMsg(resp)
				return
			case "nonexistent.example.test.":
				missingHits.Add(1)
				resp.SetRcode(r, dns.RcodeNameError)
				_ = w.WriteMsg(resp)
				return
			case "nx-race.google.com.":
				raceHits.Add(1)
				resp.SetRcode(r, dns.RcodeNameError)
				_ = w.WriteMsg(resp)
				return
			}
		}
		resp.SetReply(r)
		if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("203.0.113.10").To4(),
			})
		}
		_ = w.WriteMsg(resp)
	})

	ep := happ.Endpoint{
		Kind:    happ.KindSmartDNS,
		Raw:     fmt.Sprintf("smartdns://udp://127.0.0.1:%d", port),
		Server:  "127.0.0.1",
		Port:    port,
		DNSType: "udp",
		IsIP:    true,
	}
	probeFn := func(_ context.Context, ip, _ string) (time.Duration, error) {
		if ip == "203.0.113.10" {
			return 5 * time.Millisecond, nil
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

	var refreshCalls, sysResolveCalls atomic.Int32
	relay.resolveUpstream = func(context.Context, happ.Endpoint) ([]string, error) {
		refreshCalls.Add(1)
		return []string{"127.0.0.1"}, nil
	}
	relay.sysResolve = func(context.Context, string) ([]net.IP, error) {
		sysResolveCalls.Add(1)
		return nil, errors.New("sysResolve must not be called on authoritative NXDOMAIN")
	}

	relay.mu.Lock()
	relay.cache["wpad.google.com"] = dnsCacheEntry{
		ips:     []net.IP{net.ParseIP("203.0.113.99").To4()},
		expires: time.Now().Add(-time.Second),
	}
	relay.mu.Unlock()

	client := &dns.Client{Net: "udp", Timeout: 3 * time.Second}
	addr := fmt.Sprintf("127.0.0.1:%d", relay.Port())

	for _, dom := range []string{"wpad.google.com.", "nonexistent.example.test."} {
		for pass := 0; pass < 2; pass++ {
			q := new(dns.Msg)
			q.SetQuestion(dom, dns.TypeA)
			ans, _, err := client.Exchange(q, addr)
			if err != nil {
				t.Fatalf("query %s pass %d failed: %v", dom, pass, err)
			}
			if ans.Rcode != dns.RcodeNameError {
				t.Fatalf("expected NXDOMAIN for %s pass %d, got %s (answers=%v)", dom, pass, dns.RcodeToString[ans.Rcode], ans.Answer)
			}
			if len(ans.Answer) != 0 {
				t.Fatalf("expected 0 answers for %s pass %d, got %v", dom, pass, ans.Answer)
			}
		}
	}

	if wpadHits.Load() != 1 || missingHits.Load() != 1 {
		t.Fatalf("expected negative cache hit on repeat NXDOMAIN queries, got wpad=%d missing=%d", wpadHits.Load(), missingHits.Load())
	}

	relay.mu.Lock()
	relay.pinnedUpstream = ""
	relay.mu.Unlock()

	qRace := new(dns.Msg)
	qRace.SetQuestion("nx-race.google.com.", dns.TypeA)
	ansRace, _, err := client.Exchange(qRace, addr)
	if err != nil {
		t.Fatalf("race NXDOMAIN query failed: %v", err)
	}
	if ansRace.Rcode != dns.RcodeNameError || len(ansRace.Answer) != 0 {
		t.Fatalf("expected NXDOMAIN with 0 answers on unpinned race, got rcode=%s answers=%v", dns.RcodeToString[ansRace.Rcode], ansRace.Answer)
	}
	if raceHits.Load() != 1 {
		t.Fatalf("expected 1 upstream query for nx-race.google.com, got %d", raceHits.Load())
	}

	if refreshCalls.Load() != 0 {
		t.Fatalf("expected 0 pool refreshes on authoritative NXDOMAIN, got %d", refreshCalls.Load())
	}
	if sysResolveCalls.Load() != 0 {
		t.Fatalf("expected 0 sysResolve calls on authoritative NXDOMAIN, got %d", sysResolveCalls.Load())
	}

	relay.mu.RLock()
	lastRefresh := relay.lastRefresh
	_, wpadInPos := relay.cache["wpad.google.com"]
	_, missingInPos := relay.cache["nonexistent.example.test"]
	_, raceInPos := relay.cache["nx-race.google.com"]
	_, wpadInNeg := relay.negCache["wpad.google.com"]
	_, missingInNeg := relay.negCache["nonexistent.example.test"]
	pinned := relay.pinnedUpstream
	relay.mu.RUnlock()

	if !lastRefresh.IsZero() || relay.refreshing.Load() {
		t.Fatalf("expected triggerPoolRefresh not to fire on NXDOMAIN, lastRefresh=%v refreshing=%v", lastRefresh, relay.refreshing.Load())
	}
	if wpadInPos || missingInPos || raceInPos {
		t.Fatalf("expected positive A cache not to be polluted by NXDOMAIN entries")
	}
	if !wpadInNeg || !missingInNeg {
		t.Fatalf("expected NXDOMAIN domains to be stored in negative cache")
	}
	if pinned != "127.0.0.1" {
		t.Fatalf("expected pinnedUpstream to stay/recover as 127.0.0.1, got %q", pinned)
	}
}

func TestSmartDNSRelayDoTTrimsIPv6BracketsInServerName(t *testing.T) {
	cases := []struct {
		server string
		want   string
	}{
		{"[2606:4700:4700::1111]", "2606:4700:4700::1111"},
		{" [::1] ", "::1"},
		{"2606:4700:4700::1111", "2606:4700:4700::1111"},
		{"dns.google", "dns.google"},
	}
	for _, tc := range cases {
		r := &SmartDNSRelay{
			ep: happ.Endpoint{
				Kind:    happ.KindSmartDNS,
				Server:  tc.server,
				Port:    853,
				DNSType: "tls",
			},
		}
		cfg := r.dotTLSConfig()
		if cfg.ServerName != tc.want {
			t.Fatalf("dotTLSConfig() for %q: ServerName = %q, want %q", tc.server, cfg.ServerName, tc.want)
		}
		if cfg.MinVersion != tls.VersionTLS12 {
			t.Fatalf("dotTLSConfig() for %q: MinVersion = %d, want TLS 1.2", tc.server, cfg.MinVersion)
		}
	}

	cert := makeSelfSignedCert(t)
	sniCh := make(chan string, 4)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			sniCh <- hello.ServerName
			return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	rIPv6 := &SmartDNSRelay{
		ep: happ.Endpoint{
			Kind:    happ.KindSmartDNS,
			Server:  "[2606:4700:4700::1111]",
			Port:    port,
			DNSType: "tls",
			IsIP:    true,
		},
	}
	_, _ = rIPv6.queryUpstreamIP(ctx, "127.0.0.1", "example.test")
	select {
	case gotSNI := <-sniCh:
		if gotSNI != "" {
			t.Fatalf("expected empty SNI for bracket-stripped IPv6 literal, got %q", gotSNI)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for DoT ClientHello on IPv6 bracket test")
	}

	rHost := &SmartDNSRelay{
		ep: happ.Endpoint{
			Kind:    happ.KindSmartDNS,
			Server:  "[dot.example.test]",
			Port:    port,
			DNSType: "tls",
		},
	}
	_, _ = rHost.queryUpstreamIP(ctx, "127.0.0.1", "example.test")
	select {
	case gotSNI := <-sniCh:
		if gotSNI != "dot.example.test" {
			t.Fatalf("expected bracket-trimmed SNI dot.example.test, got %q", gotSNI)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for DoT ClientHello on hostname test")
	}
}

func TestSmartDNSRelayRaceNoDataCachePurgeAndStaleFilter(t *testing.T) {
	port, _ := startMockUDPDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
			if r.Question[0].Name == "nodata.google.com." {
				_ = w.WriteMsg(resp)
				return
			}
			resp.Answer = append(resp.Answer,
				&dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("198.51.100.1").To4(),
				},
				&dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("203.0.113.20").To4(),
				},
			)
		}
		_ = w.WriteMsg(resp)
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var deadFirst atomic.Bool
	r := &SmartDNSRelay{
		ep: happ.Endpoint{
			Kind:    happ.KindSmartDNS,
			Server:  "127.0.0.1",
			Port:    port,
			DNSType: "udp",
			IsIP:    true,
		},
		ctx:            ctx,
		cancel:         cancel,
		closed:         make(chan struct{}),
		upstreamIPs:    []string{"127.0.0.1"},
		pinnedUpstream: "",
		liveIPs:        []string{"198.51.100.1", "203.0.113.20"},
		deadIPs:        make(map[string]struct{}),
		cache: map[string]dnsCacheEntry{
			"cached-dead.google.com": {
				ips:     []net.IP{net.ParseIP("198.51.100.1").To4()},
				expires: time.Now().Add(time.Minute),
			},
			"cached-healthy.example.test": {
				ips:     []net.IP{net.ParseIP("203.0.113.20").To4()},
				expires: time.Now().Add(time.Minute),
			},
		},
		negCache:   make(map[string]time.Time),
		inflight:   make(map[string]*inflightCall),
		dohClients: make(map[string]*http.Client),
		tlsProbe: func(_ context.Context, ip, _ string) (time.Duration, error) {
			if ip == "198.51.100.1" && deadFirst.Load() {
				return time.Second, errors.New("now dead")
			}
			return 5 * time.Millisecond, nil
		},
	}

	// 1. Unpinned race receiving valid NOERROR NODATA on an AI domain must NOT fabricate pool IP or error.
	ips, err := r.lookupFilteredA("nodata.google.com")
	if err != nil || len(ips) != 0 {
		t.Fatalf("expected valid NODATA (nil, nil) on raced AI domain, got ips=%v err=%v", ips, err)
	}

	// 2. probeSNIProxyPool marking 198.51.100.1 dead must purge cached-dead.google.com and keep cached-healthy.
	deadFirst.Store(true)
	if err := r.probeSNIProxyPool(ctx); err != nil {
		t.Fatalf("probeSNIProxyPool failed: %v", err)
	}
	r.mu.RLock()
	_, deadStillCached := r.cache["cached-dead.google.com"]
	_, healthyStillCached := r.cache["cached-healthy.example.test"]
	r.mu.RUnlock()
	if deadStillCached {
		t.Fatal("expected cache entry containing newly dead IP to be purged")
	}
	if !healthyStillCached {
		t.Fatal("expected healthy cache entry without dead IP to be preserved")
	}

	// 3. Stale cache fallback must filter dead IPs before returning.
	r.mu.Lock()
	r.upstreamIPs = nil
	r.pinnedUpstream = ""
	r.cache["stale.example.test"] = dnsCacheEntry{
		ips:     []net.IP{net.ParseIP("198.51.100.1").To4()},
		expires: time.Now().Add(-time.Second),
	}
	r.mu.Unlock()
	r.resolveUpstream = func(context.Context, happ.Endpoint) ([]string, error) {
		return nil, errors.New("offline")
	}
	staleFiltered, err := r.lookupFilteredA("stale.example.test")
	if err != nil || len(staleFiltered) != 1 || staleFiltered[0].String() != "203.0.113.20" {
		t.Fatalf("expected stale cache entry filtered to live pool [203.0.113.20], got ips=%v err=%v", staleFiltered, err)
	}
}

func TestSmartDNSRelayProbeTLSHTTPFragmentedBannerAndFailedRefreshNoCooldown(t *testing.T) {
	cert := makeSelfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 256)
				_, _ = conn.Read(buf)
				for _, b := range []byte("HTTP/1.1 200 OK\r\n\r\n") {
					_, _ = conn.Write([]byte{b})
				}
			}(c)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := probeTLSHTTPAddr(ctx, ln.Addr().String(), "127.0.0.1", true); err != nil {
		t.Fatalf("expected fragmented 1-byte TLS HTTP banner to succeed with io.ReadAtLeast, got %v", err)
	}

	rCtx, rCancel := context.WithCancel(context.Background())
	defer rCancel()
	var attempts atomic.Int32
	r := &SmartDNSRelay{
		ep: happ.Endpoint{
			Kind:    happ.KindSmartDNS,
			Server:  "offline.example.test",
			Port:    53,
			DNSType: "udp",
		},
		ctx:        rCtx,
		cancel:     rCancel,
		closed:     make(chan struct{}),
		deadIPs:    make(map[string]struct{}),
		cache:      make(map[string]dnsCacheEntry),
		dohClients: make(map[string]*http.Client),
		resolveUpstream: func(context.Context, happ.Endpoint) ([]string, error) {
			attempts.Add(1)
			return nil, errors.New("dns down")
		},
	}

	r.triggerPoolRefresh()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && r.refreshing.Load() {
		time.Sleep(10 * time.Millisecond)
	}
	r.mu.RLock()
	lastRef := r.lastRefresh
	r.mu.RUnlock()
	if !lastRef.IsZero() {
		t.Fatalf("expected failed refresh not to set 45s cooldown lastRefresh, got %v", lastRef)
	}
	if attempts.Load() < 1 {
		t.Fatal("expected first refresh attempt to run")
	}
}
