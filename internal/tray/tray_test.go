package tray

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"

	"github.com/qlfu/grav-proxy/internal/config"
	"github.com/qlfu/grav-proxy/internal/engine"
	"github.com/qlfu/grav-proxy/internal/happ"
	"github.com/qlfu/grav-proxy/internal/pac"
	"github.com/qlfu/grav-proxy/internal/updater"
)

func TestCrossThreadPostCloseExitsMessageLoop(t *testing.T) {
	readyCh := make(chan struct{}, 1)
	doneCh := make(chan error, 1)
	var addCalls, delCalls atomic.Int32

	svc := &Service{
		stopCh: make(chan struct{}),
		notifyIconFn: func(action uint32, _ *notifyIconDataW) {
			switch action {
			case nimAdd:
				addCalls.Add(1)
			case nimDelete:
				delCalls.Add(1)
			}
		},
	}
	prev := activeService.Swap(svc)
	defer activeService.Store(prev)

	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		doneCh <- svc.runMessageLoop("", func() {
			readyCh <- struct{}{}
		})
	}()

	select {
	case <-readyCh:
	case err := <-doneCh:
		t.Fatalf("runMessageLoop exited before ready: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for tray message loop ready")
	}

	if svc.hwnd.Load() == 0 {
		t.Fatal("expected non-zero hwnd while message loop is active")
	}

	svc.shutdown()

	select {
	case err := <-doneCh:
		if err != nil {
			t.Fatalf("runMessageLoop failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cross-thread svc.shutdown() did not terminate runMessageLoop within 2s")
	}

	if svc.hwnd.Load() != 0 {
		t.Fatalf("expected hwnd cleared on exit, got %x", svc.hwnd.Load())
	}
	if addCalls.Load() != 1 || delCalls.Load() != 1 {
		t.Fatalf("expected 1 nimAdd and 1 nimDelete, got add=%d del=%d", addCalls.Load(), delCalls.Load())
	}
}

func TestServiceShutdownStopOnceConcurrent(t *testing.T) {
	svc := &Service{stopCh: make(chan struct{})}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			svc.shutdown()
		}()
	}
	wg.Wait()

	select {
	case <-svc.stopCh:
	default:
		t.Fatal("expected stopCh to be closed after shutdown")
	}
	svc.shutdown()
}

func TestServiceFailedNodesTTLAndResolveSkipsDeadNodes(t *testing.T) {
	nodeA := "vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=tls"
	nodeB := "vless://11111111-2222-3333-4444-555555555555@b.example.com:443?security=tls"
	nodeC := "vless://11111111-2222-3333-4444-555555555555@c.example.com:443?security=tls"
	subPayload := fmt.Sprintf("%s#A\n%s#B\n%s#C\n", nodeA, nodeB, nodeC)

	svc := &Service{
		dataDir: t.TempDir(),
		failedNodes: map[string]time.Time{
			nodeA: time.Now(),
			nodeC: time.Now().Add(-failedNodeTTL - time.Second),
		},
		findHappFn: func(...string) happ.HappDiscovery { return happ.HappDiscovery{} },
		fetchSubFn: func(context.Context, string) happ.SubscriptionResult {
			return happ.SubscriptionResult{Nodes: happ.ExtractAllVless(subPayload)}
		},
		probeVlessFn: func(_ context.Context, nodes []happ.Endpoint) ([]engine.VlessProbeResult, error) {
			res := make([]engine.VlessProbeResult, len(nodes))
			for i, n := range nodes {
				res[i] = engine.VlessProbeResult{Endpoint: n, Reachable: true}
			}
			return res, nil
		},
	}

	active := svc.activeFailedNodes()
	if !active[nodeA] {
		t.Fatal("expected fresh failed nodeA to remain active")
	}
	if active[nodeC] {
		t.Fatal("expected expired failed nodeC to be pruned")
	}

	cfg := config.Default()
	cfg.Mode = "vless"
	cfg.EndpointURL = nodeA
	cfg.SubscriptionURL = "https://sub.example.test/sub"

	ep, err := svc.resolveEndpointForConfig(cfg, nodeB)
	if err != nil {
		t.Fatalf("resolveEndpointForConfig failed: %v", err)
	}
	if ep.Raw != nodeC {
		t.Fatalf("expected nodeC (skipping failed nodeA and excluded nodeB), got %q", ep.Raw)
	}

	svc.markNodeFailed(nodeB)
	svc.markNodeFailed(nodeC)
	if _, err := svc.resolveEndpointForConfig(cfg, nodeC); err == nil {
		t.Fatal("expected error when all candidates are excluded/failed instead of reverting to dead EndpointURL")
	}
}

func TestRecoverBackoffSchedule(t *testing.T) {
	cases := []struct {
		fails int
		want  time.Duration
	}{
		{0, 0},
		{1, 15 * time.Second},
		{2, 30 * time.Second},
		{3, 60 * time.Second},
		{4, 120 * time.Second},
		{10, 120 * time.Second},
	}
	for _, tc := range cases {
		if got := recoverBackoff(tc.fails); got != tc.want {
			t.Fatalf("recoverBackoff(%d) = %v, want %v", tc.fails, got, tc.want)
		}
	}
}

func TestQuickProxyCheckFallbackAndNoRedirect(t *testing.T) {
	var primaryStatus int
	var fallbackStatus int
	var sawRedirectedPath bool

	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/primary":
			w.Header().Set("Location", "/should-not-follow")
			w.WriteHeader(primaryStatus)
		case "/should-not-follow":
			sawRedirectedPath = true
			w.WriteHeader(http.StatusOK)
		case "/generate_204":
			w.WriteHeader(fallbackStatus)
		default:
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer proxySrv.Close()

	u, err := url.Parse(proxySrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	primaryURL := proxySrv.URL + "/primary"
	fallbackURL := proxySrv.URL + "/generate_204"

	primaryStatus = http.StatusUnauthorized
	fallbackStatus = http.StatusServiceUnavailable
	if ok, _, _ := quickProxyCheckURLs(context.Background(), port, primaryURL, fallbackURL); !ok {
		t.Fatal("expected HTTP 401 on primary to succeed")
	}

	primaryStatus = http.StatusFound
	fallbackStatus = http.StatusNoContent
	if ok, _, detail := quickProxyCheckURLs(context.Background(), port, primaryURL, fallbackURL); !ok {
		t.Fatalf("expected fallback 204 to succeed after 302 primary, detail=%s", detail)
	}
	if sawRedirectedPath {
		t.Fatal("quickProxyCheck must not follow redirects")
	}

	primaryStatus = http.StatusServiceUnavailable
	fallbackStatus = http.StatusServiceUnavailable
	if ok, _, _ := quickProxyCheckURLs(context.Background(), port, primaryURL, fallbackURL); ok {
		t.Fatal("expected failure when both primary and fallback fail")
	}
}

func TestMatchVPNTunnelInterface(t *testing.T) {
	if !matchVPNTunnelInterface("Blook", []net.IP{net.ParseIP("198.18.0.1")}) {
		t.Fatal("expected Blook TUN (198.18.0.1) to match")
	}
	if !matchVPNTunnelInterface("SomeTun", []net.IP{net.ParseIP("198.19.0.5")}) {
		t.Fatal("expected 198.18.0.0/15 FakeIP TUN to match")
	}
	if !matchVPNTunnelInterface("AmneziaWG", []net.IP{net.ParseIP("10.8.0.2")}) {
		t.Fatal("expected AmneziaWG to match")
	}
	if matchVPNTunnelInterface("Ethernet", []net.IP{net.ParseIP("192.168.31.106")}) {
		t.Fatal("physical Ethernet must not match VPN tunnel")
	}
	if matchVPNTunnelInterface("vEthernet (Default Switch)", []net.IP{net.ParseIP("172.25.16.1")}) {
		t.Fatal("Hyper-V vEthernet must not match VPN tunnel")
	}
	if matchVPNTunnelInterface("vEthernet (WSL)", []net.IP{net.ParseIP("198.18.0.1")}) {
		t.Fatal("WSL vEthernet must be excluded even with benchmark IP")
	}
}

func TestServiceAutoSwitchesToDirectVPNAndBack(t *testing.T) {
	ports, err := engine.ReserveLoopbackPorts(2)
	if err != nil {
		t.Fatal(err)
	}

	vpnName := "Blook"
	vpnClean := true
	cfg := config.Default()
	cfg.Mode = "vless"
	cfg.ProxyPort = ports[0]
	cfg.EndpointURL = fmt.Sprintf("socks5://127.0.0.1:%d", ports[1])

	svc := &Service{
		dataDir:         t.TempDir(),
		cfg:             cfg,
		mgr:             engine.NewManager(),
		logs:            NewLogBuffer("", 64),
		failedNodes:     make(map[string]time.Time),
		retryDelay:      5 * time.Millisecond,
		findHappFn:      func(...string) happ.HappDiscovery { return happ.HappDiscovery{} },
		checkProxyFn:    func(int) (bool, int, string) { return true, 12, "HTTP 200" },
		checkInternetFn: func(context.Context) bool { return true },
		probeVlessFn: func(context.Context, []happ.Endpoint) ([]engine.VlessProbeResult, error) {
			return nil, nil
		},
		detectVPNFn: func() string { return vpnName },
		checkDirectVPNFn: func(context.Context) (bool, string) {
			if vpnClean {
				return true, "Finland (allowed)"
			}
			return false, "Russia (region blocked)"
		},
	}
	defer svc.mgr.Stop()

	if err := svc.startProxyFromConfig(); err != nil {
		t.Fatalf("startProxyFromConfig failed: %v", err)
	}
	ep, _, running, _ := svc.mgr.Active()
	if !running || ep.Kind != happ.KindDirect || ep.Name != "Blook" {
		t.Fatalf("expected KindDirect(Blook), got running=%v kind=%s name=%q", running, ep.Kind, ep.Name)
	}

	vpnName = ""
	svc.recoverProxy("Смена сети")
	ep, _, running, _ = svc.mgr.Active()
	if !running || ep.Kind != happ.KindUpstream {
		t.Fatalf("expected switch back to configured upstream after VPN off, got running=%v kind=%s", running, ep.Kind)
	}

	vpnName = "CorpVPN"
	vpnClean = false
	if _, _, ok := svc.directVPNEndpoint(); ok {
		t.Fatal("blocked-region VPN must not yield KindDirect endpoint")
	}
	svc.recoverProxy("Смена сети")
	ep, _, running, _ = svc.mgr.Active()
	if !running || ep.Kind == happ.KindDirect {
		t.Fatalf("blocked-region VPN must not switch to KindDirect, got running=%v kind=%s", running, ep.Kind)
	}
}

func TestPACCustomDomainsForConfig(t *testing.T) {
	cfg := config.Default()
	if got := pacCustomDomainsForConfig(cfg); len(got) != 0 {
		t.Fatalf("default config must not include YouTube PAC domains, got %v", got)
	}

	cfg.Mode = "vless"
	cfg.Components.YouTubePAC = true
	if got := pacCustomDomainsForConfig(cfg); len(got) == 0 {
		t.Fatal("expected YouTube PAC domains in vless mode when enabled")
	}

	cfg.Mode = "upstream"
	if got := pacCustomDomainsForConfig(cfg); len(got) == 0 {
		t.Fatal("expected YouTube PAC domains in upstream mode when enabled")
	}

	cfg.Mode = "smartdns"
	if got := pacCustomDomainsForConfig(cfg); len(got) != 0 {
		t.Fatalf("smartdns mode must exclude YouTube PAC domains even if flag is true, got %v", got)
	}

	cfg.Mode = "vless"
	cfg.Components.VPNTun = true
	cfg.VPNMode = engine.VPNModeRUBlocked
	if got := pacCustomDomainsForConfig(cfg); len(got) != 0 {
		t.Fatalf("ru-blocked TUN mode must exclude YouTube PAC domains, got %v", got)
	}

	cfg.VPNMode = engine.VPNModeGlobal
	if got := pacCustomDomainsForConfig(cfg); len(got) != 0 {
		t.Fatalf("global TUN mode must exclude YouTube PAC domains, got %v", got)
	}
}

func TestServiceSwitchNodeAndAutoVerifyStability(t *testing.T) {
	ports, err := engine.ReserveLoopbackPorts(1)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()

	epCutRaw := "vless://11111111-2222-3333-4444-555555555555@de-cut.example.com:443?security=tls&type=tcp"
	epStableRaw := "vless://11111111-2222-3333-4444-555555555555@pl-stable.example.com:443?security=tls&type=tcp"
	epCut, _ := happ.ParseVlessURL(epCutRaw)
	epStable, _ := happ.ParseVlessURL(epStableRaw)

	cfg := config.Default()
	cfg.Mode = "vless"
	cfg.ProxyPort = ports[0]
	cfg.EndpointURL = epCutRaw
	cfg.SubscriptionURL = "https://sub.example.test/sub"

	svc := &Service{
		dataDir:     dir,
		cfg:         cfg,
		mgr:         engine.NewManager(),
		logs:        NewLogBuffer("", 64),
		failedNodes: make(map[string]time.Time),
		detectVPNFn: func() string { return "" },
		findHappFn:  func(...string) happ.HappDiscovery { return happ.HappDiscovery{} },
		fetchSubFn: func(context.Context, string) happ.SubscriptionResult {
			return happ.SubscriptionResult{Nodes: []happ.Endpoint{epCut, epStable}}
		},
		probeVlessFn: func(_ context.Context, nodes []happ.Endpoint) ([]engine.VlessProbeResult, error) {
			out := make([]engine.VlessProbeResult, 0, len(nodes))
			for _, n := range nodes {
				out = append(out, engine.VlessProbeResult{
					Endpoint:    n,
					Reachable:   true,
					GoogleClean: true,
					GeminiClean: true,
					NotebookOk:  true,
					LatencyMs:   60,
				})
			}
			engine.ApplyStabilityAndSort(out, engine.LoadStabilityCache(dir))
			return out, nil
		},
		probeStabilityFn: func(_ context.Context, nodes []happ.Endpoint, _ time.Duration) ([]engine.NodeStabilityRecord, error) {
			now := time.Now().Unix()
			var recs []engine.NodeStabilityRecord
			for _, n := range nodes {
				st := engine.StabilityCut60s
				if n.Server == epStable.Server {
					st = engine.StabilityStable
				}
				recs = append(recs, engine.NodeStabilityRecord{
					Key:       engine.StabilityKey(n),
					State:     st,
					HoldMs:    68000,
					RTT2Ms:    55,
					CheckedAt: now,
				})
			}
			return recs, nil
		},
	}
	defer svc.mgr.Stop()

	if err := svc.startProxyFromConfig(); err != nil {
		t.Fatalf("startProxyFromConfig failed: %v", err)
	}
	ep, _, _, _ := svc.mgr.Active()
	if ep.Server != epCut.Server {
		t.Fatalf("expected initial server %s, got %s", epCut.Server, ep.Server)
	}

	// Background stability verification should detect de-cut as cut60s and auto-promote pl-stable.
	svc.autoVerifyStreamStability()
	ep, _, _, _ = svc.mgr.Active()
	if ep.Server != epStable.Server {
		t.Fatalf("expected auto-upgrade to %s, got %s", epStable.Server, ep.Server)
	}

	// Manual pin back to epCut must persist PinnedNode=true and survive autoVerifyStreamStability.
	if _, err := svc.switchNode(epCutRaw, true); err != nil {
		t.Fatalf("switchNode pinned failed: %v", err)
	}
	ep, _, _, _ = svc.mgr.Active()
	if ep.Server != epCut.Server || !svc.cfg.PinnedNode {
		t.Fatalf("expected pinned %s, got server=%s pinned=%v", epCut.Server, ep.Server, svc.cfg.PinnedNode)
	}
	svc.autoVerifyStreamStability()
	ep, _, _, _ = svc.mgr.Active()
	if ep.Server != epCut.Server {
		t.Fatalf("pinned node must not be overridden by background stability check, got %s", ep.Server)
	}

	// Switching back to Auto (!pinned) must pick pl-stable from stability cache.
	if _, err := svc.switchNode("", false); err != nil {
		t.Fatalf("switchNode auto failed: %v", err)
	}
	ep, _, _, _ = svc.mgr.Active()
	if ep.Server != epStable.Server || svc.cfg.PinnedNode {
		t.Fatalf("expected auto mode to select %s with pinned=false, got server=%s pinned=%v", epStable.Server, ep.Server, svc.cfg.PinnedNode)
	}
}

func TestRecoverProxyResilientToWiFiBlipsAndStoppedEngine(t *testing.T) {
	nodeA := "vless://11111111-2222-3333-4444-555555555555@vps-a.example.com:443?security=tls"
	nodeB := "vless://11111111-2222-3333-4444-555555555555@vps-b.example.com:443?security=tls"

	ports, err := engine.ReserveLoopbackPorts(1)
	if err != nil {
		t.Fatal(err)
	}
	subPayload := fmt.Sprintf("%s#A\n%s#B\n", nodeA, nodeB)

	cfg := config.Default()
	cfg.Mode = "vless"
	cfg.ProxyPort = ports[0]
	cfg.EndpointURL = nodeA
	cfg.SubscriptionURL = "https://sub.example.test/sub"
	cfg.PinnedNode = true

	var probeCalls int
	internetUp := true
	svc := &Service{
		dataDir:         t.TempDir(),
		cfg:             cfg,
		mgr:             engine.NewManager(),
		logs:            NewLogBuffer("", 64),
		failedNodes:     make(map[string]time.Time),
		retryDelay:      5 * time.Millisecond,
		detectVPNFn:     func() string { return "" },
		findHappFn:      func(...string) happ.HappDiscovery { return happ.HappDiscovery{} },
		fetchSubFn: func(context.Context, string) happ.SubscriptionResult {
			return happ.SubscriptionResult{Nodes: happ.ExtractAllVless(subPayload)}
		},
		checkInternetFn: func(context.Context) bool { return internetUp },
		checkProxyFn: func(int) (bool, int, string) {
			probeCalls++
			if probeCalls == 1 {
				return false, 10, "transient wsarecv"
			}
			if probeCalls == 2 {
				return true, 40, "HTTP 404"
			}
			return false, 10, "offline"
		},
	}
	defer svc.mgr.Stop()

	if err := svc.startProxyFromConfig(); err != nil {
		t.Fatalf("startProxyFromConfig failed: %v", err)
	}

	svc.recoverProxy("Смена сети")
	if probeCalls != 2 {
		t.Fatalf("expected 2 proxy check calls (1 retry), got %d", probeCalls)
	}
	if len(svc.activeFailedNodes()) != 0 {
		t.Fatalf("transient failure must not blacklist active node: %v", svc.activeFailedNodes())
	}

	internetUp = false
	svc.recoverProxy("Смена сети")
	if !svc.mgr.Running() {
		t.Fatal("engine must stay running when physical internet is down")
	}
	if !svc.cfg.PinnedNode {
		t.Fatal("pinned node must not be unpinned when physical internet is down")
	}
	if len(svc.activeFailedNodes()) != 0 {
		t.Fatalf("node must not be blacklisted when physical internet is down: %v", svc.activeFailedNodes())
	}

	svc.mgr.Stop()
	if svc.mgr.Running() {
		t.Fatal("expected engine stopped before auto-recovery test")
	}
	svc.recoverProxy("Автовосстановление")
	if svc.mgr.Running() {
		t.Fatal("must wait while physical internet is still down")
	}

	internetUp = true
	svc.recoverProxy("Автовосстановление")
	if !svc.mgr.Running() {
		t.Fatal("expected recoverProxy to restart stopped engine once physical internet returned")
	}
}

func TestPauseVsBackgroundRecoverRace(t *testing.T) {
	ports, err := engine.ReserveLoopbackPorts(1)
	if err != nil {
		t.Fatal(err)
	}
	nodeA := "vless://11111111-2222-3333-4444-555555555555@pause-a.example.com:443?security=tls"
	nodeB := "vless://11111111-2222-3333-4444-555555555555@pause-b.example.com:443?security=tls"
	subPayload := fmt.Sprintf("%s#A\n%s#B\n", nodeA, nodeB)

	cfg := config.Default()
	cfg.Mode = "vless"
	cfg.ProxyPort = ports[0]
	cfg.EndpointURL = nodeA
	cfg.SubscriptionURL = "https://sub.example.test/sub"

	probeStarted := make(chan struct{}, 1)
	releaseProbe := make(chan struct{})
	var probeOnce sync.Once

	svc := &Service{
		dataDir:         t.TempDir(),
		cfg:             cfg,
		mgr:             engine.NewManager(),
		logs:            NewLogBuffer("", 64),
		failedNodes:     make(map[string]time.Time),
		stopCh:          make(chan struct{}),
		retryDelay:      5 * time.Millisecond,
		detectVPNFn:     func() string { return "" },
		findHappFn:      func(...string) happ.HappDiscovery { return happ.HappDiscovery{} },
		fetchSubFn: func(context.Context, string) happ.SubscriptionResult {
			return happ.SubscriptionResult{Nodes: happ.ExtractAllVless(subPayload)}
		},
		checkInternetFn: func(context.Context) bool { return true },
		checkProxyFn: func(int) (bool, int, string) {
			probeOnce.Do(func() {
				probeStarted <- struct{}{}
				<-releaseProbe
			})
			return false, 5, "timeout"
		},
		probeVlessFn: func(_ context.Context, nodes []happ.Endpoint) ([]engine.VlessProbeResult, error) {
			out := make([]engine.VlessProbeResult, 0, len(nodes))
			for _, n := range nodes {
				out = append(out, engine.VlessProbeResult{Endpoint: n, Reachable: true, GoogleClean: true})
			}
			return out, nil
		},
	}
	defer svc.mgr.Stop()

	if err := svc.startProxyFromConfig(); err != nil {
		t.Fatalf("startProxyFromConfig failed: %v", err)
	}

	recoverDone := make(chan struct{})
	go func() {
		defer close(recoverDone)
		svc.recoverProxy("Плановая проверка")
	}()

	<-probeStarted
	pauseDone := make(chan struct{})
	go func() {
		defer close(pauseDone)
		_, _ = svc.togglePause()
	}()
	close(releaseProbe)

	<-recoverDone
	<-pauseDone

	if !svc.paused.Load() || svc.mgr.Running() {
		t.Fatalf("expected paused=true and running=false after pause vs recover race, got paused=%v running=%v", svc.paused.Load(), svc.mgr.Running())
	}

	svc.recoverProxy("Автовосстановление")
	if !svc.paused.Load() || svc.mgr.Running() {
		t.Fatalf("recoverProxy must not restart engine while paused, got paused=%v running=%v", svc.paused.Load(), svc.mgr.Running())
	}

	if err := svc.failoverOrRepickCtx(context.Background()); err != nil {
		t.Fatalf("explicit failoverOrRepickCtx failed: %v", err)
	}
	if svc.paused.Load() || !svc.mgr.Running() {
		t.Fatalf("explicit failover must cleanly unpause on success, got paused=%v running=%v", svc.paused.Load(), svc.mgr.Running())
	}
}

func TestReloadPreservesPauseAndRejectsLoadError(t *testing.T) {
	ports, err := engine.ReserveLoopbackPorts(2)
	if err != nil {
		t.Fatal(err)
	}
	nodeA := "vless://11111111-2222-3333-4444-555555555555@reload-a.example.com:443?security=tls"

	cfg := config.Default()
	cfg.Mode = "vless"
	cfg.ProxyPort = ports[0]
	cfg.EndpointURL = nodeA

	pacSrv := pac.NewServer(ports[1], "127.0.0.1", ports[0], "tok", func() bool { return true }, pac.ControlHooks{})

	var loadErr error
	nextCfg := cfg
	nextCfg.Components.YouTubePAC = true

	svc := &Service{
		dataDir:     t.TempDir(),
		cfg:         cfg,
		mgr:         engine.NewManager(),
		pacSrv:      pacSrv,
		logs:        NewLogBuffer("", 64),
		failedNodes: make(map[string]time.Time),
		stopCh:      make(chan struct{}),
		detectVPNFn: func() string { return "" },
		findHappFn:  func(...string) happ.HappDiscovery { return happ.HappDiscovery{} },
		loadConfigFn: func() (config.Config, error) {
			if loadErr != nil {
				return config.Default(), loadErr
			}
			return nextCfg, nil
		},
	}
	defer svc.mgr.Stop()

	if err := svc.startProxyFromConfig(); err != nil {
		t.Fatalf("startProxyFromConfig failed: %v", err)
	}
	if _, err := svc.togglePause(); err != nil {
		t.Fatalf("togglePause failed: %v", err)
	}

	loadErr = errors.New("corrupt json")
	if err := svc.reloadConfigCtx(context.Background()); err == nil {
		t.Fatal("expected reloadConfigCtx to fail on load error")
	}
	if svc.cfg.EndpointURL != nodeA {
		t.Fatalf("failed reload clobbered svc.cfg: got %q want %q", svc.cfg.EndpointURL, nodeA)
	}

	loadErr = nil
	if err := svc.reloadConfigCtx(context.Background()); err != nil {
		t.Fatalf("reloadConfigCtx while paused failed: %v", err)
	}
	if !svc.paused.Load() || svc.mgr.Running() {
		t.Fatalf("reload while paused must preserve pause state, got paused=%v running=%v", svc.paused.Load(), svc.mgr.Running())
	}
	if !svc.cfg.Components.YouTubePAC {
		t.Fatal("reload while paused must still update config fields")
	}
}

func TestSingleNodeFailoverDoesNotStayDead(t *testing.T) {
	ports, err := engine.ReserveLoopbackPorts(1)
	if err != nil {
		t.Fatal(err)
	}
	onlyNode := "vless://11111111-2222-3333-4444-555555555555@single.example.com:443?security=tls"

	cfg := config.Default()
	cfg.Mode = "vless"
	cfg.ProxyPort = ports[0]
	cfg.EndpointURL = onlyNode
	cfg.PinnedNode = true

	svc := &Service{
		dataDir:         t.TempDir(),
		cfg:             cfg,
		mgr:             engine.NewManager(),
		logs:            NewLogBuffer("", 64),
		failedNodes:     make(map[string]time.Time),
		stopCh:          make(chan struct{}),
		retryDelay:      5 * time.Millisecond,
		detectVPNFn:     func() string { return "" },
		findHappFn:      func(...string) happ.HappDiscovery { return happ.HappDiscovery{} },
		checkInternetFn: func(context.Context) bool { return true },
		checkProxyFn:    func(int) (bool, int, string) { return false, 15, "EOF" },
	}
	defer svc.mgr.Stop()

	if err := svc.startProxyFromConfig(); err != nil {
		t.Fatalf("startProxyFromConfig failed: %v", err)
	}

	svc.recoverProxy("Плановая проверка")

	ep, _, running, _ := svc.mgr.Active()
	if !running || ep.Raw != onlyNode {
		t.Fatalf("single-node failover must restart original node instead of staying dead, got running=%v raw=%q", running, ep.Raw)
	}
	if !svc.cfg.PinnedNode {
		t.Fatal("single-node failover retrying original pinned node must preserve PinnedNode")
	}
	if svc.recoverFailures == 0 {
		t.Fatal("reusing a failing single node should record recoverFailures backoff")
	}
}

func TestHappFallbackTriesSubURLWhenEndpointExcluded(t *testing.T) {
	ep1 := "vless://11111111-2222-3333-4444-555555555555@happ-1.example.com:443?security=tls"
	ep2 := "vless://11111111-2222-3333-4444-555555555555@happ-2.example.com:443?security=tls"
	subPayload := fmt.Sprintf("%s#H1\n%s#H2\n", ep1, ep2)

	svc := &Service{
		dataDir:     t.TempDir(),
		failedNodes: map[string]time.Time{ep1: time.Now()},
		findHappFn: func(...string) happ.HappDiscovery {
			return happ.HappDiscovery{
				EndpointURL: ep1,
				SubURL:      "https://happ.example.test/sub",
				Source:      "Happ",
			}
		},
		fetchSubFn: func(context.Context, string) happ.SubscriptionResult {
			return happ.SubscriptionResult{Nodes: happ.ExtractAllVless(subPayload)}
		},
		probeVlessFn: func(_ context.Context, nodes []happ.Endpoint) ([]engine.VlessProbeResult, error) {
			out := make([]engine.VlessProbeResult, 0, len(nodes))
			for _, n := range nodes {
				out = append(out, engine.VlessProbeResult{Endpoint: n, Reachable: true})
			}
			return out, nil
		},
	}

	cfg := config.Default()
	cfg.Mode = "vless"
	ep, err := svc.resolveEndpointForConfig(cfg, ep1)
	if err != nil {
		t.Fatalf("expected fallback to Happ SubURL when EndpointURL excluded, got err: %v", err)
	}
	if ep.Raw != ep2 {
		t.Fatalf("expected %q from Happ SubURL, got %q", ep2, ep.Raw)
	}
}

func TestSwitchNodeHandlesSmartDNSAndPreservesDiskConfig(t *testing.T) {
	ports, err := engine.ReserveLoopbackPorts(1)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	origVLESS := "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?security=tls"
	cfg := config.Default()
	cfg.Mode = "vless"
	cfg.ProxyPort = ports[0]
	cfg.EndpointURL = origVLESS
	cfg.Theme = "light"
	if err := config.SaveToDir(dir, cfg); err != nil {
		t.Fatal(err)
	}

	diskModified := cfg
	diskModified.Theme = "dark"
	diskModified.Components.YouTubePAC = true
	if err := config.SaveToDir(dir, diskModified); err != nil {
		t.Fatal(err)
	}

	svc := &Service{
		dataDir:       dir,
		cfg:           cfg,
		mgr:           engine.NewManager(),
		logs:          NewLogBuffer("", 64),
		failedNodes:   make(map[string]time.Time),
		stopCh:        make(chan struct{}),
		detectVPNFn:   func() string { return "" },
		findHappFn:    func(...string) happ.HappDiscovery { return happ.HappDiscovery{} },
		startEngineFn: func(happ.Endpoint, int, engine.VPNOptions) error { return nil },
	}
	defer svc.mgr.Stop()

	sdnsURL := "smartdns://1.1.1.1"
	if _, err := svc.switchNodeCtx(context.Background(), sdnsURL, true); err != nil {
		t.Fatalf("switchNodeCtx(smartdns) failed: %v", err)
	}
	if svc.cfg.Mode != "smartdns" {
		t.Fatalf("expected Mode=smartdns, got %q", svc.cfg.Mode)
	}
	if !strings.HasPrefix(strings.ToLower(svc.cfg.SmartDNSURL), "smartdns://") {
		t.Fatalf("expected SmartDNSURL set, got %q", svc.cfg.SmartDNSURL)
	}
	if svc.cfg.EndpointURL != origVLESS {
		t.Fatalf("switchNodeCtx(smartdns) must not overwrite EndpointURL with smartdns://, got %q", svc.cfg.EndpointURL)
	}
	if svc.cfg.Theme != "light" || svc.cfg.Components.YouTubePAC {
		t.Fatalf("persistConfigPatch must not pull unapplied disk edits into s.cfg before reload (Theme=%q YouTubePAC=%v)", svc.cfg.Theme, svc.cfg.Components.YouTubePAC)
	}
	savedDisk, err := config.LoadFromDir(dir)
	if err != nil {
		t.Fatalf("LoadFromDir failed: %v", err)
	}
	if savedDisk.Theme != "dark" || !savedDisk.Components.YouTubePAC {
		t.Fatalf("persistConfigPatch must preserve concurrent disk edits on disk (Theme=%q YouTubePAC=%v)", savedDisk.Theme, savedDisk.Components.YouTubePAC)
	}
	if savedDisk.Mode != "smartdns" || savedDisk.EndpointURL != origVLESS {
		t.Fatalf("expected disk Mode=smartdns and preserved EndpointURL, got mode=%q ep=%q", savedDisk.Mode, savedDisk.EndpointURL)
	}
}

func TestResolveSmartDNSAutoSkipsFailedNodes(t *testing.T) {
	presets := happ.SmartDNSPresets()
	if len(presets) < 3 {
		t.Skipf("need at least 3 SmartDNS presets, got %d", len(presets))
	}

	var probed []string
	svc := &Service{
		failedNodes: map[string]time.Time{
			presets[0].URL: time.Now(),
		},
		probeSmartDNSFn: func(_ context.Context, nodes []happ.Endpoint) ([]engine.SmartDNSProbeResult, error) {
			out := make([]engine.SmartDNSProbeResult, 0, len(nodes))
			for _, n := range nodes {
				probed = append(probed, n.Raw)
				out = append(out, engine.SmartDNSProbeResult{
					Endpoint:  n,
					Name:      n.Name,
					URL:       n.Raw,
					Score:     4,
					LatencyMs: 25,
				})
			}
			return out, nil
		},
	}

	ep, err := svc.resolveSmartDNSAuto(context.Background(), presets[1].URL, svc.activeFailedNodes())
	if err != nil {
		t.Fatalf("resolveSmartDNSAuto failed: %v", err)
	}
	if strings.EqualFold(ep.Raw, presets[0].URL) || strings.EqualFold(ep.Raw, presets[1].URL) {
		t.Fatalf("expected failed %q and excluded %q to be skipped, got %q (probed=%v)", presets[0].URL, presets[1].URL, ep.Raw, probed)
	}
}

func TestCopyUTF16PreservesSurrogatePairs(t *testing.T) {
	src := "AB🇩🇪CD"
	for size := 1; size <= 10; size++ {
		dst := make([]uint16, size)
		copyUTF16(dst, src)
		if dst[size-1] != 0 {
			t.Fatalf("size=%d: buffer not NUL-terminated: %v", size, dst)
		}
		var body []uint16
		for _, u := range dst {
			if u == 0 {
				break
			}
			body = append(body, u)
		}
		for i := 0; i < len(body); i++ {
			if body[i] >= 0xD800 && body[i] <= 0xDBFF {
				if i+1 >= len(body) || body[i+1] < 0xDC00 || body[i+1] > 0xDFFF {
					t.Fatalf("size=%d: unpaired high surrogate at index %d in %x", size, i, body)
				}
				i++
			} else if body[i] >= 0xDC00 && body[i] <= 0xDFFF {
				t.Fatalf("size=%d: stray low surrogate at index %d in %x", size, i, body)
			}
		}
		decoded := string(utf16.Decode(body))
		if strings.ContainsRune(decoded, '\uFFFD') {
			t.Fatalf("size=%d: decoded contains replacement char: %q", size, decoded)
		}
	}

	dst4 := make([]uint16, 4)
	copyUTF16(dst4, src)
	if got := windows.UTF16ToString(dst4); got != "AB" {
		t.Fatalf("expected truncated surrogate-safe string %q, got %q", "AB", got)
	}
}

func TestRunAndInstallUpdateDedupInFlight(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var dlCalls atomic.Int32
	var applyCalls atomic.Int32

	svc := &Service{
		cfg:    config.Default(),
		stopCh: make(chan struct{}),
		availUpd: &updater.ReleaseInfo{
			Tag:            "v9.9.9",
			ExpectedSHA256: "abc",
		},
		checkUpdateElevFn: func(string, bool) error { return nil },
		downloadUpdateFn: func(_ context.Context, _ *updater.ReleaseInfo, _ string) (string, error) {
			dlCalls.Add(1)
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			return "C:\\fake\\update.exe", nil
		},
		applyUpdateFn: func(_, _ string) error {
			applyCalls.Add(1)
			return nil
		},
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		svc.runAndInstallUpdate()
	}()
	<-started
	go func() {
		defer wg.Done()
		svc.runAndInstallUpdate()
	}()
	time.Sleep(25 * time.Millisecond)
	close(release)
	wg.Wait()

	if dlCalls.Load() != 1 || applyCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 download/apply despite concurrent clicks, got dl=%d apply=%d", dlCalls.Load(), applyCalls.Load())
	}
}

func TestDirectVPNFailureDoesNotBanWithoutBackoff(t *testing.T) {
	ports, err := engine.ReserveLoopbackPorts(1)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Mode = "vless"
	cfg.ProxyPort = ports[0]
	cfg.EndpointURL = ""
	cfg.SubscriptionURL = ""

	svc := &Service{
		dataDir:         t.TempDir(),
		cfg:             cfg,
		mgr:             engine.NewManager(),
		logs:            NewLogBuffer("", 64),
		failedNodes:     make(map[string]time.Time),
		stopCh:          make(chan struct{}),
		retryDelay:      5 * time.Millisecond,
		detectVPNFn:     func() string { return "Blook" },
		checkDirectVPNFn: func(context.Context) (bool, string) { return true, "Finland (allowed)" },
		findHappFn:      func(...string) happ.HappDiscovery { return happ.HappDiscovery{} },
		checkInternetFn: func(context.Context) bool { return true },
		checkProxyFn:    func(int) (bool, int, string) { return false, 20, "EOF" },
	}
	defer svc.mgr.Stop()

	if err := svc.startProxyFromConfig(); err != nil {
		t.Fatalf("startProxyFromConfig failed: %v", err)
	}
	svc.recoverProxy("Плановая проверка")

	if svc.activeFailedNodes()["direct://system-vpn"] {
		t.Fatal("direct://system-vpn must not be banned for 5m when no alternative node exists")
	}
	if svc.recoverFailures == 0 {
		t.Fatal("expected recoverFailures to increment when direct://system-vpn failover fails")
	}
}

func TestSystemPACExitAndModeSwitchRace(t *testing.T) {
	ports, err := engine.ReserveLoopbackPorts(1)
	if err != nil {
		t.Fatal(err)
	}
	nodeA := "vless://11111111-2222-3333-4444-555555555555@pac-race.example.com:443?security=tls"

	t.Run("exit restore wins over concurrent ensureBrowserPAC", func(t *testing.T) {
		cfg := config.Default()
		cfg.Mode = "vless"
		cfg.ProxyPort = ports[0]
		cfg.PACMode = "system"
		cfg.Components.BrowserPAC = true
		cfg.EndpointURL = nodeA

		var stateMu sync.Mutex
		systemPACEnabled := false
		enteredQuery := make(chan struct{}, 1)
		releaseQuery := make(chan struct{})

		svc := &Service{
			dataDir:     t.TempDir(),
			cfg:         cfg,
			mgr:         engine.NewManager(),
			logs:        NewLogBuffer("", 64),
			failedNodes: make(map[string]time.Time),
			stopCh:      make(chan struct{}),
			detectVPNFn: func() string { return "" },
			findHappFn:  func(...string) happ.HappDiscovery { return happ.HappDiscovery{} },
			querySystemPACFn: func(int) pac.SystemPACState {
				select {
				case enteredQuery <- struct{}{}:
				default:
				}
				<-releaseQuery
				return pac.SystemPACState{}
			},
			ensureSystemPACFn: func(string, string, int) (bool, error) {
				stateMu.Lock()
				systemPACEnabled = true
				stateMu.Unlock()
				return true, nil
			},
			restoreSystemPACFn: func(string, int) error {
				stateMu.Lock()
				systemPACEnabled = false
				stateMu.Unlock()
				return nil
			},
		}
		svc.pacSrvStarted.Store(true)
		defer svc.mgr.Stop()

		if err := svc.startProxyFromConfig(); err != nil {
			t.Fatalf("startProxyFromConfig failed: %v", err)
		}

		ensureDone := make(chan struct{})
		go func() {
			defer close(ensureDone)
			svc.ensureBrowserPAC()
		}()
		<-enteredQuery

		exitDone := make(chan struct{})
		go func() {
			defer close(exitDone)
			svc.markStopping()
			svc.mgr.Stop()
			svc.restoreSystemPACOnExit()
		}()
		time.Sleep(20 * time.Millisecond)
		close(releaseQuery)

		<-ensureDone
		<-exitDone

		stateMu.Lock()
		enabledAfterExit := systemPACEnabled
		stateMu.Unlock()
		if enabledAfterExit {
			t.Fatal("System PAC must remain disabled after shutdown even when racing with ensureBrowserPAC")
		}

		if svc.ensureBrowserPAC() {
			t.Fatal("ensureBrowserPAC must be a no-op once service is stopping")
		}
		stateMu.Lock()
		enabledAfterLateCall := systemPACEnabled
		stateMu.Unlock()
		if enabledAfterLateCall {
			t.Fatal("late ensureBrowserPAC after shutdown must not re-enable System PAC")
		}
	})

	t.Run("reload system to browser wins over concurrent ensureBrowserPAC", func(t *testing.T) {
		cfg := config.Default()
		cfg.Mode = "vless"
		cfg.ProxyPort = ports[0]
		cfg.PACMode = "system"
		cfg.Components.BrowserPAC = true
		cfg.EndpointURL = nodeA

		nextCfg := cfg
		nextCfg.PACMode = "browser"

		var stateMu sync.Mutex
		systemPACEnabled := false
		enteredQuery := make(chan struct{}, 1)
		releaseQuery := make(chan struct{})

		svc := &Service{
			dataDir:      t.TempDir(),
			cfg:          cfg,
			mgr:          engine.NewManager(),
			logs:         NewLogBuffer("", 64),
			failedNodes:  make(map[string]time.Time),
			stopCh:       make(chan struct{}),
			detectVPNFn:  func() string { return "" },
			findHappFn:   func(...string) happ.HappDiscovery { return happ.HappDiscovery{} },
			loadConfigFn: func() (config.Config, error) { return nextCfg, nil },
			querySystemPACFn: func(int) pac.SystemPACState {
				select {
				case enteredQuery <- struct{}{}:
				default:
				}
				<-releaseQuery
				return pac.SystemPACState{}
			},
			ensureSystemPACFn: func(string, string, int) (bool, error) {
				stateMu.Lock()
				systemPACEnabled = true
				stateMu.Unlock()
				return true, nil
			},
			restoreSystemPACFn: func(string, int) error {
				stateMu.Lock()
				systemPACEnabled = false
				stateMu.Unlock()
				return nil
			},
		}
		svc.pacSrvStarted.Store(true)
		defer svc.mgr.Stop()

		if err := svc.startProxyFromConfig(); err != nil {
			t.Fatalf("startProxyFromConfig failed: %v", err)
		}

		ensureDone := make(chan struct{})
		go func() {
			defer close(ensureDone)
			svc.ensureBrowserPAC()
		}()
		<-enteredQuery

		reloadDone := make(chan error, 1)
		go func() {
			reloadDone <- svc.reloadConfigCtx(context.Background())
		}()
		time.Sleep(20 * time.Millisecond)
		close(releaseQuery)

		<-ensureDone
		if err := <-reloadDone; err != nil {
			t.Fatalf("reloadConfigCtx failed: %v", err)
		}
		stateMu.Lock()
		enabled := systemPACEnabled
		stateMu.Unlock()
		if enabled {
			t.Fatal("System PAC must not remain enabled after switching system -> browser")
		}
	})
}

func TestLaunchUserAppRefusesElevatedFallback(t *testing.T) {
	var directCalls int
	var balloonTitle, balloonBody string
	logs := NewLogBuffer("", 32)

	svc := &Service{
		logs:         logs,
		isElevatedFn: func() bool { return true },
		deElevatedStartFn: func(bool, string, ...string) error {
			return errors.New("token unavailable")
		},
		directStartFn: func(bool, string, ...string) error {
			directCalls++
			return nil
		},
		balloonFn: func(title, body string) {
			balloonTitle = title
			balloonBody = body
		},
	}

	svc.launchUserApp(false, "rundll32.exe", "url.dll,FileProtocolHandler", "https://gemini.google.com/app")
	if directCalls != 0 {
		t.Fatalf("elevated launchUserApp must refuse direct fallback on de-elevation failure, got %d calls", directCalls)
	}
	if balloonTitle == "" || !strings.Contains(balloonBody, "rundll32.exe") {
		t.Fatalf("expected tray balloon on de-elevation failure, got title=%q body=%q", balloonTitle, balloonBody)
	}
	entries, _ := logs.Since(0)
	foundWarn := false
	for _, e := range entries {
		if e.Level == "WARN" && strings.Contains(e.Msg, "rundll32.exe") {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Fatalf("expected WARN log for refused elevated launch, got %+v", entries)
	}

	svc.isElevatedFn = func() bool { return false }
	svc.launchUserApp(false, "rundll32.exe", "url.dll,FileProtocolHandler", "https://gemini.google.com/app")
	if directCalls != 1 {
		t.Fatalf("non-elevated launchUserApp should start directly, got %d calls", directCalls)
	}
}

func TestSwitchNodeSmartDNSToVLESSEnablesTUN(t *testing.T) {
	cfg := config.Default()
	cfg.Mode = "smartdns"
	cfg.SmartDNSURL = "smartdns://1.1.1.1"
	cfg.Components.VPNTun = true
	cfg.VPNMode = engine.VPNModeRUBlocked

	var gotOpts []engine.VPNOptions
	var gotKinds []happ.Kind

	svc := &Service{
		dataDir:     t.TempDir(),
		cfg:         cfg,
		mgr:         engine.NewManager(),
		logs:        NewLogBuffer("", 64),
		failedNodes: make(map[string]time.Time),
		stopCh:      make(chan struct{}),
		startEngineFn: func(ep happ.Endpoint, _ int, vpn engine.VPNOptions) error {
			gotKinds = append(gotKinds, ep.Kind)
			gotOpts = append(gotOpts, vpn)
			return nil
		},
	}

	vlessURL := "vless://11111111-2222-3333-4444-555555555555@tun-vless.example.com:443?security=tls"
	if _, err := svc.switchNodeCtx(context.Background(), vlessURL, true); err != nil {
		t.Fatalf("switchNodeCtx(smartdns -> vless) failed: %v", err)
	}
	if len(gotOpts) != 1 || gotKinds[0] != happ.KindVLESS || !gotOpts[0].Enabled || gotOpts[0].Mode != engine.VPNModeRUBlocked {
		t.Fatalf("expected TUN enabled immediately on SmartDNS -> VLESS switch, got kinds=%v opts=%+v", gotKinds, gotOpts)
	}

	if _, err := svc.switchNodeCtx(context.Background(), "smartdns://1.1.1.1", true); err != nil {
		t.Fatalf("switchNodeCtx(vless -> smartdns) failed: %v", err)
	}
	if len(gotOpts) != 2 || gotKinds[1] != happ.KindSmartDNS || gotOpts[1].Enabled {
		t.Fatalf("expected TUN disabled on switch to SmartDNS, got kinds=%v opts=%+v", gotKinds, gotOpts)
	}

	if _, err := svc.switchNodeCtx(context.Background(), "socks5://127.0.0.1:1080", true); err != nil {
		t.Fatalf("switchNodeCtx(smartdns -> upstream) failed: %v", err)
	}
	if len(gotOpts) != 3 || gotKinds[2] != happ.KindUpstream || !gotOpts[2].Enabled {
		t.Fatalf("expected TUN enabled immediately on SmartDNS -> upstream switch, got kinds=%v opts=%+v", gotKinds, gotOpts)
	}
}

func TestReloadConfigKeepsOldProxyPortOnFailureAndRestoresSystemPAC(t *testing.T) {
	ports, err := engine.ReserveLoopbackPorts(2)
	if err != nil {
		t.Fatal(err)
	}
	nodeA := "vless://11111111-2222-3333-4444-555555555555@reload-port.example.com:443?security=tls"

	pacSrv := pac.NewServer(0, "127.0.0.1", ports[0], "tok", func() bool { return true }, pac.ControlHooks{})
	if err := pacSrv.Start(); err != nil {
		t.Fatalf("pacSrv.Start failed: %v", err)
	}
	defer pacSrv.Stop()
	livePACPort := pacSrv.Port()

	cfg := config.Default()
	cfg.Mode = "vless"
	cfg.ProxyPort = ports[0]
	cfg.PACPort = livePACPort
	cfg.PACMode = "system"
	cfg.Components.BrowserPAC = true
	cfg.EndpointURL = nodeA

	var nextCfg config.Config
	var restoredPorts []int

	svc := &Service{
		dataDir:     t.TempDir(),
		cfg:         cfg,
		mgr:         engine.NewManager(),
		pacSrv:      pacSrv,
		logs:        NewLogBuffer("", 64),
		failedNodes: make(map[string]time.Time),
		stopCh:      make(chan struct{}),
		detectVPNFn: func() string { return "" },
		findHappFn:  func(...string) happ.HappDiscovery { return happ.HappDiscovery{} },
		loadConfigFn: func() (config.Config, error) {
			return nextCfg, nil
		},
		querySystemPACFn:  func(int) pac.SystemPACState { return pac.SystemPACState{OurPACActive: true} },
		ensureSystemPACFn: func(string, string, int) (bool, error) { return false, nil },
		restoreSystemPACFn: func(_ string, p int) error {
			restoredPorts = append(restoredPorts, p)
			return nil
		},
	}
	svc.pacSrvStarted.Store(true)
	defer svc.mgr.Stop()

	if err := svc.startProxyFromConfig(); err != nil {
		t.Fatalf("startProxyFromConfig failed: %v", err)
	}

	nextCfg = cfg
	nextCfg.Mode = "upstream"
	nextCfg.EndpointURL = "not-a-valid-upstream"
	nextCfg.ProxyPort = ports[1]
	if err := svc.reloadConfigCtx(context.Background()); err == nil {
		t.Fatal("expected reloadConfigCtx to fail on invalid upstream endpoint")
	}

	w := httptest.NewRecorder()
	pacSrv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/proxy.pac", nil))
	wantDirective := fmt.Sprintf("PROXY 127.0.0.1:%d; DIRECT", ports[0])
	if !strings.Contains(w.Body.String(), wantDirective) {
		t.Fatalf("failed reload must keep pacSrv pointing to running port %d, got:\n%s", ports[0], w.Body.String())
	}

	svc.mu.Lock()
	svc.cfg = cfg
	svc.mu.Unlock()
	nextCfg = cfg
	nextCfg.PACPort = 29999
	nextCfg.Components.BrowserPAC = false
	if err := svc.reloadConfigCtx(context.Background()); err != nil {
		t.Fatalf("reloadConfigCtx(BrowserPAC=false) failed: %v", err)
	}
	if len(restoredPorts) != 1 || restoredPorts[0] != livePACPort {
		t.Fatalf("expected RestoreSystemPAC with live pacSrv port %d when BrowserPAC=false, got %v", livePACPort, restoredPorts)
	}

	svc.mu.Lock()
	svc.cfg = cfg
	svc.mu.Unlock()
	nextCfg = cfg
	nextCfg.PACPort = 29998
	nextCfg.Components.BrowserPAC = true
	nextCfg.Components.VPNTun = true
	nextCfg.VPNMode = engine.VPNModeGlobal
	svc.startEngineFn = func(happ.Endpoint, int, engine.VPNOptions) error { return nil }
	if err := svc.reloadConfigCtx(context.Background()); err != nil {
		t.Fatalf("reloadConfigCtx(Global TUN) failed: %v", err)
	}
	if len(restoredPorts) != 2 || restoredPorts[1] != livePACPort {
		t.Fatalf("expected RestoreSystemPAC with live pacSrv port %d when enabling Global TUN, got %v", livePACPort, restoredPorts)
	}

	svc.mu.Lock()
	svc.cfg = cfg
	svc.mu.Unlock()
	nextCfg = cfg
	nextCfg.PACPort = 29997
	nextCfg.Components.BrowserPAC = true
	nextCfg.Components.VPNTun = true
	nextCfg.VPNMode = engine.VPNModeRUBlocked
	if err := svc.reloadConfigCtx(context.Background()); err != nil {
		t.Fatalf("reloadConfigCtx(RUBlocked TUN) failed: %v", err)
	}
	if len(restoredPorts) != 3 || restoredPorts[2] != livePACPort {
		t.Fatalf("expected RestoreSystemPAC with live pacSrv port %d when enabling RUBlocked TUN, got %v", livePACPort, restoredPorts)
	}
}

func TestWithStopContextCancelsOnShutdown(t *testing.T) {
	svc := &Service{stopCh: make(chan struct{})}
	ctx, cancel := svc.withStopContext(context.Background())
	defer cancel()

	svc.markStopping()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("withStopContext must cancel immediately when markStopping closes stopCh")
	}

	ctxAlreadyStopped, cancel2 := svc.withStopContext(context.Background())
	defer cancel2()
	if ctxAlreadyStopped.Err() == nil {
		t.Fatal("withStopContext on already-stopped Service must return canceled context")
	}
}

func TestPersistConfigPatchVsReloadAndUnconditionalExitPACRestore(t *testing.T) {
	nodeA := "vless://11111111-2222-3333-4444-555555555555@patch-a.example.com:443?security=tls"
	nodeB := "vless://11111111-2222-3333-4444-555555555555@patch-b.example.com:443?security=tls"

	t.Run("unapplied disk PACMode change preserved for reloadConfigCtx", func(t *testing.T) {
		dir := t.TempDir()
		cfg := config.Default()
		cfg.Mode = "vless"
		cfg.PACMode = "system"
		cfg.Components.BrowserPAC = true
		cfg.EndpointURL = nodeA
		if err := config.SaveToDir(dir, cfg); err != nil {
			t.Fatal(err)
		}

		guiDisk := cfg
		guiDisk.PACMode = "browser"
		if err := config.SaveToDir(dir, guiDisk); err != nil {
			t.Fatal(err)
		}

		var restoreCalls int
		svc := &Service{
			dataDir:       dir,
			cfg:           cfg,
			mgr:           engine.NewManager(),
			logs:          NewLogBuffer("", 64),
			failedNodes:   make(map[string]time.Time),
			stopCh:        make(chan struct{}),
			detectVPNFn:   func() string { return "" },
			findHappFn:    func(...string) happ.HappDiscovery { return happ.HappDiscovery{} },
			startEngineFn: func(happ.Endpoint, int, engine.VPNOptions) error { return nil },
			restoreSystemPACFn: func(string, int) error {
				restoreCalls++
				return nil
			},
		}

		svc.persistConfigPatch(func(c *config.Config) {
			c.EndpointURL = nodeB
		})

		if svc.cfg.PACMode != "system" {
			t.Fatalf("persistConfigPatch must keep s.cfg.PACMode=%q until reload, got %q", "system", svc.cfg.PACMode)
		}
		onDisk, err := config.LoadFromDir(dir)
		if err != nil {
			t.Fatalf("LoadFromDir failed: %v", err)
		}
		if onDisk.PACMode != "browser" || onDisk.EndpointURL != nodeB {
			t.Fatalf("expected disk PACMode=browser and EndpointURL=%q, got PACMode=%q EndpointURL=%q", nodeB, onDisk.PACMode, onDisk.EndpointURL)
		}

		if err := svc.reloadConfigCtx(context.Background()); err != nil {
			t.Fatalf("reloadConfigCtx failed: %v", err)
		}
		if restoreCalls != 1 {
			t.Fatalf("expected reloadConfigCtx to restore System PAC on system -> browser transition, got %d calls", restoreCalls)
		}
		if svc.cfg.PACMode != "browser" {
			t.Fatalf("expected s.cfg.PACMode=browser after reload, got %q", svc.cfg.PACMode)
		}
	})

	t.Run("LoadFromDir failure aborts disk write", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, config.ConfigFileName)
		const corrupt = "{not valid json"
		if err := os.WriteFile(cfgPath, []byte(corrupt), 0644); err != nil {
			t.Fatal(err)
		}

		cfg := config.Default()
		cfg.EndpointURL = nodeA
		logs := NewLogBuffer("", 32)
		svc := &Service{
			dataDir: dir,
			cfg:     cfg,
			logs:    logs,
		}

		svc.persistConfigPatch(func(c *config.Config) {
			c.EndpointURL = nodeB
		})

		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(raw) != corrupt {
			t.Fatalf("persistConfigPatch must abort disk write on LoadFromDir error; got file %q", string(raw))
		}
		if svc.cfg.EndpointURL != nodeB {
			t.Fatalf("expected in-memory patch applied even when disk write aborted, got %q", svc.cfg.EndpointURL)
		}
		entries, _ := logs.Since(0)
		foundWarn := false
		for _, e := range entries {
			if e.Level == "WARN" {
				foundWarn = true
				break
			}
		}
		if !foundWarn {
			t.Fatalf("expected WARN log on aborted persistConfigPatch, got %+v", entries)
		}
	})

	t.Run("restoreSystemPACOnExit runs regardless of s.cfg.PACMode", func(t *testing.T) {
		cfg := config.Default()
		cfg.PACMode = "browser"
		var calls int
		svc := &Service{
			dataDir: t.TempDir(),
			cfg:     cfg,
			restoreSystemPACFn: func(string, int) error {
				calls++
				return nil
			},
		}
		svc.restoreSystemPACOnExit()
		if calls != 1 {
			t.Fatalf("expected restoreSystemPACOnExit to call RestoreSystemPAC even in browser PACMode, got %d", calls)
		}
	})
}

func TestHandleEndSessionRestoresPACBeforeStopAndBoundsTimeout(t *testing.T) {
	var restoreCalled atomic.Bool
	var stopSawRestore atomic.Bool
	var iconDeleted atomic.Bool
	releaseStop := make(chan struct{})
	defer close(releaseStop)

	svc := &Service{
		dataDir: t.TempDir(),
		stopCh:  make(chan struct{}),
		restoreSystemPACFn: func(string, int) error {
			restoreCalled.Store(true)
			return nil
		},
		notifyIconFn: func(action uint32, _ *notifyIconDataW) {
			if action == nimDelete {
				iconDeleted.Store(true)
			}
		},
	}
	svc.hwnd.Store(0x4242)

	start := time.Now()
	svc.handleEndSession(60*time.Millisecond, func() {
		stopSawRestore.Store(restoreCalled.Load())
		<-releaseStop
	})
	elapsed := time.Since(start)

	if !restoreCalled.Load() || !stopSawRestore.Load() {
		t.Fatalf("expected restoreSystemPACOnExit to run before stop work (restored=%v sawBeforeStop=%v)", restoreCalled.Load(), stopSawRestore.Load())
	}
	if !iconDeleted.Load() || svc.hwnd.Load() != 0 || !svc.isStopping() {
		t.Fatalf("expected icon deleted, hwnd=0, stopping=true; got deleted=%v hwnd=%x stopping=%v", iconDeleted.Load(), svc.hwnd.Load(), svc.isStopping())
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("handleEndSession must bound hanging stop work, took %v", elapsed)
	}
}

func TestResolveSmartDNSAutoSingleFailedNodeWithEmptyExclude(t *testing.T) {
	presets := happ.SmartDNSPresets()
	if len(presets) < 2 {
		t.Skipf("need at least 2 SmartDNS presets, got %d", len(presets))
	}

	t.Run("skips single failed node when exclude is empty", func(t *testing.T) {
		var probed []string
		svc := &Service{
			failedNodes: map[string]time.Time{
				presets[0].URL: time.Now(),
			},
			probeSmartDNSFn: func(_ context.Context, nodes []happ.Endpoint) ([]engine.SmartDNSProbeResult, error) {
				out := make([]engine.SmartDNSProbeResult, 0, len(nodes))
				for _, n := range nodes {
					probed = append(probed, n.Raw)
					out = append(out, engine.SmartDNSProbeResult{
						Endpoint:  n,
						Name:      n.Name,
						URL:       n.Raw,
						Score:     4,
						LatencyMs: 20,
					})
				}
				return out, nil
			},
		}

		ep, err := svc.resolveSmartDNSAuto(context.Background(), "", svc.activeFailedNodes())
		if err != nil {
			t.Fatalf("resolveSmartDNSAuto failed: %v", err)
		}
		if strings.EqualFold(ep.Raw, presets[0].URL) {
			t.Fatalf("failed node %q must not be returned when exclude is empty (probed=%v)", presets[0].URL, probed)
		}
		for _, p := range probed {
			if strings.EqualFold(p, presets[0].URL) {
				t.Fatalf("failed node %q must not be probed when exclude is empty (probed=%v)", presets[0].URL, probed)
			}
		}
	})

	t.Run("nil probeSmartDNSFn still honors failed set without fast-path bypass", func(t *testing.T) {
		failed := make(map[string]bool, len(presets))
		for _, pr := range presets {
			failed[pr.URL] = true
		}
		svc := &Service{}
		_, err := svc.resolveSmartDNSAuto(context.Background(), "", failed)
		if err == nil || !strings.Contains(err.Error(), "исключены") {
			t.Fatalf("expected all-excluded error without network probe, got %v", err)
		}
	})
}

func TestRunAndInstallUpdateElevationGuardAndStopAfterDownload(t *testing.T) {
	t.Run("blocked when elevation required", func(t *testing.T) {
		var dlCalls, applyCalls atomic.Int32
		var balloonTitle, balloonBody string
		logs := NewLogBuffer("", 32)

		svc := &Service{
			selfExe:      `C:\Program Files\GravProxy\GravProxy.exe`,
			cfg:          config.Default(),
			logs:         logs,
			stopCh:       make(chan struct{}),
			isElevatedFn: func() bool { return false },
			availUpd: &updater.ReleaseInfo{
				Tag:            "v9.9.9",
				ExpectedSHA256: "abc",
			},
			checkUpdateElevFn: func(exe string, elevated bool) error {
				if elevated {
					t.Fatal("expected elevated=false")
				}
				return errors.New("нужны права администратора")
			},
			downloadUpdateFn: func(context.Context, *updater.ReleaseInfo, string) (string, error) {
				dlCalls.Add(1)
				return "", nil
			},
			applyUpdateFn: func(string, string) error {
				applyCalls.Add(1)
				return nil
			},
			balloonFn: func(title, body string) {
				balloonTitle = title
				balloonBody = body
			},
		}

		svc.runAndInstallUpdate()
		if dlCalls.Load() != 0 || applyCalls.Load() != 0 {
			t.Fatalf("elevation check failure must abort before download/apply, got dl=%d apply=%d", dlCalls.Load(), applyCalls.Load())
		}
		if balloonTitle == "" || !strings.Contains(balloonBody, "администратора") {
			t.Fatalf("expected admin balloon, got title=%q body=%q", balloonTitle, balloonBody)
		}
	})

	t.Run("stopping after download deletes file and skips apply", func(t *testing.T) {
		tmpFile := filepath.Join(t.TempDir(), "update.exe")
		if err := os.WriteFile(tmpFile, []byte("MZ"), 0644); err != nil {
			t.Fatal(err)
		}
		var applyCalls atomic.Int32
		svc := &Service{
			cfg:    config.Default(),
			stopCh: make(chan struct{}),
			availUpd: &updater.ReleaseInfo{
				Tag:            "v9.9.9",
				ExpectedSHA256: "abc",
			},
			checkUpdateElevFn: func(string, bool) error { return nil },
			applyUpdateFn: func(string, string) error {
				applyCalls.Add(1)
				return nil
			},
			balloonFn: func(string, string) {},
		}
		svc.downloadUpdateFn = func(context.Context, *updater.ReleaseInfo, string) (string, error) {
			svc.markStopping()
			return tmpFile, nil
		}

		svc.runAndInstallUpdate()
		if applyCalls.Load() != 0 {
			t.Fatalf("applyUpdate must not run after stop, got %d calls", applyCalls.Load())
		}
		if _, err := os.Stat(tmpFile); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected downloaded file to be removed when stopping, stat err=%v", err)
		}
	})
}

func TestRecoverProxyRebindsTUNOnPhysicalIfaceChangeWithoutBan(t *testing.T) {
	ports, err := engine.ReserveLoopbackPorts(1)
	if err != nil {
		t.Fatal(err)
	}
	nodeA := "vless://11111111-2222-3333-4444-555555555555@tun-rebind.example.com:443?security=tls"
	cfg := config.Default()
	cfg.Mode = "vless"
	cfg.ProxyPort = ports[0]
	cfg.EndpointURL = nodeA
	cfg.Components.VPNTun = true
	cfg.VPNMode = engine.VPNModeRUBlocked

	activePhys := "Ethernet"
	defaultPhys := "Ethernet"

	svc := &Service{
		dataDir:            t.TempDir(),
		cfg:                cfg,
		mgr:                engine.NewManager(),
		logs:               NewLogBuffer("", 64),
		failedNodes:        make(map[string]time.Time),
		stopCh:             make(chan struct{}),
		detectVPNFn:        func() string { return "" },
		findHappFn:         func(...string) happ.HappDiscovery { return happ.HappDiscovery{} },
		isElevatedFn:       func() bool { return false },
		activePhysIfaceFn:  func() string { return activePhys },
		defaultPhysIfaceFn: func() string { return defaultPhys },
	}
	defer svc.mgr.Stop()

	if err := svc.startProxyFromConfig(); err != nil {
		t.Fatalf("startProxyFromConfig failed: %v", err)
	}

	var rebindCount int
	var rebindEp happ.Endpoint
	var rebindVPN engine.VPNOptions
	svc.startEngineFn = func(ep happ.Endpoint, _ int, vpn engine.VPNOptions) error {
		rebindCount++
		rebindEp = ep
		rebindVPN = vpn
		activePhys = defaultPhys
		return nil
	}

	defaultPhys = "Wi-Fi"
	svc.recoverProxy("Смена сети")

	if rebindCount != 1 {
		t.Fatalf("expected 1 TUN rebind restart on physical adapter change, got %d", rebindCount)
	}
	if rebindEp.Raw != nodeA || !rebindVPN.Enabled {
		t.Fatalf("expected rebind on same node %q with TUN enabled, got raw=%q vpn=%+v", nodeA, rebindEp.Raw, rebindVPN)
	}
	if len(svc.activeFailedNodes()) != 0 {
		t.Fatalf("physical adapter change must not ban current node in failedNodes: %v", svc.activeFailedNodes())
	}
}

func TestAcquireRecoverUnblocksOnContextCancel(t *testing.T) {
	svc := &Service{}
	if err := svc.acquireRecover(context.Background()); err != nil {
		t.Fatalf("initial acquireRecover failed: %v", err)
	}
	defer svc.releaseRecover()

	tCtx, tCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer tCancel()
	start := time.Now()
	err := svc.acquireRecover(tCtx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	if time.Since(start) >= 500*time.Millisecond {
		t.Fatalf("acquireRecover took too long to unblock: %v", time.Since(start))
	}

	cCtx, cCancel := context.WithCancel(context.Background())
	cCancel()
	if err := svc.reloadConfigCtx(cCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("reloadConfigCtx expected context.Canceled, got %v", err)
	}
	if _, err := svc.togglePauseCtx(cCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("togglePauseCtx expected context.Canceled, got %v", err)
	}
	if err := svc.failoverOrRepickCtx(cCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("failoverOrRepickCtx expected context.Canceled, got %v", err)
	}
	if _, err := svc.switchNodeCtx(cCtx, "", false); !errors.Is(err, context.Canceled) {
		t.Fatalf("switchNodeCtx expected context.Canceled, got %v", err)
	}
}

func TestStartupPauseRaceSkipsAutoStart(t *testing.T) {
	nodeA := "vless://11111111-2222-3333-4444-555555555555@startup-pause.example.com:443?security=tls"
	cfg := config.Default()
	cfg.Mode = "vless"
	cfg.EndpointURL = nodeA

	var startCalls atomic.Int32
	svc := &Service{
		dataDir:     t.TempDir(),
		cfg:         cfg,
		mgr:         engine.NewManager(),
		logs:        NewLogBuffer("", 64),
		failedNodes: make(map[string]time.Time),
		stopCh:      make(chan struct{}),
		detectVPNFn: func() string { return "" },
		findHappFn:  func(...string) happ.HappDiscovery { return happ.HappDiscovery{} },
		startEngineFn: func(happ.Endpoint, int, engine.VPNOptions) error {
			startCalls.Add(1)
			return nil
		},
	}

	if err := svc.acquireRecover(context.Background()); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.runStartupProxy(context.Background())
	}()

	time.Sleep(25 * time.Millisecond)
	svc.paused.Store(true)
	svc.releaseRecover()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runStartupProxy did not finish within 2s")
	}

	if startCalls.Load() != 0 {
		t.Fatalf("startup auto-start must be skipped when paused during startup, got %d starts", startCalls.Load())
	}
	if !svc.paused.Load() {
		t.Fatal("paused flag must remain true")
	}
	svc.mu.Lock()
	info := svc.activeInfo
	svc.mu.Unlock()
	if info != "Приостановлено" {
		t.Fatalf("expected activeInfo=%q, got %q", "Приостановлено", info)
	}
}

func TestTrayIconConcurrentUpdatesAndRemoveRaceFree(t *testing.T) {
	var inCall atomic.Int32
	var maxConcurrent atomic.Int32
	var deleted atomic.Bool
	var modifyAfterDelete atomic.Int32

	svc := &Service{
		stopCh: make(chan struct{}),
		notifyIconFn: func(action uint32, _ *notifyIconDataW) {
			cur := inCall.Add(1)
			defer inCall.Add(-1)
			for {
				prev := maxConcurrent.Load()
				if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(50 * time.Microsecond)
			switch action {
			case nimDelete:
				deleted.Store(true)
			case nimModify:
				if deleted.Load() {
					modifyAfterDelete.Add(1)
				}
			}
		},
	}
	svc.hwnd.Store(0x1234)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				svc.updateTrayTooltip(fmt.Sprintf("tip-%d-%d", id, j))
				svc.showBalloon("title", fmt.Sprintf("body-%d-%d", id, j))
			}
		}(i)
	}

	time.Sleep(2 * time.Millisecond)
	svc.removeTrayIcon()
	wg.Wait()

	if !deleted.Load() {
		t.Fatal("expected nimDelete to be called")
	}
	if maxConcurrent.Load() != 1 {
		t.Fatalf("Shell_NotifyIconW calls must be serialized, saw max concurrency %d", maxConcurrent.Load())
	}
	if modifyAfterDelete.Load() != 0 {
		t.Fatalf("saw %d nimModify calls after nimDelete", modifyAfterDelete.Load())
	}
}

func TestRecoverProxyVPNOffRespectsBackoffAndDoesNotBanDirectVPN(t *testing.T) {
	ports, err := engine.ReserveLoopbackPorts(1)
	if err != nil {
		t.Fatal(err)
	}
	badNode := "vless://11111111-2222-3333-4444-555555555555@bad-vpn-off.example.com:443?security=tls"
	goodNode := "vless://11111111-2222-3333-4444-555555555555@good-vpn-off.example.com:443?security=tls"
	subPayload := fmt.Sprintf("%s#Bad\n%s#Good\n", badNode, goodNode)

	cfg := config.Default()
	cfg.Mode = "vless"
	cfg.ProxyPort = ports[0]
	cfg.EndpointURL = badNode
	cfg.SubscriptionURL = "https://sub.example.test/sub"

	vpnName := "Blook"
	var fetchCalls atomic.Int32

	svc := &Service{
		dataDir:          t.TempDir(),
		cfg:              cfg,
		mgr:              engine.NewManager(),
		logs:             NewLogBuffer("", 64),
		failedNodes:      make(map[string]time.Time),
		stopCh:           make(chan struct{}),
		retryDelay:       5 * time.Millisecond,
		detectVPNFn:      func() string { return vpnName },
		checkDirectVPNFn: func(context.Context) (bool, string) { return true, "Finland (allowed)" },
		findHappFn:       func(...string) happ.HappDiscovery { return happ.HappDiscovery{} },
		checkInternetFn:  func(context.Context) bool { return true },
		fetchSubFn: func(context.Context, string) happ.SubscriptionResult {
			fetchCalls.Add(1)
			return happ.SubscriptionResult{Nodes: happ.ExtractAllVless(subPayload)}
		},
		probeVlessFn: func(_ context.Context, nodes []happ.Endpoint) ([]engine.VlessProbeResult, error) {
			var out []engine.VlessProbeResult
			for _, n := range nodes {
				if n.Raw == goodNode {
					out = append(out, engine.VlessProbeResult{Endpoint: n, Reachable: true, GoogleClean: true})
				}
			}
			return out, nil
		},
	}
	defer svc.mgr.Stop()

	if err := svc.startProxyFromConfig(); err != nil {
		t.Fatalf("startProxyFromConfig failed: %v", err)
	}
	ep, _, running, _ := svc.mgr.Active()
	if !running || ep.Kind != happ.KindDirect {
		t.Fatalf("expected active KindDirect, got running=%v kind=%s", running, ep.Kind)
	}

	vpnName = ""
	svc.mu.Lock()
	svc.recoverFailures = 2
	svc.lastRecoverFail = time.Now()
	svc.mu.Unlock()

	svc.recoverProxy("Плановая проверка")
	if fetchCalls.Load() != 0 {
		t.Fatalf("VPN-off branch must respect recoverBackoff, got %d fetch calls", fetchCalls.Load())
	}

	svc.resetRecoverBackoff()
	var startedRaw []string
	svc.startEngineFn = func(ep happ.Endpoint, _ int, _ engine.VPNOptions) error {
		startedRaw = append(startedRaw, ep.Raw)
		if ep.Raw == badNode {
			return errors.New("primary node unreachable")
		}
		return nil
	}

	svc.recoverProxy("Плановая проверка")
	if len(startedRaw) < 2 || startedRaw[len(startedRaw)-1] != goodNode {
		t.Fatalf("expected fallback from badNode to goodNode after VPN disconnect, got starts=%v", startedRaw)
	}
	if svc.activeFailedNodes()["direct://system-vpn"] {
		t.Fatal("normal external VPN disconnect must not ban direct://system-vpn in failedNodes")
	}
}

func TestSwitchNodeSmartDNSToGlobalTUNRestoresSystemPACAndResolveSystemExe(t *testing.T) {
	cfg := config.Default()
	cfg.Mode = "smartdns"
	cfg.SmartDNSURL = "smartdns://1.1.1.1"
	cfg.PACMode = "system"
	cfg.Components.BrowserPAC = true
	cfg.Components.VPNTun = true
	cfg.VPNMode = engine.VPNModeGlobal

	var restoreCalls int
	svc := &Service{
		dataDir:       t.TempDir(),
		cfg:           cfg,
		mgr:           engine.NewManager(),
		logs:          NewLogBuffer("", 64),
		failedNodes:   make(map[string]time.Time),
		stopCh:        make(chan struct{}),
		startEngineFn: func(happ.Endpoint, int, engine.VPNOptions) error { return nil },
		restoreSystemPACFn: func(string, int) error {
			restoreCalls++
			return nil
		},
	}

	vlessURL := "vless://11111111-2222-3333-4444-555555555555@global-tun.example.com:443?security=tls"
	if _, err := svc.switchNodeCtx(context.Background(), vlessURL, true); err != nil {
		t.Fatalf("switchNodeCtx(smartdns -> Global TUN) failed: %v", err)
	}
	if restoreCalls != 1 {
		t.Fatalf("expected RestoreSystemPAC when switching smartdns -> Global TUN, got %d calls", restoreCalls)
	}

	sysDir, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatalf("GetSystemDirectory failed: %v", err)
	}
	for _, name := range []string{"cmd.exe", "rundll32.exe"} {
		got := resolveSystemExe(name)
		want := filepath.Join(sysDir, name)
		if !strings.EqualFold(got, want) {
			t.Fatalf("resolveSystemExe(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestIsBrowserPACCoveredByTUN(t *testing.T) {
	cases := []struct {
		name    string
		vpnTun  bool
		mode    string
		vpnMode string
		want    bool
	}{
		{name: "vless ru-blocked", vpnTun: true, mode: "vless", vpnMode: engine.VPNModeRUBlocked, want: true},
		{name: "vless global", vpnTun: true, mode: "vless", vpnMode: engine.VPNModeGlobal, want: true},
		{name: "upstream ru-blocked", vpnTun: true, mode: "upstream", vpnMode: engine.VPNModeRUBlocked, want: true},
		{name: "smartdns ru-blocked", vpnTun: true, mode: "smartdns", vpnMode: engine.VPNModeRUBlocked, want: false},
		{name: "smartdns global", vpnTun: true, mode: "smartdns", vpnMode: engine.VPNModeGlobal, want: false},
		{name: "tun disabled ru-blocked", vpnTun: false, mode: "vless", vpnMode: engine.VPNModeRUBlocked, want: false},
		{name: "tun disabled global", vpnTun: false, mode: "vless", vpnMode: engine.VPNModeGlobal, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.Mode = tc.mode
			cfg.VPNMode = tc.vpnMode
			cfg.Components.VPNTun = tc.vpnTun
			if got := isBrowserPACCoveredByTUN(cfg); got != tc.want {
				t.Fatalf("isBrowserPACCoveredByTUN(%+v) = %v, want %v", cfg, got, tc.want)
			}
		})
	}
}

func TestEnsureBrowserPACSkipsTUNWithoutFallback(t *testing.T) {
	ports, err := engine.ReserveLoopbackPorts(1)
	if err != nil {
		t.Fatal(err)
	}
	nodeA := "vless://11111111-2222-3333-4444-555555555555@tun-no-pac-fallback.example.com:443?security=tls"

	cfg := config.Default()
	cfg.Mode = "vless"
	cfg.ProxyPort = ports[0]
	cfg.PACMode = "system"
	cfg.Components.BrowserPAC = true
	cfg.Components.VPNTun = true
	cfg.VPNMode = engine.VPNModeRUBlocked
	cfg.EndpointURL = nodeA

	var queryCalls, ensureCalls int
	svc := &Service{
		dataDir:      t.TempDir(),
		cfg:          cfg,
		mgr:          engine.NewManager(),
		logs:         NewLogBuffer("", 64),
		failedNodes:  make(map[string]time.Time),
		stopCh:       make(chan struct{}),
		detectVPNFn:  func() string { return "" },
		findHappFn:   func(...string) happ.HappDiscovery { return happ.HappDiscovery{} },
		isElevatedFn: func() bool { return false },
		querySystemPACFn: func(int) pac.SystemPACState {
			queryCalls++
			return pac.SystemPACState{}
		},
		ensureSystemPACFn: func(string, string, int) (bool, error) {
			ensureCalls++
			return true, nil
		},
	}
	svc.pacSrvStarted.Store(true)
	defer svc.mgr.Stop()

	if err := svc.startProxyFromConfig(); err != nil {
		t.Fatalf("startProxyFromConfig failed: %v", err)
	}
	if !svc.mgr.Running() || svc.mgr.TUNActive() {
		t.Fatalf("expected running proxy without active TUN (non-elevated), got running=%v tun=%v", svc.mgr.Running(), svc.mgr.TUNActive())
	}

	if svc.ensureBrowserPAC() {
		t.Fatal("ensureBrowserPAC must skip System PAC in ru-blocked TUN even when TUN is not active")
	}
	if queryCalls != 0 || ensureCalls != 0 {
		t.Fatalf("expected no System PAC queries/writes in ru-blocked TUN, got query=%d ensure=%d", queryCalls, ensureCalls)
	}

	svc.mu.Lock()
	svc.cfg.VPNMode = engine.VPNModeGlobal
	svc.mu.Unlock()
	if svc.ensureBrowserPAC() {
		t.Fatal("ensureBrowserPAC must skip System PAC in global TUN even when TUN is not active")
	}
	if queryCalls != 0 || ensureCalls != 0 {
		t.Fatalf("expected no System PAC queries/writes in global TUN, got query=%d ensure=%d", queryCalls, ensureCalls)
	}

	svc.mu.Lock()
	svc.cfg.Components.VPNTun = false
	svc.mu.Unlock()
	if !svc.ensureBrowserPAC() || ensureCalls != 1 {
		t.Fatalf("expected ensureBrowserPAC to activate System PAC when VPNTun=false, ensureCalls=%d", ensureCalls)
	}

	svc.mu.Lock()
	svc.cfg.Components.VPNTun = true
	svc.cfg.Mode = "smartdns"
	svc.mu.Unlock()
	if !svc.ensureBrowserPAC() || ensureCalls != 2 {
		t.Fatalf("expected ensureBrowserPAC to activate System PAC in smartdns mode even if VPNTun=true, ensureCalls=%d", ensureCalls)
	}
}

func TestSwitchNodeSmartDNSToRUBlockedTUNRestoresSystemPAC(t *testing.T) {
	cfg := config.Default()
	cfg.Mode = "smartdns"
	cfg.SmartDNSURL = "smartdns://1.1.1.1"
	cfg.PACMode = "system"
	cfg.Components.BrowserPAC = true
	cfg.Components.YouTubePAC = true
	cfg.Components.VPNTun = true
	cfg.VPNMode = engine.VPNModeRUBlocked

	pacSrv := pac.NewServer(0, "127.0.0.1", cfg.ProxyPort, "tok", func() bool { return true }, pac.ControlHooks{})
	pacSrv.SetCustomDomains(pac.CustomDomainsForConfig(true))

	var restoreCalls int
	svc := &Service{
		dataDir:       t.TempDir(),
		cfg:           cfg,
		mgr:           engine.NewManager(),
		pacSrv:        pacSrv,
		logs:          NewLogBuffer("", 64),
		failedNodes:   make(map[string]time.Time),
		stopCh:        make(chan struct{}),
		startEngineFn: func(happ.Endpoint, int, engine.VPNOptions) error { return nil },
		restoreSystemPACFn: func(string, int) error {
			restoreCalls++
			return nil
		},
	}

	vlessURL := "vless://11111111-2222-3333-4444-555555555555@ru-blocked-tun.example.com:443?security=tls"
	if _, err := svc.switchNodeCtx(context.Background(), vlessURL, true); err != nil {
		t.Fatalf("switchNodeCtx(smartdns -> RUBlocked TUN) failed: %v", err)
	}
	if restoreCalls != 1 {
		t.Fatalf("expected RestoreSystemPAC when switching smartdns -> RUBlocked TUN, got %d calls", restoreCalls)
	}

	w := httptest.NewRecorder()
	pacSrv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/proxy.pac", nil))
	if strings.Contains(w.Body.String(), "youtube.com") {
		t.Fatalf("expected YouTube PAC custom domains to be cleared in RUBlocked TUN, got:\n%s", w.Body.String())
	}
}

func TestElevateVPNTarget(t *testing.T) {
	const (
		elevBin = `C:\Program Files\GravProxy\GravProxy.exe`
		userExe = `C:\Users\tester\Downloads\GravProxy.exe`
	)

	cases := []struct {
		name          string
		selfExe       string
		wantAutostart bool
		elevBin       string
		protected     map[string]bool
		wantExe       string
		wantArgs      []string
	}{
		{
			name:          "protected Program Files copy exists (autostart on)",
			selfExe:       userExe,
			wantAutostart: true,
			elevBin:       elevBin,
			protected:     map[string]bool{elevBin: true},
			wantExe:       elevBin,
			wantArgs:      []string{"--tray", "--replace"},
		},
		{
			name:          "protected Program Files copy exists (autostart off)",
			selfExe:       userExe,
			wantAutostart: false,
			elevBin:       elevBin,
			protected:     map[string]bool{elevBin: true},
			wantExe:       elevBin,
			wantArgs:      []string{"--tray", "--replace"},
		},
		{
			name:          "selfExe is already protected",
			selfExe:       `C:\Program Files\Custom\GravProxy.exe`,
			wantAutostart: true,
			elevBin:       elevBin,
			protected:     map[string]bool{`C:\Program Files\Custom\GravProxy.exe`: true},
			wantExe:       `C:\Program Files\Custom\GravProxy.exe`,
			wantArgs:      []string{"--tray", "--replace"},
		},
		{
			name:          "not installed in Program Files (autostart on)",
			selfExe:       userExe,
			wantAutostart: true,
			elevBin:       elevBin,
			protected:     map[string]bool{},
			wantExe:       userExe,
			wantArgs:      []string{"--setup-vpn"},
		},
		{
			name:          "not installed in Program Files (autostart off)",
			selfExe:       userExe,
			wantAutostart: false,
			elevBin:       elevBin,
			protected:     map[string]bool{},
			wantExe:       userExe,
			wantArgs:      []string{"--setup-vpn", "--no-autostart"},
		},
		{
			name:          "empty selfExe and no protected copy",
			selfExe:       "   ",
			wantAutostart: true,
			elevBin:       elevBin,
			protected:     map[string]bool{},
			wantExe:       "",
			wantArgs:      nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotExe, gotArgs := elevateVPNTarget(
				tc.selfExe,
				tc.wantAutostart,
				func() string { return tc.elevBin },
				func(p string) bool { return tc.protected[p] },
			)
			if gotExe != tc.wantExe || !slices.Equal(gotArgs, tc.wantArgs) {
				t.Fatalf("elevateVPNTarget() = (%q, %v), want (%q, %v)", gotExe, gotArgs, tc.wantExe, tc.wantArgs)
			}
		})
	}
}

func TestRecoverProxyWakeFromSleepTUNWaitsForInternetAndRebindsWithoutBan(t *testing.T) {
	ports, err := engine.ReserveLoopbackPorts(1)
	if err != nil {
		t.Fatal(err)
	}
	nodeA := "vless://11111111-2222-3333-4444-555555555555@wake-a.example.com:443?security=tls"
	nodeB := "vless://11111111-2222-3333-4444-555555555555@wake-b.example.com:443?security=tls"
	subPayload := fmt.Sprintf("%s#A\n%s#B\n", nodeA, nodeB)

	cfg := config.Default()
	cfg.Mode = "vless"
	cfg.ProxyPort = ports[0]
	cfg.EndpointURL = nodeA
	cfg.SubscriptionURL = "https://sub.example.test/sub"
	cfg.Components.VPNTun = true
	cfg.VPNMode = engine.VPNModeRUBlocked

	logs := NewLogBuffer("", 64)
	var internetChecks, proxyChecks, restartCount atomic.Int32
	var restarted atomic.Bool
	var restartedEp happ.Endpoint
	var restartedVPN engine.VPNOptions

	svc := &Service{
		dataDir:                  t.TempDir(),
		cfg:                      cfg,
		mgr:                      engine.NewManager(),
		logs:                     logs,
		failedNodes:              make(map[string]time.Time),
		stopCh:                   make(chan struct{}),
		retryDelay:               5 * time.Millisecond,
		postRestartDelay:         5 * time.Millisecond,
		wakeInternetWaitInterval: 5 * time.Millisecond,
		wakeInternetWaitAttempts: 6,
		detectVPNFn:              func() string { return "" },
		findHappFn:               func(...string) happ.HappDiscovery { return happ.HappDiscovery{} },
		isElevatedFn:             func() bool { return false },
		activePhysIfaceFn:        func() string { return "Wi-Fi" },
		defaultPhysIfaceFn:       func() string { return "Wi-Fi" },
		tunActiveFn:              func() bool { return true },
		fetchSubFn: func(context.Context, string) happ.SubscriptionResult {
			return happ.SubscriptionResult{Nodes: happ.ExtractAllVless(subPayload)}
		},
		checkInternetFn: func(context.Context) bool {
			return internetChecks.Add(1) >= 3
		},
		checkProxyFn: func(int) (bool, int, string) {
			proxyChecks.Add(1)
			if restarted.Load() {
				return true, 38, "HTTP 204"
			}
			return false, 0, "no route to internet"
		},
	}
	defer svc.mgr.Stop()

	if err := svc.startProxyFromConfig(); err != nil {
		t.Fatalf("startProxyFromConfig failed: %v", err)
	}
	svc.startEngineFn = func(ep happ.Endpoint, _ int, vpn engine.VPNOptions) error {
		restartCount.Add(1)
		restartedEp = ep
		restartedVPN = vpn
		restarted.Store(true)
		return nil
	}

	svc.recoverProxy("Выход из сна")

	if got := internetChecks.Load(); got != 3 {
		t.Fatalf("expected 3 physical internet checks before recovery, got %d", got)
	}
	if got := proxyChecks.Load(); got != 2 {
		t.Fatalf("expected 2 proxy checks (before and after TUN restart), got %d", got)
	}
	if got := restartCount.Load(); got != 1 {
		t.Fatalf("expected 1 in-place TUN restart, got %d", got)
	}
	if restartedEp.Raw != nodeA || !restartedVPN.Enabled {
		t.Fatalf("expected in-place TUN restart on %q with VPN enabled, got raw=%q vpn=%+v", nodeA, restartedEp.Raw, restartedVPN)
	}
	if failed := svc.activeFailedNodes(); len(failed) != 0 {
		t.Fatalf("wake TUN recovery must not ban current node in failedNodes: %v", failed)
	}
	if svc.recoverFailures != 0 {
		t.Fatalf("expected recoverFailures=0 after successful TUN wake recovery, got %d", svc.recoverFailures)
	}
	entries, _ := logs.Since(0)
	foundOK := false
	for _, e := range entries {
		if e.Level == "OK" && strings.Contains(e.Msg, "TUN переподключён после восстановления сети") {
			foundOK = true
			break
		}
	}
	if !foundOK {
		t.Fatalf("expected OK wake TUN rebind log entry, got %+v", entries)
	}
}

func TestRecoverProxyWakeFromSleepTUNOfflineAndStopAbortWithoutBan(t *testing.T) {
	nodeA := "vless://11111111-2222-3333-4444-555555555555@wake-offline.example.com:443?security=tls"

	t.Run("offline remains down", func(t *testing.T) {
		ports, err := engine.ReserveLoopbackPorts(1)
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.Default()
		cfg.Mode = "vless"
		cfg.ProxyPort = ports[0]
		cfg.EndpointURL = nodeA
		cfg.Components.VPNTun = true
		cfg.VPNMode = engine.VPNModeRUBlocked

		logs := NewLogBuffer("", 64)
		var internetChecks, proxyChecks, restartCount atomic.Int32
		svc := &Service{
			dataDir:                  t.TempDir(),
			cfg:                      cfg,
			mgr:                      engine.NewManager(),
			logs:                     logs,
			failedNodes:              make(map[string]time.Time),
			stopCh:                   make(chan struct{}),
			postRestartDelay:         5 * time.Millisecond,
			wakeInternetWaitInterval: 5 * time.Millisecond,
			wakeInternetWaitAttempts: 3,
			detectVPNFn:              func() string { return "" },
			findHappFn:               func(...string) happ.HappDiscovery { return happ.HappDiscovery{} },
			isElevatedFn:             func() bool { return false },
			activePhysIfaceFn:        func() string { return "Wi-Fi" },
			defaultPhysIfaceFn:       func() string { return "Wi-Fi" },
			tunActiveFn:              func() bool { return true },
			checkInternetFn: func(context.Context) bool {
				internetChecks.Add(1)
				return false
			},
			checkProxyFn: func(int) (bool, int, string) {
				proxyChecks.Add(1)
				return false, 0, "offline"
			},
		}
		defer svc.mgr.Stop()

		if err := svc.startProxyFromConfig(); err != nil {
			t.Fatalf("startProxyFromConfig failed: %v", err)
		}
		svc.startEngineFn = func(happ.Endpoint, int, engine.VPNOptions) error {
			restartCount.Add(1)
			return nil
		}

		svc.recoverProxy("Выход из сна")

		if got := internetChecks.Load(); got != 3 {
			t.Fatalf("expected 3 internet wait attempts, got %d", got)
		}
		if proxyChecks.Load() != 0 || restartCount.Load() != 0 {
			t.Fatalf("expected no proxy checks or restarts while offline, got proxy=%d restarts=%d", proxyChecks.Load(), restartCount.Load())
		}
		if failed := svc.activeFailedNodes(); len(failed) != 0 {
			t.Fatalf("offline wake must not ban current node: %v", failed)
		}
		if svc.recoverFailures != 0 {
			t.Fatalf("offline wake must not increment recoverFailures, got %d", svc.recoverFailures)
		}
		entries, _ := logs.Since(0)
		foundWarn := false
		for _, e := range entries {
			if e.Level == "WARN" && strings.Contains(e.Msg, "сеть ещё не восстановилась — повторю позже") {
				foundWarn = true
				break
			}
		}
		if !foundWarn {
			t.Fatalf("expected WARN offline log entry, got %+v", entries)
		}
	})

	t.Run("stopCh closes during wait", func(t *testing.T) {
		ports, err := engine.ReserveLoopbackPorts(1)
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.Default()
		cfg.Mode = "vless"
		cfg.ProxyPort = ports[0]
		cfg.EndpointURL = nodeA
		cfg.Components.VPNTun = true
		cfg.VPNMode = engine.VPNModeRUBlocked

		firstCheck := make(chan struct{}, 1)
		var proxyChecks, restartCount atomic.Int32
		svc := &Service{
			dataDir:                  t.TempDir(),
			cfg:                      cfg,
			mgr:                      engine.NewManager(),
			logs:                     NewLogBuffer("", 64),
			failedNodes:              make(map[string]time.Time),
			stopCh:                   make(chan struct{}),
			postRestartDelay:         5 * time.Millisecond,
			wakeInternetWaitInterval: 2 * time.Second,
			wakeInternetWaitAttempts: 8,
			detectVPNFn:              func() string { return "" },
			findHappFn:               func(...string) happ.HappDiscovery { return happ.HappDiscovery{} },
			isElevatedFn:             func() bool { return false },
			activePhysIfaceFn:        func() string { return "Wi-Fi" },
			defaultPhysIfaceFn:       func() string { return "Wi-Fi" },
			tunActiveFn:              func() bool { return true },
			checkInternetFn: func(context.Context) bool {
				select {
				case firstCheck <- struct{}{}:
				default:
				}
				return false
			},
			checkProxyFn: func(int) (bool, int, string) {
				proxyChecks.Add(1)
				return false, 0, "offline"
			},
		}
		defer svc.mgr.Stop()

		if err := svc.startProxyFromConfig(); err != nil {
			t.Fatalf("startProxyFromConfig failed: %v", err)
		}
		svc.startEngineFn = func(happ.Endpoint, int, engine.VPNOptions) error {
			restartCount.Add(1)
			return nil
		}

		done := make(chan struct{})
		start := time.Now()
		go func() {
			defer close(done)
			svc.recoverProxy("Выход из сна")
		}()

		<-firstCheck
		svc.markStopping()

		select {
		case <-done:
		case <-time.After(1 * time.Second):
			t.Fatal("recoverProxy did not abort promptly when stopCh closed during wake wait")
		}
		if elapsed := time.Since(start); elapsed >= 1*time.Second {
			t.Fatalf("expected immediate abort on stopCh close, took %v", elapsed)
		}
		if proxyChecks.Load() != 0 || restartCount.Load() != 0 {
			t.Fatalf("expected no proxy checks or restarts after stop abort, got proxy=%d restarts=%d", proxyChecks.Load(), restartCount.Load())
		}
		if failed := svc.activeFailedNodes(); len(failed) != 0 {
			t.Fatalf("stop abort must not ban current node: %v", failed)
		}
	})
}

func TestRecoverProxyWakeFromSleepTUNFailsOverWhenRestartFailsVerify(t *testing.T) {
	ports, err := engine.ReserveLoopbackPorts(1)
	if err != nil {
		t.Fatal(err)
	}
	nodeA := "vless://11111111-2222-3333-4444-555555555555@wake-dead-a.example.com:443?security=tls"
	nodeB := "vless://11111111-2222-3333-4444-555555555555@wake-good-b.example.com:443?security=tls"
	subPayload := fmt.Sprintf("%s#A\n%s#B\n", nodeA, nodeB)

	cfg := config.Default()
	cfg.Mode = "vless"
	cfg.ProxyPort = ports[0]
	cfg.EndpointURL = nodeA
	cfg.SubscriptionURL = "https://sub.example.test/sub"
	cfg.Components.VPNTun = true
	cfg.VPNMode = engine.VPNModeRUBlocked

	svc := &Service{
		dataDir:                  t.TempDir(),
		cfg:                      cfg,
		mgr:                      engine.NewManager(),
		logs:                     NewLogBuffer("", 64),
		failedNodes:              make(map[string]time.Time),
		stopCh:                   make(chan struct{}),
		postRestartDelay:         5 * time.Millisecond,
		wakeInternetWaitInterval: 5 * time.Millisecond,
		wakeInternetWaitAttempts: 3,
		detectVPNFn:              func() string { return "" },
		findHappFn:               func(...string) happ.HappDiscovery { return happ.HappDiscovery{} },
		isElevatedFn:             func() bool { return false },
		activePhysIfaceFn:        func() string { return "Wi-Fi" },
		defaultPhysIfaceFn:       func() string { return "Wi-Fi" },
		tunActiveFn:              func() bool { return true },
		checkInternetFn:          func(context.Context) bool { return true },
		checkProxyFn:             func(int) (bool, int, string) { return false, 0, "EOF" },
		fetchSubFn: func(context.Context, string) happ.SubscriptionResult {
			return happ.SubscriptionResult{Nodes: happ.ExtractAllVless(subPayload)}
		},
		probeVlessFn: func(_ context.Context, nodes []happ.Endpoint) ([]engine.VlessProbeResult, error) {
			var out []engine.VlessProbeResult
			for _, n := range nodes {
				if n.Raw == nodeB {
					out = append(out, engine.VlessProbeResult{Endpoint: n, Reachable: true, GoogleClean: true})
				}
			}
			return out, nil
		},
	}
	defer svc.mgr.Stop()

	if err := svc.startProxyFromConfig(); err != nil {
		t.Fatalf("startProxyFromConfig failed: %v", err)
	}

	var started []string
	svc.startEngineFn = func(ep happ.Endpoint, _ int, _ engine.VPNOptions) error {
		started = append(started, ep.Raw)
		return nil
	}

	svc.recoverProxy("Выход из сна")

	if len(started) != 2 || started[0] != nodeA || started[1] != nodeB {
		t.Fatalf("expected in-place restart of %q followed by failover to %q, got %v", nodeA, nodeB, started)
	}
	if !svc.activeFailedNodes()[nodeA] {
		t.Fatalf("expected failed nodeA to be banned only after in-place TUN restart failed verification")
	}
}

func TestRecoverProxyScheduledTUNRestartsInPlaceBeforeBan(t *testing.T) {
	ports, err := engine.ReserveLoopbackPorts(1)
	if err != nil {
		t.Fatal(err)
	}
	nodeA := "vless://11111111-2222-3333-4444-555555555555@sched-tun-a.example.com:443?security=tls"
	nodeB := "vless://11111111-2222-3333-4444-555555555555@sched-tun-b.example.com:443?security=tls"
	subPayload := fmt.Sprintf("%s#A\n%s#B\n", nodeA, nodeB)

	cfg := config.Default()
	cfg.Mode = "vless"
	cfg.ProxyPort = ports[0]
	cfg.EndpointURL = nodeA
	cfg.SubscriptionURL = "https://sub.example.test/sub"
	cfg.Components.VPNTun = true
	cfg.VPNMode = engine.VPNModeRUBlocked

	var restarted atomic.Bool
	var restartCount atomic.Int32
	var restartedEp happ.Endpoint

	svc := &Service{
		dataDir:            t.TempDir(),
		cfg:                cfg,
		mgr:                engine.NewManager(),
		logs:               NewLogBuffer("", 64),
		failedNodes:        make(map[string]time.Time),
		stopCh:             make(chan struct{}),
		retryDelay:         5 * time.Millisecond,
		postRestartDelay:   5 * time.Millisecond,
		detectVPNFn:        func() string { return "" },
		findHappFn:         func(...string) happ.HappDiscovery { return happ.HappDiscovery{} },
		isElevatedFn:       func() bool { return false },
		activePhysIfaceFn:  func() string { return "Wi-Fi" },
		defaultPhysIfaceFn: func() string { return "Wi-Fi" },
		tunActiveFn:        func() bool { return true },
		checkInternetFn:    func(context.Context) bool { return true },
		fetchSubFn: func(context.Context, string) happ.SubscriptionResult {
			return happ.SubscriptionResult{Nodes: happ.ExtractAllVless(subPayload)}
		},
		checkProxyFn: func(int) (bool, int, string) {
			if restarted.Load() {
				return true, 45, "HTTP 204"
			}
			return false, 0, "no route to internet"
		},
	}
	defer svc.mgr.Stop()

	if err := svc.startProxyFromConfig(); err != nil {
		t.Fatalf("startProxyFromConfig failed: %v", err)
	}
	svc.startEngineFn = func(ep happ.Endpoint, _ int, _ engine.VPNOptions) error {
		restartCount.Add(1)
		restartedEp = ep
		restarted.Store(true)
		return nil
	}

	svc.recoverProxy("Плановая проверка")

	if got := restartCount.Load(); got != 1 {
		t.Fatalf("expected 1 in-place TUN restart during scheduled check, got %d", got)
	}
	if restartedEp.Raw != nodeA {
		t.Fatalf("expected restart on %q, got %q", nodeA, restartedEp.Raw)
	}
	if failed := svc.activeFailedNodes(); len(failed) != 0 {
		t.Fatalf("scheduled TUN in-place recovery must not ban current node: %v", failed)
	}
}
