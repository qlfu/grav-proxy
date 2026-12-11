package tray

import (
	"context"
	"testing"
	"time"

	"github.com/qlfu/grav-proxy/internal/config"
	"github.com/qlfu/grav-proxy/internal/engine"
	"github.com/qlfu/grav-proxy/internal/happ"
	"github.com/qlfu/grav-proxy/internal/opencode"
)

func TestResetOpenCodeLimitRotatesAroundSharedBurnedIP(t *testing.T) {
	dir := t.TempDir()
	node1 := "vless://11111111-1111-1111-1111-111111111111@10.0.0.1:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&type=tcp#n1"
	node2 := "vless://22222222-2222-2222-2222-222222222222@10.0.0.2:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&type=tcp#n2"
	node3 := "vless://33333333-3333-3333-3333-333333333333@10.0.0.3:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&type=tcp#n3"

	cfg := config.Default()
	cfg.Components.OpenCode = true
	cfg.EndpointURL = node1
	cfg.OpenCodeEndpointURL = node1
	cfg.SubscriptionURL = node1 + "\n" + node2 + "\n" + node3
	if err := config.SaveToDir(dir, cfg); err != nil {
		t.Fatal(err)
	}

	var activeEp happ.Endpoint
	activeEp, _ = happ.ParseProxyEndpointURL(node1)
	var stopCalled, launchCalled int
	var configuredURL string

	svc := &Service{
		dataDir:     dir,
		selfExe:     `C:\GravProxy\GravProxy.exe`,
		cfg:         cfg,
		ocLastExitIP: "198.51.100.1",
		failedNodes: make(map[string]time.Time),
		recoverSem:  make(chan struct{}, 1),
		stopCh:      make(chan struct{}),
		fetchSubFn: func(_ context.Context, _ string) happ.SubscriptionResult {
			var nodes []happ.Endpoint
			for _, r := range []string{node1, node2, node3} {
				if ep, ok := happ.ParseProxyEndpointURL(r); ok {
					nodes = append(nodes, ep)
				}
			}
			return happ.SubscriptionResult{Nodes: nodes}
		},
		probeVlessFn: func(_ context.Context, nodes []happ.Endpoint) ([]engine.VlessProbeResult, error) {
			out := make([]engine.VlessProbeResult, 0, len(nodes))
			for _, n := range nodes {
				out = append(out, engine.VlessProbeResult{Endpoint: n, Reachable: true, LatencyMs: 25})
			}
			return out, nil
		},
		startOCEngineFn: func(ep happ.Endpoint, _ int, _ engine.VPNOptions) error {
			activeEp = ep
			return nil
		},
		probeOCExitFn: func(_ context.Context, _ int) opencode.ExitProbe {
			switch activeEp.Server {
			case "10.0.0.2":
				// node2 resolves to same burned IP as node1 and must be skipped.
				return opencode.ExitProbe{IP: "198.51.100.1", Block: "198.51.100.1/32", OpenCodeOK: true}
			case "10.0.0.3":
				return opencode.ExitProbe{IP: "203.0.113.99", Block: "203.0.113.99/32", OpenCodeOK: true}
			default:
				return opencode.ExitProbe{IP: "198.51.100.1", Block: "198.51.100.1/32", OpenCodeOK: true}
			}
		},
		stopOCFn: func() []string {
			stopCalled++
			return []string{"OpenCode"}
		},
		configureOCFn: func(_, _, proxyURL string) (string, error) {
			configuredURL = proxyURL
			return "ok", nil
		},
		cleanOCStateFn: func() opencode.CleanupResult {
			return opencode.CleanupResult{DraftsCleared: 2, MessagesCleared: 4, SessionsReset: 1}
		},
		launchOCFn: func() {
			launchCalled++
		},
		balloonFn: func(string, string) {},
	}

	res, err := svc.resetOpenCodeLimitCtx(context.Background())
	if err != nil {
		t.Fatalf("resetOpenCodeLimitCtx failed: %v", err)
	}
	if switched, _ := res["switched"].(bool); !switched {
		t.Fatalf("expected switched=true, got %+v", res)
	}
	if gotIP, _ := res["exitIp"].(string); gotIP != "203.0.113.99" {
		t.Fatalf("expected new exitIp=203.0.113.99, got %q", gotIP)
	}
	if activeEp.Server != "10.0.0.3" {
		t.Fatalf("expected rotation onto node3 (10.0.0.3), got %s", activeEp.Server)
	}
	if stopCalled != 1 || launchCalled != 1 {
		t.Fatalf("expected stop=1 and launch=1, got stop=%d launch=%d", stopCalled, launchCalled)
	}
	if configuredURL != "http://127.0.0.1:28082" {
		t.Fatalf("expected OpenCode proxy URL http://127.0.0.1:28082, got %q", configuredURL)
	}

	reloadedCfg, err := config.LoadFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if reloadedCfg.OpenCodeEndpointURL != activeEp.Raw || !reloadedCfg.OpenCodePinnedNode {
		t.Fatalf("expected OpenCodeEndpointURL=%q and pinned=true, got %q pinned=%v", activeEp.Raw, reloadedCfg.OpenCodeEndpointURL, reloadedCfg.OpenCodePinnedNode)
	}

	ledger := opencode.LoadLedger(dir, time.Now())
	if !opencode.IsBurned(ledger, engine.StabilityKey(happ.Endpoint{Kind: happ.KindVLESS, Server: "10.0.0.1", Port: 443, UUID: "11111111-1111-1111-1111-111111111111"}), "198.51.100.1") {
		t.Fatalf("expected original node/IP recorded in UTC burned ledger: %+v", ledger)
	}
}

func TestResetOpenCodeLimitRejectsWhenDisabled(t *testing.T) {
	cfg := config.Default()
	cfg.Components.OpenCode = false

	var sideEffects int
	svc := &Service{
		dataDir:     t.TempDir(),
		cfg:         cfg,
		failedNodes: make(map[string]time.Time),
		recoverSem:  make(chan struct{}, 1),
		stopCh:      make(chan struct{}),
		stopOCFn: func() []string {
			sideEffects++
			return nil
		},
		cleanOCStateFn: func() opencode.CleanupResult {
			sideEffects++
			return opencode.CleanupResult{}
		},
		launchOCFn: func() {
			sideEffects++
		},
	}

	if _, err := svc.resetOpenCodeLimitCtx(context.Background()); err == nil {
		t.Fatal("expected error when OpenCode component is disabled")
	}
	if sideEffects != 0 {
		t.Fatalf("expected zero side effects when disabled, got %d", sideEffects)
	}
}

func TestResetOpenCodeLimitRejectsWhenPaused(t *testing.T) {
	cfg := config.Default()
	cfg.Components.OpenCode = true

	var sideEffects int
	svc := &Service{
		dataDir:     t.TempDir(),
		cfg:         cfg,
		failedNodes: make(map[string]time.Time),
		recoverSem:  make(chan struct{}, 1),
		stopCh:      make(chan struct{}),
		stopOCFn: func() []string {
			sideEffects++
			return nil
		},
		cleanOCStateFn: func() opencode.CleanupResult {
			sideEffects++
			return opencode.CleanupResult{}
		},
		launchOCFn: func() {
			sideEffects++
		},
	}
	svc.paused.Store(true)

	if _, err := svc.resetOpenCodeLimitCtx(context.Background()); err == nil {
		t.Fatal("expected error when service is paused")
	}
	if sideEffects != 0 {
		t.Fatalf("expected zero side effects when paused, got %d", sideEffects)
	}
}
