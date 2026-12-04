package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/qlfu/grav-proxy/internal/config"
	"github.com/qlfu/grav-proxy/internal/engine"
	"github.com/qlfu/grav-proxy/internal/happ"
)

func TestInstalledStateIgnoresOrphanExeWithoutConfig(t *testing.T) {
	dir := t.TempDir()
	orphanExe := filepath.Join(dir, "GravProxy.exe")
	if err := os.WriteFile(orphanExe, []byte("MZ"), 0644); err != nil {
		t.Fatal(err)
	}

	if isInstalledInDir(dir, false, false) {
		t.Fatal("expected installed=false when only orphan GravProxy.exe exists without config.json")
	}

	if err := os.WriteFile(filepath.Join(dir, config.ConfigFileName), []byte("{}"), 0644); err != nil {
		t.Fatal(err)
	}
	if !isInstalledInDir(dir, false, false) {
		t.Fatal("expected installed=true when config.json exists")
	}
	if isInstalledInDir(dir, true, true) {
		t.Fatal("expected installed=false when pendingSelfDelete is true")
	}
}

func TestUninstallMoveSelfOutDeletesDataDirImmediately(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "GravProxy")
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		t.Fatal(err)
	}
	selfExe := filepath.Join(dataDir, "GravProxy.exe")
	if err := os.WriteFile(selfExe, []byte("MZ"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, config.ConfigFileName), []byte("{}"), 0644); err != nil {
		t.Fatal(err)
	}

	newSelf, moved := relocateSelfForUninstall(selfExe, dataDir)
	if !moved {
		t.Fatal("expected relocateSelfForUninstall to succeed inside TempDir")
	}
	defer func() { _ = os.Remove(newSelf) }()

	if isInsideDir(newSelf, dataDir) {
		t.Fatalf("relocated path %s must be outside dataDir %s", newSelf, dataDir)
	}
	if _, err := os.Stat(newSelf); err != nil {
		t.Fatalf("expected relocated binary at %s: %v", newSelf, err)
	}
	if err := os.RemoveAll(dataDir); err != nil {
		t.Fatalf("expected immediate RemoveAll(%s) to succeed: %v", dataDir, err)
	}
	if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
		t.Fatalf("expected dataDir %s to be deleted", dataDir)
	}
}

func TestSaveThemeDoesNotCreateConfigWhenUninstalled(t *testing.T) {
	localAppData := t.TempDir()
	t.Setenv("LOCALAPPDATA", localAppData)

	a := NewApp("GravProxy.exe")
	a.SaveTheme("light")

	dataDir, err := config.DefaultDataDir()
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dataDir, config.ConfigFileName)
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("expected %s not to be created when uninstalled", cfgPath)
	}

	if err := config.SaveToDir(dataDir, config.Default()); err != nil {
		t.Fatal(err)
	}
	a.SaveTheme("light")
	cfg, err := config.LoadFromDir(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Theme != "light" {
		t.Fatalf("expected theme=light after SaveTheme on installed config, got %q", cfg.Theme)
	}
}

func TestLiveStatusEqualityAndApplyEndpointSelection(t *testing.T) {
	s1 := LiveStatus{
		Installed:    true,
		ProxyRunning: true,
		PACRunning:   true,
		ActiveNode:   "vless://node1",
		Mode:         "vless",
		PACState:     "browser",
		UptimeSec:    42,
	}
	s2 := s1
	if s1 != s2 {
		t.Fatal("expected identical LiveStatus values to compare equal")
	}
	s2.Paused = true
	if s1 == s2 {
		t.Fatal("expected LiveStatus values differing in Paused to compare unequal")
	}

	cfg := config.Default()
	cfg.SubscriptionURL = "https://example.com/sub"
	applyEndpointSelection(&cfg, "vless", "vless://direct", "")
	if cfg.SubscriptionURL != "" || cfg.EndpointURL != "vless://direct" || cfg.Mode != "vless" {
		t.Fatalf("unexpected vless direct config: %+v", cfg)
	}

	cfg.SubscriptionURL = "https://example.com/sub"
	applyEndpointSelection(&cfg, "upstream", "socks5://127.0.0.1:1080", "")
	if cfg.SubscriptionURL != "" || cfg.EndpointURL != "socks5://127.0.0.1:1080" || cfg.Mode != "upstream" {
		t.Fatalf("unexpected upstream config: %+v", cfg)
	}

	cfg.SubscriptionURL = "https://example.com/sub"
	applyEndpointSelection(&cfg, "smartdns", "", "smartdns://https://dns.dns-ai.ru/dns-query")
	if cfg.SubscriptionURL != "" || cfg.SmartDNSURL != "smartdns://https://dns.dns-ai.ru/dns-query" || cfg.Mode != "smartdns" {
		t.Fatalf("unexpected smartdns config: %+v", cfg)
	}
}

func TestCleanupOldUpdateFiles(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "GravProxy.exe")
	keep := []string{
		exe,
		filepath.Join(dir, "config.json"),
		filepath.Join(dir, "other.exe.old.1"),
	}
	remove := []string{
		exe + ".old.123",
		exe + ".old.456",
	}
	for _, p := range append(keep, remove...) {
		if err := os.WriteFile(p, []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	cleanupOldUpdateFiles(exe)

	for _, p := range remove {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be removed", p)
		}
	}
	for _, p := range keep {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected %s to remain intact: %v", p, err)
		}
	}
}

func TestBuildNodeOptionsStabilityPriority(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Unix()

	nCut := happ.Endpoint{Kind: happ.KindVLESS, Name: "Blook DE (fra)", Server: "de-fra.example", Port: 443, Raw: "vless://u@de-fra.example:443"}
	nUnk := happ.Endpoint{Kind: happ.KindVLESS, Name: "Blook FR (cdg)", Server: "fr-cdg.example", Port: 443, Raw: "vless://u@fr-cdg.example:443"}
	nStable := happ.Endpoint{Kind: happ.KindVLESS, Name: "Blook PL (waw)", Server: "pl-waw.example", Port: 443, Raw: "vless://u@pl-waw.example:443"}

	_, err := engine.MergeStabilityCache(dir, []engine.NodeStabilityRecord{
		{Key: engine.StabilityKey(nCut), State: engine.StabilityCut60s, HoldMs: 64950, CheckedAt: now, GoogleClean: true, LatencyMs: 45},
		{Key: engine.StabilityKey(nStable), State: engine.StabilityStable, HoldMs: 70100, RTT2Ms: 54, CheckedAt: now, GoogleClean: true, LatencyMs: 90},
	})
	if err != nil {
		t.Fatal(err)
	}

	opts := buildNodeOptions(dir, []happ.Endpoint{nCut, nUnk, nStable}, nil, engine.StabilityKey(nStable))
	if len(opts) != 3 {
		t.Fatalf("expected 3 options, got %d", len(opts))
	}
	if opts[0].Server != "pl-waw.example" || opts[0].Stability != "stable" || !opts[0].Active {
		t.Fatalf("expected verified stable node at index 0, got %+v", opts[0])
	}
	if opts[1].Server != "fr-cdg.example" || opts[2].Server != "de-fra.example" {
		t.Fatalf("expected unknown second and cut60s last, got %s then %s", opts[1].Server, opts[2].Server)
	}
}
