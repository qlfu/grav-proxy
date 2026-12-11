package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/qlfu/grav-proxy/internal/config"
	"github.com/qlfu/grav-proxy/internal/engine"
	"github.com/qlfu/grav-proxy/internal/happ"
	"github.com/qlfu/grav-proxy/internal/opencode"
	"github.com/qlfu/grav-proxy/internal/pac"
	"github.com/qlfu/grav-proxy/internal/patcher"
	"github.com/qlfu/grav-proxy/internal/updater"
)

func freeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func makeMinimalValidPE(payload []byte) []byte {
	const peOff = 0x40
	const headerLen = peOff + 4 + 20
	buf := make([]byte, headerLen+len(payload))
	buf[0] = 'M'
	buf[1] = 'Z'
	binary.LittleEndian.PutUint32(buf[0x3c:0x40], peOff)
	copy(buf[peOff:peOff+4], []byte{'P', 'E', 0, 0})
	copy(buf[headerLen:], payload)
	return buf
}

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
	tmpDir := t.TempDir()
	t.Setenv("TMP", tmpDir)
	t.Setenv("TEMP", tmpDir)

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

	if !isInsideDir(newSelf, tmpDir) {
		t.Fatalf("relocated path %s must be inside isolated temp dir %s", newSelf, tmpDir)
	}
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

func TestDownloadAndApplyUpdateIgnoresUntrustedJSInfo(t *testing.T) {
	a := NewApp("GravProxy.exe")
	err := a.DownloadAndApplyUpdate(updater.ReleaseInfo{
		Tag:            "v9.9.9",
		Version:        "9.9.9",
		DownloadURL:    "http://attacker.example/evil.exe",
		ExpectedSHA256: "",
		IsNewer:        true,
	})
	if err == nil {
		t.Fatal("expected DownloadAndApplyUpdate to reject untrusted JS ReleaseInfo without cached CheckUpdates result")
	}
}

func envMapForTest(env []string) map[string]string {
	m := make(map[string]string, len(env))
	for _, kv := range env {
		if eq := strings.IndexByte(kv, '='); eq > 0 {
			m[strings.ToUpper(kv[:eq])] = kv[eq+1:]
		}
	}
	return m
}

func TestBuildSelfCleanupCommandSpecAndIsolation(t *testing.T) {
	t.Setenv("GP_CLEANUP_DIR", `C:\should-not-leak`)
	t.Setenv("GP_CLEANUP_EXE", `C:\should-not-leak.exe`)
	t.Setenv("GP_PARENT_PID", "999999")

	if cmd := buildSelfCleanupCommand(1234, "", ""); cmd != nil {
		t.Fatalf("expected nil cmd when both paths are empty, got %+v", cmd)
	}

	trickyDir := filepath.Join(t.TempDir(), `a & b %TEMP% [1] 'quote' $(calc) ; тест`)
	trickyExe := filepath.Join(trickyDir, `a & b %TMP% [1] 'quote' $(whoami) ; тест.exe`)

	cmd := buildSelfCleanupCommand(4242, trickyExe, trickyDir)
	if cmd == nil {
		t.Fatal("expected non-nil cleanup command")
	}
	if !strings.EqualFold(filepath.Base(cmd.Args[0]), "powershell.exe") {
		t.Fatalf("expected powershell.exe, got %q", cmd.Args[0])
	}
	joinedArgs := strings.Join(cmd.Args, " ")
	if strings.Contains(joinedArgs, trickyExe) || strings.Contains(joinedArgs, trickyDir) {
		t.Fatalf("cleanup paths must not be interpolated into command args: %s", joinedArgs)
	}
	if strings.Contains(selfCleanupScript, `"`) {
		t.Fatal("static PowerShell script must not contain double quotes")
	}
	if cmd.Dir != os.TempDir() {
		t.Fatalf("expected cmd.Dir=%q, got %q", os.TempDir(), cmd.Dir)
	}
	if cmd.SysProcAttr == nil || !cmd.SysProcAttr.HideWindow {
		t.Fatal("expected HideWindow=true")
	}
	wantFlags := uint32(windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP)
	if cmd.SysProcAttr.CreationFlags != wantFlags {
		t.Fatalf("expected CreationFlags=0x%x, got 0x%x", wantFlags, cmd.SysProcAttr.CreationFlags)
	}

	em := envMapForTest(cmd.Env)
	if em["GP_PARENT_PID"] != "4242" {
		t.Fatalf("expected GP_PARENT_PID=4242, got %q", em["GP_PARENT_PID"])
	}
	if em["GP_CLEANUP_EXE"] != trickyExe {
		t.Fatalf("expected GP_CLEANUP_EXE=%q, got %q", trickyExe, em["GP_CLEANUP_EXE"])
	}
	if em["GP_CLEANUP_DIR"] != trickyDir {
		t.Fatalf("expected GP_CLEANUP_DIR=%q, got %q", trickyDir, em["GP_CLEANUP_DIR"])
	}

	exeOnly := buildSelfCleanupCommand(4242, trickyExe, "")
	if exeOnly == nil {
		t.Fatal("expected non-nil exe-only command")
	}
	if v, exists := envMapForTest(exeOnly.Env)["GP_CLEANUP_DIR"]; exists {
		t.Fatalf("expected inherited GP_CLEANUP_DIR to be stripped when dataDir is empty, got %q", v)
	}
}

func TestIsSafeCleanupDirRejectsUnsafePaths(t *testing.T) {
	unsafe := []string{
		"",
		"   ",
		".",
		"GravProxy",
		`C:\`,
		os.TempDir(),
		os.Getenv("LOCALAPPDATA"),
		os.Getenv("USERPROFILE"),
		os.Getenv("SystemRoot"),
		"C:\\bad\x00dir",
	}
	for _, p := range unsafe {
		if isSafeCleanupDir(p) {
			t.Fatalf("expected %q to be rejected by isSafeCleanupDir", p)
		}
	}

	safe := filepath.Join(t.TempDir(), "GravProxy")
	if !isSafeCleanupDir(safe) {
		t.Fatalf("expected %q to be safe", safe)
	}

	exe := filepath.Join(t.TempDir(), "x.exe")
	cmd := buildSelfCleanupCommand(0, exe, `C:\`)
	if cmd == nil {
		t.Fatal("expected exe cleanup command even when unsafe dataDir is rejected")
	}
	if _, hasDir := envMapForTest(cmd.Env)["GP_CLEANUP_DIR"]; hasDir {
		t.Fatal("expected unsafe C:\\ dataDir to be omitted from GP_CLEANUP_DIR")
	}
}

func TestSelfCleanupExecutesOnTrickyPathsAndWaitsForParent(t *testing.T) {
	root := t.TempDir()
	trickyDir := filepath.Join(root, `a & b %TEMP% [1] 'quote' $env ; тест`)
	if err := os.MkdirAll(trickyDir, 0755); err != nil {
		t.Fatal(err)
	}
	trickyExe := filepath.Join(trickyDir, `a & b %TMP% [1] 'quote' $(calc) ; тест.exe`)
	if err := os.WriteFile(trickyExe, []byte("MZ"), 0644); err != nil {
		t.Fatal(err)
	}
	if ptr, err := windows.UTF16PtrFromString(trickyExe); err == nil {
		_ = windows.SetFileAttributes(ptr, windows.FILE_ATTRIBUTE_HIDDEN|windows.FILE_ATTRIBUTE_READONLY)
	}

	waitTarget := exec.Command(resolvePowerShellExe(), "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", "Start-Sleep -Milliseconds 350")
	waitTarget.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	if err := waitTarget.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = waitTarget.Wait() }()

	cmd := buildSelfCleanupCommand(waitTarget.Process.Pid, trickyExe, trickyDir)
	if cmd == nil {
		t.Fatal("expected non-nil command")
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cleanup command failed: %v (output: %s)", err, string(out))
	}
	if _, err := os.Stat(trickyExe); !os.IsNotExist(err) {
		t.Fatalf("expected exe %q to be deleted, stat err=%v", trickyExe, err)
	}
	if _, err := os.Stat(trickyDir); !os.IsNotExist(err) {
		t.Fatalf("expected dir %q to be deleted, stat err=%v", trickyDir, err)
	}
}

func TestSelfCleanupExeOnlyPreservesParentDir(t *testing.T) {
	dir := t.TempDir()
	targetExe := filepath.Join(dir, `gravproxy-uninstalled-1 & [2] %TEMP% 'q' тест.exe`)
	sibling := filepath.Join(dir, `keep-me & [1].txt`)
	if err := os.WriteFile(targetExe, []byte("MZ"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sibling, []byte("keep"), 0644); err != nil {
		t.Fatal(err)
	}

	cmd := buildSelfCleanupCommand(0, targetExe, "")
	if cmd == nil {
		t.Fatal("expected non-nil command")
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("exe-only cleanup failed: %v (output: %s)", err, string(out))
	}
	if _, err := os.Stat(targetExe); !os.IsNotExist(err) {
		t.Fatalf("expected targetExe %q to be deleted", targetExe)
	}
	if _, err := os.Stat(sibling); err != nil {
		t.Fatalf("expected sibling %q to remain untouched: %v", sibling, err)
	}
}

func TestSelfCleanupRefusesJunctionDir(t *testing.T) {
	root := t.TempDir()
	realTarget := filepath.Join(root, "real-target")
	if err := os.MkdirAll(realTarget, 0755); err != nil {
		t.Fatal(err)
	}
	precious := filepath.Join(realTarget, "precious.txt")
	if err := os.WriteFile(precious, []byte("do not delete"), 0644); err != nil {
		t.Fatal(err)
	}
	junction := filepath.Join(root, "junction-dir")
	mk := exec.Command("cmd.exe", "/c", "mklink", "/J", junction, realTarget)
	mk.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	if out, err := mk.CombinedOutput(); err != nil {
		t.Skipf("mklink /J unavailable: %v (%s)", err, string(out))
	}

	if isSafeCleanupDir(junction) {
		t.Fatalf("expected isSafeCleanupDir to reject NTFS junction %q", junction)
	}

	c := exec.Command(resolvePowerShellExe(), "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", selfCleanupScript)
	c.Dir = os.TempDir()
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	c.Env = append(stripCleanupEnv(os.Environ()), "GP_CLEANUP_DIR="+junction)
	if err := c.Run(); err == nil {
		t.Fatal("expected PowerShell cleanup to exit non-zero when GP_CLEANUP_DIR is a junction")
	}
	if _, statErr := os.Stat(precious); statErr != nil {
		t.Fatalf("junction target file was deleted: %v", statErr)
	}
}

func TestOpRunningCASContention(t *testing.T) {
	a := NewApp("GravProxy.exe")
	if !a.acquireOp() {
		t.Fatal("expected first acquireOp to succeed")
	}
	if a.acquireOp() {
		t.Fatal("expected second acquireOp to fail while held")
	}

	if res := a.Install(InstallRequest{}); res.OK || res.Message != errOpAlreadyRunning || res.Issues != 1 {
		t.Fatalf("expected Install contention rejection, got %+v", res)
	}
	if res := a.Uninstall(); res.OK || res.Message != errOpAlreadyRunning || res.Issues != 1 {
		t.Fatalf("expected Uninstall contention rejection, got %+v", res)
	}
	if res := a.Repatch(InstallRequest{}); res.OK || res.Message != errOpAlreadyRunning || res.Issues != 1 {
		t.Fatalf("expected Repatch contention rejection, got %+v", res)
	}
	if res := a.UpdateRuleSets(); res.OK || res.Message != errOpAlreadyRunning || res.Issues != 1 {
		t.Fatalf("expected UpdateRuleSets contention rejection, got %+v", res)
	}
	if err := a.DownloadAndApplyUpdate(updater.ReleaseInfo{}); err == nil || !strings.Contains(err.Error(), errOpAlreadyRunning) {
		t.Fatalf("expected DownloadAndApplyUpdate contention error, got %v", err)
	}
	if opts := a.TestNodesStability(""); opts != nil {
		t.Fatalf("expected TestNodesStability to return nil under contention, got %+v", opts)
	}
	if res := a.SelectNode("", false); res.OK || res.Message != errOpAlreadyRunning || res.Issues != 1 {
		t.Fatalf("expected SelectNode contention rejection, got %+v", res)
	}
	if res := a.RepickNode(); res.OK || res.Message != errOpAlreadyRunning || res.Issues != 1 {
		t.Fatalf("expected RepickNode contention rejection, got %+v", res)
	}
	if res := a.TogglePause(); res.OK || res.Message != errOpAlreadyRunning || res.Issues != 1 {
		t.Fatalf("expected TogglePause contention rejection, got %+v", res)
	}
	var busyLogs []string
	a.logFn = func(s string) { busyLogs = append(busyLogs, s) }
	if opts := a.ListNodes("", true); opts != nil {
		t.Fatalf("expected ListNodes(probeGeo=true) to return nil under contention, got %+v", opts)
	}
	if items := a.RunConnectivityTest(); items != nil {
		t.Fatalf("expected RunConnectivityTest to return nil under contention, got %+v", items)
	}
	if res := a.RequestElevation(); res.OK || res.Message != errOpAlreadyRunning || res.Issues != 1 {
		t.Fatalf("expected RequestElevation contention rejection, got %+v", res)
	}
	if res := a.EnableElevatedTUN(); res.OK || res.Message != errOpAlreadyRunning || res.Issues != 1 {
		t.Fatalf("expected EnableElevatedTUN contention rejection, got %+v", res)
	}
	if len(busyLogs) < 2 || !strings.Contains(strings.Join(busyLogs, "\n"), errOpAlreadyRunning) {
		t.Fatalf("expected busy warning logs for ListNodes and RunConnectivityTest, got %v", busyLogs)
	}
	if !a.opRunning.Load() {
		t.Fatal("contention rejections must not clear caller's opRunning lock")
	}

	a.releaseOp()

	var wins atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if a.acquireOp() {
				wins.Add(1)
				time.Sleep(15 * time.Millisecond)
				a.releaseOp()
			}
		}()
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("expected exactly 1 concurrent winner, got %d", wins.Load())
	}
}

func TestTrayClientBlocksRedirectsAndProtectsToken(t *testing.T) {
	var leaked atomic.Bool
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	var gotMethod atomic.Value
	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod.Store(r.Method)
		http.Redirect(w, r, targetSrv.URL+"/steal", http.StatusFound)
	}))
	defer redirectSrv.Close()

	dataDir := t.TempDir()
	if _, err := config.EnsureControlToken(dataDir); err != nil {
		t.Fatal(err)
	}
	port := redirectSrv.Listener.Addr().(*net.TCPAddr).Port

	a := NewApp("GravProxy.exe")
	err := a.sendTrayControlTimeout(dataDir, port, "/_ctl/reload", 2*time.Second)
	if err == nil {
		t.Fatal("expected 302 redirect response to fail tray control request")
	}
	if leaked.Load() {
		t.Fatal("trayClient followed redirect and leaked X-GravProxy-Token")
	}
	if m, _ := gotMethod.Load().(string); m != http.MethodPost {
		t.Fatalf("expected POST to mutating /_ctl route, got %q", m)
	}
}

func TestRepatchPreservesPACModePersistsComponentsAndChecksErrors(t *testing.T) {
	localAppData := t.TempDir()
	t.Setenv("LOCALAPPDATA", localAppData)

	dataDir, err := config.DefaultDataDir()
	if err != nil {
		t.Fatal(err)
	}
	initCfg := config.Default()
	initCfg.ProxyPort = freeLoopbackPort(t)
	initCfg.PACPort = freeLoopbackPort(t)
	initCfg.PACMode = "system"
	initCfg.VPNMode = "ru-blocked"
	initCfg.Components.Tray = true
	initCfg.Components.Antigravity = true
	initCfg.Components.OpenCode = true
	initCfg.Components.ClaudeDesktop = false
	initCfg.Components.BrowserPAC = true
	initCfg.Components.YouTubePAC = false
	initCfg.Components.VPNTun = false
	if err := config.SaveToDir(dataDir, initCfg); err != nil {
		t.Fatal(err)
	}

	a := NewApp("GravProxy.exe")
	a.isElevatedFn = func() bool { return false }
	a.applyTargetPatchesFn = func(dataDir, installedExe string, cfg *config.Config, req InstallRequest, emitSteps bool) []string {
		return nil
	}

	res := a.Repatch(InstallRequest{
		PACMode:       "",
		Antigravity:   false,
		OpenCode:      false,
		ClaudeDesktop: true,
		BrowserPAC:    false,
		YouTubePAC:    true,
		VPNTun:        false,
		VPNMode:       "ru-blocked",
	})
	if !res.OK {
		t.Fatalf("expected Repatch to succeed, got %+v", res)
	}

	saved, err := config.LoadFromDir(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if saved.PACMode != "system" {
		t.Fatalf("expected PACMode=system preserved when req.PACMode is empty, got %q", saved.PACMode)
	}
	if saved.Components.Antigravity || saved.Components.OpenCode || !saved.Components.ClaudeDesktop {
		t.Fatalf("expected updated app flags persisted, got %+v", saved.Components)
	}
	if saved.Components.BrowserPAC || !saved.Components.YouTubePAC || saved.Components.VPNTun {
		t.Fatalf("expected updated PAC/VPN flags persisted, got %+v", saved.Components)
	}
	if !saved.Components.Tray {
		t.Fatal("expected existing Tray flag preserved by Repatch")
	}

	cfgPath := filepath.Join(dataDir, config.ConfigFileName)
	corruptPayload := "{not-valid-json"
	if err := os.WriteFile(cfgPath, []byte(corruptPayload), 0644); err != nil {
		t.Fatal(err)
	}
	badRes := a.Repatch(InstallRequest{Antigravity: true})
	if badRes.OK || badRes.Issues == 0 {
		t.Fatalf("expected Repatch to fail on corrupt config.json, got %+v", badRes)
	}
	afterRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterRaw) != corruptPayload {
		t.Fatalf("expected corrupt config.json not to be overwritten with defaults, got %q", string(afterRaw))
	}
}

func TestLiveStreamShutdownCancelsInFlightAndWaits(t *testing.T) {
	localAppData := t.TempDir()
	t.Setenv("LOCALAPPDATA", localAppData)

	dataDir, err := config.DefaultDataDir()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.EnsureControlToken(dataDir); err != nil {
		t.Fatal(err)
	}

	inFlight := make(chan struct{}, 1)
	canceled := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_ctl/status" {
			select {
			case inFlight <- struct{}{}:
			default:
			}
			<-r.Context().Done()
			select {
			case canceled <- struct{}{}:
			default:
			}
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.PACPort = srv.Listener.Addr().(*net.TCPAddr).Port
	cfg.ProxyPort = 1
	cfg.Components.BrowserPAC = false
	if err := config.SaveToDir(dataDir, cfg); err != nil {
		t.Fatal(err)
	}

	a := NewApp("GravProxy.exe")
	var shutdownDone atomic.Bool
	var emittedAfterShutdown atomic.Bool
	a.emitFn = func(event string, data ...any) {
		if shutdownDone.Load() {
			emittedAfterShutdown.Store(true)
		}
	}

	a.startup(context.Background())
	a.markUIReady()

	select {
	case <-inFlight:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for liveStreamLoop in-flight status request")
	}

	t0 := time.Now()
	a.shutdown(context.Background())
	shutdownDone.Store(true)
	elapsed := time.Since(t0)

	if elapsed > 1500*time.Millisecond {
		t.Fatalf("shutdown took too long (%v); liveCtx cancellation should abort in-flight poll immediately", elapsed)
	}
	select {
	case <-a.liveDone:
	default:
		t.Fatal("expected liveDone to be closed before shutdown returned")
	}
	select {
	case <-canceled:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("expected server request context to be canceled by shutdown")
	}
	if emittedAfterShutdown.Load() {
		t.Fatal("liveStreamLoop emitted an event after shutdown returned")
	}
}

func TestSelectNodeParsesJSONErrorAndSendsPost(t *testing.T) {
	localAppData := t.TempDir()
	t.Setenv("LOCALAPPDATA", localAppData)

	dataDir, err := config.DefaultDataDir()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.EnsureControlToken(dataDir); err != nil {
		t.Fatal(err)
	}

	var gotMethod atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod.Store(r.Method)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "узел не отвечает"})
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.PACPort = srv.Listener.Addr().(*net.TCPAddr).Port
	if err := config.SaveToDir(dataDir, cfg); err != nil {
		t.Fatal(err)
	}

	a := NewApp("GravProxy.exe")
	res := a.SelectNode("", false)
	if res.OK {
		t.Fatalf("expected SelectNode failure on 500 response, got %+v", res)
	}
	if res.Message != "узел не отвечает" {
		t.Fatalf("expected parsed JSON error message, got %q", res.Message)
	}
	if m, _ := gotMethod.Load().(string); m != http.MethodPost {
		t.Fatalf("expected POST to /_ctl/switch, got %q", m)
	}
}

func TestSummarizeSmartDNSProbeThreshold(t *testing.T) {
	scoreOneOnly := []engine.SmartDNSProbeResult{
		{Name: "p1", URL: "smartdns://https://a/dns-query", Score: 1, LatencyMs: 40},
		{Name: "p2", URL: "smartdns://https://b/dns-query", Score: 0, LatencyMs: 80},
	}
	sum, working := summarizeSmartDNSProbe(scoreOneOnly)
	if sum.OK || working != 0 {
		t.Fatalf("expected OK=false and working=0 when max score is 1, got ok=%v working=%d summary=%q", sum.OK, working, sum.Summary)
	}

	withWorking := []engine.SmartDNSProbeResult{
		{Name: "p1", URL: "smartdns://https://a/dns-query", Score: 1, LatencyMs: 20},
		{Name: "p2", URL: "smartdns://https://b/dns-query", Score: 2, LatencyMs: 55},
		{Name: "p3", URL: "smartdns://https://c/dns-query", Score: 3, LatencyMs: 90},
	}
	sum2, working2 := summarizeSmartDNSProbe(withWorking)
	if !sum2.OK || working2 != 2 || sum2.SelectedURL != "smartdns://https://c/dns-query" {
		t.Fatalf("unexpected working summary: %+v working=%d", sum2, working2)
	}
	if !strings.Contains(sum2.Summary, "рабочих 2/3") {
		t.Fatalf("expected summary to report working 2/3, got %q", sum2.Summary)
	}
}

func TestClearStaleUpstreamEndpointOnSwitchToVLESS(t *testing.T) {
	cfg := config.Default()
	cfg.Mode = "vless"
	cfg.EndpointURL = "socks5://127.0.0.1:1080"
	clearStaleUpstreamEndpoint(&cfg, "")
	if cfg.EndpointURL != "" {
		t.Fatalf("expected stale socks5 EndpointURL to be cleared when switching to vless with empty input, got %q", cfg.EndpointURL)
	}

	cfg.EndpointURL = "http://127.0.0.1:8080"
	clearStaleUpstreamEndpoint(&cfg, "")
	if cfg.EndpointURL != "" {
		t.Fatalf("expected stale http EndpointURL to be cleared, got %q", cfg.EndpointURL)
	}

	vlessURL := "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#test"
	cfg.EndpointURL = vlessURL
	clearStaleUpstreamEndpoint(&cfg, "")
	if cfg.EndpointURL != vlessURL {
		t.Fatalf("expected valid vless EndpointURL to be preserved, got %q", cfg.EndpointURL)
	}
}

func TestInstallHandlesExistingCleanupTempExe(t *testing.T) {
	localAppData := t.TempDir()
	t.Setenv("LOCALAPPDATA", localAppData)

	otherTemp := filepath.Join(t.TempDir(), "gravproxy-old-temp.exe")
	if err := os.WriteFile(otherTemp, []byte("MZ"), 0644); err != nil {
		t.Fatal(err)
	}

	a := NewApp(filepath.Join(t.TempDir(), "current.exe"))
	a.cleanupTempExe = otherTemp
	_ = a.Install(InstallRequest{Mode: "upstream", EndpointInput: "not-a-proxy"})
	if _, err := os.Stat(otherTemp); !os.IsNotExist(err) {
		t.Fatalf("expected stale non-self cleanupTempExe %s to be removed during Install", otherTemp)
	}

	selfTemp := filepath.Join(t.TempDir(), "relocated-self.exe")
	a2 := NewApp(selfTemp)
	a2.cleanupTempExe = selfTemp
	_ = a2.Install(InstallRequest{Mode: "upstream", EndpointInput: "not-a-proxy"})
	if a2.cleanupTempExe != selfTemp {
		t.Fatalf("expected self cleanupTempExe to remain scheduled for shutdown cleanup, got %q", a2.cleanupTempExe)
	}
}

func TestDownloadAndApplyUpdateRejectsNonElevatedProgramFiles(t *testing.T) {
	elevDir := patcher.ElevatedInstallDir()
	if elevDir == "" {
		t.Skip("Program Files directory unavailable")
	}
	progFilesExe := filepath.Join(elevDir, "GravProxy.exe")

	if err := checkUpdateElevation(progFilesExe, false); err == nil || !strings.Contains(err.Error(), "Program Files") {
		t.Fatalf("expected Program Files elevation error for non-elevated process, got %v", err)
	}
	if err := checkUpdateElevation(progFilesExe, true); err != nil {
		t.Fatalf("expected elevated Program Files update to be allowed, got %v", err)
	}
	userExe := filepath.Join(t.TempDir(), "GravProxy.exe")
	_, hostElevExistsErr := os.Lstat(patcher.ElevatedBinaryPath())
	if hostElevExistsErr == nil {
		if err := checkUpdateElevation(userExe, false); err == nil || !strings.Contains(err.Error(), "Program Files") {
			t.Fatalf("expected non-elevated user-dir update to be blocked when Program Files binary exists, got %v", err)
		}
		if err := checkUpdateElevation(userExe, true); err != nil {
			t.Fatalf("expected elevated user-dir update to be allowed, got %v", err)
		}
	} else {
		if err := checkUpdateElevation(userExe, false); err != nil {
			t.Fatalf("expected non-elevated user-dir update to be allowed when no Program Files binary exists, got %v", err)
		}
	}

	aBlocked := NewApp(userExe)
	aBlocked.isElevatedFn = func() bool { return false }
	aBlocked.checkUpdateElevationFn = func(curExe string, elevated bool) error {
		if !elevated {
			return errors.New("обнаружена защищённая установка GravProxy в Program Files — для обновления нажмите «Запустить от администратора»")
		}
		return nil
	}
	aBlocked.cachedUpdate = &updater.ReleaseInfo{
		Tag:            "v9.9.9",
		Version:        "9.9.9",
		DownloadURL:    "https://github.com/qlfu/grav-proxy/releases/download/v9.9.9/GravProxy.exe",
		ExpectedSHA256: strings.Repeat("a", 64),
		IsNewer:        true,
	}
	if err := aBlocked.DownloadAndApplyUpdate(updater.ReleaseInfo{}); err == nil || !strings.Contains(err.Error(), "Program Files") {
		t.Fatalf("expected DownloadAndApplyUpdate to block non-elevated user binary when Program Files copy exists, got %v", err)
	}

	if !patcher.IsProcessElevated() {
		a := NewApp(progFilesExe)
		a.cachedUpdate = &updater.ReleaseInfo{
			Tag:            "v9.9.9",
			Version:        "9.9.9",
			DownloadURL:    "https://github.com/qlfu/grav-proxy/releases/download/v9.9.9/GravProxy.exe",
			ExpectedSHA256: strings.Repeat("a", 64),
			IsNewer:        true,
		}
		err := a.DownloadAndApplyUpdate(updater.ReleaseInfo{})
		if err == nil || !strings.Contains(err.Error(), "Program Files") {
			t.Fatalf("expected DownloadAndApplyUpdate to fail fast for non-elevated Program Files binary, got %v", err)
		}
	}
}

func TestUninstallDefersElevDirCleanupInGUIModeAndInstallClearsIt(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())

	elevDir := filepath.Join(t.TempDir(), "GravProxyElev")
	if err := os.MkdirAll(elevDir, 0755); err != nil {
		t.Fatal(err)
	}
	selfExe := filepath.Join(elevDir, "GravProxy.exe")
	sibling := filepath.Join(elevDir, "stale.dat")
	if err := os.WriteFile(selfExe, []byte("MZ"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sibling, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}

	a := NewApp(selfExe)
	a.emitFn = func(string, ...any) {}
	a.stateMu.Lock()
	a.ctx = context.Background()
	a.stateMu.Unlock()

	if issues := a.cleanupElevatedInstallDir(elevDir, true); issues != 0 {
		t.Fatalf("expected 0 issues deferring elevDir cleanup, got %d", issues)
	}
	if _, err := os.Stat(sibling); !os.IsNotExist(err) {
		t.Fatalf("expected sibling file %s to be deleted immediately", sibling)
	}
	if _, err := os.Stat(selfExe); err != nil {
		t.Fatalf("expected running selfExe %s to remain until shutdown: %v", selfExe, err)
	}

	a.stateMu.Lock()
	gotDir := a.pendingElevDeleteDir
	gotExe := a.pendingElevSelfExe
	a.stateMu.Unlock()
	if gotDir != elevDir || gotExe != selfExe {
		t.Fatalf("expected pendingElevDeleteDir=%q pendingElevSelfExe=%q, got %q / %q", elevDir, selfExe, gotDir, gotExe)
	}

	_ = a.Install(InstallRequest{Mode: "upstream", EndpointInput: "not-a-proxy"})
	a.stateMu.Lock()
	gotDirAfter := a.pendingElevDeleteDir
	gotExeAfter := a.pendingElevSelfExe
	a.stateMu.Unlock()
	if gotDirAfter != "" || gotExeAfter != "" {
		t.Fatalf("expected Install to clear deferred elevDir cleanup, got %q / %q", gotDirAfter, gotExeAfter)
	}
}

func TestSaveThemeSkipsDeletedConfigAndGuardsContention(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())

	dataDir, err := config.DefaultDataDir()
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dataDir, config.ConfigFileName)
	initCfg := config.Default()
	initCfg.Theme = "dark"
	if err := config.SaveToDir(dataDir, initCfg); err != nil {
		t.Fatal(err)
	}

	a := NewApp("GravProxy.exe")
	if !a.acquireOp() {
		t.Fatal("failed to acquire op lock")
	}
	a.SaveTheme("light")
	a.releaseOp()
	gotCfg, err := config.LoadFromDir(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if gotCfg.Theme != "dark" {
		t.Fatalf("expected SaveTheme to skip while opRunning is held, got theme=%q", gotCfg.Theme)
	}

	a.stateMu.Lock()
	a.pendingSelfDelete = true
	a.stateMu.Unlock()
	a.SaveTheme("light")
	a.stateMu.Lock()
	a.pendingSelfDelete = false
	a.stateMu.Unlock()
	gotCfg, err = config.LoadFromDir(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if gotCfg.Theme != "dark" {
		t.Fatalf("expected SaveTheme to skip while pendingSelfDelete is true, got theme=%q", gotCfg.Theme)
	}

	if err := os.Remove(cfgPath); err != nil {
		t.Fatal(err)
	}
	a.SaveTheme("light")
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("expected SaveTheme not to recreate deleted %s", cfgPath)
	}
}

func TestShortcutsBackupHasPending(t *testing.T) {
	dir := t.TempDir()
	if shortcutsBackupHasPending(dir) {
		t.Fatal("expected false when shortcuts-backup.json does not exist")
	}
	bakPath := filepath.Join(dir, "shortcuts-backup.json")
	if err := os.WriteFile(bakPath, []byte("[]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if shortcutsBackupHasPending(dir) {
		t.Fatal("expected false for empty JSON array")
	}
	if err := os.WriteFile(bakPath, []byte(`[{"shortcutPath":"C:\\x.lnk"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if !shortcutsBackupHasPending(dir) {
		t.Fatal("expected true when remaining shortcut backup entries exist")
	}
}

func TestScheduleSelfCleanupNeverSchedulesRebootOnUserPaths(t *testing.T) {
	tempExe := filepath.Join(t.TempDir(), "gravproxy-uninstalled-1.exe")
	localDir := filepath.Join(t.TempDir(), "GravProxy")
	localExe := filepath.Join(localDir, "GravProxy.exe")
	adminDir := filepath.Join(t.TempDir(), "AdminGravProxy")
	adminExe := filepath.Join(adminDir, "GravProxy.exe")

	var scheduled []string
	recordReboot := func(p string) { scheduled = append(scheduled, p) }

	// PowerShell succeeded while elevated on cleanupTempExe -> must NEVER schedule reboot delete.
	scheduleSelfCleanupWith(
		tempExe, "", "", false,
		func(string, string) error { return nil },
		func() bool { return true },
		func(string) bool { return true },
		recordReboot,
	)
	if len(scheduled) != 0 {
		t.Fatalf("expected zero reboot-delete entries when PowerShell started, got %v", scheduled)
	}

	// PowerShell failed while elevated on user-writable %TEMP% -> must NEVER schedule reboot delete.
	scheduleSelfCleanupWith(
		tempExe, "", "", false,
		func(string, string) error { return errors.New("ps unavailable") },
		func() bool { return true },
		func(string) bool { return false },
		recordReboot,
	)
	if len(scheduled) != 0 {
		t.Fatalf("expected zero reboot-delete entries for non-admin-protected temp exe, got %v", scheduled)
	}

	// PowerShell failed while elevated on user-writable %LOCALAPPDATA% -> must NEVER schedule reboot delete.
	scheduleSelfCleanupWith(
		"", localExe, localDir, true,
		func(string, string) error { return errors.New("ps unavailable") },
		func() bool { return true },
		func(string) bool { return false },
		recordReboot,
	)
	if len(scheduled) != 0 {
		t.Fatalf("expected zero reboot-delete entries for non-admin-protected dataDir, got %v", scheduled)
	}

	// PowerShell failed while elevated on admin-protected Program Files paths -> allowed.
	scheduleSelfCleanupWith(
		"", adminExe, adminDir, true,
		func(string, string) error { return errors.New("ps unavailable") },
		func() bool { return true },
		func(p string) bool {
			return strings.EqualFold(filepath.Clean(p), filepath.Clean(adminExe)) ||
				strings.EqualFold(filepath.Clean(p), filepath.Clean(adminDir))
		},
		recordReboot,
	)
	if len(scheduled) != 2 || scheduled[0] != adminExe || scheduled[1] != adminDir {
		t.Fatalf("expected reboot-delete only for admin-protected exe+dir, got %v", scheduled)
	}
}

func TestSelfCleanupNonRecursiveRefusesChildJunction(t *testing.T) {
	if strings.Contains(strings.ToLower(selfCleanupScript), "-recurse") {
		t.Fatalf("selfCleanupScript must not use -Recurse: %s", selfCleanupScript)
	}
	if !strings.Contains(selfCleanupScript, "[System.IO.Directory]::Delete($d, $false)") {
		t.Fatalf("selfCleanupScript must use non-recursive Directory.Delete: %s", selfCleanupScript)
	}

	root := t.TempDir()
	realTarget := filepath.Join(root, "real-target")
	if err := os.MkdirAll(realTarget, 0755); err != nil {
		t.Fatal(err)
	}
	precious := filepath.Join(realTarget, "precious.txt")
	if err := os.WriteFile(precious, []byte("keep-safe"), 0644); err != nil {
		t.Fatal(err)
	}

	cleanupDir := filepath.Join(root, "GravProxy")
	if err := os.MkdirAll(cleanupDir, 0755); err != nil {
		t.Fatal(err)
	}
	exePath := filepath.Join(cleanupDir, "GravProxy.exe")
	if err := os.WriteFile(exePath, []byte("MZ"), 0644); err != nil {
		t.Fatal(err)
	}
	childJunction := filepath.Join(cleanupDir, "child-junction")
	mk := exec.Command("cmd.exe", "/c", "mklink", "/J", childJunction, realTarget)
	mk.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	if out, err := mk.CombinedOutput(); err != nil {
		t.Skipf("mklink /J unavailable: %v (%s)", err, string(out))
	}

	cmd := buildSelfCleanupCommand(0, exePath, cleanupDir)
	if cmd == nil {
		t.Fatal("expected non-nil cleanup command")
	}
	if err := cmd.Run(); err == nil {
		t.Fatal("expected non-recursive cleanup to exit non-zero when cleanupDir contains a child junction")
	}
	if _, err := os.Stat(exePath); !os.IsNotExist(err) {
		t.Fatalf("expected exe %q to be deleted, stat err=%v", exePath, err)
	}
	if _, err := os.Stat(precious); err != nil {
		t.Fatalf("child junction target file was deleted: %v", err)
	}
}

func TestApplyDownloadedUpdateVerificationRollbackAndCleanup(t *testing.T) {
	t.Run("tampered_dl_deletes_file_preserves_secondaries_and_restarts_tray", func(t *testing.T) {
		root := t.TempDir()
		dataDir := filepath.Join(root, "data")
		elevDir := filepath.Join(root, "ProgramFiles")
		curDir := filepath.Join(root, "current")
		for _, d := range []string{dataDir, elevDir, curDir} {
			if err := os.MkdirAll(d, 0755); err != nil {
				t.Fatal(err)
			}
		}
		curExe := filepath.Join(curDir, "GravProxy.exe")
		installedExe := filepath.Join(dataDir, "GravProxy.exe")
		elevExe := filepath.Join(elevDir, "GravProxy.exe")
		origData := makeMinimalValidPE([]byte("old-data-binary"))
		origElev := makeMinimalValidPE([]byte("old-elev-binary"))
		for p, b := range map[string][]byte{curExe: origData, installedExe: origData, elevExe: origElev} {
			if err := os.WriteFile(p, b, 0644); err != nil {
				t.Fatal(err)
			}
		}

		tamperedBytes := makeMinimalValidPE([]byte("tampered-payload"))
		dlPath := filepath.Join(root, "GravProxy-update-tampered.exe")
		if err := os.WriteFile(dlPath, tamperedBytes, 0644); err != nil {
			t.Fatal(err)
		}
		wrongSHA := strings.Repeat("b", 64)

		var restartCalled bool
		var applyCalled bool
		a := NewApp(curExe)
		ops := updateApplyOps{
			isLoopbackOpen:     func(int, time.Duration) bool { return false },
			sendTrayStop:       func(string, int) error { return nil },
			stopTrayProcesses:  func(string) int { return 1 },
			waitPortsClosed:    func(int, int, time.Duration) bool { return true },
			readVerifiedBytes:  updater.ReadVerifiedUpdateBytes,
			elevatedBinaryPath: func() string { return elevExe },
			setAdminFileDACL:   func(string, bool) error { return nil },
			applyAndRestart: func(string, string, ...string) error {
				applyCalled = true
				return nil
			},
			restartTray: func(string, string, bool) string {
				restartCalled = true
				return ""
			},
		}

		err := a.applyDownloadedUpdate(config.Default(), dataDir, curExe, dlPath, wrongSHA, true, ops)
		if err == nil {
			t.Fatal("expected SHA-256 verification failure")
		}
		if applyCalled {
			t.Fatal("applyAndRestart must not be called when verification fails")
		}
		if !restartCalled {
			t.Fatal("expected old tray to be restarted after verification failure")
		}
		if _, statErr := os.Stat(dlPath); !os.IsNotExist(statErr) {
			t.Fatalf("expected failed dlPath %s to be deleted", dlPath)
		}
		if got, _ := os.ReadFile(installedExe); !bytes.Equal(got, origData) {
			t.Fatal("installedExe must remain untouched when verification fails")
		}
		if got, _ := os.ReadFile(elevExe); !bytes.Equal(got, origElev) {
			t.Fatal("elevExe must remain untouched when verification fails")
		}
	})

	t.Run("rollback_on_apply_error_restores_secondaries_before_restarting_tray", func(t *testing.T) {
		root := t.TempDir()
		dataDir := filepath.Join(root, "data")
		elevDir := filepath.Join(root, "ProgramFiles")
		curDir := filepath.Join(root, "current")
		for _, d := range []string{dataDir, elevDir, curDir} {
			if err := os.MkdirAll(d, 0755); err != nil {
				t.Fatal(err)
			}
		}
		curExe := filepath.Join(curDir, "GravProxy.exe")
		installedExe := filepath.Join(dataDir, "GravProxy.exe")
		elevExe := filepath.Join(elevDir, "GravProxy.exe")
		origData := makeMinimalValidPE([]byte("old-data-binary"))
		origElev := makeMinimalValidPE([]byte("old-elev-binary"))
		for p, b := range map[string][]byte{curExe: origData, installedExe: origData, elevExe: origElev} {
			if err := os.WriteFile(p, b, 0644); err != nil {
				t.Fatal(err)
			}
		}

		newPE := makeMinimalValidPE([]byte("new-verified-binary-v2.4"))
		sum := sha256.Sum256(newPE)
		wantSHA := hex.EncodeToString(sum[:])
		dlPath := filepath.Join(root, "GravProxy-update-valid.exe")
		if err := os.WriteFile(dlPath, newPE, 0644); err != nil {
			t.Fatal(err)
		}

		var daclTargets []string
		var events []string
		a := NewApp(curExe)
		ops := updateApplyOps{
			isLoopbackOpen:     func(int, time.Duration) bool { return false },
			sendTrayStop:       func(string, int) error { return nil },
			stopTrayProcesses:  func(string) int { return 1 },
			waitPortsClosed:    func(int, int, time.Duration) bool { return true },
			readVerifiedBytes:  updater.ReadVerifiedUpdateBytes,
			elevatedBinaryPath: func() string { return elevExe },
			setAdminFileDACL: func(path string, allowUsers bool) error {
				if strings.EqualFold(filepath.Clean(path), filepath.Clean(elevExe)) && allowUsers {
					daclTargets = append(daclTargets, path)
					events = append(events, "dacl-elev")
				}
				return nil
			},
			applyAndRestart: func(string, string, ...string) error {
				events = append(events, "apply-fail")
				if got, _ := os.ReadFile(installedExe); !bytes.Equal(got, newPE) {
					t.Errorf("expected installedExe updated before applyAndRestart")
				}
				if got, _ := os.ReadFile(elevExe); !bytes.Equal(got, newPE) {
					t.Errorf("expected elevExe updated before applyAndRestart")
				}
				if _, err := os.Stat(fmt.Sprintf("%s.upd-bak.%d", installedExe, os.Getpid())); err != nil {
					t.Errorf("expected installedExe backup sibling during apply: %v", err)
				}
				if _, err := os.Stat(fmt.Sprintf("%s.upd-bak.%d", elevExe, os.Getpid())); err != nil {
					t.Errorf("expected elevExe backup sibling during apply: %v", err)
				}
				return errors.New("simulated replace failure")
			},
			restartTray: func(string, string, bool) string {
				events = append(events, "restart-tray")
				if got, _ := os.ReadFile(installedExe); !bytes.Equal(got, origData) {
					t.Errorf("expected installedExe rolled back BEFORE restartTray")
				}
				if got, _ := os.ReadFile(elevExe); !bytes.Equal(got, origElev) {
					t.Errorf("expected elevExe rolled back BEFORE restartTray")
				}
				return ""
			},
		}

		err := a.applyDownloadedUpdate(config.Default(), dataDir, curExe, dlPath, wantSHA, true, ops)
		if err == nil {
			t.Fatal("expected error from failed applyAndRestart")
		}
		if got, _ := os.ReadFile(installedExe); !bytes.Equal(got, origData) {
			t.Fatal("expected installedExe rolled back to original bytes")
		}
		if got, _ := os.ReadFile(elevExe); !bytes.Equal(got, origElev) {
			t.Fatal("expected elevExe rolled back to original bytes")
		}
		if len(daclTargets) < 2 {
			t.Fatalf("expected SetAdminOnlyFileDACL(elevExe, true) on both update and rollback, got %d calls", len(daclTargets))
		}
		for _, bak := range []string{
			fmt.Sprintf("%s.upd-bak.%d", installedExe, os.Getpid()),
			fmt.Sprintf("%s.upd-bak.%d", elevExe, os.Getpid()),
		} {
			if _, statErr := os.Stat(bak); !os.IsNotExist(statErr) {
				t.Fatalf("expected backup %s to be cleaned up after rollback", bak)
			}
		}
		if _, statErr := os.Stat(dlPath); !os.IsNotExist(statErr) {
			t.Fatalf("expected dlPath %s to be deleted after apply failure", dlPath)
		}
		wantOrder := []string{"dacl-elev", "apply-fail", "dacl-elev", "restart-tray"}
		if strings.Join(events, ",") != strings.Join(wantOrder, ",") {
			t.Fatalf("unexpected rollback/restart sequence: got %v, want %v", events, wantOrder)
		}
	})

	t.Run("success_updates_secondaries_and_cleans_backups", func(t *testing.T) {
		root := t.TempDir()
		dataDir := filepath.Join(root, "data")
		elevDir := filepath.Join(root, "ProgramFiles")
		curDir := filepath.Join(root, "current")
		for _, d := range []string{dataDir, elevDir, curDir} {
			if err := os.MkdirAll(d, 0755); err != nil {
				t.Fatal(err)
			}
		}
		curExe := filepath.Join(curDir, "GravProxy.exe")
		installedExe := filepath.Join(dataDir, "GravProxy.exe")
		elevExe := filepath.Join(elevDir, "GravProxy.exe")
		origBytes := makeMinimalValidPE([]byte("old-binary"))
		for _, p := range []string{curExe, installedExe, elevExe} {
			if err := os.WriteFile(p, origBytes, 0644); err != nil {
				t.Fatal(err)
			}
		}

		newPE := makeMinimalValidPE([]byte("new-binary-success"))
		sum := sha256.Sum256(newPE)
		wantSHA := hex.EncodeToString(sum[:])
		dlPath := filepath.Join(root, "GravProxy-update-ok.exe")
		if err := os.WriteFile(dlPath, newPE, 0644); err != nil {
			t.Fatal(err)
		}

		a := NewApp(curExe)
		ops := updateApplyOps{
			isLoopbackOpen:     func(int, time.Duration) bool { return false },
			sendTrayStop:       func(string, int) error { return nil },
			stopTrayProcesses:  func(string) int { return 0 },
			waitPortsClosed:    func(int, int, time.Duration) bool { return true },
			readVerifiedBytes:  updater.ReadVerifiedUpdateBytes,
			elevatedBinaryPath: func() string { return elevExe },
			setAdminFileDACL:   func(string, bool) error { return nil },
			applyAndRestart:    func(string, string, ...string) error { return nil },
			restartTray:        func(string, string, bool) string { return "" },
		}

		if err := a.applyDownloadedUpdate(config.Default(), dataDir, curExe, dlPath, wantSHA, true, ops); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got, _ := os.ReadFile(installedExe); !bytes.Equal(got, newPE) {
			t.Fatal("expected installedExe to contain verified update bytes")
		}
		if got, _ := os.ReadFile(elevExe); !bytes.Equal(got, newPE) {
			t.Fatal("expected elevExe to contain verified update bytes")
		}
		for _, bak := range []string{
			fmt.Sprintf("%s.upd-bak.%d", installedExe, os.Getpid()),
			fmt.Sprintf("%s.upd-bak.%d", elevExe, os.Getpid()),
		} {
			if _, statErr := os.Stat(bak); !os.IsNotExist(statErr) {
				t.Fatalf("expected backup %s to be deleted after success", bak)
			}
		}
	})
}

func TestRunConnectivityTestUnlockedDoesNotDeadlockWhileOpHeld(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	dataDir, err := config.DefaultDataDir()
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.ProxyPort = freeLoopbackPort(t)
	cfg.PACPort = freeLoopbackPort(t)
	if err := config.SaveToDir(dataDir, cfg); err != nil {
		t.Fatal(err)
	}

	a := NewApp("GravProxy.exe")
	if !a.acquireOp() {
		t.Fatal("failed to acquire op lock")
	}
	defer a.releaseOp()

	done := make(chan struct{})
	go func() {
		_ = a.runConnectivityTestUnlocked()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runConnectivityTestUnlocked deadlocked while opRunning was held")
	}
}

func TestRequestElevationAfterUninstallRelocation(t *testing.T) {
	t.Run("prefers_admin_protected_program_files_binary_and_keeps_temp_cleanup", func(t *testing.T) {
		dir := t.TempDir()
		tempExe := filepath.Join(dir, "gravproxy-uninstalled-1.exe")
		elevBin := filepath.Join(dir, "ProgramFiles-GravProxy.exe")
		if err := os.WriteFile(tempExe, []byte("MZ"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(elevBin, []byte("MZ"), 0644); err != nil {
			t.Fatal(err)
		}

		a := NewApp(tempExe)
		a.cleanupTempExe = tempExe
		var launched string
		res := a.requestElevationWith(
			func() bool { return false },
			func() string { return elevBin },
			func(p string) bool { return strings.EqualFold(filepath.Clean(p), filepath.Clean(elevBin)) },
			func(exe string, _ ...string) error {
				launched = exe
				return nil
			},
		)
		if !res.OK {
			t.Fatalf("expected RequestElevation to succeed, got %+v", res)
		}
		if launched != elevBin {
			t.Fatalf("expected admin-protected binary %q to be launched instead of temp exe, got %q", elevBin, launched)
		}
		if a.cleanupTempExe != tempExe {
			t.Fatalf("expected temp exe to remain scheduled for cleanup on shutdown, got %q", a.cleanupTempExe)
		}
	})

	t.Run("clears_cleanupTempExe_when_launching_relocated_temp_binary", func(t *testing.T) {
		dir := t.TempDir()
		tempExe := filepath.Join(dir, "gravproxy-uninstalled-2.exe")
		if err := os.WriteFile(tempExe, []byte("MZ"), 0644); err != nil {
			t.Fatal(err)
		}

		a := NewApp(tempExe)
		a.cleanupTempExe = tempExe
		var launched string
		res := a.requestElevationWith(
			func() bool { return false },
			func() string { return "" },
			func(string) bool { return false },
			func(exe string, _ ...string) error {
				launched = exe
				return nil
			},
		)
		if !res.OK {
			t.Fatalf("expected RequestElevation to succeed, got %+v", res)
		}
		if launched != tempExe {
			t.Fatalf("expected relocated temp exe %q to be launched, got %q", tempExe, launched)
		}
		if a.cleanupTempExe != "" {
			t.Fatalf("expected cleanupTempExe to be cleared so shutdown does not delete child's binary, got %q", a.cleanupTempExe)
		}
	})

	t.Run("preserves_cleanupTempExe_on_uac_cancel", func(t *testing.T) {
		tempExe := filepath.Join(t.TempDir(), "gravproxy-uninstalled-3.exe")
		a := NewApp(tempExe)
		a.cleanupTempExe = tempExe
		res := a.requestElevationWith(
			func() bool { return false },
			func() string { return "" },
			func(string) bool { return false },
			func(string, ...string) error { return errors.New("UAC cancelled") },
		)
		if res.OK {
			t.Fatalf("expected error on UAC cancel, got %+v", res)
		}
		if a.cleanupTempExe != tempExe {
			t.Fatalf("expected cleanupTempExe to stay set when UAC is cancelled, got %q", a.cleanupTempExe)
		}
	})
}

func TestApplyPinnedPoolSelectionUpstreamSetsMode(t *testing.T) {
	for _, raw := range []string{"socks5://127.0.0.1:1080#SocksNode", "http://127.0.0.1:8080#HTTPNode"} {
		cfg := config.Default()
		cfg.Mode = "vless"
		ep, ok := applyPinnedPoolSelection(&cfg, raw)
		if !ok || ep.Kind != happ.KindUpstream {
			t.Fatalf("expected %q to parse as KindUpstream, ok=%v kind=%v", raw, ok, ep.Kind)
		}
		if cfg.Mode != "upstream" || !cfg.PinnedNode || cfg.EndpointURL == "" {
			t.Fatalf("expected Mode=upstream PinnedNode=true EndpointURL set for %q, got %+v", raw, cfg)
		}
		// Ensure the vless-only stale-upstream guard in Install does NOT wipe cfg.EndpointURL.
		if cfg.Mode == "vless" && cfg.EndpointURL != "" {
			if parsed, ok := happ.ParseProxyEndpointURL(cfg.EndpointURL); ok && parsed.Kind == happ.KindUpstream {
				cfg.EndpointURL = ""
			}
		}
		if cfg.EndpointURL == "" {
			t.Fatalf("upstream pinned node %q was wiped after selection", raw)
		}
	}

	cfg := config.Default()
	cfg.Mode = "vless"
	vlessRaw := "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#VlessNode"
	if ep, ok := applyPinnedPoolSelection(&cfg, vlessRaw); !ok || ep.Kind != happ.KindVLESS || cfg.Mode != "vless" || !cfg.PinnedNode {
		t.Fatalf("unexpected VLESS pinned selection: ok=%v ep=%+v cfg=%+v", ok, ep, cfg)
	}
}

func TestDisableTrayAutostartAttemptsElevatedRemovalWhenNonElevated(t *testing.T) {
	a := NewApp("GravProxy.exe")
	var logs []string
	a.logFn = func(s string) { logs = append(logs, s) }

	runKeyCalled := false
	elevCalled := false
	a.disableTrayAutostartWith(
		func() { runKeyCalled = true },
		func() error {
			elevCalled = true
			return errors.New("schtasks delete: Access is denied")
		},
		func() bool { return false },
	)
	if !runKeyCalled || !elevCalled {
		t.Fatalf("expected both run-key and elevated task removal to run when non-elevated, got runKey=%v elev=%v", runKeyCalled, elevCalled)
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "[WARN]") || !strings.Contains(joined, "администратора") {
		t.Fatalf("expected clear admin-rights warning when non-elevated task deletion fails, got %q", joined)
	}
}

func TestRepatchBeforeInstallAndVPNTunAndReloadErrors(t *testing.T) {
	t.Run("does_not_create_config_before_install", func(t *testing.T) {
		t.Setenv("LOCALAPPDATA", t.TempDir())
		dataDir, err := config.DefaultDataDir()
		if err != nil {
			t.Fatal(err)
		}
		a := NewApp("GravProxy.exe")
		a.isElevatedFn = func() bool { return false }
		a.applyTargetPatchesFn = func(string, string, *config.Config, InstallRequest, bool) []string { return nil }

		res := a.Repatch(InstallRequest{
			Antigravity:   false,
			OpenCode:      false,
			BrowserPAC:    false,
			YouTubePAC:    true,
			ClaudeDesktop: true,
			VPNTun:        false,
		})
		if !res.OK {
			t.Fatalf("expected Repatch to succeed, got %+v", res)
		}
		cfgPath := filepath.Join(dataDir, config.ConfigFileName)
		if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
			t.Fatalf("Repatch before Install must not create %s", cfgPath)
		}
		if isInstalledInDir(dataDir, false, false) {
			t.Fatal("expected Installed=false after Repatch before Install")
		}
	})

	t.Run("vpntun_non_elevated_uac_cancel_keeps_pac_off_and_restarts_plain_proxy", func(t *testing.T) {
		t.Setenv("LOCALAPPDATA", t.TempDir())
		dataDir, err := config.DefaultDataDir()
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.Default()
		cfg.ProxyPort = freeLoopbackPort(t)
		cfg.PACPort = freeLoopbackPort(t)
		cfg.Components.Tray = true
		cfg.Components.BrowserPAC = true
		cfg.Components.YouTubePAC = true
		if err := config.SaveToDir(dataDir, cfg); err != nil {
			t.Fatal(err)
		}

		a := NewApp("GravProxy.exe")
		var logs []string
		a.logFn = func(s string) { logs = append(logs, s) }
		a.isElevatedFn = func() bool { return false }
		a.applyTargetPatchesFn = func(string, string, *config.Config, InstallRequest, bool) []string { return nil }
		a.ensureRuleSetsFn = func(context.Context, string, string, bool) engine.RuleSetSummary {
			return engine.RuleSetSummary{Ready: 2, Total: 2}
		}
		stopped := false
		a.stopRunningTrayFn = func(string, int, int) { stopped = true }
		uacCalled := false
		a.runElevatedVPNSetupFn = func(string, bool, int, int) (bool, uint32, error) {
			uacCalled = true
			return false, 0, fmt.Errorf("%w: %w", patcher.ErrUACCancelled, windows.ERROR_CANCELLED)
		}
		plainRestarted := false
		a.startPlainTrayFn = func(string, string, int) bool {
			plainRestarted = true
			return true
		}

		res := a.Repatch(InstallRequest{VPNTun: true, VPNMode: "ru-blocked", BrowserPAC: true, YouTubePAC: true})
		if res.OK || res.Issues == 0 {
			t.Fatalf("expected UAC-cancelled Repatch with VPNTun=true to report issue, got %+v", res)
		}
		if !stopped || !uacCalled || !plainRestarted {
			t.Fatalf("expected stop + UAC + plain tray restart, got stopped=%v uac=%v plain=%v", stopped, uacCalled, plainRestarted)
		}
		if !strings.Contains(strings.Join(logs, "\n"), "UAC") {
			t.Fatalf("expected UAC cancel warning log, got %v", logs)
		}
		saved, err := config.LoadFromDir(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		if saved.Components.BrowserPAC || saved.Components.YouTubePAC || !saved.Components.VPNTun {
			t.Fatalf("expected BrowserPAC=false YouTubePAC=false VPNTun=true (no PAC fallback), got %+v", saved.Components)
		}
	})

	t.Run("vpntun_non_elevated_uac_success_skips_reload", func(t *testing.T) {
		t.Setenv("LOCALAPPDATA", t.TempDir())
		dataDir, err := config.DefaultDataDir()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := config.EnsureControlToken(dataDir); err != nil {
			t.Fatal(err)
		}
		var reloadHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/_ctl/status":
				_ = json.NewEncoder(w).Encode(map[string]any{"isAdmin": false, "tunActive": false})
			case "/_ctl/reload":
				reloadHits.Add(1)
				w.WriteHeader(http.StatusOK)
			default:
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer srv.Close()

		cfg := config.Default()
		cfg.ProxyPort = freeLoopbackPort(t)
		cfg.PACPort = srv.Listener.Addr().(*net.TCPAddr).Port
		cfg.Components.Tray = true
		cfg.Components.VPNTun = false
		if err := config.SaveToDir(dataDir, cfg); err != nil {
			t.Fatal(err)
		}

		a := NewApp("GravProxy.exe")
		a.isElevatedFn = func() bool { return false }
		a.applyTargetPatchesFn = func(string, string, *config.Config, InstallRequest, bool) []string { return nil }
		a.ensureRuleSetsFn = func(context.Context, string, string, bool) engine.RuleSetSummary {
			return engine.RuleSetSummary{Ready: 2, Total: 2}
		}
		a.stopRunningTrayFn = func(string, int, int) {}
		uacCalled := false
		var gotAuto bool
		a.runElevatedVPNSetupFn = func(_ string, regAuto bool, _, _ int) (bool, uint32, error) {
			uacCalled = true
			gotAuto = regAuto
			return true, setupVPNExitOK, nil
		}

		res := a.Repatch(InstallRequest{VPNTun: true, VPNMode: "ru-blocked", BrowserPAC: true, YouTubePAC: true})
		if !res.OK || res.Issues != 0 {
			t.Fatalf("expected Repatch to succeed after UAC, got %+v", res)
		}
		if !uacCalled || !gotAuto {
			t.Fatalf("expected runElevatedVPNSetupFn(regAuto=true) called, got uacCalled=%v gotAuto=%v", uacCalled, gotAuto)
		}
		if reloadHits.Load() != 0 {
			t.Fatalf("expected /_ctl/reload to be skipped after fresh elevated tray startup, got %d hits", reloadHits.Load())
		}
	})

	t.Run("vpntun_non_elevated_already_elevated_tray_skips_uac_and_reloads", func(t *testing.T) {
		t.Setenv("LOCALAPPDATA", t.TempDir())
		dataDir, err := config.DefaultDataDir()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := config.EnsureControlToken(dataDir); err != nil {
			t.Fatal(err)
		}
		var reloadHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/_ctl/status":
				_ = json.NewEncoder(w).Encode(map[string]any{"isAdmin": true, "tunActive": true})
			case "/_ctl/reload":
				reloadHits.Add(1)
				w.WriteHeader(http.StatusOK)
			default:
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer srv.Close()

		cfg := config.Default()
		cfg.ProxyPort = freeLoopbackPort(t)
		cfg.PACPort = srv.Listener.Addr().(*net.TCPAddr).Port
		cfg.Components.VPNTun = true
		cfg.VPNMode = engine.VPNModeRUBlocked
		if err := config.SaveToDir(dataDir, cfg); err != nil {
			t.Fatal(err)
		}

		a := NewApp("GravProxy.exe")
		a.isElevatedFn = func() bool { return false }
		a.applyTargetPatchesFn = func(string, string, *config.Config, InstallRequest, bool) []string { return nil }
		a.ensureRuleSetsFn = func(context.Context, string, string, bool) engine.RuleSetSummary {
			return engine.RuleSetSummary{Ready: 2, Total: 2}
		}
		a.elevatedBinMatchesFn = func(string) bool { return true }
		uacCalled := false
		a.runElevatedVPNSetupFn = func(string, bool, int, int) (bool, uint32, error) {
			uacCalled = true
			return true, setupVPNExitOK, nil
		}

		res := a.Repatch(InstallRequest{VPNTun: true, VPNMode: engine.VPNModeGlobal})
		if !res.OK {
			t.Fatalf("expected in-place reload Repatch to succeed, got %+v", res)
		}
		if uacCalled {
			t.Fatal("expected zero UAC prompts when tray is already elevated with matching binary")
		}
		if reloadHits.Load() != 1 {
			t.Fatalf("expected 1 POST /_ctl/reload hit for mode switch, got %d", reloadHits.Load())
		}
	})

	t.Run("vpntun_elevated_updates_rulesets_and_elevated_copy", func(t *testing.T) {
		t.Setenv("LOCALAPPDATA", t.TempDir())
		dataDir, err := config.DefaultDataDir()
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.Default()
		cfg.ProxyPort = freeLoopbackPort(t)
		cfg.PACPort = freeLoopbackPort(t)
		if err := config.SaveToDir(dataDir, cfg); err != nil {
			t.Fatal(err)
		}

		a := NewApp("GravProxy.exe")
		a.isElevatedFn = func() bool { return true }
		a.applyTargetPatchesFn = func(string, string, *config.Config, InstallRequest, bool) []string { return nil }
		rulesetsCalled := false
		elevCopyCalled := false
		a.ensureRuleSetsFn = func(context.Context, string, string, bool) engine.RuleSetSummary {
			rulesetsCalled = true
			return engine.RuleSetSummary{Ready: 2, Total: 2, Updated: 1}
		}
		a.ensureElevatedCopyFn = func(string) (string, error) {
			elevCopyCalled = true
			return `C:\Program Files\GravProxy\GravProxy.exe`, nil
		}

		res := a.Repatch(InstallRequest{VPNTun: true, VPNMode: "ru-blocked"})
		if !res.OK {
			t.Fatalf("expected elevated Repatch with VPNTun=true to succeed, got %+v", res)
		}
		if !rulesetsCalled || !elevCopyCalled {
			t.Fatalf("expected rulesets and elevated binary copy to run, got rulesets=%v elevCopy=%v", rulesetsCalled, elevCopyCalled)
		}
	})

	t.Run("reports_tray_reload_failure_as_issue", func(t *testing.T) {
		t.Setenv("LOCALAPPDATA", t.TempDir())
		dataDir, err := config.DefaultDataDir()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := config.EnsureControlToken(dataDir); err != nil {
			t.Fatal(err)
		}
		var reloadHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/_ctl/reload" {
				reloadHits.Add(1)
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"reload exploded"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		cfg := config.Default()
		cfg.ProxyPort = freeLoopbackPort(t)
		cfg.PACPort = srv.Listener.Addr().(*net.TCPAddr).Port
		cfg.Components.YouTubePAC = false
		if err := config.SaveToDir(dataDir, cfg); err != nil {
			t.Fatal(err)
		}

		a := NewApp("GravProxy.exe")
		var logs []string
		a.logFn = func(s string) { logs = append(logs, s) }
		a.isElevatedFn = func() bool { return false }
		a.applyTargetPatchesFn = func(string, string, *config.Config, InstallRequest, bool) []string { return nil }

		res := a.Repatch(InstallRequest{YouTubePAC: true, VPNTun: false})
		if reloadHits.Load() != 1 {
			t.Fatalf("expected 1 POST /_ctl/reload hit, got %d", reloadHits.Load())
		}
		if res.OK || res.Issues == 0 {
			t.Fatalf("expected Repatch to report issue when tray reload fails, got %+v", res)
		}
		if !strings.Contains(strings.Join(logs, "\n"), "reload exploded") {
			t.Fatalf("expected reload error logged, got %v", logs)
		}
	})
}

func TestRestartTrayAfterUpdateUACCancelAndStartupWarningBuffer(t *testing.T) {
	fallbackStarted := false
	warn := restartTrayAfterUpdateWith("self.exe", t.TempDir(), true, restartTrayOps{
		isElevated:       func() bool { return false },
		elevatedBinPath:  func() string { return `C:\Program Files\GravProxy\GravProxy.exe` },
		isAdminProtected: func(string) bool { return true },
		launchElevated:   func(string, ...string) error { return errors.New("UAC cancelled") },
		startProcess: func(string, ...string) error {
			fallbackStarted = true
			return nil
		},
	})
	if !fallbackStarted {
		t.Fatal("expected fallback non-elevated tray to be started on UAC cancel")
	}
	if warn == "" || !strings.Contains(warn, "UAC cancelled") {
		t.Fatalf("expected non-empty user warning when UAC fails, got %q", warn)
	}

	a := NewApp("GravProxy.exe")
	var logged []string
	a.logFn = func(s string) { logged = append(logged, s) }

	a.addStartupWarning("delayed warning before UI ready")
	if len(logged) != 0 {
		t.Fatalf("expected warning to be buffered before UI ready, got %v", logged)
	}
	a.markUIReady()
	if len(logged) != 1 || !strings.Contains(logged[0], "delayed warning before UI ready") {
		t.Fatalf("expected buffered startup warning flushed on markUIReady, got %v", logged)
	}
	a.addStartupWarning("live warning after UI ready")
	if len(logged) != 2 || !strings.Contains(logged[1], "live warning after UI ready") {
		t.Fatalf("expected post-ready warning logged immediately, got %v", logged)
	}
}

func TestCleanupElevatedInstallDirNonElevatedReturnsIssue(t *testing.T) {
	elevDir := filepath.Join(t.TempDir(), "ProgramFilesGravProxy")
	if err := os.MkdirAll(elevDir, 0755); err != nil {
		t.Fatal(err)
	}
	a := NewApp("GravProxy.exe")
	var logs []string
	a.logFn = func(s string) { logs = append(logs, s) }

	if issues := a.cleanupElevatedInstallDir(elevDir, false); issues != 1 {
		t.Fatalf("expected 1 issue when elevDir exists and uninstall is non-elevated, got %d", issues)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "[WARN]") {
		t.Fatalf("expected [WARN] log when elevDir requires elevation, got %v", logs)
	}

	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	if issues := a.cleanupElevatedInstallDir(missingDir, false); issues != 0 {
		t.Fatalf("expected 0 issues when elevDir does not exist, got %d", issues)
	}
}

func TestShutdownUsesSavedPendingDeleteDir(t *testing.T) {
	savedDir := filepath.Join(t.TempDir(), "SavedDataDir")
	selfExe := filepath.Join(savedDir, "GravProxy.exe")
	a := NewApp(selfExe)
	a.pendingSelfDelete = true
	a.pendingDeleteDir = savedDir

	var gotTemp, gotExe, gotDir string
	var gotPending bool
	a.scheduleSelfCleanupFn = func(cleanupTempExe, exe, dir string, pending bool) {
		gotTemp, gotExe, gotDir, gotPending = cleanupTempExe, exe, dir, pending
	}

	a.shutdown(context.Background())

	if gotTemp != "" || gotExe != selfExe || gotDir != savedDir || !gotPending {
		t.Fatalf("expected shutdown to pass saved pendingDeleteDir=%q, got temp=%q exe=%q dir=%q pending=%v", savedDir, gotTemp, gotExe, gotDir, gotPending)
	}
}

func TestApplyTargetPatchesMarksPACStepSkipWhenUnused(t *testing.T) {
	dataDir := t.TempDir()
	cfg := config.Default()
	cfg.ProxyPort = freeLoopbackPort(t)
	cfg.PACPort = freeLoopbackPort(t)
	cfg.Components.BrowserPAC = false

	a := NewApp("GravProxy.exe")
	stepStates := map[string]string{}
	a.emitFn = func(ev string, data ...any) {
		if ev == "step:update" && len(data) > 0 {
			if m, ok := data[0].(map[string]any); ok {
				k, _ := m["key"].(string)
				st, _ := m["state"].(string)
				stepStates[k] = st
			}
		}
	}

	_ = a.applyTargetPatches(dataDir, "GravProxy.exe", &cfg, InstallRequest{
		BrowserPAC:    false,
		Antigravity:   false,
		OpenCode:      false,
		ClaudeDesktop: false,
	}, true)

	if stepStates["pac"] != "skip" {
		t.Fatalf("expected pac step state=skip when PAC is skipped, got %q", stepStates["pac"])
	}

	stepStates["pac"] = "idle"
	a.emitPACStep(true, false, false)
	if stepStates["pac"] != "skip" {
		t.Fatalf("expected emitPACStep(true, false, false) to set skip (not leave idle), got %q", stepStates["pac"])
	}
	a.emitPACStep(true, true, false)
	if stepStates["pac"] != "ok" {
		t.Fatalf("expected emitPACStep(true, true, false) to set ok, got %q", stepStates["pac"])
	}
	stepStates["pac"] = "fail"
	a.emitPACStep(true, false, true)
	if stepStates["pac"] != "fail" {
		t.Fatalf("expected emitPACStep(true, false, true) to preserve fail, got %q", stepStates["pac"])
	}
}

func TestIsBrowserPACCoveredByVPNInInstallRepatchPatchesAndLiveStatus(t *testing.T) {
	t.Run("helper_matrix", func(t *testing.T) {
		cases := []struct {
			mode   string
			vpnTun bool
			vpnMod string
			want   bool
		}{
			{"vless", true, engine.VPNModeRUBlocked, true},
			{"vless", true, engine.VPNModeGlobal, true},
			{"upstream", true, engine.VPNModeRUBlocked, true},
			{"smartdns", true, engine.VPNModeRUBlocked, false},
			{"smartdns", true, engine.VPNModeGlobal, false},
			{"vless", false, engine.VPNModeRUBlocked, false},
			{"vless", false, engine.VPNModeGlobal, false},
		}
		for _, tc := range cases {
			cfg := config.Default()
			cfg.Mode = tc.mode
			cfg.VPNMode = tc.vpnMod
			cfg.Components.VPNTun = tc.vpnTun
			if got := isBrowserPACCoveredByVPN(cfg); got != tc.want {
				t.Fatalf("isBrowserPACCoveredByVPN(mode=%q vpnTun=%v vpnMode=%q) = %v, want %v", tc.mode, tc.vpnTun, tc.vpnMod, got, tc.want)
			}
		}
	})

	t.Run("install_disables_pac_for_both_tun_modes_and_handles_uac", func(t *testing.T) {
		for _, vpnMode := range []string{engine.VPNModeRUBlocked, engine.VPNModeGlobal} {
			t.Run("ok_"+vpnMode, func(t *testing.T) {
				t.Setenv("LOCALAPPDATA", t.TempDir())
				dataDir, err := config.DefaultDataDir()
				if err != nil {
					t.Fatal(err)
				}
				baseCfg := config.Default()
				baseCfg.ProxyPort = freeLoopbackPort(t)
				baseCfg.PACPort = freeLoopbackPort(t)
				if err := config.SaveToDir(dataDir, baseCfg); err != nil {
					t.Fatal(err)
				}
				selfExe := filepath.Join(t.TempDir(), "GravProxy.exe")
				if err := os.WriteFile(selfExe, []byte("MZ"), 0644); err != nil {
					t.Fatal(err)
				}

				a := NewApp(selfExe)
				a.isElevatedFn = func() bool { return false }
				a.ensureRuleSetsFn = func(context.Context, string, string, bool) engine.RuleSetSummary {
					return engine.RuleSetSummary{Ready: 2, Total: 2}
				}
				a.stopRunningTrayFn = func(string, int, int) {}
				hkcuRunWritten := false
				a.setTrayAutostartFn = func(string) error {
					hkcuRunWritten = true
					return nil
				}
				uacCalled := false
				a.runElevatedVPNSetupFn = func(string, bool, int, int) (bool, uint32, error) {
					if hkcuRunWritten {
						t.Errorf("SetTrayAutostart must NOT be called before --setup-vpn UAC")
					}
					uacCalled = true
					return true, setupVPNExitOK, nil
				}
				var patchedReq InstallRequest
				a.applyTargetPatchesFn = func(_ string, _ string, _ *config.Config, req InstallRequest, _ bool) []string {
					patchedReq = req
					return nil
				}

				res := a.Install(InstallRequest{
					Mode:          "upstream",
					EndpointInput: "socks5://127.0.0.1:1080",
					Tray:          true,
					VPNTun:        true,
					VPNMode:       vpnMode,
					BrowserPAC:    true,
					YouTubePAC:    true,
				})
				if !res.OK {
					t.Fatalf("expected Install(%s) OK, got %+v", vpnMode, res)
				}
				if !uacCalled {
					t.Fatalf("expected runElevatedVPNSetupFn called for %s", vpnMode)
				}
				if hkcuRunWritten {
					t.Fatalf("expected no HKCU Run write when --setup-vpn succeeded with exit 0")
				}
				if patchedReq.BrowserPAC || patchedReq.YouTubePAC {
					t.Fatalf("expected BrowserPAC=false YouTubePAC=false passed to applyTargetPatches, got %+v", patchedReq)
				}
				saved, err := config.LoadFromDir(dataDir)
				if err != nil {
					t.Fatal(err)
				}
				if saved.Components.BrowserPAC || saved.Components.YouTubePAC || !saved.Components.VPNTun {
					t.Fatalf("expected saved config BrowserPAC=false YouTubePAC=false VPNTun=true, got %+v", saved.Components)
				}
			})
		}

		t.Run("uac_cancel_sets_fallback_autostart_starts_plain_proxy_and_keeps_pac_off", func(t *testing.T) {
			t.Setenv("LOCALAPPDATA", t.TempDir())
			dataDir, err := config.DefaultDataDir()
			if err != nil {
				t.Fatal(err)
			}
			baseCfg := config.Default()
			baseCfg.ProxyPort = freeLoopbackPort(t)
			baseCfg.PACPort = freeLoopbackPort(t)
			if err := config.SaveToDir(dataDir, baseCfg); err != nil {
				t.Fatal(err)
			}
			selfExe := filepath.Join(t.TempDir(), "GravProxy.exe")
			if err := os.WriteFile(selfExe, []byte("MZ"), 0644); err != nil {
				t.Fatal(err)
			}

			a := NewApp(selfExe)
			var logs []string
			a.logFn = func(s string) { logs = append(logs, s) }
			a.isElevatedFn = func() bool { return false }
			a.ensureRuleSetsFn = func(context.Context, string, string, bool) engine.RuleSetSummary {
				return engine.RuleSetSummary{Ready: 2, Total: 2}
			}
			a.stopRunningTrayFn = func(string, int, int) {}
			fallbackAutostart := false
			a.setTrayAutostartFn = func(string) error {
				fallbackAutostart = true
				return nil
			}
			a.runElevatedVPNSetupFn = func(string, bool, int, int) (bool, uint32, error) {
				if fallbackAutostart {
					t.Errorf("SetTrayAutostart must not run before UAC attempt")
				}
				return false, 0, fmt.Errorf("%w: %w", patcher.ErrUACCancelled, windows.ERROR_CANCELLED)
			}
			plainStarted := false
			a.startPlainTrayFn = func(string, string, int) bool {
				plainStarted = true
				return true
			}
			a.applyTargetPatchesFn = func(_ string, _ string, _ *config.Config, req InstallRequest, _ bool) []string {
				if req.BrowserPAC || req.YouTubePAC {
					t.Errorf("expected no PAC fallback on UAC cancel, got %+v", req)
				}
				return nil
			}

			res := a.Install(InstallRequest{
				Mode:          "upstream",
				EndpointInput: "socks5://127.0.0.1:1080",
				Tray:          true,
				VPNTun:        true,
				VPNMode:       engine.VPNModeRUBlocked,
				BrowserPAC:    true,
				YouTubePAC:    true,
			})
			if res.OK || res.Issues == 0 {
				t.Fatalf("expected Install to report issue on UAC cancel, got %+v", res)
			}
			if !fallbackAutostart || !plainStarted {
				t.Fatalf("expected fallback autostart + plain proxy on UAC cancel, got autostart=%v plain=%v", fallbackAutostart, plainStarted)
			}
			if !strings.Contains(strings.Join(logs, "\n"), "отменён") {
				t.Fatalf("expected UAC cancel notice in logs, got %v", logs)
			}
		})

		t.Run("uac_autostart_warn_sets_fallback_autostart_and_succeeds", func(t *testing.T) {
			t.Setenv("LOCALAPPDATA", t.TempDir())
			dataDir, err := config.DefaultDataDir()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := config.EnsureControlToken(dataDir); err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/_ctl/status" {
					_ = json.NewEncoder(w).Encode(map[string]any{"isAdmin": true, "tunActive": true})
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			baseCfg := config.Default()
			baseCfg.ProxyPort = freeLoopbackPort(t)
			baseCfg.PACPort = srv.Listener.Addr().(*net.TCPAddr).Port
			if err := config.SaveToDir(dataDir, baseCfg); err != nil {
				t.Fatal(err)
			}
			selfExe := filepath.Join(t.TempDir(), "GravProxy.exe")
			if err := os.WriteFile(selfExe, []byte("MZ"), 0644); err != nil {
				t.Fatal(err)
			}

			a := NewApp(selfExe)
			var logs []string
			a.logFn = func(s string) { logs = append(logs, s) }
			a.isElevatedFn = func() bool { return false }
			a.ensureRuleSetsFn = func(context.Context, string, string, bool) engine.RuleSetSummary {
				return engine.RuleSetSummary{Ready: 2, Total: 2}
			}
			a.stopRunningTrayFn = func(string, int, int) {}
			fallbackAutostart := false
			a.setTrayAutostartFn = func(string) error {
				fallbackAutostart = true
				return nil
			}
			a.runElevatedVPNSetupFn = func(string, bool, int, int) (bool, uint32, error) {
				if fallbackAutostart {
					t.Errorf("SetTrayAutostart must not run before UAC attempt")
				}
				return true, setupVPNExitAutostartWarn, nil
			}
			a.applyTargetPatchesFn = func(string, string, *config.Config, InstallRequest, bool) []string { return nil }

			res := a.Install(InstallRequest{
				Mode:          "upstream",
				EndpointInput: "socks5://127.0.0.1:1080",
				Tray:          true,
				VPNTun:        true,
				VPNMode:       engine.VPNModeRUBlocked,
				BrowserPAC:    true,
				YouTubePAC:    true,
			})
			if !res.OK {
				t.Fatalf("expected Install OK on exit code 10 autostart warn, got %+v", res)
			}
			if !fallbackAutostart {
				t.Fatal("expected fallback SetTrayAutostart on setupVPNExitAutostartWarn")
			}
			if !strings.Contains(strings.Join(logs, "\n"), "Планировщике") {
				t.Fatalf("expected Task Scheduler warning in logs, got %v", logs)
			}
		})

		t.Run("smartdns_preserves_browser_pac_even_if_vpntun_requested", func(t *testing.T) {
			t.Setenv("LOCALAPPDATA", t.TempDir())
			dataDir, err := config.DefaultDataDir()
			if err != nil {
				t.Fatal(err)
			}
			baseCfg := config.Default()
			baseCfg.ProxyPort = freeLoopbackPort(t)
			baseCfg.PACPort = freeLoopbackPort(t)
			if err := config.SaveToDir(dataDir, baseCfg); err != nil {
				t.Fatal(err)
			}
			selfExe := filepath.Join(t.TempDir(), "GravProxy.exe")
			if err := os.WriteFile(selfExe, []byte("MZ"), 0644); err != nil {
				t.Fatal(err)
			}

			a := NewApp(selfExe)
			a.isElevatedFn = func() bool { return false }
			a.stopRunningTrayFn = func(string, int, int) {}
			a.disableTrayAutostartFn = func() {}
			var patchedReq InstallRequest
			a.applyTargetPatchesFn = func(_ string, _ string, _ *config.Config, req InstallRequest, _ bool) []string {
				patchedReq = req
				return nil
			}

			res := a.Install(InstallRequest{
				Mode:        "smartdns",
				SmartDNSURL: "smartdns://https://dns.dns-ai.ru/dns-query",
				Tray:        false,
				VPNTun:      true,
				VPNMode:     engine.VPNModeRUBlocked,
				BrowserPAC:  true,
				YouTubePAC:  true,
			})
			if !res.OK {
				t.Fatalf("expected smartdns Install OK, got %+v", res)
			}
			if !patchedReq.BrowserPAC || !patchedReq.YouTubePAC {
				t.Fatalf("expected smartdns mode not to force-disable BrowserPAC/YouTubePAC, got %+v", patchedReq)
			}
		})
	})

	t.Run("repatch_disables_pac_in_both_tun_modes_and_preserves_in_smartdns", func(t *testing.T) {
		for _, vpnMode := range []string{engine.VPNModeRUBlocked, engine.VPNModeGlobal} {
			t.Setenv("LOCALAPPDATA", t.TempDir())
			dataDir, err := config.DefaultDataDir()
			if err != nil {
				t.Fatal(err)
			}
			cfg := config.Default()
			cfg.Mode = "vless"
			cfg.ProxyPort = freeLoopbackPort(t)
			cfg.PACPort = freeLoopbackPort(t)
			cfg.Components.BrowserPAC = true
			cfg.Components.YouTubePAC = true
			if err := config.SaveToDir(dataDir, cfg); err != nil {
				t.Fatal(err)
			}

			a := NewApp("GravProxy.exe")
			a.isElevatedFn = func() bool { return false }
			a.ensureRuleSetsFn = func(context.Context, string, string, bool) engine.RuleSetSummary {
				return engine.RuleSetSummary{Ready: 2, Total: 2}
			}
			a.stopRunningTrayFn = func(string, int, int) {}
			a.runElevatedVPNSetupFn = func(string, bool, int, int) (bool, uint32, error) {
				return true, setupVPNExitOK, nil
			}
			var gotReq InstallRequest
			a.applyTargetPatchesFn = func(_ string, _ string, _ *config.Config, req InstallRequest, _ bool) []string {
				gotReq = req
				return nil
			}

			res := a.Repatch(InstallRequest{VPNTun: true, VPNMode: vpnMode, BrowserPAC: true, YouTubePAC: true})
			if !res.OK {
				t.Fatalf("Repatch(%s) failed: %+v", vpnMode, res)
			}
			if gotReq.BrowserPAC || gotReq.YouTubePAC {
				t.Fatalf("Repatch(%s): expected BrowserPAC=false YouTubePAC=false, got %+v", vpnMode, gotReq)
			}
			saved, err := config.LoadFromDir(dataDir)
			if err != nil {
				t.Fatal(err)
			}
			if saved.Components.BrowserPAC || saved.Components.YouTubePAC {
				t.Fatalf("Repatch(%s): expected persisted BrowserPAC=false YouTubePAC=false, got %+v", vpnMode, saved.Components)
			}
		}

		t.Setenv("LOCALAPPDATA", t.TempDir())
		dataDir, err := config.DefaultDataDir()
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.Default()
		cfg.Mode = "smartdns"
		cfg.ProxyPort = freeLoopbackPort(t)
		cfg.PACPort = freeLoopbackPort(t)
		if err := config.SaveToDir(dataDir, cfg); err != nil {
			t.Fatal(err)
		}

		a := NewApp("GravProxy.exe")
		a.isElevatedFn = func() bool { return false }
		uacCalled := false
		a.runElevatedVPNSetupFn = func(string, bool, int, int) (bool, uint32, error) {
			uacCalled = true
			return true, setupVPNExitOK, nil
		}
		var gotReq InstallRequest
		a.applyTargetPatchesFn = func(_ string, _ string, _ *config.Config, req InstallRequest, _ bool) []string {
			gotReq = req
			return nil
		}

		res := a.Repatch(InstallRequest{VPNTun: true, VPNMode: engine.VPNModeRUBlocked, BrowserPAC: true, YouTubePAC: true})
		if !res.OK {
			t.Fatalf("Repatch(smartdns) failed: %+v", res)
		}
		if uacCalled {
			t.Fatal("Repatch(smartdns) must not trigger UAC elevation")
		}
		if !gotReq.BrowserPAC || !gotReq.YouTubePAC {
			t.Fatalf("Repatch(smartdns) must preserve BrowserPAC/YouTubePAC, got %+v", gotReq)
		}
	})

	t.Run("apply_target_patches_logs_and_sets_pac_step_skip_via_tun", func(t *testing.T) {
		for _, vpnMode := range []string{engine.VPNModeRUBlocked, engine.VPNModeGlobal} {
			dataDir := t.TempDir()
			cfg := config.Default()
			cfg.Mode = "vless"
			cfg.ProxyPort = freeLoopbackPort(t)
			cfg.PACPort = freeLoopbackPort(t)
			cfg.Components.VPNTun = true
			cfg.VPNMode = vpnMode
			cfg.Components.BrowserPAC = false

			a := NewApp("GravProxy.exe")
			var logs []string
			a.logFn = func(s string) { logs = append(logs, s) }
			var pacState, pacText string
			a.emitFn = func(ev string, data ...any) {
				if ev == "step:update" && len(data) > 0 {
					if m, ok := data[0].(map[string]any); ok && m["key"] == "pac" {
						pacState, _ = m["state"].(string)
						pacText, _ = m["text"].(string)
					}
				}
			}

			_ = a.applyTargetPatches(dataDir, "GravProxy.exe", &cfg, InstallRequest{
				BrowserPAC: false,
				VPNTun:     true,
				VPNMode:    vpnMode,
			}, true)

			if pacState != "skip" || pacText != "через TUN" {
				t.Fatalf("vpnMode=%s: expected pac step skip/'через TUN', got %q/%q", vpnMode, pacState, pacText)
			}
			if !strings.Contains(strings.Join(logs, "\n"), "Browser PAC отключён") {
				t.Fatalf("vpnMode=%s: expected clear TUN PAC-disabled log, got %v", vpnMode, logs)
			}
		}
	})

	t.Run("live_status_forces_pac_off_and_youtube_false_in_all_tun_modes", func(t *testing.T) {
		dataDir := t.TempDir()
		for _, vpnMode := range []string{engine.VPNModeRUBlocked, engine.VPNModeGlobal} {
			cfg := config.Default()
			cfg.Mode = "vless"
			cfg.ProxyPort = freeLoopbackPort(t)
			cfg.PACPort = freeLoopbackPort(t)
			cfg.VPNMode = vpnMode
			cfg.Components.VPNTun = true
			cfg.Components.BrowserPAC = true
			cfg.Components.YouTubePAC = true

			a := NewApp("GravProxy.exe")
			ls := a.getLiveStatusWithConfig(&cfg, dataDir)
			if ls.YouTubePAC || ls.PACState != "off" || !ls.VPNTun {
				t.Fatalf("vpnMode=%s: expected YouTubePAC=false PACState=off VPNTun=true, got %+v", vpnMode, ls)
			}
		}
	})
}

func TestEnableElevatedTUN(t *testing.T) {
	t.Run("rejects_when_vpntun_disabled_or_smartdns", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			mode   string
			vpnTun bool
		}{
			{"vpntun_false", "vless", false},
			{"smartdns", "smartdns", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("LOCALAPPDATA", t.TempDir())
				dataDir, err := config.DefaultDataDir()
				if err != nil {
					t.Fatal(err)
				}
				cfg := config.Default()
				cfg.Mode = tc.mode
				cfg.Components.VPNTun = tc.vpnTun
				if err := config.SaveToDir(dataDir, cfg); err != nil {
					t.Fatal(err)
				}

				a := NewApp("GravProxy.exe")
				res := a.EnableElevatedTUN()
				if res.OK {
					t.Fatalf("expected EnableElevatedTUN to reject %s, got %+v", tc.name, res)
				}
			})
		}
	})

	t.Run("non_elevated_success_activates_tun", func(t *testing.T) {
		t.Setenv("LOCALAPPDATA", t.TempDir())
		dataDir, err := config.DefaultDataDir()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := config.EnsureControlToken(dataDir); err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/_ctl/status" {
				_ = json.NewEncoder(w).Encode(map[string]any{"isAdmin": true, "tunActive": true})
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		cfg := config.Default()
		cfg.Mode = "vless"
		cfg.ProxyPort = freeLoopbackPort(t)
		cfg.PACPort = srv.Listener.Addr().(*net.TCPAddr).Port
		cfg.Components.Tray = true
		cfg.Components.VPNTun = true
		if err := config.SaveToDir(dataDir, cfg); err != nil {
			t.Fatal(err)
		}

		a := NewApp("GravProxy.exe")
		a.isElevatedFn = func() bool { return false }
		stopped := false
		a.stopRunningTrayFn = func(string, int, int) { stopped = true }
		uacCalled := false
		a.runElevatedVPNSetupFn = func(_ string, regAuto bool, _, _ int) (bool, uint32, error) {
			uacCalled = true
			if !regAuto {
				t.Errorf("expected registerAutostart=true")
			}
			return true, setupVPNExitOK, nil
		}

		res := a.EnableElevatedTUN()
		if !res.OK || res.Message != "VPN (TUN) активирован" {
			t.Fatalf("expected OK with activation message, got %+v", res)
		}
		if !stopped || !uacCalled {
			t.Fatalf("expected stop + runElevatedVPNSetupFn, got stopped=%v uacCalled=%v", stopped, uacCalled)
		}
	})

	t.Run("non_elevated_uac_cancel_restarts_plain_proxy", func(t *testing.T) {
		t.Setenv("LOCALAPPDATA", t.TempDir())
		dataDir, err := config.DefaultDataDir()
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.Default()
		cfg.Mode = "vless"
		cfg.ProxyPort = freeLoopbackPort(t)
		cfg.PACPort = freeLoopbackPort(t)
		cfg.Components.Tray = true
		cfg.Components.VPNTun = true
		cfg.Components.BrowserPAC = false
		if err := config.SaveToDir(dataDir, cfg); err != nil {
			t.Fatal(err)
		}

		a := NewApp("GravProxy.exe")
		a.isElevatedFn = func() bool { return false }
		a.stopRunningTrayFn = func(string, int, int) {}
		a.runElevatedVPNSetupFn = func(string, bool, int, int) (bool, uint32, error) {
			return false, 0, fmt.Errorf("%w: %w", patcher.ErrUACCancelled, windows.ERROR_CANCELLED)
		}
		plainStarted := false
		a.startPlainTrayFn = func(string, string, int) bool {
			plainStarted = true
			return true
		}

		res := a.EnableElevatedTUN()
		if res.OK || !strings.Contains(res.Message, "отменён") {
			t.Fatalf("expected clean UAC cancel failure, got %+v", res)
		}
		if !plainStarted {
			t.Fatal("expected plain non-elevated proxy to restart on UAC cancel when Tray=true")
		}
	})

	t.Run("already_elevated_copies_sets_autostart_and_restarts_directly", func(t *testing.T) {
		t.Setenv("LOCALAPPDATA", t.TempDir())
		dataDir, err := config.DefaultDataDir()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := config.EnsureControlToken(dataDir); err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/_ctl/status" {
				_ = json.NewEncoder(w).Encode(map[string]any{"isAdmin": true, "tunActive": true})
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		cfg := config.Default()
		cfg.Mode = "vless"
		cfg.ProxyPort = freeLoopbackPort(t)
		cfg.PACPort = srv.Listener.Addr().(*net.TCPAddr).Port
		cfg.Components.Tray = true
		cfg.Components.VPNTun = true
		if err := config.SaveToDir(dataDir, cfg); err != nil {
			t.Fatal(err)
		}

		a := NewApp("GravProxy.exe")
		a.isElevatedFn = func() bool { return true }
		copyCalled, autoCalled, stopCalled, startElevCalled := false, false, false, false
		a.ensureElevatedCopyFn = func(string) (string, error) {
			copyCalled = true
			return `C:\Program Files\GravProxy\GravProxy.exe`, nil
		}
		a.setElevatedAutostartFn = func(string) error {
			autoCalled = true
			return nil
		}
		a.stopRunningTrayFn = func(string, int, int) { stopCalled = true }
		a.startElevatedTrayFn = func(string, string, int, int) bool {
			startElevCalled = true
			return true
		}

		res := a.EnableElevatedTUN()
		if !res.OK {
			t.Fatalf("expected elevated EnableElevatedTUN to succeed, got %+v", res)
		}
		if !copyCalled || !autoCalled || !stopCalled || !startElevCalled {
			t.Fatalf("expected all elevated steps to run, got copy=%v auto=%v stop=%v startElev=%v", copyCalled, autoCalled, stopCalled, startElevCalled)
		}
	})
}

func noopUninstallSystemOps(elevDir string) *uninstallSystemOps {
	return &uninstallSystemOps{
		stopTrayProcesses:     func(string) int { return 0 },
		stopLegacyProcesses:   func() int { return 0 },
		removeRunKeyAutostart: func() {},
		removeElevatedAutost:  func() error { return nil },
		cleanupLegacyStartup:  func() {},
		restoreSystemPAC:      func(string, int) error { return nil },
		cleanupProgramDataPAC: func() (int, error) { return 0, nil },
		restoreBrowserPAC:     func(string) (patcher.BrowserPACSummary, error) { return patcher.BrowserPACSummary{}, nil },
		stopTargetApps:        func(bool, bool, bool) []string { return nil },
		restoreAGBinaries:     func(string) (int, []string) { return 0, nil },
		restoreShortcuts:      func(string) int { return 0 },
		removeOpenCode:        func(string) {},
		removeClaudeProxy:     func(string) (int, error) { return 0, nil },
		cleanupEnvVars:        func() bool { return false },
		restoreHappSettings:   func(string) (bool, error) { return false, nil },
		elevatedInstallDir:    func() string { return elevDir },
	}
}

func TestNeedsElevatedUninstallCleanupWith(t *testing.T) {
	if needsElevatedUninstallCleanupWith(
		`C:\data`,
		func() string { return `C:\Program Files\GravProxy` },
		func(string) bool { return false },
		func() bool { return false },
		func(string) bool { return false },
	) {
		t.Fatal("expected false when no elevated artifacts exist")
	}

	if !needsElevatedUninstallCleanupWith(
		`C:\data`,
		func() string { return `C:\Program Files\GravProxy` },
		func(string) bool { return true },
		func() bool { return false },
		func(string) bool { return false },
	) {
		t.Fatal("expected true when elevated install dir exists")
	}

	if !needsElevatedUninstallCleanupWith(
		`C:\data`,
		func() string { return `C:\Program Files\GravProxy` },
		func(string) bool { return false },
		func() bool { return true },
		func(string) bool { return false },
	) {
		t.Fatal("expected true when elevated autostart task exists")
	}

	if !needsElevatedUninstallCleanupWith(
		`C:\data`,
		func() string { return "" },
		func(string) bool { return false },
		func() bool { return false },
		func(dir string) bool { return dir == `C:\data` },
	) {
		t.Fatal("expected true when non-writable patched browser shortcuts exist")
	}
}

func TestUninstallAutomaticElevatedCleanup(t *testing.T) {
	setupApp := func(t *testing.T, elevDir string) (*App, string, string, *[]string) {
		t.Helper()
		t.Setenv("LOCALAPPDATA", t.TempDir())
		t.Setenv("APPDATA", t.TempDir())
		dataDir, err := config.DefaultDataDir()
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.Default()
		cfg.ProxyPort = freeLoopbackPort(t)
		cfg.PACPort = freeLoopbackPort(t)
		if err := config.SaveToDir(dataDir, cfg); err != nil {
			t.Fatal(err)
		}
		selfExe := filepath.Join(t.TempDir(), "GravProxy.exe")
		if err := os.WriteFile(selfExe, []byte("MZ"), 0644); err != nil {
			t.Fatal(err)
		}
		a := NewApp(selfExe)
		var logs []string
		a.logFn = func(s string) { logs = append(logs, s) }
		a.emitFn = func(string, ...any) {}
		a.scheduleSelfCleanupFn = func(string, string, string, bool) {}
		a.uninstallOps = noopUninstallSystemOps(elevDir)
		return a, dataDir, selfExe, &logs
	}

	t.Run("non_elevated_triggers_uac_cleanup_and_completes_ok", func(t *testing.T) {
		elevDir := filepath.Join(t.TempDir(), "ProgramFilesGravProxy")
		if err := os.MkdirAll(elevDir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(elevDir, "GravProxy.exe"), []byte("MZ"), 0644); err != nil {
			t.Fatal(err)
		}

		a, dataDir, selfExe, logs := setupApp(t, elevDir)
		taskExists := true
		a.uninstallOps.removeElevatedAutost = func() error {
			if taskExists {
				return errors.New("access denied")
			}
			return nil
		}
		a.isElevatedFn = func() bool { return false }
		a.needsElevatedUninstallCleanupFn = func(gotDir string) bool {
			if gotDir != dataDir {
				t.Errorf("expected dataDir=%q, got %q", dataDir, gotDir)
			}
			return true
		}
		var uacExe string
		uacCalls := 0
		a.runElevatedUninstallCleanupFn = func(exe string) (uint32, error) {
			uacCalls++
			uacExe = exe
			taskExists = false
			if err := os.RemoveAll(elevDir); err != nil {
				return cleanupElevExitFailed, err
			}
			return cleanupElevExitOK, nil
		}

		res := a.Uninstall()
		if !res.OK || res.Issues != 0 {
			t.Fatalf("expected OK=true Issues=0, got %+v (logs=%v)", res, *logs)
		}
		if uacCalls != 1 || uacExe != selfExe {
			t.Fatalf("expected 1 UAC cleanup call with selfExe=%q, got calls=%d exe=%q", selfExe, uacCalls, uacExe)
		}
		if _, err := os.Stat(elevDir); !os.IsNotExist(err) {
			t.Fatalf("expected elevDir %s to be deleted", elevDir)
		}
		if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
			t.Fatalf("expected dataDir %s to be deleted", dataDir)
		}
		joined := strings.Join(*logs, "\n")
		if !strings.Contains(joined, "[INFO] Запрашиваю права администратора (UAC)") || !strings.Contains(joined, "[OK] Защищённая копия в Program Files") {
			t.Fatalf("expected UAC info + ok logs, got:\n%s", joined)
		}
	})

	t.Run("non_elevated_skips_uac_when_not_needed", func(t *testing.T) {
		missingElevDir := filepath.Join(t.TempDir(), "missing-elev")
		a, _, _, _ := setupApp(t, missingElevDir)
		a.isElevatedFn = func() bool { return false }
		a.needsElevatedUninstallCleanupFn = func(string) bool { return false }
		a.runElevatedUninstallCleanupFn = func(string) (uint32, error) {
			t.Fatal("runElevatedUninstallCleanupFn must not be called when elevated cleanup is not needed")
			return 0, nil
		}

		res := a.Uninstall()
		if !res.OK || res.Issues != 0 {
			t.Fatalf("expected OK=true Issues=0 without UAC, got %+v", res)
		}
	})

	t.Run("non_elevated_uac_cancelled_logs_warning_and_avoids_double_issue_count", func(t *testing.T) {
		elevDir := filepath.Join(t.TempDir(), "ProgramFilesGravProxy")
		if err := os.MkdirAll(elevDir, 0755); err != nil {
			t.Fatal(err)
		}
		a, _, _, logs := setupApp(t, elevDir)
		a.uninstallOps.removeElevatedAutost = func() error {
			return errors.New("schtasks delete: access denied")
		}
		a.isElevatedFn = func() bool { return false }
		a.needsElevatedUninstallCleanupFn = func(string) bool { return true }
		a.runElevatedUninstallCleanupFn = func(string) (uint32, error) {
			return 0, fmt.Errorf("%w: %w", patcher.ErrUACCancelled, windows.ERROR_CANCELLED)
		}

		res := a.Uninstall()
		if res.OK || res.Issues != 2 {
			t.Fatalf("expected OK=false Issues=2 (task + elevDir without double-counting UAC cancel), got %+v", res)
		}
		joined := strings.Join(*logs, "\n")
		if !strings.Contains(joined, "[WARN] Запрос прав администратора (UAC) отменён") {
			t.Fatalf("expected clear UAC-cancelled warning, got:\n%s", joined)
		}
	})

	t.Run("non_elevated_uac_cancelled_still_fails_when_downstream_checks_pass", func(t *testing.T) {
		missingElevDir := filepath.Join(t.TempDir(), "missing-elev")
		a, _, _, logs := setupApp(t, missingElevDir)
		a.isElevatedFn = func() bool { return false }
		a.needsElevatedUninstallCleanupFn = func(string) bool { return true }
		a.runElevatedUninstallCleanupFn = func(string) (uint32, error) {
			return 0, patcher.ErrUACCancelled
		}

		res := a.Uninstall()
		if res.OK || res.Issues != 1 {
			t.Fatalf("expected OK=false Issues=1 when UAC was cancelled, got %+v", res)
		}
		if !strings.Contains(strings.Join(*logs, "\n"), "[WARN] Запрос прав администратора (UAC) отменён") {
			t.Fatalf("expected UAC-cancelled warning in logs, got %v", *logs)
		}
	})

	t.Run("already_elevated_cleans_programdata_pac_before_restore_without_uac", func(t *testing.T) {
		elevDir := filepath.Join(t.TempDir(), "ProgramFilesGravProxy")
		if err := os.MkdirAll(elevDir, 0755); err != nil {
			t.Fatal(err)
		}
		a, _, _, logs := setupApp(t, elevDir)
		a.isElevatedFn = func() bool { return true }
		a.runElevatedUninstallCleanupFn = func(string) (uint32, error) {
			t.Fatal("already-elevated Uninstall must not prompt UAC")
			return 0, nil
		}
		var order []string
		a.uninstallOps.cleanupProgramDataPAC = func() (int, error) {
			order = append(order, "programdata")
			return 2, nil
		}
		a.uninstallOps.restoreBrowserPAC = func(string) (patcher.BrowserPACSummary, error) {
			order = append(order, "restore")
			return patcher.BrowserPACSummary{}, nil
		}

		res := a.Uninstall()
		if !res.OK || res.Issues != 0 {
			t.Fatalf("expected elevated Uninstall OK=true Issues=0, got %+v (logs=%v)", res, *logs)
		}
		if strings.Join(order, ",") != "programdata,restore" {
			t.Fatalf("expected ProgramData PAC cleanup before RestoreBrowserPACFlags, got order=%v", order)
		}
		if _, err := os.Stat(elevDir); !os.IsNotExist(err) {
			t.Fatalf("expected elevated Uninstall to remove %s directly", elevDir)
		}
	})
}

func TestSaveAntigravityLaunchConfigAndRepatchPreservation(t *testing.T) {
	localAppData := t.TempDir()
	t.Setenv("LOCALAPPDATA", localAppData)

	dataDir, err := config.DefaultDataDir()
	if err != nil {
		t.Fatal(err)
	}
	distDir := filepath.Join(t.TempDir(), "dist")
	if err := os.MkdirAll(distDir, 0755); err != nil {
		t.Fatal(err)
	}
	unlockExe := filepath.Join(distDir, "AntigravityUnlock.exe")
	if err := os.WriteFile(unlockExe, []byte("MZ"), 0644); err != nil {
		t.Fatal(err)
	}

	a := NewApp("GravProxy.exe")
	a.isElevatedFn = func() bool { return false }
	a.applyTargetPatchesFn = func(dataDir, installedExe string, cfg *config.Config, req InstallRequest, emitSteps bool) []string {
		return nil
	}

	// Before Install (no config.json), SaveAntigravityLaunchConfig returns preview without creating config.json.
	pre := a.SaveAntigravityLaunchConfig(distDir, true)
	if !pre.OK || !pre.IsWrapper || !strings.EqualFold(pre.ResolvedExe, unlockExe) {
		t.Fatalf("unexpected pre-install preview: %+v", pre)
	}
	if _, err := os.Stat(filepath.Join(dataDir, config.ConfigFileName)); !os.IsNotExist(err) {
		t.Fatalf("expected config.json not to be created before install, err=%v", err)
	}

	initCfg := config.Default()
	initCfg.ProxyPort = freeLoopbackPort(t)
	initCfg.PACPort = freeLoopbackPort(t)
	if err := config.SaveToDir(dataDir, initCfg); err != nil {
		t.Fatal(err)
	}

	savedPrev := a.SaveAntigravityLaunchConfig(` "`+distDir+`" `, false)
	if !savedPrev.OK || savedPrev.Path != distDir {
		t.Fatalf("unexpected saved preview: %+v", savedPrev)
	}

	// Partial Repatch without Set flags preserves saved launch path and autoConfirm=false.
	res1 := a.Repatch(InstallRequest{Antigravity: true})
	if !res1.OK {
		t.Fatalf("Repatch failed: %+v", res1)
	}
	cfg1, err := config.LoadFromDir(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg1.AntigravityLaunchPath != distDir || cfg1.AntigravityAutoConfirm {
		t.Fatalf("expected Repatch to preserve launch settings, got path=%q autoConfirm=%v", cfg1.AntigravityLaunchPath, cfg1.AntigravityAutoConfirm)
	}

	// Explicit Set flags in Repatch clear path and restore autoConfirm=true.
	res2 := a.Repatch(InstallRequest{
		Antigravity:               true,
		AntigravityLaunchPath:     "",
		AntigravityLaunchPathSet:  true,
		AntigravityAutoConfirm:    true,
		AntigravityAutoConfirmSet: true,
	})
	if !res2.OK {
		t.Fatalf("Repatch clear failed: %+v", res2)
	}
	cfg2, err := config.LoadFromDir(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.AntigravityLaunchPath != "" || !cfg2.AntigravityAutoConfirm {
		t.Fatalf("expected Repatch with Set flags to clear path and enable autoConfirm, got path=%q autoConfirm=%v", cfg2.AntigravityLaunchPath, cfg2.AntigravityAutoConfirm)
	}
}

func TestResetOpenCodeLimitViaTrayControl(t *testing.T) {
	localApp := t.TempDir()
	t.Setenv("LOCALAPPDATA", localApp)
	dataDir, err := config.DefaultDataDir()
	if err != nil {
		t.Fatal(err)
	}
	tok, err := config.EnsureControlToken(dataDir)
	if err != nil {
		t.Fatal(err)
	}

	var resetCalled atomic.Int32
	srv := pac.NewServer(0, "127.0.0.1", 28080, tok, func() bool { return true }, pac.ControlHooks{
		Status: func() map[string]any {
			return map[string]any{
				"endpoint":        "10.0.0.1:443 (reality/tcp)",
				"openCodeEnabled": true,
				"openCodePort":    28082,
				"openCodeRunning": true,
				"openCodeEndpoint": "10.0.0.3:443 (reality/tcp)",
				"openCodeExitIp":  "203.0.113.99",
			}
		},
		ResetOpenCodeCtx: func(_ context.Context) (map[string]any, error) {
			resetCalled.Add(1)
			return map[string]any{
				"message":   "Новый узел: 10.0.0.3:443 · IP 203.0.113.99 · OpenCode перезапущен",
				"allBurned": false,
			}, nil
		},
	})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	cfg := config.Default()
	cfg.ProxyPort = freeLoopbackPort(t)
	cfg.PACPort = srv.Port()
	if err := config.SaveToDir(dataDir, cfg); err != nil {
		t.Fatal(err)
	}

	a := NewApp("GravProxy.exe")
	res := a.ResetOpenCodeLimit()
	if !res.OK || resetCalled.Load() != 1 {
		t.Fatalf("expected ResetOpenCodeLimit to succeed via /_ctl/opencode-reset, got %+v calls=%d", res, resetCalled.Load())
	}
	if !strings.Contains(res.Message, "203.0.113.99") {
		t.Fatalf("unexpected reset message: %q", res.Message)
	}

	live := a.GetLiveStatus()
	if !live.OpenCodeRunning || live.OpenCodePort != 28082 || live.OpenCodeExitIP != "203.0.113.99" {
		t.Fatalf("unexpected OpenCode fields in GetLiveStatus: %+v", live)
	}
}

func TestResetOpenCodeLimitRejectsWhenDisabled(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	t.Setenv("APPDATA", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())
	dataDir, err := config.DefaultDataDir()
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Components.OpenCode = false
	if err := config.SaveToDir(dataDir, cfg); err != nil {
		t.Fatal(err)
	}

	a := NewApp("GravProxy.exe")
	res := a.ResetOpenCodeLimit()
	if res.OK || !strings.Contains(res.Message, "отключён") {
		t.Fatalf("expected disabled rejection, got %+v", res)
	}
}

func TestResetOpenCodeLimitOfflineDoesNotLaunchDeadProxy(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	t.Setenv("APPDATA", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())
	dataDir, err := config.DefaultDataDir()
	if err != nil {
		t.Fatal(err)
	}
	node1 := "vless://11111111-1111-1111-1111-111111111111@10.0.0.1:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&type=tcp#n1"
	cfg := config.Default()
	cfg.Components.OpenCode = true
	cfg.Components.Tray = true
	cfg.ProxyPort = freeLoopbackPort(t)
	cfg.PACPort = freeLoopbackPort(t)
	cfg.OpenCodeEndpointURL = node1
	if err := config.SaveToDir(dataDir, cfg); err != nil {
		t.Fatal(err)
	}

	var plainStartCalls, stopCalls, cfgCalls, cleanCalls int
	a := NewApp("GravProxy.exe")
	a.startPlainTrayFn = func(_, _ string, _ int) bool {
		plainStartCalls++
		return false
	}
	a.stopOpenCodeFn = func() []string {
		stopCalls++
		return []string{"OpenCode"}
	}
	a.configureOpenCodeFn = func(_, _, _ string) (string, error) {
		cfgCalls++
		return "ok", nil
	}
	a.cleanOpenCodeStateFn = func() opencode.CleanupResult {
		cleanCalls++
		return opencode.CleanupResult{DraftsCleared: 1}
	}

	res := a.ResetOpenCodeLimit()
	if res.OK {
		t.Fatalf("expected offline reset without running tray to report failure instead of launching OpenCode on dead proxy: %+v", res)
	}
	if plainStartCalls != 1 || stopCalls != 1 || cfgCalls != 1 || cleanCalls != 1 {
		t.Fatalf("unexpected call counts plain=%d stop=%d cfg=%d clean=%d", plainStartCalls, stopCalls, cfgCalls, cleanCalls)
	}
	ep, _ := happ.ParseProxyEndpointURL(node1)
	if !opencode.IsBurned(opencode.LoadLedger(dataDir, time.Now()), engine.StabilityKey(ep), "") {
		t.Fatal("expected current endpoint recorded in burned ledger even when tray is down")
	}
}
