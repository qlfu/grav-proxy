package tray

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/qlfu/grav-proxy/internal/config"
	"github.com/qlfu/grav-proxy/internal/patcher"
)

func TestAppWatcherDetectsAntigravityUpdateAndDebounces(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	appDir := filepath.Join(tmp, "Antigravity")
	binDir := filepath.Join(appDir, "resources", "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		t.Fatal(err)
	}

	verFile := filepath.Join(appDir, "version")
	lsExe := filepath.Join(binDir, "language_server.exe")
	origV1 := []byte("V1__ineligible__MID__https_proxy__TAIL")
	if err := os.WriteFile(verFile, []byte("2.36.0\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lsExe, origV1, 0644); err != nil {
		t.Fatal(err)
	}

	scCalls := 0
	running := false
	w := newAppWatcher(dataDir, `C:\GravProxy\GravProxy.exe`)
	w.collectShortcutsFn = func(bool, bool) ([]string, []string) { return nil, nil }
	w.findAGRootsFn = func() []string { return []string{appDir} }
	w.findOCGUIFn = func() string { return "" }
	w.isAGRunningFn = func() bool { return running }
	w.patchSCFn = func(dataDir, selfExe string, ag, oc bool) int {
		scCalls++
		return 1
	}
	w.setAGEnvFn = func(proxyURL string) error { return nil }

	cfg := config.Default()
	cfg.Components.Antigravity = true
	cfg.Components.OpenCode = false
	cfg.Components.BrowserPAC = false

	var logs []string
	var balloons []string
	logf := func(level, format string, args ...any) {
		logs = append(logs, fmt.Sprintf("[%s] %s", level, fmt.Sprintf(format, args...)))
	}
	balloonFn := func(title, text string) {
		balloons = append(balloons, title+": "+text)
	}

	w.Tick(cfg, logf, balloonFn)
	got, err := os.ReadFile(lsExe)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(got, []byte("inexigible")) || !bytes.Contains(got, []byte("AG_LS_PROXY")) {
		t.Fatalf("expected tick 1 to patch binary, got %q", got)
	}
	if len(balloons) != 1 || scCalls != 1 {
		t.Fatalf("expected 1 balloon & 1 shortcut call on tick 1, got balloons=%d sc=%d", len(balloons), scCalls)
	}
	saved := loadWatchState(filepath.Join(dataDir, watchStateFileName))
	if saved.AntigravityVersion != "2.36.0" {
		t.Fatalf("expected saved version 2.36.0, got %q", saved.AntigravityVersion)
	}

	logs = nil
	balloons = nil
	w.Tick(cfg, logf, balloonFn)
	if len(logs) != 0 || len(balloons) != 0 || scCalls != 1 {
		t.Fatalf("expected tick 2 no-op, got logs=%v balloons=%v sc=%d", logs, balloons, scCalls)
	}

	running = true
	future := time.Now().Add(2 * time.Second)
	if err := os.WriteFile(verFile, []byte("2.37.0\n"), 0644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(verFile, future, future)
	partV2 := []byte("V2_PART__ineligible__MID__https_proxy__TAIL")
	if err := os.WriteFile(lsExe, partV2, 0644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(lsExe, future, future)

	w.Tick(cfg, logf, balloonFn)
	if raw, _ := os.ReadFile(lsExe); !bytes.Equal(raw, partV2) {
		t.Fatalf("tick 3 patched prematurely during debounce: %q", raw)
	}

	finalV2 := []byte("V2_FINAL_BUILD__ineligible__MID__https_proxy__END_BYTES")
	future2 := future.Add(2 * time.Second)
	if err := os.WriteFile(lsExe, finalV2, 0644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(lsExe, future2, future2)

	w.Tick(cfg, logf, balloonFn)
	if raw, _ := os.ReadFile(lsExe); !bytes.Equal(raw, finalV2) {
		t.Fatalf("tick 4 patched while binary was still changing: %q", raw)
	}

	w.Tick(cfg, logf, balloonFn)
	patchedV2, err := os.ReadFile(lsExe)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(patchedV2, []byte("inexigible")) || !bytes.Contains(patchedV2, []byte("AG_LS_PROXY")) {
		t.Fatalf("expected tick 5 to auto-repatch v2.37.0, got %q", patchedV2)
	}
	if len(logs) == 0 || !strings.Contains(strings.Join(logs, "\n"), "v2.36.0 -> v2.37.0") {
		t.Fatalf("expected version transition in logs, got %v", logs)
	}
	if len(balloons) != 1 || !strings.Contains(balloons[0], "Перезапустите Antigravity") {
		t.Fatalf("expected restart balloon while Antigravity running, got %v", balloons)
	}
	if scCalls != 2 {
		t.Fatalf("expected shortcut repatch on update, got scCalls=%d", scCalls)
	}
	saved2 := loadWatchState(filepath.Join(dataDir, watchStateFileName))
	if saved2.AntigravityVersion != "2.37.0" {
		t.Fatalf("expected persisted version 2.37.0, got %q", saved2.AntigravityVersion)
	}

	logs = nil
	balloons = nil
	w.Tick(cfg, logf, balloonFn)
	if len(logs) != 0 || len(balloons) != 0 {
		t.Fatalf("expected tick 6 no-op, got logs=%v balloons=%v", logs, balloons)
	}
}

func TestCollectSplitShortcutPathsRecursiveStartMenuDepthLimit(t *testing.T) {
	tmp := t.TempDir()
	desktop := filepath.Join(tmp, "Desktop")
	startMenu := filepath.Join(tmp, "Programs")
	d1 := filepath.Join(startMenu, "Google")
	d2 := filepath.Join(d1, "IDE")
	d3 := filepath.Join(d2, "Beta")
	d4 := filepath.Join(d3, "TooDeep")
	for _, d := range []string{desktop, d4} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}

	wantAG := []string{
		filepath.Join(desktop, "Antigravity.lnk"),
		filepath.Join(d1, "Antigravity 2.0.lnk"),
		filepath.Join(d3, "Antigravity Deep.lnk"),
	}
	wantOC := []string{
		filepath.Join(d2, "OpenCode.lnk"),
	}
	skipDeep := filepath.Join(d4, "Antigravity Depth4.lnk")

	for _, f := range append(append(wantAG, wantOC...), skipDeep) {
		if err := os.WriteFile(f, []byte("lnk"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	ag, oc := collectSplitShortcutPathsInDirs(desktop, startMenu, true, true)
	if len(ag) != len(wantAG) {
		t.Fatalf("expected %d AG shortcuts (excluding depth 4), got %d: %v", len(wantAG), len(ag), ag)
	}
	for _, p := range ag {
		if strings.EqualFold(p, skipDeep) {
			t.Fatalf("depth 4 shortcut must be skipped: %s", p)
		}
	}
	if len(oc) != 1 || !strings.EqualFold(oc[0], wantOC[0]) {
		t.Fatalf("expected OpenCode shortcut %q, got %v", wantOC[0], oc)
	}
}

func TestAppWatcherPerAppErrorBackoff(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	appDir := filepath.Join(tmp, "Antigravity")
	binDir := filepath.Join(appDir, "resources", "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "language_server.exe"), []byte("bin"), 0644); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	agAttempts := 0
	bpacAttempts := 0
	bpacShouldFail := true

	w := newAppWatcher(dataDir, `C:\GravProxy\GravProxy.exe`)
	w.nowFn = func() time.Time { return now }
	w.collectShortcutsFn = func(bool, bool) ([]string, []string) { return nil, nil }
	w.findAGRootsFn = func() []string { return []string{appDir} }
	w.findOCGUIFn = func() string { return "" }
	w.patchSCFn = func(string, string, bool, bool) int { return 0 }
	w.patchAGBinsFn = func(string, []string) (int, int, []string) {
		agAttempts++
		return 0, 0, []string{"file locked"}
	}
	w.bpacTrackedFn = func(string) []string { return nil }
	w.bpacNeedsFn = func(string, string) bool { return true }
	w.applyBPACFn = func(string, string) (patcher.BrowserPACSummary, error) {
		bpacAttempts++
		if bpacShouldFail {
			return patcher.BrowserPACSummary{}, errors.New("registry access denied")
		}
		return patcher.BrowserPACSummary{Active: true, Shortcuts: 1}, nil
	}

	cfg := config.Default()
	cfg.Components.Antigravity = true
	cfg.Components.OpenCode = false
	cfg.Components.BrowserPAC = true
	cfg.PACMode = "browser"

	w.Tick(cfg, nil, nil)
	if agAttempts != 1 || bpacAttempts != 1 {
		t.Fatalf("expected 1 attempt each on tick 1, got ag=%d bpac=%d", agAttempts, bpacAttempts)
	}

	now = now.Add(15 * time.Second)
	w.Tick(cfg, nil, nil)
	if agAttempts != 1 || bpacAttempts != 1 {
		t.Fatalf("backoff must prevent retries after 15s, got ag=%d bpac=%d", agAttempts, bpacAttempts)
	}

	now = now.Add(20 * time.Second)
	bpacShouldFail = false
	w.Tick(cfg, nil, nil)
	if agAttempts != 2 || bpacAttempts != 2 {
		t.Fatalf("expected retry after 30s backoff, got ag=%d bpac=%d", agAttempts, bpacAttempts)
	}

	now = now.Add(45 * time.Second)
	w.Tick(cfg, nil, nil)
	if agAttempts != 2 {
		t.Fatalf("second failure must double backoff to 60s, got agAttempts=%d", agAttempts)
	}
	if w.inBackoff("browser_pac") {
		t.Fatal("recovered browser_pac must clear backoff")
	}
	if bpacAttempts != 2 {
		t.Fatalf("browser_pac COM check must be throttled within 5m when no tracked shortcuts changed, got bpacAttempts=%d", bpacAttempts)
	}

	now = now.Add(browserPACCheckInterval)
	w.Tick(cfg, nil, nil)
	if bpacAttempts != 3 {
		t.Fatalf("expected browser_pac periodic recheck after 5m interval, got bpacAttempts=%d", bpacAttempts)
	}
}

func TestAppWatcherBrowserPACThrottleAndDebounce(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	lnkPath := filepath.Join(tmp, "Chrome.lnk")
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lnkPath, []byte("lnk-v1"), 0644); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	needsCalls := 0
	applyCalls := 0
	needsVal := false

	w := newAppWatcher(dataDir, `C:\GravProxy\GravProxy.exe`)
	w.nowFn = func() time.Time { return now }
	w.collectShortcutsFn = func(bool, bool) ([]string, []string) { return nil, nil }
	w.bpacTrackedFn = func(string) []string { return []string{lnkPath} }
	w.bpacNeedsFn = func(string, string) bool {
		needsCalls++
		return needsVal
	}
	w.applyBPACFn = func(string, string) (patcher.BrowserPACSummary, error) {
		applyCalls++
		return patcher.BrowserPACSummary{Active: true, Shortcuts: 1}, nil
	}

	cfg := config.Default()
	cfg.Components.Antigravity = false
	cfg.Components.OpenCode = false
	cfg.Components.BrowserPAC = true
	cfg.PACMode = "browser"

	w.Tick(cfg, nil, nil)
	if needsCalls != 1 || applyCalls != 0 {
		t.Fatalf("expected initial COM check once, got needs=%d apply=%d", needsCalls, applyCalls)
	}

	for _, step := range []time.Duration{15 * time.Second, 30 * time.Second, 3 * time.Minute} {
		now = now.Add(step)
		w.Tick(cfg, nil, nil)
	}
	if needsCalls != 1 {
		t.Fatalf("unchanged shortcuts within 5m must not re-invoke COM bpacNeedsFn, got %d calls", needsCalls)
	}

	now = now.Add(15 * time.Second)
	t1 := now.Add(10 * time.Second)
	if err := os.WriteFile(lnkPath, []byte("lnk-v2-partial"), 0644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(lnkPath, t1, t1)
	needsVal = true
	w.Tick(cfg, nil, nil)
	if needsCalls != 1 || applyCalls != 0 {
		t.Fatalf("first sight of modified shortcut must debounce without calling COM, got needs=%d apply=%d", needsCalls, applyCalls)
	}

	now = now.Add(15 * time.Second)
	t2 := t1.Add(10 * time.Second)
	if err := os.WriteFile(lnkPath, []byte("lnk-v2-final-bytes"), 0644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(lnkPath, t2, t2)
	w.Tick(cfg, nil, nil)
	if needsCalls != 1 || applyCalls != 0 {
		t.Fatalf("still-changing shortcut must remain debounced, got needs=%d apply=%d", needsCalls, applyCalls)
	}

	now = now.Add(15 * time.Second)
	w.Tick(cfg, nil, nil)
	if needsCalls != 2 || applyCalls != 1 {
		t.Fatalf("stabilized shortcut change must trigger COM check and reapply, got needs=%d apply=%d", needsCalls, applyCalls)
	}

	needsVal = false
	now = now.Add(15 * time.Second)
	w.Tick(cfg, nil, nil)
	if needsCalls != 2 {
		t.Fatalf("tick right after reapply must stay throttled, got needs=%d", needsCalls)
	}

	now = now.Add(browserPACCheckInterval)
	w.Tick(cfg, nil, nil)
	if needsCalls != 3 {
		t.Fatalf("periodic COM check must fire once 5m elapsed, got needs=%d", needsCalls)
	}
}

func TestAppWatcherOpenCodeValidatesPortAndHonorsPending(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	ocExe := filepath.Join(tmp, "opencode.exe")
	ocLnk := filepath.Join(tmp, "OpenCode.lnk")
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ocExe, []byte("v1"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ocLnk, []byte("lnk1"), 0644); err != nil {
		t.Fatal(err)
	}

	var gotProxyURLs []string
	w := newAppWatcher(dataDir, `C:\GravProxy\GravProxy.exe`)
	w.collectShortcutsFn = func(bool, bool) ([]string, []string) { return nil, []string{ocLnk} }
	w.findAGRootsFn = func() []string { return nil }
	w.findOCGUIFn = func() string { return ocExe }
	w.configureOCFn = func(_, _, proxyURL string) (string, error) {
		gotProxyURLs = append(gotProxyURLs, proxyURL)
		return "", nil
	}
	w.patchSCFn = func(string, string, bool, bool) int { return 0 }

	cfg := config.Default()
	cfg.OpenCodeProxyPort = 0
	cfg.Components.Antigravity = false
	cfg.Components.OpenCode = true
	cfg.Components.BrowserPAC = false

	w.Tick(cfg, nil, nil)
	wantDefault := fmt.Sprintf("http://127.0.0.1:%d", config.DefaultOpenCodeProxyPt)
	if len(gotProxyURLs) != 1 || gotProxyURLs[0] != wantDefault {
		t.Fatalf("expected fallback default proxy URL %q, got %v", wantDefault, gotProxyURLs)
	}

	future := time.Now().Add(2 * time.Second)
	if err := os.WriteFile(ocLnk, []byte("lnk2-changed"), 0644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(ocLnk, future, future)
	w.Tick(cfg, nil, nil)
	if len(gotProxyURLs) != 1 {
		t.Fatalf("shortcut first-sight must debounce, got calls=%v", gotProxyURLs)
	}

	if err := os.WriteFile(ocExe, []byte("v2-partial"), 0644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(ocExe, future, future)
	w.Tick(cfg, nil, nil)
	if len(gotProxyURLs) != 1 {
		t.Fatalf("pending exe change must hold off OpenCode reconfigure even when shortcut is ready, got calls=%v", gotProxyURLs)
	}

	w.Tick(cfg, nil, nil)
	if len(gotProxyURLs) != 2 {
		t.Fatalf("expected OpenCode reconfigure once exe stabilized, got calls=%v", gotProxyURLs)
	}
}

func TestIsAntigravityProcessNamePatterns(t *testing.T) {
	yes := []string{
		"antigravity.exe",
		"Antigravity IDE.exe",
		"agy.exe",
		"agy-cli.exe",
		"agy-helper-x64.exe",
		"language_server.exe",
		"language_server_windows_x64.exe",
		"language_server_windows_arm64.exe",
	}
	for _, n := range yes {
		if !isAntigravityProcessName(n) {
			t.Fatalf("expected %q to match Antigravity process patterns", n)
		}
	}
	no := []string{
		"chrome.exe",
		"agy.dll",
		"language_server.pdb",
		"notepad.exe",
	}
	for _, n := range no {
		if isAntigravityProcessName(n) {
			t.Fatalf("expected %q NOT to match Antigravity process patterns", n)
		}
	}
}
