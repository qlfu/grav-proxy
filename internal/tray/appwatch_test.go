package tray

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/qlfu/grav-proxy/internal/config"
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

	// Tick 1 (startup immediate check): patches initial unpatched binary and persists state.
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

	// Tick 2 (unchanged): complete no-op.
	logs = nil
	balloons = nil
	w.Tick(cfg, logf, balloonFn)
	if len(logs) != 0 || len(balloons) != 0 || scCalls != 1 {
		t.Fatalf("expected tick 2 no-op, got logs=%v balloons=%v sc=%d", logs, balloons, scCalls)
	}

	// Simulate Antigravity installer updating version + writing language_server.exe in two stages.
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

	// Tick 3: first sight of change -> must debounce, NOT patch mid-update.
	w.Tick(cfg, logf, balloonFn)
	if raw, _ := os.ReadFile(lsExe); !bytes.Equal(raw, partV2) {
		t.Fatalf("tick 3 patched prematurely during debounce: %q", raw)
	}

	// Installer finishes writing larger final binary while version file stays at 2.37.0.
	finalV2 := []byte("V2_FINAL_BUILD__ineligible__MID__https_proxy__END_BYTES")
	future2 := future.Add(2 * time.Second)
	if err := os.WriteFile(lsExe, finalV2, 0644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(lsExe, future2, future2)

	// Tick 4: version stayed stable, binary changed again -> must still wait (no ping-pong).
	w.Tick(cfg, logf, balloonFn)
	if raw, _ := os.ReadFile(lsExe); !bytes.Equal(raw, finalV2) {
		t.Fatalf("tick 4 patched while binary was still changing: %q", raw)
	}

	// Tick 5: both version and binary are now stable -> auto-repatch fires cleanly.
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

	// Tick 6: settled post-patch state -> no-op.
	logs = nil
	balloons = nil
	w.Tick(cfg, logf, balloonFn)
	if len(logs) != 0 || len(balloons) != 0 {
		t.Fatalf("expected tick 6 no-op, got logs=%v balloons=%v", logs, balloons)
	}
}
