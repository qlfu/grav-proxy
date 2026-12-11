package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"

	"github.com/qlfu/grav-proxy/internal/config"
	"github.com/qlfu/grav-proxy/internal/engine"
	"github.com/qlfu/grav-proxy/internal/happ"
	"github.com/qlfu/grav-proxy/internal/opencode"
	"github.com/qlfu/grav-proxy/internal/pac"
	"github.com/qlfu/grav-proxy/internal/patcher"
	"github.com/qlfu/grav-proxy/internal/updater"
)

type App struct {
	ctx                    context.Context
	stateMu                sync.Mutex
	selfExe                string
	logFn                  func(string)
	pendingSelfDelete      bool
	pendingDeleteDir       string
	cleanupTempExe         string
	pendingElevDeleteDir   string
	pendingElevSelfExe     string
	startupWarnings        []string
	uiReadyFlag            bool
	cachedUpdate           *updater.ReleaseInfo
	liveCtx                context.Context
	liveCancel             context.CancelFunc
	liveDone               chan struct{}
	liveStarted            atomic.Bool
	uiReady                chan struct{}
	readyOnce              sync.Once
	opRunning              atomic.Bool
	trayClient             *http.Client
	emitFn                 func(string, ...any)
	applyTargetPatchesFn   func(dataDir, installedExe string, cfg *config.Config, req InstallRequest, emitSteps bool) []string
	isElevatedFn           func() bool
	ensureRuleSetsFn       func(ctx context.Context, dataDir, proxyAddr string, force bool) engine.RuleSetSummary
	ensureElevatedCopyFn   func(srcExe string) (string, error)
	checkUpdateElevationFn func(curExe string, elevated bool) error
	scheduleSelfCleanupFn  func(cleanupTempExe, selfExe, dataDir string, pendingSelfDelete bool)
	runElevatedVPNSetupFn  func(selfExe string, registerAutostart bool, proxyPort, pacPort int) (bool, uint32, error)
	elevatedBinMatchesFn   func(selfExe string) bool
	stopRunningTrayFn      func(dataDir string, proxyPort, pacPort int)
	startPlainTrayFn       func(installedExe, dataDir string, proxyPort int) bool
	startElevatedTrayFn    func(elevExe, dataDir string, proxyPort, pacPort int) bool
	setTrayAutostartFn              func(exe string) error
	setElevatedAutostartFn          func(exe string) error
	disableTrayAutostartFn          func()
	needsElevatedUninstallCleanupFn func(dataDir string) bool
	runElevatedUninstallCleanupFn   func(selfExe string) (uint32, error)
	uninstallOps                    *uninstallSystemOps
	stopOpenCodeFn                  func() []string
	configureOpenCodeFn             func(dataDir, selfExe, proxyURL string) (string, error)
	cleanOpenCodeStateFn            func() opencode.CleanupResult
}

const (
	errOpAlreadyRunning     = "Другая операция уже выполняется"
	smartDNSWorkingMinScore = 2
)

func newTrayClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives:   false,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func NewApp(selfExe string) *App {
	liveCtx, liveCancel := context.WithCancel(context.Background())
	return &App{
		selfExe:    selfExe,
		liveCtx:    liveCtx,
		liveCancel: liveCancel,
		liveDone:   make(chan struct{}),
		uiReady:    make(chan struct{}),
		trayClient: newTrayClient(),
	}
}

func (a *App) acquireOp() bool {
	return a.opRunning.CompareAndSwap(false, true)
}

func (a *App) releaseOp() {
	a.opRunning.Store(false)
}

func (a *App) markUIReady() {
	a.stateMu.Lock()
	a.uiReadyFlag = true
	pending := a.startupWarnings
	a.startupWarnings = nil
	a.stateMu.Unlock()
	if a.uiReady != nil {
		a.readyOnce.Do(func() {
			close(a.uiReady)
		})
	}
	for _, line := range pending {
		a.log(line)
	}
}

func (a *App) addStartupWarning(msg string) {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return
	}
	line := "  [WARN] " + msg
	a.stateMu.Lock()
	if !a.uiReadyFlag {
		a.startupWarnings = append(a.startupWarnings, line)
		a.stateMu.Unlock()
		return
	}
	a.stateMu.Unlock()
	a.log(line)
}

func (a *App) isElevated() bool {
	if a.isElevatedFn != nil {
		return a.isElevatedFn()
	}
	return patcher.IsProcessElevated()
}

func (a *App) ensureRuleSets(ctx context.Context, dataDir, proxyAddr string, force bool) engine.RuleSetSummary {
	if a.ensureRuleSetsFn != nil {
		return a.ensureRuleSetsFn(ctx, dataDir, proxyAddr, force)
	}
	return engine.EnsureRuleSets(ctx, dataDir, proxyAddr, force)
}

func (a *App) ensureElevatedBinaryCopy(srcExe string) (string, error) {
	if a.ensureElevatedCopyFn != nil {
		return a.ensureElevatedCopyFn(srcExe)
	}
	return patcher.EnsureElevatedBinaryCopy(srcExe)
}

func isBrowserPACCoveredByVPN(cfg config.Config) bool {
	return cfg.Components.VPNTun && cfg.Mode != "smartdns"
}

func isTrayStatusAdmin(st map[string]any) bool {
	if st == nil {
		return false
	}
	if adm, ok := st["isAdmin"].(bool); ok {
		return adm
	}
	adm, _ := st["trayAdmin"].(bool)
	return adm
}

func (a *App) runElevatedVPNSetup(selfExe string, registerAutostart bool, proxyPort, pacPort int) (bool, uint32, error) {
	if a.runElevatedVPNSetupFn != nil {
		return a.runElevatedVPNSetupFn(selfExe, registerAutostart, proxyPort, pacPort)
	}
	return runElevatedVPNSetup(selfExe, registerAutostart, proxyPort, pacPort)
}

func (a *App) needsElevatedUninstallCleanup(dataDir string) bool {
	if a.needsElevatedUninstallCleanupFn != nil {
		return a.needsElevatedUninstallCleanupFn(dataDir)
	}
	return needsElevatedUninstallCleanup(dataDir)
}

func needsElevatedUninstallCleanup(dataDir string) bool {
	return needsElevatedUninstallCleanupWith(
		dataDir,
		patcher.ElevatedInstallDir,
		func(p string) bool {
			_, err := os.Stat(p)
			return err == nil
		},
		patcher.HasElevatedTrayAutostart,
		patcher.HasNonWritablePatchedBrowserShortcuts,
	)
}

func needsElevatedUninstallCleanupWith(
	dataDir string,
	elevatedInstallDirFn func() string,
	pathExistsFn func(string) bool,
	hasElevatedAutostartFn func() bool,
	hasNonWritableShortcutsFn func(string) bool,
) bool {
	if elevatedInstallDirFn != nil && pathExistsFn != nil {
		if elevDir := strings.TrimSpace(elevatedInstallDirFn()); elevDir != "" && pathExistsFn(elevDir) {
			return true
		}
	}
	if hasElevatedAutostartFn != nil && hasElevatedAutostartFn() {
		return true
	}
	if hasNonWritableShortcutsFn != nil && hasNonWritableShortcutsFn(dataDir) {
		return true
	}
	return false
}

func (a *App) runElevatedUninstallCleanup(selfExe string) (uint32, error) {
	if a.runElevatedUninstallCleanupFn != nil {
		return a.runElevatedUninstallCleanupFn(selfExe)
	}
	return runElevatedUninstallCleanup(selfExe)
}

func (a *App) hasMatchingElevatedBinary(selfExe string) bool {
	if a.elevatedBinMatchesFn != nil {
		return a.elevatedBinMatchesFn(selfExe)
	}
	elevBin := strings.TrimSpace(patcher.ElevatedBinaryPath())
	if elevBin == "" {
		return false
	}
	st, err := os.Stat(elevBin)
	if err != nil || st.IsDir() {
		return false
	}
	return patcher.IsAdminProtectedPath(elevBin) && filesMatchSHA256(selfExe, elevBin)
}

func (a *App) stopRunningTray(dataDir string, proxyPort, pacPort int) {
	if a.stopRunningTrayFn != nil {
		a.stopRunningTrayFn(dataDir, proxyPort, pacPort)
		return
	}
	if isLoopbackOpen(pacPort, 150*time.Millisecond) {
		_ = a.sendTrayControl(dataDir, pacPort, "/_ctl/stop")
		time.Sleep(350 * time.Millisecond)
	}
	_ = patcher.StopGravProxyTrayProcesses(dataDir)
	_ = waitPortsClosed(proxyPort, pacPort, 1500*time.Millisecond)
}

func (a *App) startPlainTrayProxy(installedExe, dataDir string, proxyPort int) bool {
	if a.startPlainTrayFn != nil {
		return a.startPlainTrayFn(installedExe, dataDir, proxyPort)
	}
	return ensureTrayProxyUpWaitWithReplace(installedExe, dataDir, proxyPort, 0, 6*time.Second, true)
}

func (a *App) startElevatedTrayProxy(elevExe, dataDir string, proxyPort, pacPort int) bool {
	if a.startElevatedTrayFn != nil {
		return a.startElevatedTrayFn(elevExe, dataDir, proxyPort, pacPort)
	}
	return ensureTrayProxyUpWaitWithReplace(elevExe, dataDir, proxyPort, pacPort, 25*time.Second, true)
}

func (a *App) setTrayAutostart(exe string) error {
	if a.setTrayAutostartFn != nil {
		return a.setTrayAutostartFn(exe)
	}
	return patcher.SetTrayAutostart(exe)
}

func (a *App) setElevatedTrayAutostart(exe string) error {
	if a.setElevatedAutostartFn != nil {
		return a.setElevatedAutostartFn(exe)
	}
	return patcher.SetElevatedTrayAutostart(exe)
}

func (a *App) waitForTUNActive(dataDir string, pacPort int, maxWait time.Duration) bool {
	if maxWait <= 0 {
		maxWait = 4 * time.Second
	}
	deadline := time.Now().Add(maxWait)
	for {
		if st := a.queryTrayStatus(dataDir, pacPort); st != nil {
			if ta, _ := st["tunActive"].(bool); ta {
				return true
			}
			// Non-elevated tray cannot bring up TUN; fail fast.
			if !isTrayStatusAdmin(st) {
				return false
			}
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func (a *App) callScheduleSelfCleanup(cleanupTempExe, selfExe, dataDir string, pendingSelfDelete bool) {
	if a.scheduleSelfCleanupFn != nil {
		a.scheduleSelfCleanupFn(cleanupTempExe, selfExe, dataDir, pendingSelfDelete)
		return
	}
	scheduleSelfCleanup(cleanupTempExe, selfExe, dataDir, pendingSelfDelete)
}

func (a *App) getContext() context.Context {
	a.stateMu.Lock()
	ctx := a.ctx
	a.stateMu.Unlock()
	return ctx
}

func (a *App) startup(ctx context.Context) {
	a.stateMu.Lock()
	a.ctx = ctx
	if a.liveCtx == nil {
		a.liveCtx, a.liveCancel = context.WithCancel(context.Background())
	}
	if a.liveDone == nil {
		a.liveDone = make(chan struct{})
	}
	a.stateMu.Unlock()
	if a.liveStarted.CompareAndSwap(false, true) {
		go a.liveStreamLoop()
	}
}

func (a *App) shutdown(ctx context.Context) {
	a.stateMu.Lock()
	cancel := a.liveCancel
	done := a.liveDone
	a.stateMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if a.liveStarted.Load() && done != nil {
		timer := time.NewTimer(2500 * time.Millisecond)
		select {
		case <-done:
		case <-timer.C:
		}
		timer.Stop()
	}
	if a.trayClient != nil {
		a.trayClient.CloseIdleConnections()
	}
	patcher.RemoveGUIPidFile()

	a.stateMu.Lock()
	cleanupTemp := a.cleanupTempExe
	pendingDel := a.pendingSelfDelete
	pendingDelDir := a.pendingDeleteDir
	selfExe := a.selfExe
	pendingElevDir := a.pendingElevDeleteDir
	pendingElevExe := a.pendingElevSelfExe
	a.cleanupTempExe = ""
	a.pendingSelfDelete = false
	a.pendingDeleteDir = ""
	a.pendingElevDeleteDir = ""
	a.pendingElevSelfExe = ""
	a.stateMu.Unlock()

	if cleanupTemp != "" {
		a.callScheduleSelfCleanup(cleanupTemp, "", "", false)
	} else if pendingDel {
		if pendingDelDir == "" {
			pendingDelDir, _ = config.DefaultDataDir()
		}
		if pendingDelDir != "" {
			a.callScheduleSelfCleanup("", selfExe, pendingDelDir, true)
		}
	}
	if pendingElevDir != "" && pendingElevExe != "" {
		a.callScheduleSelfCleanup("", pendingElevExe, pendingElevDir, true)
	}
}

const selfCleanupScript = `$p = $env:GP_PARENT_PID -as [int]; ` +
	`if ($p -gt 0 -and $p -ne $PID) { Wait-Process -Id $p -Timeout 10 -ErrorAction SilentlyContinue }; ` +
	`$e = $env:GP_CLEANUP_EXE; $d = $env:GP_CLEANUP_DIR; ` +
	`for ($i = 0; $i -lt 20; $i++) { ` +
	`if ($e -and (Test-Path -LiteralPath $e -PathType Leaf)) { Remove-Item -LiteralPath $e -Force -ErrorAction SilentlyContinue }; ` +
	`$okE = (-not $e) -or -not (Test-Path -LiteralPath $e -PathType Leaf); ` +
	`$reparse = $false; ` +
	`if ($okE -and $d -and (Test-Path -LiteralPath $d -PathType Container)) { ` +
	`$it = Get-Item -LiteralPath $d -Force -ErrorAction SilentlyContinue; ` +
	`if ($it -and ($it.Attributes -match 'ReparsePoint')) { $reparse = $true } ` +
	`elseif ($it) { try { [System.IO.Directory]::Delete($d, $false) } catch {} } ` +
	`}; ` +
	`$okD = (-not $d) -or -not (Test-Path -LiteralPath $d -PathType Container); ` +
	`if ($okE -and $okD) { exit 0 }; ` +
	`if ($okE -and $reparse) { exit 1 }; ` +
	`Start-Sleep -Milliseconds 250 ` +
	`}; exit 1`

func resolvePowerShellExe() string {
	if sysRoot := strings.TrimSpace(os.Getenv("SystemRoot")); sysRoot != "" {
		p := filepath.Join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "powershell.exe"
}

func isSafeCleanupDir(dir string) bool {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" || strings.ContainsRune(trimmed, 0) {
		return false
	}
	clean := filepath.Clean(trimmed)
	if !filepath.IsAbs(clean) || filepath.Dir(clean) == clean {
		return false
	}
	protected := []string{
		os.TempDir(),
		os.Getenv("TEMP"),
		os.Getenv("TMP"),
		os.Getenv("LOCALAPPDATA"),
		os.Getenv("APPDATA"),
		os.Getenv("USERPROFILE"),
		os.Getenv("SystemRoot"),
		os.Getenv("ProgramFiles"),
		os.Getenv("ProgramFiles(x86)"),
	}
	for _, p := range protected {
		if p = strings.TrimSpace(p); p != "" && strings.EqualFold(clean, filepath.Clean(p)) {
			return false
		}
	}
	if ptr, err := windows.UTF16PtrFromString(clean); err == nil {
		if attrs, err := windows.GetFileAttributes(ptr); err == nil && attrs != windows.INVALID_FILE_ATTRIBUTES && attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return false
		}
	}
	return true
}

func stripCleanupEnv(env []string) []string {
	out := make([]string, 0, len(env)+3)
	for _, kv := range env {
		if eq := strings.IndexByte(kv, '='); eq > 0 {
			k := kv[:eq]
			if strings.EqualFold(k, "GP_PARENT_PID") ||
				strings.EqualFold(k, "GP_CLEANUP_EXE") ||
				strings.EqualFold(k, "GP_CLEANUP_DIR") {
				continue
			}
		}
		out = append(out, kv)
	}
	return out
}

func buildSelfCleanupCommand(parentPID int, exePath, dataDir string) *exec.Cmd {
	cleanExe := strings.TrimSpace(exePath)
	if cleanExe != "" {
		if strings.ContainsRune(cleanExe, 0) {
			cleanExe = ""
		} else if abs, err := filepath.Abs(cleanExe); err == nil {
			cleanExe = abs
		} else {
			cleanExe = filepath.Clean(cleanExe)
		}
	}
	cleanDir := ""
	if isSafeCleanupDir(dataDir) {
		cleanDir = filepath.Clean(strings.TrimSpace(dataDir))
	}
	if cleanExe == "" && cleanDir == "" {
		return nil
	}

	c := exec.Command(
		resolvePowerShellExe(),
		"-NoProfile",
		"-NonInteractive",
		"-WindowStyle", "Hidden",
		"-Command", selfCleanupScript,
	)
	c.Dir = os.TempDir()
	c.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP,
	}

	env := stripCleanupEnv(os.Environ())
	if parentPID > 0 {
		env = append(env, fmt.Sprintf("GP_PARENT_PID=%d", parentPID))
	}
	if cleanExe != "" {
		env = append(env, "GP_CLEANUP_EXE="+cleanExe)
	}
	if cleanDir != "" {
		env = append(env, "GP_CLEANUP_DIR="+cleanDir)
	}
	c.Env = env
	return c
}

func scheduleDeleteOnReboot(path string) {
	clean := filepath.Clean(strings.TrimSpace(path))
	if clean == "" || clean == "." || strings.ContainsRune(clean, 0) {
		return
	}
	// Never register SYSTEM PendingFileRenameOperations entries on user-writable paths (%TEMP% / %LOCALAPPDATA%).
	if !patcher.IsAdminProtectedPath(clean) {
		return
	}
	ptr, err := windows.UTF16PtrFromString(clean)
	if err != nil {
		return
	}
	_ = windows.MoveFileEx(ptr, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
}

func scheduleSelfCleanup(cleanupTempExe, selfExe, dataDir string, pendingSelfDelete bool) {
	scheduleSelfCleanupWith(
		cleanupTempExe,
		selfExe,
		dataDir,
		pendingSelfDelete,
		func(exePath, dirPath string) error {
			c := buildSelfCleanupCommand(os.Getpid(), exePath, dirPath)
			if c == nil {
				return fmt.Errorf("empty cleanup command")
			}
			if err := c.Start(); err != nil {
				return err
			}
			if c.Process != nil {
				_ = c.Process.Release()
			}
			return nil
		},
		patcher.IsProcessElevated,
		patcher.IsAdminProtectedPath,
		scheduleDeleteOnReboot,
	)
}

func scheduleSelfCleanupWith(
	cleanupTempExe, selfExe, dataDir string,
	pendingSelfDelete bool,
	startCleanupFn func(exePath, dirPath string) error,
	isElevatedFn func() bool,
	isAdminProtectedFn func(string) bool,
	scheduleRebootFn func(string),
) {
	var exePath, dirPath string
	switch {
	case cleanupTempExe != "":
		exePath = cleanupTempExe
	case pendingSelfDelete && dataDir != "" && selfExe != "":
		exePath = selfExe
		dirPath = dataDir
	default:
		return
	}

	if startCleanupFn != nil && startCleanupFn(exePath, dirPath) == nil {
		return
	}

	// Fallback when PowerShell cannot start; only register SYSTEM reboot-delete on admin-protected paths.
	if isElevatedFn != nil && isElevatedFn() && isAdminProtectedFn != nil && scheduleRebootFn != nil {
		if exePath != "" && isAdminProtectedFn(exePath) {
			scheduleRebootFn(exePath)
		}
		if dirPath != "" && isSafeCleanupDir(dirPath) && isAdminProtectedFn(dirPath) {
			scheduleRebootFn(dirPath)
		}
	}
}

func (a *App) emitEvent(event string, data ...any) {
	if a.emitFn != nil {
		a.emitFn(event, data...)
		return
	}
	if ctx := a.getContext(); ctx != nil {
		runtime.EventsEmit(ctx, event, data...)
	}
}

func (a *App) log(line string) {
	if a.logFn != nil {
		a.logFn(line)
	}
	a.emitEvent("log:line", line)
}

func (a *App) setProgress(pct int, header string) {
	a.emitEvent("progress:update", map[string]any{
		"percent": pct,
		"header":  header,
	})
}

func (a *App) setStep(key, state, text string) {
	a.emitEvent("step:update", map[string]any{
		"key":   key,
		"state": state,
		"text":  text,
	})
}

type NodeOption struct {
	Key         string `json:"key"`
	Raw         string `json:"raw"`
	Name        string `json:"name"`
	Server      string `json:"server"`
	Port        int    `json:"port"`
	Country     string `json:"country,omitempty"`
	LatencyMs   int64  `json:"latencyMs,omitempty"`
	GoogleClean bool   `json:"googleClean"`
	Reachable   bool   `json:"reachable"`
	Probed      bool   `json:"probed"`
	Stability   string `json:"stability"`
	HoldMs      int64  `json:"holdMs,omitempty"`
	Active      bool   `json:"active,omitempty"`
}

type InitialState struct {
	Version        string                `json:"version"`
	DataDir        string                `json:"dataDir"`
	ShortDataDir   string                `json:"shortDataDir"`
	Installed      bool                  `json:"installed"`
	Config         config.Config         `json:"config"`
	Presets        []happ.SmartDNSPreset `json:"presets"`
	ProxyRunning   bool                  `json:"proxyRunning"`
	PACRunning     bool                  `json:"pacRunning"`
	ActiveEndpoint string                `json:"activeEndpoint"`
	Nodes          []NodeOption          `json:"nodes,omitempty"`
	AntigravityOK    bool                  `json:"antigravityOk"`
	OpenCodeOK       bool                  `json:"openCodeOk"`
	OpenCodeEndpoint string                `json:"openCodeEndpoint,omitempty"`
	OpenCodeRunning  bool                  `json:"openCodeRunning,omitempty"`
	IsAdmin          bool                  `json:"isAdmin"`
	RuleSetsReady  int                   `json:"rulesetsReady"`
	RuleSetsTotal  int                   `json:"rulesetsTotal"`
	BypassWarnings []string              `json:"bypassWarnings"`
	HappDiscovery  happ.HappDiscovery    `json:"happDiscovery"`
}

func isInstalledInDir(dataDir string, proxyOpen, pendingSelfDelete bool) bool {
	if pendingSelfDelete {
		return false
	}
	if proxyOpen {
		return true
	}
	_, errCfg := os.Stat(filepath.Join(dataDir, config.ConfigFileName))
	return errCfg == nil
}

func (a *App) GetInitialState() InitialState {
	a.markUIReady()
	cfg, dataDir, _ := config.Load()
	pOpen := isLoopbackOpen(cfg.ProxyPort, 200*time.Millisecond)
	pacOpen := isLoopbackOpen(cfg.PACPort, 200*time.Millisecond)

	a.stateMu.Lock()
	pendingDel := a.pendingSelfDelete
	a.stateMu.Unlock()

	installed := isInstalledInDir(dataDir, pOpen, pendingDel)

	shortDir := dataDir
	if la := os.Getenv("LOCALAPPDATA"); la != "" && strings.HasPrefix(strings.ToLower(dataDir), strings.ToLower(la)) {
		shortDir = `AppData\Local` + dataDir[len(la):]
	}

	activeSummary := ""
	activeKey := ""
	ocSummary := ""
	ocRunning := false
	if pacOpen {
		if st := a.queryTrayStatus(dataDir, cfg.PACPort); st != nil {
			if s, ok := st["endpoint"].(string); ok {
				activeSummary = s
			}
			if k, ok := st["endpointKey"].(string); ok {
				activeKey = k
			}
			if os, ok := st["openCodeEndpoint"].(string); ok {
				ocSummary = os
			}
			if or, ok := st["openCodeRunning"].(bool); ok {
				ocRunning = or
			}
		}
	}
	if activeKey == "" && cfg.EndpointURL != "" {
		if ep, ok := happ.ParseProxyEndpointURL(cfg.EndpointURL); ok {
			activeKey = engine.StabilityKey(ep)
		}
	}
	var disc happ.HappDiscovery
	if cfg.EndpointURL == "" && cfg.SubscriptionURL == "" {
		disc = happ.FindHappConfig()
	}

	var initialNodes []NodeOption
	subForInit := strings.TrimSpace(cfg.SubscriptionURL)
	if subForInit == "" {
		subForInit = strings.TrimSpace(disc.SubURL)
	}
	if subForInit != "" {
		var localNodes []happ.Endpoint
		for _, src := range happ.SplitSources(subForInit) {
			if happ.IsBlookAutoURL(src) {
				if nodes, _, err := happ.LoadBlookNodes(); err == nil && len(nodes) > 0 {
					localNodes = append(localNodes, nodes...)
				}
			} else if ep, ok := happ.ParseProxyEndpointURL(src); ok {
				localNodes = append(localNodes, ep)
			}
		}
		if len(localNodes) > 0 {
			initialNodes = buildNodeOptions(dataDir, localNodes, nil, activeKey)
		}
	}

	rsStat := engine.RuleSetsStatus(dataDir)
	return InitialState{
		Version:        config.AppVersion,
		DataDir:        dataDir,
		ShortDataDir:   shortDir,
		Installed:      installed,
		Config:         cfg,
		Presets:        happ.SmartDNSPresets(),
		ProxyRunning:   pOpen,
		PACRunning:     pacOpen,
		ActiveEndpoint: activeSummary,
		Nodes:          initialNodes,
		AntigravityOK:    len(patcher.FindAntigravityRoots()) > 0,
		OpenCodeOK:       patcher.FindOpenCodeCLI() != "" || patcher.FindOpenCodeGUI() != "",
		OpenCodeEndpoint: ocSummary,
		OpenCodeRunning:  ocRunning,
		IsAdmin:          patcher.IsProcessElevated(),
		RuleSetsReady:  rsStat.Ready,
		RuleSetsTotal:  rsStat.Total,
		BypassWarnings: patcher.DetectConflictingBypass(),
		HappDiscovery:  disc,
	}
}

func (a *App) DetectHapp() happ.HappDiscovery {
	return happ.FindHappConfig()
}

func (a *App) DetectBlook() happ.HappDiscovery {
	return happ.FindBlookConfig()
}

func (a *App) DetectAllSources() happ.AllSourcesDiscovery {
	return happ.FindAllSources()
}

type SmartDNSTestSummary struct {
	OK          bool                         `json:"ok"`
	SelectedURL string                       `json:"selectedUrl"`
	Summary     string                       `json:"summary"`
	Results     []engine.SmartDNSProbeResult `json:"results"`
	Error       string                       `json:"error,omitempty"`
}

func summarizeSmartDNSProbe(res []engine.SmartDNSProbeResult) (SmartDNSTestSummary, int) {
	var best *engine.SmartDNSProbeResult
	working := 0
	for i := range res {
		r := &res[i]
		if r.Score >= smartDNSWorkingMinScore {
			working++
			if best == nil || r.Score > best.Score || (r.Score == best.Score && r.LatencyMs < best.LatencyMs) {
				best = r
			}
		}
	}
	if best == nil {
		return SmartDNSTestSummary{
			OK:      false,
			Results: res,
			Error:   "Ни один из проверенных SmartDNS не открывает AI-сервисы",
		}, 0
	}
	return SmartDNSTestSummary{
		OK:          true,
		SelectedURL: best.URL,
		Summary:     fmt.Sprintf("%s (%d ms, рабочих %d/%d)", best.Name, best.LatencyMs, working, len(res)),
		Results:     res,
	}, working
}

func (a *App) TestSmartDNS(customInput string) SmartDNSTestSummary {
	ctx, cancel := context.WithTimeout(context.Background(), 22*time.Second)
	defer cancel()

	in := strings.TrimSpace(customInput)
	var cands []happ.Endpoint
	if in == "" || strings.EqualFold(in, "smartdns://auto") || strings.EqualFold(in, "auto") {
		for _, pr := range happ.SmartDNSPresets() {
			if ep, ok := happ.ParseSmartDNSURL(pr.URL); ok {
				cands = append(cands, ep)
			}
		}
	} else {
		ep, ok := happ.ParseSmartDNSURL(in)
		if !ok {
			return SmartDNSTestSummary{OK: false, Error: "Некорректный адрес SmartDNS (нужен https://.../dns-query, tls://... или IP)"}
		}
		if ep.IsAuto {
			for _, pr := range happ.SmartDNSPresets() {
				if p, ok := happ.ParseSmartDNSURL(pr.URL); ok {
					cands = append(cands, p)
				}
			}
		} else {
			cands = append(cands, ep)
		}
	}

	res, err := engine.ProbeSmartDNS(ctx, cands)
	if err != nil {
		return SmartDNSTestSummary{OK: false, Error: err.Error()}
	}
	summary, _ := summarizeSmartDNSProbe(res)
	return summary
}

type InstallRequest struct {
	Mode            string `json:"mode"` // "vless" | "smartdns" | "upstream"
	EndpointInput   string `json:"endpointInput"`
	SubscriptionURL string `json:"subscriptionUrl"`
	SelectedNodeRaw string `json:"selectedNodeRaw"`
	PinnedNode      bool   `json:"pinnedNode"`
	SmartDNSURL     string `json:"smartDnsUrl"`
	Tray                      bool   `json:"tray"`
	Antigravity               bool   `json:"antigravity"`
	AntigravityLaunchPath     string `json:"antigravityLaunchPath"`
	AntigravityLaunchPathSet  bool   `json:"antigravityLaunchPathSet,omitempty"`
	AntigravityAutoConfirm    bool   `json:"antigravityAutoConfirm"`
	AntigravityAutoConfirmSet bool   `json:"antigravityAutoConfirmSet,omitempty"`
	BrowserPAC                bool   `json:"browserPac"`
	YouTubePAC      bool   `json:"youtubePac"`
	VPNTun          bool   `json:"vpnTun"`
	VPNMode         string `json:"vpnMode"` // "ru-blocked" | "global"
	PACMode         string `json:"pacMode"` // "browser" | "system"
	OpenCode        bool   `json:"openCode"`
	ClaudeDesktop   bool   `json:"claudeDesktop"`
	ClaudeAPIKey    string `json:"claudeApiKey"`
	ClaudeBaseURL   string `json:"claudeBaseUrl"`
	ClaudeScheme    string `json:"claudeScheme"`
}

type ActionResult struct {
	OK      bool   `json:"ok"`
	Message string `json:"message"`
	Issues  int    `json:"issues"`
}

func applyEndpointSelection(cfg *config.Config, mode, endpointURL, smartDNSURL string) {
	if mode != "" {
		cfg.Mode = mode
	}
	if endpointURL != "" {
		cfg.EndpointURL = endpointURL
	}
	if smartDNSURL != "" {
		cfg.SmartDNSURL = smartDNSURL
	}
	cfg.SubscriptionURL = ""
	cfg.PinnedNode = false
}

func clearStaleUpstreamEndpoint(cfg *config.Config, endpointInput string) {
	if cfg == nil || cfg.Mode != "vless" || strings.TrimSpace(cfg.EndpointURL) == "" {
		return
	}
	if strings.TrimSpace(endpointInput) != "" {
		return
	}
	if ep, ok := happ.ParseProxyEndpointURL(cfg.EndpointURL); ok && ep.Kind == happ.KindUpstream {
		cfg.EndpointURL = ""
	}
}

func applyPinnedPoolSelection(cfg *config.Config, selectedNodeRaw string) (happ.Endpoint, bool) {
	selEp, ok := happ.ParseProxyEndpointURL(selectedNodeRaw)
	if !ok {
		cfg.PinnedNode = false
		return happ.Endpoint{}, false
	}
	cfg.EndpointURL = selEp.Raw
	cfg.PinnedNode = true
	if selEp.Kind == happ.KindUpstream {
		cfg.Mode = "upstream"
	}
	return selEp, true
}

func (a *App) Install(req InstallRequest) ActionResult {
	if !a.acquireOp() {
		return ActionResult{OK: false, Message: errOpAlreadyRunning, Issues: 1}
	}
	defer a.releaseOp()

	a.stateMu.Lock()
	a.pendingSelfDelete = false
	a.pendingDeleteDir = ""
	a.pendingElevDeleteDir = ""
	a.pendingElevSelfExe = ""
	oldCleanupTemp := a.cleanupTempExe
	selfExe := a.selfExe
	// Preserve cleanupTempExe when it is the currently running relocated executable so shutdown removes it instead of leaking in %TEMP%.
	if oldCleanupTemp != "" && !strings.EqualFold(filepath.Clean(oldCleanupTemp), filepath.Clean(selfExe)) {
		a.cleanupTempExe = ""
	} else {
		oldCleanupTemp = ""
	}
	a.stateMu.Unlock()
	if oldCleanupTemp != "" {
		if rmErr := os.Remove(oldCleanupTemp); rmErr != nil && !os.IsNotExist(rmErr) {
			scheduleSelfCleanup(oldCleanupTemp, "", "", false)
		}
	}

	cfg, dataDir, err := config.Load()
	if err != nil {
		return ActionResult{OK: false, Message: err.Error(), Issues: 1}
	}
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return ActionResult{OK: false, Message: err.Error(), Issues: 1}
	}

	a.log("== Установка GravProxy v" + config.AppVersion)
	a.log("  [INFO] Каталог данных: " + dataDir)
	for _, sk := range []string{"files", "tray", "patch", "opencode", "claude", "pac", "tests"} {
		a.setStep(sk, "idle", "")
	}
	a.setProgress(10, "Подготовка...")
	a.setStep("files", "active", "...")

	for _, warn := range patcher.DetectConflictingBypass() {
		a.log("  [WARN] " + warn)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	cfg.Mode = strings.ToLower(strings.TrimSpace(req.Mode))
	if cfg.Mode == "" {
		cfg.Mode = "vless"
	}
	cfg.Components = config.Components{
		Tray:          req.Tray,
		Antigravity:   req.Antigravity,
		BrowserPAC:    req.BrowserPAC,
		YouTubePAC:    req.YouTubePAC,
		VPNTun:        req.VPNTun,
		OpenCode:      req.OpenCode,
		ClaudeDesktop: req.ClaudeDesktop,
	}
	if strings.EqualFold(strings.TrimSpace(req.PACMode), "system") {
		cfg.PACMode = "system"
	} else {
		cfg.PACMode = "browser"
	}
	cfg.VPNMode = engine.NormalizeVPNMode(req.VPNMode)
	if isBrowserPACCoveredByVPN(cfg) {
		cfg.Components.BrowserPAC = false
		cfg.Components.YouTubePAC = false
		req.BrowserPAC = false
		req.YouTubePAC = false
	}
	cfg.ClaudeBaseURL = strings.TrimSpace(req.ClaudeBaseURL)
	cfg.ClaudeAuthScheme = req.ClaudeScheme
	applyAntigravityLaunchSettings(&cfg, req)

	switch cfg.Mode {
	case "smartdns":
		raw := strings.TrimSpace(req.SmartDNSURL)
		if raw == "" {
			raw = "smartdns://auto"
		}
		a.log("== Подбор SmartDNS (" + raw + ")")
		a.setProgress(25, "Проверка SmartDNS...")
		if strings.EqualFold(raw, "smartdns://auto") || strings.EqualFold(raw, "auto") {
			ep, _, err := engine.ResolveSmartDNSAuto(ctx, "")
			if err != nil {
				a.log("  [FAIL] " + err.Error())
				a.setStep("files", "fail", "ошибка")
				return ActionResult{OK: false, Message: err.Error(), Issues: 1}
			}
			applyEndpointSelection(&cfg, "smartdns", "", ep.Raw)
			a.log("  [OK] Выбран SmartDNS: " + ep.Summary())
		} else {
			ep, ok := happ.ParseSmartDNSURL(raw)
			if !ok {
				msg := "Некорректный адрес SmartDNS"
				a.log("  [FAIL] " + msg)
				a.setStep("files", "fail", "ошибка")
				return ActionResult{OK: false, Message: msg, Issues: 1}
			}
			applyEndpointSelection(&cfg, "smartdns", "", ep.Raw)
			a.log("  [OK] SmartDNS: " + ep.Summary())
		}

	case "upstream":
		ep, ok := happ.ParseUpstreamProxyURL(req.EndpointInput)
		if !ok {
			msg := "Нужна ссылка socks5://... или http://..."
			a.log("  [FAIL] " + msg)
			a.setStep("files", "fail", "ошибка")
			return ActionResult{OK: false, Message: msg, Issues: 1}
		}
		applyEndpointSelection(&cfg, "upstream", ep.Raw, "")
		a.log("  [OK] Upstream прокси: " + ep.Summary())

	default:
		cfg.Mode = "vless"
		a.log("== Поиск и проверка VLESS / Happ / Blook")
		a.setProgress(25, "Проверка VLESS-узлов...")
		in := strings.TrimSpace(req.EndpointInput)
		subIn := strings.TrimSpace(req.SubscriptionURL)
		clearStaleUpstreamEndpoint(&cfg, in)
		sources := happ.SplitSources(in)

		var directEp happ.Endpoint
		hasDirectEp := false
		if len(sources) == 1 {
			if subIn == "" || !strings.EqualFold(sources[0], strings.TrimSpace(cfg.EndpointURL)) {
				directEp, hasDirectEp = happ.ParseProxyEndpointURL(sources[0])
			}
		}
		if hasDirectEp {
			nextMode := "vless"
			if directEp.Kind == happ.KindUpstream {
				nextMode = "upstream"
			}
			applyEndpointSelection(&cfg, nextMode, directEp.Raw, "")
			a.log("  [OK] Выбран узел: " + directEp.Summary())
		} else {
			if len(sources) > 1 {
				subIn = happ.JoinSources(sources)
			} else if subIn == "" && len(sources) == 1 && happ.IsMultiSource(sources[0]) {
				subIn = sources[0]
			}
			if subIn == "" {
				disc := happ.FindHappConfig()
				if disc.EndpointURL != "" {
					nextMode := ""
					if ep, ok := happ.ParseProxyEndpointURL(disc.EndpointURL); ok && ep.Kind == happ.KindUpstream {
						nextMode = "upstream"
					}
					applyEndpointSelection(&cfg, nextMode, disc.EndpointURL, "")
					a.log("  [OK] Найдено в " + disc.Source)
				} else if disc.SubURL != "" {
					subIn = disc.SubURL
					a.log("  [INFO] Найдена подписка в " + disc.Source)
				} else if disc.EncryptedOnly {
					a.log("  [WARN] Конфиг Happ зашифрован (subs.db); вставьте vless:// или ссылку подписки вручную")
				}
			}
			if subIn != "" {
				cfg.SubscriptionURL = subIn
				if req.PinnedNode && strings.TrimSpace(req.SelectedNodeRaw) != "" {
					if selEp, ok := applyPinnedPoolSelection(&cfg, req.SelectedNodeRaw); ok {
						a.log("  [OK] Выбран узел вручную: " + selEp.Summary())
					}
				} else {
					cfg.PinnedNode = false
				}
				if !cfg.PinnedNode {
					subCtx, subCancel := context.WithTimeout(context.Background(), 22*time.Second)
					sub := happ.FetchSubscriptionDetailed(subCtx, subIn)
					subCancel()
					if len(sub.Nodes) == 0 {
						msg := "Не удалось получить узлы подписки: " + sub.Error
						a.log("  [FAIL] " + msg)
						a.setStep("files", "fail", "ошибка")
						return ActionResult{OK: false, Message: msg, Issues: 1}
					}
					a.setProgress(32, "Проверка узлов подписки...")
					a.log(fmt.Sprintf("  [INFO] Найдено узлов: %d (%s), проверяю Google GeoIP и стабильность...", len(sub.Nodes), sub.Via))
					probeCtx, probeCancel := context.WithTimeout(context.Background(), 45*time.Second)
					probes, err := engine.ProbeVlessNodesCached(probeCtx, dataDir, sub.Nodes, false)
					probeCancel()
					if err != nil || len(probes) == 0 {
						msg := "Не удалось проверить узлы подписки"
						if err != nil {
							msg = err.Error()
						}
						a.log("  [FAIL] " + msg)
						a.setStep("files", "fail", "ошибка")
						return ActionResult{OK: false, Message: msg, Issues: 1}
					}
					a.setProgress(38, "Сохранение конфигурации...")
					chosen := probes[0]
					if !chosen.Reachable {
						msg := fmt.Sprintf("Не удалось подключиться ни к одному из %d VLESS-узлов подписки (%s)", len(sub.Nodes), chosen.Diagnostics)
						a.log("  [FAIL] " + msg)
						a.setStep("files", "fail", "ошибка")
						return ActionResult{OK: false, Message: msg, Issues: 1}
					}
					cleanCnt, gemCnt := 0, 0
					for _, p := range probes {
						if p.GoogleClean {
							cleanCnt++
						}
						if p.GeminiClean {
							gemCnt++
						}
					}
					cfg.EndpointURL = chosen.Endpoint.Raw
					if chosen.Endpoint.Kind == happ.KindUpstream {
						cfg.Mode = "upstream"
					}
					a.log(fmt.Sprintf("  [OK] Выбран узел: %s (%s, %d ms, stability=%s, clean=%v, gemini=%v, nb=%v; чистых=%d, Gemini=%d)",
						chosen.Endpoint.Summary(), chosen.Country, chosen.LatencyMs, chosen.Stability, chosen.GoogleClean, chosen.GeminiClean, chosen.NotebookOk, cleanCnt, gemCnt))
					if cleanCnt == 0 {
						a.log("  [WARN] Ни один узел не прошёл Google GeoIP (чистых=0) — Antigravity и NotebookLM могут вернуть 400/unsupported")
					}
				}
			}
		}
		if cfg.Mode == "vless" && cfg.EndpointURL != "" {
			if ep, ok := happ.ParseProxyEndpointURL(cfg.EndpointURL); ok && ep.Kind == happ.KindUpstream {
				cfg.EndpointURL = ""
			}
		}
		if cfg.EndpointURL == "" {
			msg := "Не найдена конфигурация VLESS / Happ / Blook. Вставьте ключ vless://, подписку https://, blook://auto или выберите SmartDNS."
			a.log("  [FAIL] " + msg)
			a.setStep("files", "fail", "не задан")
			return ActionResult{OK: false, Message: msg, Issues: 1}
		}
	}

	wantVPNTun := isBrowserPACCoveredByVPN(cfg)
	if cfg.Components.VPNTun && cfg.Mode == "smartdns" {
		a.log("  [INFO] Режим VPN (TUN) пропущен в SmartDNS (доступен только в VLESS / прокси)")
	}
	if wantVPNTun {
		a.setProgress(41, "Загрузка списков обхода блокировок РФ (.srs)...")
		proxyForRS := ""
		if isLoopbackOpen(cfg.ProxyPort, 150*time.Millisecond) {
			proxyForRS = fmt.Sprintf("http://127.0.0.1:%d", cfg.ProxyPort)
		}
		rsCtx, rsCancel := context.WithTimeout(context.Background(), 35*time.Second)
		rsSum := a.ensureRuleSets(rsCtx, dataDir, proxyForRS, false)
		rsCancel()
		if rsSum.Ready > 0 {
			a.log(fmt.Sprintf("  [OK] Списки маршрутизации VPN (.srs): готовы %d/%d (обновлено: %d)", rsSum.Ready, rsSum.Total, rsSum.Updated))
		} else {
			a.log("  [WARN] Списки .srs ещё не скачаны — будут использованы встроенные домены и докачка в фоне после запуска")
		}
	}

	a.setProgress(42, "Остановка предыдущего прокси...")
	if a.stopRunningTrayFn != nil {
		a.stopRunningTrayFn(dataDir, cfg.ProxyPort, cfg.PACPort)
	} else {
		if isLoopbackOpen(cfg.PACPort, 150*time.Millisecond) {
			_ = a.sendTrayControl(dataDir, cfg.PACPort, "/_ctl/stop")
			time.Sleep(350 * time.Millisecond)
		}
		if n := patcher.StopGravProxyTrayProcesses(dataDir); n > 0 {
			a.log(fmt.Sprintf("  [OK] Остановлен предыдущий процесс трея (%d)", n))
		}
		if n := patcher.StopLegacyAgProxyProcesses(); n > 0 {
			a.log(fmt.Sprintf("  [OK] Остановлены процессы v1.x (%d)", n))
		}
		if !waitPortsClosed(cfg.ProxyPort, cfg.PACPort, 1500*time.Millisecond) {
			a.log(fmt.Sprintf("  [WARN] Предыдущий трей не освободил порты :%d / :%d за отведённое время — запускаю новый с флагом --replace", cfg.ProxyPort, cfg.PACPort))
		}
		patcher.CleanupLegacyStartupEntries()
	}

	a.setProgress(45, "Сохранение конфигурации...")
	cfg.Normalize()
	if err := config.SaveToDir(dataDir, cfg); err != nil {
		a.log("  [FAIL] Ошибка сохранения config.json: " + err.Error())
		a.setStep("files", "fail", "ошибка")
		return ActionResult{OK: false, Message: err.Error(), Issues: 1}
	}

	a.setProgress(48, "Копирование GravProxy.exe...")
	installedExe := filepath.Join(dataDir, "GravProxy.exe")
	if err := copySelfExe(selfExe, installedExe); err != nil {
		a.log("  [WARN] Не удалось обновить копию в каталоге данных: " + err.Error())
		installedExe = selfExe
	} else {
		a.log("  [OK] Установлен " + installedExe)
	}
	elevated := a.isElevated()
	elevatedExe := ""
	var elevCopyErr error
	if elevated && (wantVPNTun || req.Tray) {
		elevatedExe, elevCopyErr = a.ensureElevatedBinaryCopy(selfExe)
		if elevCopyErr != nil {
			a.log("  [WARN] Не удалось установить защищённую копию в Program Files: " + elevCopyErr.Error())
		} else {
			a.log("  [OK] Установлен защищённый бинарник " + elevatedExe)
		}
	}
	a.setStep("files", "ok", "готово")

	issues := 0
	if req.Tray {
		a.setProgress(55, "Запуск встроенного прокси и трея...")
		a.setStep("tray", "active", "...")
		if wantVPNTun {
			if elevated {
				if elevatedExe == "" {
					a.log("  [WARN] Автозапуск с правами UAC пропущен: защищённая копия в Program Files недоступна")
					_ = a.setTrayAutostart(installedExe)
				} else if err := a.setElevatedTrayAutostart(elevatedExe); err != nil {
					a.log("  [WARN] Автозапуск с правами UAC (Планировщик): " + err.Error())
					_ = a.setTrayAutostart(installedExe)
				} else {
					a.log("  [OK] Настроен автозапуск GravProxy (TUN VPN, защищённая задача Планировщика без окна UAC)")
				}
			}
		} else {
			if err := a.setTrayAutostart(installedExe); err != nil {
				a.log("  [WARN] Автозапуск: " + err.Error())
			} else {
				a.log("  [OK] Настроен автозапуск GravProxy (--tray)")
			}
		}

		trayUp := false
		trayErrLogged := false
		vpnElevFailed := false
		if elevated && elevCopyErr != nil {
			a.log("  [FAIL] Трей не запущен: не удалось обновить защищённую копию в Program Files (" + elevCopyErr.Error() + ")")
			a.setStep("tray", "fail", "ошибка")
			issues++
			trayErrLogged = true
		} else if wantVPNTun && !elevated {
			a.log("  [INFO] Запрашиваю права администратора (UAC) для установки защищённой копии и запуска TUN VPN...")
			up, exitCode, elevErr := a.runElevatedVPNSetup(selfExe, req.Tray, cfg.ProxyPort, cfg.PACPort)
			if up && elevErr == nil {
				trayUp = true
				if exitCode == setupVPNExitAutostartWarn {
					a.log("  [WARN] TUN VPN запущен, но не удалось создать задачу автозапуска в Планировщике")
					_ = a.setTrayAutostart(installedExe)
				} else {
					a.log("  [OK] Установлена защищённая копия в Program Files и настроен автозапуск TUN VPN без окна UAC")
				}
			} else {
				vpnElevFailed = true
				if patcher.IsUACCancelled(elevErr) {
					a.log("  [WARN] Запрос прав администратора (UAC) отменён — TUN VPN не запущен, браузеры работают напрямую без проксирования")
				} else {
					errDetail := "прокси не ответил на локальном порту"
					if elevErr != nil {
						errDetail = elevErr.Error()
					}
					a.log("  [WARN] Не удалось настроить TUN VPN с правами администратора (" + errDetail + ") — браузеры работают напрямую без проксирования")
				}
				issues++
				if err := a.setTrayAutostart(installedExe); err != nil {
					a.log("  [WARN] Автозапуск: " + err.Error())
				}
				trayUp = a.startPlainTrayProxy(installedExe, dataDir, cfg.ProxyPort)
			}
		} else if elevated && wantVPNTun {
			trayUp = a.startElevatedTrayProxy(elevatedExe, dataDir, cfg.ProxyPort, cfg.PACPort)
		} else if elevated && elevatedExe != "" {
			trayUp = ensureTrayProxyUpWaitWithReplace(elevatedExe, dataDir, cfg.ProxyPort, 0, 6*time.Second, true)
		} else {
			trayUp = a.startPlainTrayProxy(installedExe, dataDir, cfg.ProxyPort)
		}

		if trayUp {
			if wantVPNTun && vpnElevFailed {
				a.log(fmt.Sprintf("  [INFO] Локальный прокси 127.0.0.1:%d запущен без TUN (для AI-приложений)", cfg.ProxyPort))
				a.setStep("tray", "ok", "без TUN")
			} else if wantVPNTun {
				var st map[string]any
				for i := 0; i < 12; i++ {
					st = a.queryTrayStatus(dataDir, cfg.PACPort)
					if st != nil {
						if ta, _ := st["tunActive"].(bool); ta || !isTrayStatusAdmin(st) {
							break
						}
					}
					time.Sleep(250 * time.Millisecond)
				}
				if ta, _ := st["tunActive"].(bool); ta {
					modeLbl := "Заблокированное в РФ"
					if cfg.VPNMode == engine.VPNModeGlobal {
						modeLbl = "Весь мир, кроме РФ"
					}
					a.log(fmt.Sprintf("  [OK] Прокси 127.0.0.1:%d и системный TUN VPN (%s) запущены", cfg.ProxyPort, modeLbl))
				} else {
					a.log(fmt.Sprintf("  [WARN] Локальный прокси 127.0.0.1:%d запущен, но TUN-адаптер не активен (проверьте права администратора в журнале)", cfg.ProxyPort))
				}
				a.setStep("tray", "ok", "готово")
			} else {
				a.log(fmt.Sprintf("  [OK] Локальный прокси запущен: 127.0.0.1:%d", cfg.ProxyPort))
				a.setStep("tray", "ok", "готово")
			}
		} else if !trayErrLogged {
			a.log(fmt.Sprintf("  [FAIL] Не удалось запустить локальный прокси на :%d", cfg.ProxyPort))
			a.setStep("tray", "fail", "ошибка")
			issues++
		}
	} else {
		a.disableTrayAutostart()
		a.setStep("tray", "skip", "пропущено")
	}

	if a.applyTargetPatchesFn != nil {
		issues += len(a.applyTargetPatchesFn(dataDir, installedExe, &cfg, req, true))
	} else {
		issues += len(a.applyTargetPatches(dataDir, installedExe, &cfg, req, true))
	}

	a.setProgress(94, "Проверка подключения...")
	a.setStep("tests", "active", "...")
	if isLoopbackOpen(cfg.ProxyPort, 300*time.Millisecond) {
		if wantVPNTun {
			warmCtx, warmCancel := context.WithTimeout(context.Background(), 7*time.Second)
			engine.WaitProxyReady(warmCtx, fmt.Sprintf("http://127.0.0.1:%d", cfg.ProxyPort), 6*time.Second)
			warmCancel()
		}
		items := a.runConnectivityTestUnlocked()
		reqOk, reqTot := 0, 0
		for _, it := range items {
			if !it.Optional {
				reqTot++
				if it.OK {
					reqOk++
				}
			}
		}
		if reqOk > 0 {
			a.setStep("tests", "ok", fmt.Sprintf("%d/%d OK", reqOk, reqTot))
		} else {
			a.setStep("tests", "fail", "ошибка")
			issues++
		}
	} else {
		a.setStep("tests", "skip", "пропущено")
	}

	a.setProgress(100, "Готово")
	if issues > 0 {
		return ActionResult{OK: false, Message: fmt.Sprintf("Завершено с замечаниями (%d)", issues), Issues: issues}
	}
	return ActionResult{OK: true, Message: "Установка завершена успешно"}
}

func (a *App) disableTrayAutostart() {
	if a.disableTrayAutostartFn != nil {
		a.disableTrayAutostartFn()
		return
	}
	a.disableTrayAutostartWith(
		patcher.RemoveTrayAutostartRunKeyOnly,
		patcher.RemoveElevatedTrayAutostart,
		a.isElevated,
	)
}

func (a *App) disableTrayAutostartWith(removeRunKey func(), removeElevated func() error, isElevated func() bool) {
	if removeRunKey != nil {
		removeRunKey()
	}
	if removeElevated != nil {
		if err := removeElevated(); err != nil {
			if isElevated != nil && !isElevated() {
				a.log("  [WARN] Для удаления задачи автозапуска с правами UAC запустите GravProxy от администратора: " + err.Error())
			} else {
				a.log("  [WARN] Удаление задачи автозапуска: " + err.Error())
			}
		}
	}
}

func (a *App) configurePACMode(dataDir string, cfg config.Config) error {
	pacURL := pac.DefaultPACURL(cfg.PACPort)
	ytSuffix := ""
	if cfg.Components.YouTubePAC {
		if cfg.Mode == "smartdns" {
			a.log("  [INFO] YouTube в PAC пропущен в режиме SmartDNS (доступно только в VLESS / прокси)")
		} else {
			ytSuffix = " + YouTube"
		}
	}
	if cfg.PACMode == "system" {
		_, _ = patcher.RestoreBrowserPACFlags(dataDir)
		if err := pac.EnableSystemPAC(pacURL, dataDir, cfg.PACPort); err != nil {
			return err
		}
		a.log("  [OK] Browser PAC (WinINet" + ytSuffix + ") включён: " + pacURL)
		return nil
	}

	_ = pac.RestoreSystemPAC(dataDir, cfg.PACPort)
	sum, err := patcher.ApplyBrowserPACFlags(dataDir, pacURL)
	if err != nil {
		return err
	}
	a.log(fmt.Sprintf("  [OK] Browser PAC (без WinINet%s): ярлыков=%d, URL-обработчиков=%d, автозапуск=%d — совместимо с Blook VPN",
		ytSuffix, sum.Shortcuts, sum.Handlers, sum.RunEntries))
	if patcher.IsAnyChromiumBrowserRunning() {
		a.log("  [INFO] Перезапустите Chrome / Edge / Gemini один раз, чтобы браузер подхватил --proxy-pac-url")
	}
	return nil
}

func (a *App) applyTargetPatches(dataDir, installedExe string, cfg *config.Config, req InstallRequest, emitSteps bool) []string {
	var issues []string
	if closed := patcher.StopTargetApps(req.Antigravity, req.OpenCode, req.ClaudeDesktop); len(closed) > 0 {
		a.log("  [OK] Закрыты приложения перед патчем: " + strings.Join(closed, ", "))
	}

	if !emitSteps {
		a.setProgress(40, "Патч приложений...")
	}

	if req.Antigravity {
		if emitSteps {
			a.setProgress(65, "Патч Antigravity (2.0 / IDE / CLI)...")
			a.setStep("patch", "active", "...")
		}
		proxyURL := fmt.Sprintf("http://127.0.0.1:%d", cfg.ProxyPort)
		if envErr := patcher.SetAntigravityProxyEnv(proxyURL); envErr != nil {
			a.log("  [WARN] Переменная AG_LS_PROXY: " + envErr.Error())
		}
		p, alr, errs := patcher.PatchAntigravityBinaries(dataDir, nil)
		for _, e := range errs {
			a.log("  [FAIL] Antigravity: " + e)
			issues = append(issues, "Antigravity: "+e)
		}
		if len(errs) > 0 {
			if emitSteps {
				a.setStep("patch", "fail", "ошибка")
			}
		} else if p > 0 || alr > 0 {
			a.log(fmt.Sprintf("  [OK] Antigravity (2.0 / IDE / CLI): пропатчено=%d, уже пропатчено=%d, AG_LS_PROXY=%s", p, alr, proxyURL))
			if emitSteps {
				a.setStep("patch", "ok", "готово")
			}
		} else {
			a.log("  [SKIP] Antigravity (2.0 / IDE / CLI) не найден")
			if emitSteps {
				a.setStep("patch", "skip", "не найден")
			}
		}
	} else if emitSteps {
		a.setStep("patch", "skip", "пропущено")
	}
	if cfg.AntigravityLaunchPath != "" {
		if lt, ltErr := patcher.ResolveAntigravityLaunchTarget(cfg.AntigravityLaunchPath, false, nil); ltErr != nil {
			a.log("  [WARN] Путь запуска Antigravity: " + ltErr.Error())
		} else if lt.IsWrapper && cfg.AntigravityAutoConfirm {
			a.log("  [OK] Точка запуска Antigravity: " + lt.ExePath + " (автовыбор «1»)")
		} else {
			a.log("  [OK] Точка запуска Antigravity: " + lt.ExePath)
		}
	}

	if req.OpenCode {
		if emitSteps {
			a.setProgress(75, "Настройка OpenCode...")
			a.setStep("opencode", "active", "...")
		}
		ocPort := cfg.OpenCodeProxyPort
		if ocPort <= 0 {
			ocPort = config.DefaultOpenCodeProxyPt
		}
		msg, err := patcher.ConfigureOpenCode(dataDir, installedExe, fmt.Sprintf("http://127.0.0.1:%d", ocPort))
		if err != nil {
			a.log("  [FAIL] OpenCode: " + err.Error())
			issues = append(issues, "OpenCode: "+err.Error())
			if emitSteps {
				a.setStep("opencode", "fail", "ошибка")
			}
		} else {
			a.log("  [OK] " + msg)
			if emitSteps {
				a.setStep("opencode", "ok", "готово")
			}
		}
	} else if emitSteps {
		a.setStep("opencode", "skip", "пропущено")
	}

	if req.ClaudeDesktop {
		if emitSteps {
			a.setProgress(82, "Настройка Claude Desktop...")
			a.setStep("claude", "active", "...")
		}
		msg, err := patcher.ConfigureClaudeDesktop(dataDir, "", patcher.ClaudeOptions{
			ProxyURL:   fmt.Sprintf("http://127.0.0.1:%d", cfg.ProxyPort),
			APIKey:     req.ClaudeAPIKey,
			BaseURL:    req.ClaudeBaseURL,
			AuthScheme: req.ClaudeScheme,
		})
		if err != nil {
			a.log("  [FAIL] Claude Desktop: " + err.Error())
			issues = append(issues, "Claude Desktop: "+err.Error())
			if emitSteps {
				a.setStep("claude", "fail", "ошибка")
			}
		} else {
			a.log("  [OK] " + msg)
			if emitSteps {
				a.setStep("claude", "ok", "готово")
			}
		}
	} else if emitSteps {
		a.setStep("claude", "skip", "пропущено")
	}

	if req.BrowserPAC || req.Antigravity || req.OpenCode {
		if changed, msg, err := patcher.ConfigureHappTunOnly(dataDir); err != nil {
			a.log("  [WARN] Happ: " + err.Error())
		} else if changed {
			a.log("  [OK] " + msg)
		}
	}

	if !emitSteps {
		a.setProgress(70, "Настройка Browser PAC...")
	}

	pacStepOk := false
	pacStepFailed := false
	pacCoveredByVPN := false
	if req.BrowserPAC {
		if emitSteps {
			a.setProgress(88, "Настройка Browser PAC...")
			a.setStep("pac", "active", "...")
		}
		if err := a.configurePACMode(dataDir, *cfg); err != nil {
			a.log("  [FAIL] PAC: " + err.Error())
			issues = append(issues, "PAC: "+err.Error())
			pacStepFailed = true
			if emitSteps {
				a.setStep("pac", "fail", "ошибка")
			}
		} else {
			pacStepOk = true
		}
	} else {
		_ = pac.RestoreSystemPAC(dataDir, cfg.PACPort)
		_, _ = patcher.RestoreBrowserPACFlags(dataDir)
		if isBrowserPACCoveredByVPN(*cfg) {
			pacCoveredByVPN = true
			a.log("  [OK] Browser PAC отключён — браузеры и YouTube уже маршрутизируются через TUN VPN")
		}
	}
	if req.Antigravity || req.OpenCode {
		cnt := patcher.PatchShortcuts(dataDir, installedExe, req.Antigravity, req.OpenCode)
		if cnt > 0 {
			a.log(fmt.Sprintf("  [OK] Обновлено ярлыков: %d", cnt))
			if !pacStepFailed && !pacCoveredByVPN {
				pacStepOk = true
			}
		}
	}
	if emitSteps && !pacStepFailed && pacCoveredByVPN {
		a.setStep("pac", "skip", "через TUN")
	} else {
		a.emitPACStep(emitSteps, pacStepOk, pacStepFailed)
	}
	return issues
}

func (a *App) emitPACStep(emitSteps, pacStepOk, pacStepFailed bool) {
	if !emitSteps || pacStepFailed {
		return
	}
	if pacStepOk {
		a.setStep("pac", "ok", "готово")
	} else {
		a.setStep("pac", "skip", "пропущено")
	}
}

func (a *App) Repatch(req InstallRequest) ActionResult {
	if !a.acquireOp() {
		return ActionResult{OK: false, Message: errOpAlreadyRunning, Issues: 1}
	}
	defer a.releaseOp()

	a.setProgress(10, "Подготовка перепатча...")
	cfg, dataDir, err := config.Load()
	if err != nil {
		a.log("  [FAIL] Ошибка чтения config.json: " + err.Error())
		a.setProgress(100, "Ошибка")
		return ActionResult{OK: false, Message: err.Error(), Issues: 1}
	}
	oldCfg := cfg
	if pm := strings.TrimSpace(req.PACMode); pm != "" {
		if strings.EqualFold(pm, "system") {
			cfg.PACMode = "system"
		} else {
			cfg.PACMode = "browser"
		}
	}
	cfg.Components.Antigravity = req.Antigravity
	cfg.Components.OpenCode = req.OpenCode
	cfg.Components.ClaudeDesktop = req.ClaudeDesktop
	cfg.Components.BrowserPAC = req.BrowserPAC
	cfg.Components.YouTubePAC = req.YouTubePAC
	cfg.Components.VPNTun = req.VPNTun
	if vm := strings.TrimSpace(req.VPNMode); vm != "" {
		cfg.VPNMode = engine.NormalizeVPNMode(vm)
	}
	if isBrowserPACCoveredByVPN(cfg) {
		cfg.Components.BrowserPAC = false
		cfg.Components.YouTubePAC = false
		req.BrowserPAC = false
		req.YouTubePAC = false
	}
	if req.ClaudeDesktop {
		cfg.ClaudeBaseURL = strings.TrimSpace(req.ClaudeBaseURL)
		if strings.TrimSpace(req.ClaudeScheme) != "" {
			cfg.ClaudeAuthScheme = req.ClaudeScheme
		}
	}
	applyAntigravityLaunchSettings(&cfg, req)
	cfg.Normalize()
	_, cfgStatErr := os.Stat(filepath.Join(dataDir, config.ConfigFileName))
	cfgExists := cfgStatErr == nil
	if cfg != oldCfg && cfgExists {
		if err := config.SaveToDir(dataDir, cfg); err != nil {
			a.log("  [FAIL] Ошибка сохранения config.json: " + err.Error())
			a.setProgress(100, "Ошибка")
			return ActionResult{OK: false, Message: err.Error(), Issues: 1}
		}
	}

	a.stateMu.Lock()
	selfExe := a.selfExe
	a.stateMu.Unlock()

	installedExe := filepath.Join(dataDir, "GravProxy.exe")
	if _, err := os.Stat(installedExe); err != nil {
		installedExe = selfExe
	}
	a.log("== Перепатч приложений")
	var issues []string
	if a.applyTargetPatchesFn != nil {
		issues = a.applyTargetPatchesFn(dataDir, installedExe, &cfg, req, false)
	} else {
		issues = a.applyTargetPatches(dataDir, installedExe, &cfg, req, false)
	}

	rulesetsUpdated := false
	skipTrayReload := false
	wantVPNTun := isBrowserPACCoveredByVPN(cfg)
	if cfg.Components.VPNTun && cfg.Mode == "smartdns" {
		a.log("  [INFO] Режим VPN (TUN) пропущен в SmartDNS (доступен только в VLESS / прокси)")
	}
	if wantVPNTun {
		a.setProgress(82, "Проверка списков обхода блокировок РФ (.srs)...")
		proxyForRS := ""
		if isLoopbackOpen(cfg.ProxyPort, 150*time.Millisecond) {
			proxyForRS = fmt.Sprintf("http://127.0.0.1:%d", cfg.ProxyPort)
		}
		rsCtx, rsCancel := context.WithTimeout(context.Background(), 35*time.Second)
		rsSum := a.ensureRuleSets(rsCtx, dataDir, proxyForRS, false)
		rsCancel()
		if rsSum.Updated > 0 {
			rulesetsUpdated = true
		}
		if rsSum.Ready > 0 {
			a.log(fmt.Sprintf("  [OK] Списки маршрутизации VPN (.srs): готовы %d/%d (обновлено: %d)", rsSum.Ready, rsSum.Total, rsSum.Updated))
		} else {
			a.log("  [WARN] Списки .srs ещё не скачаны — будут использованы встроенные домены и докачка в фоне после запуска")
		}

		if a.isElevated() {
			if elevExe, elevErr := a.ensureElevatedBinaryCopy(selfExe); elevErr != nil {
				msg := "Не удалось обновить защищённую копию в Program Files: " + elevErr.Error()
				a.log("  [WARN] " + msg)
				issues = append(issues, msg)
			} else {
				a.log("  [OK] Обновлён защищённый бинарник " + elevExe)
			}
		} else {
			alreadyElevated := false
			if isLoopbackOpen(cfg.PACPort, 150*time.Millisecond) {
				if st := a.queryTrayStatus(dataDir, cfg.PACPort); isTrayStatusAdmin(st) && a.hasMatchingElevatedBinary(selfExe) {
					alreadyElevated = true
				}
			}
			if !alreadyElevated {
				a.stopRunningTray(dataDir, cfg.ProxyPort, cfg.PACPort)
				a.log("  [INFO] Запрашиваю права администратора (UAC) для включения режима VPN (TUN)...")
				up, exitCode, elevErr := a.runElevatedVPNSetup(selfExe, cfg.Components.Tray, cfg.ProxyPort, cfg.PACPort)
				if up && elevErr == nil {
					if exitCode == setupVPNExitAutostartWarn {
						a.log("  [WARN] TUN VPN запущен, но не удалось создать задачу автозапуска в Планировщике")
						if cfg.Components.Tray {
							_ = a.setTrayAutostart(installedExe)
						}
					}
					a.log("  [OK] Режим VPN (TUN) активирован с правами администратора")
					skipTrayReload = true
				} else {
					var msg string
					if patcher.IsUACCancelled(elevErr) {
						msg = "Запрос прав администратора (UAC) отменён — TUN VPN не запущен, браузеры работают напрямую без проксирования"
					} else {
						errDetail := "прокси не ответил на локальном порту"
						if elevErr != nil {
							errDetail = elevErr.Error()
						}
						msg = "Не удалось включить режим VPN (TUN) с правами администратора (" + errDetail + ") — браузеры работают напрямую без проксирования"
					}
					a.log("  [WARN] " + msg)
					issues = append(issues, msg)
					skipTrayReload = true
					if cfg.Components.Tray {
						_ = a.startPlainTrayProxy(installedExe, dataDir, cfg.ProxyPort)
					}
				}
			}
		}
	}

	trayReloadNeeded := !skipTrayReload && (rulesetsUpdated ||
		cfg.PACMode != oldCfg.PACMode ||
		cfg.Components.BrowserPAC != oldCfg.Components.BrowserPAC ||
		cfg.Components.YouTubePAC != oldCfg.Components.YouTubePAC ||
		cfg.Components.OpenCode != oldCfg.Components.OpenCode ||
		cfg.OpenCodeProxyPort != oldCfg.OpenCodeProxyPort ||
		cfg.Components.VPNTun != oldCfg.Components.VPNTun ||
		cfg.VPNMode != oldCfg.VPNMode)
	if cfgExists && trayReloadNeeded && isLoopbackOpen(cfg.PACPort, 150*time.Millisecond) {
		if err := a.sendTrayControlTimeout(dataDir, cfg.PACPort, "/_ctl/reload", 45*time.Second); err != nil {
			msg := "Перезагрузка трея: " + err.Error()
			a.log("  [WARN] " + msg)
			issues = append(issues, msg)
		}
	}
	a.setProgress(100, "Готово")
	if len(issues) > 0 {
		return ActionResult{OK: false, Issues: len(issues), Message: fmt.Sprintf("Перепатч завершён с замечаниями (%d)", len(issues))}
	}
	return ActionResult{OK: true, Issues: 0, Message: "Перепатч завершён"}
}

func (a *App) RunConnectivityTest() []engine.ConnectivityCheckItem {
	if !a.acquireOp() {
		a.log("  [WARN] " + errOpAlreadyRunning)
		return nil
	}
	defer a.releaseOp()
	return a.runConnectivityTestUnlocked()
}

func (a *App) runConnectivityTestUnlocked() []engine.ConnectivityCheckItem {
	cfg, dataDir, _ := config.Load()
	if !isLoopbackOpen(cfg.ProxyPort, 250*time.Millisecond) {
		a.log(fmt.Sprintf("  [FAIL] Порт 127.0.0.1:%d не отвечает", cfg.ProxyPort))
		return nil
	}
	a.log("== Проверка подключения через 127.0.0.1:" + fmt.Sprintf("%d", cfg.ProxyPort))
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	items := engine.TestConnectivity(ctx, fmt.Sprintf("http://127.0.0.1:%d", cfg.ProxyPort), cfg.Mode == "smartdns")
	for _, it := range items {
		tag := "FAIL"
		if it.OK {
			tag = "OK"
		} else if it.Optional {
			tag = "SKIP"
		}
		a.log(fmt.Sprintf("  [%s] %-24s %s (%d ms)", tag, it.Name, it.Detail, it.LatencyMs))
	}
	if cfg.Components.BrowserPAC && !isBrowserPACCoveredByVPN(cfg) {
		pacURL := pac.DefaultPACURL(cfg.PACPort)
		if cfg.PACMode == "browser" {
			if st := pac.QuerySystemPACState(cfg.PACPort); st.OurPACActive {
				_ = pac.RestoreSystemPAC(dataDir, cfg.PACPort)
			}
			bst := patcher.QueryBrowserPACState(dataDir)
			if bst.Active {
				a.log(fmt.Sprintf("  [OK]   %-24s браузеры (ярлыков=%d, URL=%d · без WinINet)", "Browser PAC", bst.Shortcuts, bst.Handlers))
			} else {
				a.log(fmt.Sprintf("  [WARN] %-24s флаги браузеров не применены — нажмите «Перепатчить»", "Browser PAC"))
			}
		} else {
			st := pac.QuerySystemPACState(cfg.PACPort)
			if st.OurPACActive {
				a.log(fmt.Sprintf("  [OK]   %-24s активен (%s)", "Browser PAC", pacURL))
			} else if st.ExternalProxyActive {
				msg := "переопределён внешним VPN/прокси"
				if patcher.IsHappTunAvailable() && patcher.IsHappSystemProxyEnabled() {
					msg = "переопределён Happ System Proxy — нажмите «Перепатчить» для перевода Happ в TUN"
				}
				a.log(fmt.Sprintf("  [WARN] %-24s %s", "Browser PAC", msg))
			} else if restored, err := pac.EnsureSystemPAC(pacURL, dataDir, cfg.PACPort); err != nil {
				a.log(fmt.Sprintf("  [FAIL] %-24s %v", "Browser PAC", err))
			} else if restored {
				a.log(fmt.Sprintf("  [OK]   %-24s восстановлен (был сброшен VPN/системой)", "Browser PAC"))
			}
		}
	}
	return items
}

type uninstallSystemOps struct {
	stopTrayProcesses     func(dataDir string) int
	stopLegacyProcesses   func() int
	removeRunKeyAutostart func()
	removeElevatedAutost  func() error
	cleanupLegacyStartup  func()
	restoreSystemPAC      func(dataDir string, pacPort int) error
	cleanupProgramDataPAC func() (int, error)
	restoreBrowserPAC     func(dataDir string) (patcher.BrowserPACSummary, error)
	stopTargetApps        func(doAG, doOC, doClaude bool) []string
	restoreAGBinaries     func(dataDir string) (int, []string)
	restoreShortcuts      func(dataDir string) int
	removeOpenCode        func(dataDir string)
	removeClaudeProxy     func(localAppData string) (int, error)
	cleanupEnvVars        func() bool
	restoreHappSettings   func(dataDir string) (bool, error)
	elevatedInstallDir    func() string
}

func defaultUninstallSystemOps() uninstallSystemOps {
	return uninstallSystemOps{
		stopTrayProcesses:     patcher.StopGravProxyTrayProcesses,
		stopLegacyProcesses:   patcher.StopLegacyAgProxyProcesses,
		removeRunKeyAutostart: patcher.RemoveTrayAutostartRunKeyOnly,
		removeElevatedAutost:  patcher.RemoveElevatedTrayAutostart,
		cleanupLegacyStartup:  patcher.CleanupLegacyStartupEntries,
		restoreSystemPAC:      pac.RestoreSystemPAC,
		cleanupProgramDataPAC: patcher.CleanupProgramDataBrowserPACFlags,
		restoreBrowserPAC:     patcher.RestoreBrowserPACFlags,
		stopTargetApps:        patcher.StopTargetApps,
		restoreAGBinaries:     patcher.RestoreAntigravityBinaries,
		restoreShortcuts:      patcher.RestoreShortcuts,
		removeOpenCode:        patcher.RemoveOpenCode,
		removeClaudeProxy:     patcher.RemoveClaudeDesktopProxy,
		cleanupEnvVars:        patcher.CleanupEnvVars,
		restoreHappSettings:   patcher.RestoreHappSettings,
		elevatedInstallDir:    patcher.ElevatedInstallDir,
	}
}

func (a *App) getUninstallSystemOps() uninstallSystemOps {
	if a.uninstallOps != nil {
		return *a.uninstallOps
	}
	return defaultUninstallSystemOps()
}

func (a *App) Uninstall() ActionResult {
	if !a.acquireOp() {
		return ActionResult{OK: false, Message: errOpAlreadyRunning, Issues: 1}
	}
	defer a.releaseOp()

	ops := a.getUninstallSystemOps()
	cfg, dataDir, _ := config.Load()
	issues := 0
	a.log("== Удаление GravProxy")
	if isLoopbackOpen(cfg.PACPort, 150*time.Millisecond) {
		_ = a.sendTrayControl(dataDir, cfg.PACPort, "/_ctl/stop")
		time.Sleep(350 * time.Millisecond)
	}
	_ = ops.stopTrayProcesses(dataDir)
	if n := ops.stopLegacyProcesses(); n > 0 {
		a.log(fmt.Sprintf("  [OK] Остановлены процессы v1.x (%d)", n))
	}
	if waitPortsClosed(cfg.ProxyPort, cfg.PACPort, 2*time.Second) {
		a.log("  [OK] Локальный прокси и значок в трее остановлены")
	} else {
		a.log("  [WARN] Порты локального прокси не освободились полностью")
	}

	elevated := a.isElevated()
	elevCleanupFailed := false
	if !elevated && a.needsElevatedUninstallCleanup(dataDir) {
		a.stateMu.Lock()
		curSelfExe := a.selfExe
		a.stateMu.Unlock()
		a.log("  [INFO] Запрашиваю права администратора (UAC) для удаления защищённой копии в Program Files, задачи Планировщика и системных ярлыков...")
		exitCode, elevErr := a.runElevatedUninstallCleanup(curSelfExe)
		if elevErr == nil && exitCode == cleanupElevExitOK {
			a.log("  [OK] Защищённая копия в Program Files, задача Планировщика и системные ярлыки очищены")
		} else {
			elevCleanupFailed = true
			if patcher.IsUACCancelled(elevErr) {
				a.log("  [WARN] Запрос прав администратора (UAC) отменён — защищённая копия в Program Files и задача Планировщика не удалены")
			} else {
				if elevErr == nil {
					elevErr = formatCleanupElevatedExitError(exitCode)
				}
				a.log("  [WARN] Не удалось выполнить очистку с правами администратора: " + elevErr.Error())
			}
		}
	}

	restoreFailed := false
	ops.removeRunKeyAutostart()
	if err := ops.removeElevatedAutost(); err != nil {
		a.log("  [WARN] Удаление задачи автозапуска: " + err.Error())
		issues++
	}
	ops.cleanupLegacyStartup()
	if err := ops.restoreSystemPAC(dataDir, cfg.PACPort); err != nil {
		a.log("  [WARN] Снятие системного Browser PAC: " + err.Error())
		issues++
		restoreFailed = true
	} else {
		a.log("  [OK] Системный Browser PAC снят")
	}
	if elevated {
		if cleaned, err := ops.cleanupProgramDataPAC(); err != nil {
			a.log("  [WARN] Очистка системных ярлыков Browser PAC: " + err.Error())
			issues++
			restoreFailed = true
		} else if cleaned > 0 {
			a.log(fmt.Sprintf("  [OK] Очищены системные ярлыки Browser PAC: %d", cleaned))
		}
	}
	if bSum, err := ops.restoreBrowserPAC(dataDir); err != nil {
		a.log("  [WARN] Снятие флагов Browser PAC: " + err.Error())
		issues++
		restoreFailed = true
	} else if bSum.Shortcuts > 0 || bSum.Handlers > 0 || bSum.RunEntries > 0 {
		a.log(fmt.Sprintf("  [OK] Флаги Browser PAC сняты (ярлыков=%d, URL=%d, автозапуск=%d)", bSum.Shortcuts, bSum.Handlers, bSum.RunEntries))
	}

	if closed := ops.stopTargetApps(true, true, true); len(closed) > 0 {
		a.log("  [OK] Закрыты приложения перед откатом: " + strings.Join(closed, ", "))
	}

	resCnt, errs := ops.restoreAGBinaries(dataDir)
	for _, e := range errs {
		a.log("  [WARN] Откат Antigravity: " + e)
	}
	if len(errs) > 0 {
		issues += len(errs)
		restoreFailed = true
	}
	a.log(fmt.Sprintf("  [OK] Восстановлено бинарников Antigravity: %d", resCnt))

	scCnt := ops.restoreShortcuts(dataDir)
	if shortcutsBackupHasPending(dataDir) {
		a.log("  [WARN] Не все ярлыки удалось восстановить; резервные копии сохранены")
		issues++
		restoreFailed = true
	}
	a.log(fmt.Sprintf("  [OK] Восстановлено ярлыков: %d", scCnt))

	ops.removeOpenCode(dataDir)
	if _, err := ops.removeClaudeProxy(""); err != nil {
		a.log("  [WARN] Очистка Claude Desktop: " + err.Error())
		issues++
		restoreFailed = true
	} else {
		a.log("  [OK] Настройки OpenCode и Claude Desktop очищены")
	}
	if ops.cleanupEnvVars() {
		a.log("  [OK] Очищены переменные среды AG_LS_PROXY / AG_PROXY_*")
	}
	if restored, err := ops.restoreHappSettings(dataDir); err != nil {
		a.log("  [WARN] Восстановление настроек Happ: " + err.Error())
		issues++
		restoreFailed = true
	} else if restored {
		a.log("  [OK] Настройки Happ (System Proxy / TUN) восстановлены")
	}
	if dataDir != "" {
		if restoreFailed {
			a.log("  [WARN] Резервные копии в " + dataDir + " сохранены из-за ошибок отката — закройте целевые приложения и повторите удаление")
		} else {
			a.stateMu.Lock()
			selfExe := a.selfExe
			a.stateMu.Unlock()

			newSelf, moved := relocateSelfForUninstall(selfExe, dataDir)
			if moved {
				a.stateMu.Lock()
				a.selfExe = newSelf
				a.cleanupTempExe = newSelf
				a.stateMu.Unlock()
				selfExe = newSelf
			}
			if wd, wdErr := os.Getwd(); wdErr == nil && isInsideDir(wd, dataDir) {
				_ = os.Chdir(os.TempDir())
			}

			if isInsideDir(selfExe, dataDir) {
				if entries, err := os.ReadDir(dataDir); err == nil {
					for _, ent := range entries {
						p := filepath.Join(dataDir, ent.Name())
						if strings.EqualFold(filepath.Clean(p), filepath.Clean(selfExe)) {
							continue
						}
						_ = os.RemoveAll(p)
					}
				}
				a.stateMu.Lock()
				a.pendingSelfDelete = true
				a.pendingDeleteDir = dataDir
				a.stateMu.Unlock()
				a.log("  [OK] Данные удалены; GravProxy.exe будет удалён после закрытия окна")
			} else {
				var rmErr error
				for i := 0; i < 5; i++ {
					rmErr = os.RemoveAll(dataDir)
					if rmErr == nil {
						break
					}
					time.Sleep(200 * time.Millisecond)
				}
				if rmErr != nil {
					a.log("  [WARN] Не удалось полностью удалить каталог данных: " + rmErr.Error())
					issues++
				} else {
					a.log("  [OK] Каталог данных удалён: " + dataDir)
				}
			}

			if a.getContext() == nil {
				a.stateMu.Lock()
				cleanupTemp := a.cleanupTempExe
				curSelf := a.selfExe
				pendingDel := a.pendingSelfDelete
				a.cleanupTempExe = ""
				a.pendingSelfDelete = false
				a.pendingDeleteDir = ""
				a.stateMu.Unlock()
				a.callScheduleSelfCleanup(cleanupTemp, curSelf, dataDir, pendingDel)
			}
		}
	}

	issues += a.cleanupElevatedInstallDir(ops.elevatedInstallDir(), elevated)
	// Avoid double-counting when downstream checks already report the remaining elevated artifacts.
	if elevCleanupFailed && issues == 0 {
		issues++
	}

	a.setProgress(100, "Удалено")
	if issues > 0 {
		return ActionResult{OK: false, Issues: issues, Message: "Откат завершён с замечаниями"}
	}
	return ActionResult{OK: true, Issues: 0, Message: "Откат завершён"}
}

func shortcutsBackupHasPending(dataDir string) bool {
	if strings.TrimSpace(dataDir) == "" {
		return false
	}
	raw, err := os.ReadFile(filepath.Join(dataDir, "shortcuts-backup.json"))
	if err != nil {
		return !os.IsNotExist(err)
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	return len(trimmed) > 0 && string(trimmed) != "[]"
}

func (a *App) cleanupElevatedInstallDir(elevDir string, elevated bool) int {
	if elevDir == "" {
		return 0
	}
	if _, err := os.Stat(elevDir); err != nil {
		return 0
	}
	if !elevated {
		a.log("  [WARN] Для удаления защищённой копии в " + elevDir + " и задачи Планировщика запустите удаление от администратора")
		return 1
	}
	a.stateMu.Lock()
	curSelf := a.selfExe
	a.stateMu.Unlock()
	if isInsideDir(curSelf, elevDir) {
		if wd, wdErr := os.Getwd(); wdErr == nil && isInsideDir(wd, elevDir) {
			_ = os.Chdir(os.TempDir())
		}
		if entries, rErr := os.ReadDir(elevDir); rErr == nil {
			for _, ent := range entries {
				p := filepath.Join(elevDir, ent.Name())
				if strings.EqualFold(filepath.Clean(p), filepath.Clean(curSelf)) {
					continue
				}
				_ = os.RemoveAll(p)
			}
		}
		if a.getContext() != nil {
			a.stateMu.Lock()
			a.pendingElevDeleteDir = elevDir
			a.pendingElevSelfExe = curSelf
			a.stateMu.Unlock()
		} else {
			scheduleSelfCleanup("", curSelf, elevDir, true)
		}
		a.log("  [OK] Защищённый каталог Program Files будет удалён после закрытия окна")
		return 0
	}
	var rmErr error
	for i := 0; i < 5; i++ {
		rmErr = os.RemoveAll(elevDir)
		if rmErr == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if rmErr != nil {
		a.log("  [WARN] Не удалось удалить защищённый каталог: " + rmErr.Error())
		return 1
	}
	a.log("  [OK] Защищённый каталог удалён: " + elevDir)
	return 0
}

func waitPortsClosed(proxyPort, pacPort int, maxWait time.Duration) bool {
	deadline := time.Now().Add(maxWait)
	for {
		pOpen := isLoopbackOpen(proxyPort, 120*time.Millisecond)
		pacOpen := isLoopbackOpen(pacPort, 120*time.Millisecond)
		if !pOpen && !pacOpen {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(120 * time.Millisecond)
	}
}

func relocateSelfForUninstall(selfExe, dataDir string) (string, bool) {
	if !isInsideDir(selfExe, dataDir) {
		return selfExe, false
	}
	tmpDel := filepath.Join(os.TempDir(), fmt.Sprintf("gravproxy-uninstalled-%d-%d.exe", os.Getpid(), time.Now().UnixNano()))
	if err := os.Rename(selfExe, tmpDel); err == nil {
		return tmpDel, true
	}
	if copyFile(selfExe, tmpDel) == nil {
		if os.Remove(selfExe) == nil {
			return tmpDel, true
		}
		_ = os.Remove(tmpDel)
	}
	return selfExe, false
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Close()
}

func isInsideDir(child, parent string) bool {
	if strings.TrimSpace(child) == "" || strings.TrimSpace(parent) == "" {
		return false
	}
	c := strings.ToLower(filepath.Clean(child))
	p := strings.ToLower(filepath.Clean(parent))
	return c == p || strings.HasPrefix(c, p+string(filepath.Separator))
}

func (a *App) SaveTheme(theme string) {
	if !a.acquireOp() {
		return
	}
	defer a.releaseOp()

	a.stateMu.Lock()
	pendingDel := a.pendingSelfDelete || a.pendingElevDeleteDir != ""
	a.stateMu.Unlock()
	if pendingDel {
		return
	}

	dataDir, err := config.DefaultDataDir()
	if err != nil || dataDir == "" {
		return
	}
	if _, err := os.Stat(filepath.Join(dataDir, config.ConfigFileName)); err != nil {
		return
	}
	cfg, err := config.LoadFromDir(dataDir)
	if err != nil {
		return
	}
	cfg.Theme = theme
	_ = config.SaveToDir(dataDir, cfg)
}

func applyAntigravityLaunchSettings(cfg *config.Config, req InstallRequest) {
	if cfg == nil {
		return
	}
	if req.AntigravityLaunchPathSet || strings.TrimSpace(req.AntigravityLaunchPath) != "" {
		cfg.AntigravityLaunchPath = config.NormalizeAntigravityLaunchPath(req.AntigravityLaunchPath)
	}
	if req.AntigravityAutoConfirmSet {
		cfg.AntigravityAutoConfirm = req.AntigravityAutoConfirm
	}
}

type AntigravityLaunchPreview struct {
	Path        string `json:"path"`
	OK          bool   `json:"ok"`
	Custom      bool   `json:"custom"`
	ResolvedExe string `json:"resolvedExe,omitempty"`
	IsWrapper   bool   `json:"isWrapper"`
	AutoConfirm bool   `json:"autoConfirm"`
	Error       string `json:"error,omitempty"`
}

func resolveDialogStartDir(rawPath string) string {
	cleaned := config.NormalizeAntigravityLaunchPath(rawPath)
	if cleaned != "" {
		if st, err := os.Stat(cleaned); err == nil {
			if st.IsDir() {
				return cleaned
			}
			return filepath.Dir(cleaned)
		}
		parent := filepath.Dir(cleaned)
		if st, err := os.Stat(parent); err == nil && st.IsDir() {
			return parent
		}
	}
	if up := strings.TrimSpace(os.Getenv("USERPROFILE")); up != "" {
		docs := filepath.Join(up, "Documents")
		if st, err := os.Stat(docs); err == nil && st.IsDir() {
			return docs
		}
		return up
	}
	return ""
}

func (a *App) ResolveAntigravityLaunchPreview(rawPath string, autoConfirm bool) AntigravityLaunchPreview {
	norm := config.NormalizeAntigravityLaunchPath(rawPath)
	if norm == "" {
		lt, err := patcher.ResolveAntigravityLaunchTarget("", false, nil)
		out := AntigravityLaunchPreview{
			Path:        "",
			Custom:      false,
			AutoConfirm: autoConfirm,
		}
		if err == nil {
			out.OK = true
			out.ResolvedExe = lt.ExePath
		} else {
			out.Error = err.Error()
		}
		return out
	}
	lt, err := patcher.ResolveAntigravityLaunchTarget(norm, false, nil)
	out := AntigravityLaunchPreview{
		Path:        norm,
		Custom:      true,
		AutoConfirm: autoConfirm,
	}
	if err != nil {
		out.Error = err.Error()
		return out
	}
	out.OK = true
	out.ResolvedExe = lt.ExePath
	out.IsWrapper = lt.IsWrapper
	return out
}

func (a *App) SaveAntigravityLaunchConfig(rawPath string, autoConfirm bool) AntigravityLaunchPreview {
	preview := a.ResolveAntigravityLaunchPreview(rawPath, autoConfirm)
	if !a.acquireOp() {
		return preview
	}
	defer a.releaseOp()

	a.stateMu.Lock()
	pendingDel := a.pendingSelfDelete || a.pendingElevDeleteDir != ""
	a.stateMu.Unlock()
	if pendingDel {
		return preview
	}

	dataDir, err := config.DefaultDataDir()
	if err != nil || dataDir == "" {
		return preview
	}
	if _, err := os.Stat(filepath.Join(dataDir, config.ConfigFileName)); err != nil {
		return preview
	}
	cfg, err := config.LoadFromDir(dataDir)
	if err != nil {
		return preview
	}
	cfg.AntigravityLaunchPath = preview.Path
	cfg.AntigravityAutoConfirm = autoConfirm
	_ = config.SaveToDir(dataDir, cfg)
	return preview
}

func (a *App) BrowseAntigravityLaunchDir(currentPath string) string {
	ctx := a.getContext()
	if ctx == nil {
		return ""
	}
	dir, err := runtime.OpenDirectoryDialog(ctx, runtime.OpenDialogOptions{
		Title:            "Выберите папку запуска Antigravity",
		DefaultDirectory: resolveDialogStartDir(currentPath),
	})
	if err != nil {
		return ""
	}
	return strings.TrimSpace(dir)
}

func (a *App) BrowseAntigravityLaunchFile(currentPath string) string {
	ctx := a.getContext()
	if ctx == nil {
		return ""
	}
	file, err := runtime.OpenFileDialog(ctx, runtime.OpenDialogOptions{
		Title:            "Выберите файл запуска Antigravity",
		DefaultDirectory: resolveDialogStartDir(currentPath),
		Filters: []runtime.FileFilter{
			{DisplayName: "Запускаемые файлы (*.exe;*.cmd;*.bat)", Pattern: "*.exe;*.cmd;*.bat"},
		},
	})
	if err != nil {
		return ""
	}
	return strings.TrimSpace(file)
}

func (a *App) CheckUpdates() (*updater.ReleaseInfo, error) {
	cfg, _, _ := config.Load()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	info, err := updater.CheckLatest(ctx, config.GitHubRepo, config.AppVersion, fmt.Sprintf("http://127.0.0.1:%d", cfg.ProxyPort))
	if err != nil {
		return nil, err
	}
	a.stateMu.Lock()
	if info != nil && info.IsNewer {
		cp := *info
		a.cachedUpdate = &cp
	} else {
		a.cachedUpdate = nil
	}
	a.stateMu.Unlock()
	return info, nil
}

func checkUpdateElevation(curExe string, elevated bool) error {
	return patcher.CheckUpdateElevation(curExe, elevated)
}

type restartTrayOps struct {
	isElevated       func() bool
	elevatedBinPath  func() string
	isAdminProtected func(string) bool
	launchElevated   func(string, ...string) error
	ensureElevCopy   func(string) (string, error)
	startProcess     func(exe string, args ...string) error
}

func defaultRestartTrayOps() restartTrayOps {
	return restartTrayOps{
		isElevated:       patcher.IsProcessElevated,
		elevatedBinPath:  patcher.ElevatedBinaryPath,
		isAdminProtected: patcher.IsAdminProtectedPath,
		launchElevated:   patcher.LaunchElevated,
		ensureElevCopy:   patcher.EnsureElevatedBinaryCopy,
		startProcess: func(exe string, args ...string) error {
			cmd := exec.Command(exe, args...)
			cmd.Dir = filepath.Dir(exe)
			cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
			return cmd.Start()
		},
	}
}

func restartTrayAfterUpdate(selfExe, dataDir string, wantVPNTun bool) string {
	return restartTrayAfterUpdateWith(selfExe, dataDir, wantVPNTun, defaultRestartTrayOps())
}

func restartTrayAfterUpdateWith(selfExe, dataDir string, wantVPNTun bool, ops restartTrayOps) string {
	args := []string{"--tray", "--replace"}
	elevated := ops.isElevated != nil && ops.isElevated()
	var elevWarn string
	if wantVPNTun && !elevated {
		trayBin := ""
		if elevBin := ops.elevatedBinPath(); elevBin != "" && ops.isAdminProtected(elevBin) {
			trayBin = elevBin
		} else if ops.isAdminProtected(selfExe) {
			trayBin = selfExe
		}
		if trayBin != "" {
			if err := ops.launchElevated(trayBin, args...); err == nil {
				return ""
			} else {
				elevWarn = "Не удалось запустить трей с правами администратора для TUN VPN (" + err.Error() + "); запущен обычный прокси без TUN"
			}
		} else {
			elevWarn = "Защищённая копия в Program Files не найдена — для запуска TUN VPN перезапустите GravProxy от администратора; запущен обычный прокси без TUN"
		}
	}
	var trayBin string
	if elevated {
		if elevBin := ops.elevatedBinPath(); elevBin != "" && ops.isAdminProtected(elevBin) {
			trayBin = elevBin
		} else if ops.isAdminProtected(selfExe) {
			trayBin = selfExe
		} else if wantVPNTun {
			copied, err := ops.ensureElevCopy(selfExe)
			if err != nil {
				return "Не удалось подготовить защищённую копию в Program Files для перезапуска трея: " + err.Error()
			}
			trayBin = copied
		} else {
			return "Трей не перезапущен автоматически: GravProxy запущен от администратора вне Program Files; запустите GravProxy в обычном режиме или нажмите «Установить»"
		}
	} else {
		trayBin = filepath.Join(dataDir, "GravProxy.exe")
		if _, err := os.Stat(trayBin); err != nil {
			trayBin = selfExe
		}
	}
	if err := ops.startProcess(trayBin, args...); err != nil {
		if elevWarn != "" {
			return elevWarn + "; не удалось перезапустить трей: " + err.Error()
		}
		return "Не удалось перезапустить трей после обновления: " + err.Error()
	}
	return elevWarn
}

type secondaryBinaryBackup struct {
	targetPath  string
	backupPath  string
	isAdminCopy bool
}

func readRegularFileNoReparse(path string) ([]byte, error) {
	const maxBytes = 256 << 20
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_SEQUENTIAL_SCAN,
		0,
	)
	if err != nil {
		return nil, err
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("refusing to read reparse point: %s", path)
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("refusing to read directory: %s", path)
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("binary exceeds %d MiB limit", maxBytes>>20)
	}
	return data, nil
}

func backupAndReplaceSecondaryBinary(targetPath string, verifiedBytes []byte, isAdminCopy bool, setAdminDACL func(string, bool) error) (*secondaryBinaryBackup, error) {
	origBytes, err := readRegularFileNoReparse(targetPath)
	if err != nil {
		return nil, err
	}
	backupPath := fmt.Sprintf("%s.upd-bak.%d", targetPath, os.Getpid())
	_ = os.Remove(backupPath)
	bf, err := os.OpenFile(backupPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	if _, err := bf.Write(origBytes); err != nil {
		_ = bf.Close()
		_ = os.Remove(backupPath)
		return nil, err
	}
	if err := bf.Close(); err != nil {
		_ = os.Remove(backupPath)
		return nil, err
	}
	if isAdminCopy && setAdminDACL != nil {
		if err := setAdminDACL(backupPath, false); err != nil {
			_ = os.Remove(backupPath)
			return nil, err
		}
	}
	if err := patcher.WriteFileAtomicWithRenameFallback(targetPath, verifiedBytes); err != nil {
		_ = os.Remove(backupPath)
		return nil, err
	}
	bak := &secondaryBinaryBackup{
		targetPath:  targetPath,
		backupPath:  backupPath,
		isAdminCopy: isAdminCopy,
	}
	if isAdminCopy && setAdminDACL != nil {
		if err := setAdminDACL(targetPath, true); err != nil {
			rollbackSecondaryBackups([]secondaryBinaryBackup{*bak}, setAdminDACL, nil)
			return nil, err
		}
	}
	return bak, nil
}

func rollbackSecondaryBackups(backups []secondaryBinaryBackup, setAdminDACL func(string, bool) error, logFn func(string)) {
	for i := len(backups) - 1; i >= 0; i-- {
		b := backups[i]
		bakPtr, err1 := windows.UTF16PtrFromString(b.backupPath)
		dstPtr, err2 := windows.UTF16PtrFromString(b.targetPath)
		var rbErr error
		if err1 != nil {
			rbErr = err1
		} else if err2 != nil {
			rbErr = err2
		} else {
			rbErr = windows.MoveFileEx(bakPtr, dstPtr, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
			if rbErr != nil {
				if raw, rErr := readRegularFileNoReparse(b.backupPath); rErr == nil {
					rbErr = patcher.WriteFileAtomicWithRenameFallback(b.targetPath, raw)
				}
			}
		}
		if rbErr != nil {
			if logFn != nil {
				logFn("  [WARN] Не удалось откатить копию " + b.targetPath + ": " + rbErr.Error())
			}
		} else if b.isAdminCopy && setAdminDACL != nil {
			if aclErr := setAdminDACL(b.targetPath, true); aclErr != nil && logFn != nil {
				logFn("  [WARN] Не удалось восстановить права доступа " + b.targetPath + ": " + aclErr.Error())
			}
		}
		_ = os.Remove(b.backupPath)
	}
}

func cleanupSecondaryBackups(backups []secondaryBinaryBackup) {
	for _, b := range backups {
		_ = os.Remove(b.backupPath)
	}
}

type updateApplyOps struct {
	isLoopbackOpen     func(port int, timeout time.Duration) bool
	sendTrayStop       func(dataDir string, pacPort int) error
	stopTrayProcesses  func(dataDir string) int
	waitPortsClosed    func(proxyPort, pacPort int, maxWait time.Duration) bool
	readVerifiedBytes  func(filePath, expectedSHA256 string) ([]byte, error)
	elevatedBinaryPath func() string
	setAdminFileDACL   func(path string, allowUsersReadExec bool) error
	applyAndRestart    func(downloadedExePath, expectedSHA256 string, forwardArgs ...string) error
	restartTray        func(selfExe, dataDir string, wantVPNTun bool) string
}

func (a *App) defaultUpdateApplyOps() updateApplyOps {
	return updateApplyOps{
		isLoopbackOpen: isLoopbackOpen,
		sendTrayStop: func(dataDir string, pacPort int) error {
			return a.sendTrayControl(dataDir, pacPort, "/_ctl/stop")
		},
		stopTrayProcesses:  patcher.StopGravProxyTrayProcesses,
		waitPortsClosed:    waitPortsClosed,
		readVerifiedBytes:  updater.ReadVerifiedUpdateBytes,
		elevatedBinaryPath: patcher.ElevatedBinaryPath,
		setAdminFileDACL:   patcher.SetAdminOnlyFileDACL,
		applyAndRestart:    updater.ApplyUpdateAndRestartVerified,
		restartTray:        restartTrayAfterUpdate,
	}
}

func (a *App) applyDownloadedUpdate(cfg config.Config, dataDir, curExe, dlPath, expectedSHA string, elevated bool, ops updateApplyOps) error {
	cleanupDL := true
	defer func() {
		if cleanupDL && dlPath != "" {
			_ = os.Remove(dlPath)
		}
	}()

	trayWasUp := ops.isLoopbackOpen(cfg.PACPort, 200*time.Millisecond)
	if trayWasUp {
		a.log("  [INFO] Остановка трея перед заменой файлов...")
		_ = ops.sendTrayStop(dataDir, cfg.PACPort)
		time.Sleep(350 * time.Millisecond)
	}
	stoppedTray := ops.stopTrayProcesses(dataDir)
	hadTray := trayWasUp || stoppedTray > 0
	if hadTray {
		if !ops.waitPortsClosed(cfg.ProxyPort, cfg.PACPort, 3*time.Second) {
			a.log("  [WARN] Предыдущий трей не освободил порты полностью перед обновлением")
		}
	}

	wantVPNTun := cfg.Components.VPNTun && cfg.Mode != "smartdns"

	verifiedBytes, verifyErr := ops.readVerifiedBytes(dlPath, expectedSHA)
	if verifyErr != nil {
		a.log("  [FAIL] Проверка скачанного обновления: " + verifyErr.Error())
		_ = os.Remove(dlPath)
		cleanupDL = false
		if hadTray {
			if warn := ops.restartTray(curExe, dataDir, wantVPNTun); warn != "" {
				a.log("  [WARN] " + warn)
			}
		}
		return verifyErr
	}

	var backups []secondaryBinaryBackup
	if dataDir != "" {
		installedExe := filepath.Join(dataDir, "GravProxy.exe")
		if _, statErr := os.Lstat(installedExe); statErr == nil && !strings.EqualFold(filepath.Clean(installedExe), filepath.Clean(curExe)) {
			bak, cpErr := backupAndReplaceSecondaryBinary(installedExe, verifiedBytes, false, ops.setAdminFileDACL)
			if cpErr != nil {
				a.log("  [WARN] Не удалось обновить копию в каталоге данных: " + cpErr.Error())
			} else {
				backups = append(backups, *bak)
				a.log("  [OK] Обновлена копия " + installedExe)
			}
		}
	}
	if elevExe := ops.elevatedBinaryPath(); elevExe != "" {
		if _, statErr := os.Lstat(elevExe); statErr == nil {
			if elevated {
				if !strings.EqualFold(filepath.Clean(elevExe), filepath.Clean(curExe)) {
					bak, elevErr := backupAndReplaceSecondaryBinary(elevExe, verifiedBytes, true, ops.setAdminFileDACL)
					if elevErr != nil {
						a.log("  [WARN] Не удалось обновить защищённую копию в Program Files: " + elevErr.Error())
					} else {
						backups = append(backups, *bak)
						a.log("  [OK] Обновлена защищённая копия " + elevExe)
					}
				}
			} else {
				err := fmt.Errorf("обнаружена защищённая установка GravProxy в Program Files — для обновления нажмите «Запустить от администратора»")
				rollbackSecondaryBackups(backups, ops.setAdminFileDACL, a.log)
				if hadTray {
					if warn := ops.restartTray(curExe, dataDir, wantVPNTun); warn != "" {
						a.log("  [WARN] " + warn)
					}
				}
				a.log("  [FAIL] " + err.Error())
				return err
			}
		}
	}

	var forwardArgs []string
	if hadTray {
		forwardArgs = append(forwardArgs, "--restart-tray")
	}
	a.log("  [OK] SHA-256 подтверждён, перезапуск...")
	if err := ops.applyAndRestart(dlPath, expectedSHA, forwardArgs...); err != nil {
		rollbackSecondaryBackups(backups, ops.setAdminFileDACL, a.log)
		if hadTray {
			if warn := ops.restartTray(curExe, dataDir, wantVPNTun); warn != "" {
				a.log("  [WARN] " + warn)
			}
		}
		a.log("  [FAIL] " + err.Error())
		return err
	}
	cleanupSecondaryBackups(backups)
	cleanupDL = false
	return nil
}

func (a *App) DownloadAndApplyUpdate(info updater.ReleaseInfo) error {
	if !a.acquireOp() {
		err := fmt.Errorf(errOpAlreadyRunning)
		a.log("  [FAIL] " + err.Error())
		return err
	}
	defer a.releaseOp()

	// Ignore untrusted JS payload; only install a release verified by Go in CheckUpdates.
	_ = info
	a.stateMu.Lock()
	var verified *updater.ReleaseInfo
	if a.cachedUpdate != nil {
		cp := *a.cachedUpdate
		verified = &cp
	}
	selfExeFallback := a.selfExe
	a.stateMu.Unlock()
	if verified == nil || !verified.IsNewer {
		err := fmt.Errorf("нет проверенного обновления — сначала выполните проверку обновлений")
		a.log("  [FAIL] " + err.Error())
		return err
	}

	curExe := strings.TrimSpace(selfExeFallback)
	if curExe == "" || !filepath.IsAbs(curExe) {
		if exePath, exeErr := os.Executable(); exeErr == nil && strings.TrimSpace(exePath) != "" {
			curExe = exePath
		}
	}
	elevated := a.isElevated()
	checkElev := checkUpdateElevation
	if a.checkUpdateElevationFn != nil {
		checkElev = a.checkUpdateElevationFn
	}
	if err := checkElev(curExe, elevated); err != nil {
		a.log("  [FAIL] " + err.Error())
		return err
	}

	cfg, dataDir, _ := config.Load()
	a.log("== Загрузка обновления " + verified.Tag)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", cfg.ProxyPort)
	dlPath, err := updater.DownloadAndVerify(ctx, verified, proxyURL, 1048576, func(p updater.DownloadProgress) {
		a.emitEvent("update:progress", p)
	})
	if err != nil {
		a.log("  [FAIL] " + err.Error())
		return err
	}

	if err := a.applyDownloadedUpdate(cfg, dataDir, curExe, dlPath, verified.ExpectedSHA256, elevated, a.defaultUpdateApplyOps()); err != nil {
		return err
	}
	if ctx := a.getContext(); ctx != nil {
		runtime.Quit(ctx)
	}
	return nil
}

func (a *App) OpenDataFolder() {
	_, dataDir, _ := config.Load()
	if dataDir != "" {
		_ = exec.Command("explorer.exe", dataDir).Start()
	}
}

func copySelfExe(src, dst string) error {
	if strings.EqualFold(filepath.Clean(src), filepath.Clean(dst)) {
		return nil
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return patcher.WriteFileAtomicWithRenameFallback(dst, raw)
}

func parseTrayErrorMessage(body []byte, status int) string {
	var errResp struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &errResp); err == nil && strings.TrimSpace(errResp.Error) != "" {
		return strings.TrimSpace(errResp.Error)
	}
	if msg := strings.TrimSpace(string(body)); msg != "" {
		return msg
	}
	return fmt.Sprintf("HTTP %d", status)
}

func (a *App) doTrayRequest(dataDir string, pacPort int, method, path string, timeout time.Duration) ([]byte, int, error) {
	return a.doTrayJSONRequestCtx(context.Background(), dataDir, pacPort, method, path, nil, timeout)
}

func (a *App) doTrayRequestCtx(parentCtx context.Context, dataDir string, pacPort int, method, path string, timeout time.Duration) ([]byte, int, error) {
	return a.doTrayJSONRequestCtx(parentCtx, dataDir, pacPort, method, path, nil, timeout)
}

func (a *App) doTrayJSONRequest(dataDir string, pacPort int, method, path string, payload any, timeout time.Duration) ([]byte, int, error) {
	return a.doTrayJSONRequestCtx(context.Background(), dataDir, pacPort, method, path, payload, timeout)
}

func (a *App) doTrayJSONRequestCtx(parentCtx context.Context, dataDir string, pacPort int, method, path string, payload any, timeout time.Duration) ([]byte, int, error) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	tok := config.ReadControlToken(dataDir)
	if tok == "" {
		return nil, 0, fmt.Errorf("missing token")
	}
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()
	var bodyReader io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, 0, err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, fmt.Sprintf("http://127.0.0.1:%d%s", pacPort, path), bodyReader)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("X-GravProxy-Token", tok)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c := a.trayClient
	if c == nil {
		c = newTrayClient()
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return body, resp.StatusCode, nil
}

func (a *App) sendTrayControl(dataDir string, pacPort int, path string) error {
	return a.sendTrayControlTimeout(dataDir, pacPort, path, 2*time.Second)
}

func (a *App) sendTrayControlTimeout(dataDir string, pacPort int, path string, timeout time.Duration) error {
	body, status, err := a.doTrayRequest(dataDir, pacPort, http.MethodPost, path, timeout)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("tray control %s: %s", path, parseTrayErrorMessage(body, status))
	}
	return nil
}

type LiveStatus struct {
	Installed       bool   `json:"installed"`
	ProxyRunning    bool   `json:"proxyRunning"`
	PACRunning      bool   `json:"pacRunning"`
	Paused          bool   `json:"paused"`
	ActiveNode      string `json:"activeNode"`
	ActiveNodeKey   string `json:"activeNodeKey,omitempty"`
	ActiveStability string `json:"activeStability,omitempty"`
	PinnedNode      bool   `json:"pinnedNode,omitempty"`
	CanRepick       bool   `json:"canRepick"`
	Mode            string `json:"mode"`
	PACState        string `json:"pacState"`
	YouTubePAC      bool   `json:"youtubePac"`
	VPNTun          bool   `json:"vpnTun"`
	VPNMode         string `json:"vpnMode"`
	TUNActive       bool   `json:"tunActive"`
	TrayAdmin       bool   `json:"trayAdmin"`
	RuleSetsReady   int    `json:"rulesetsReady"`
	RuleSetsTotal   int    `json:"rulesetsTotal"`
	UptimeSec       int64  `json:"uptimeSec"`
	LastCheckAt         string `json:"lastCheckAt"`
	LastCheckOk         bool   `json:"lastCheckOk"`
	OpenCodeEnabled     bool   `json:"openCodeEnabled"`
	OpenCodePort        int    `json:"openCodePort,omitempty"`
	OpenCodeRunning     bool   `json:"openCodeRunning"`
	OpenCodeEndpoint    string `json:"openCodeEndpoint,omitempty"`
	OpenCodeEndpointKey string `json:"openCodeEndpointKey,omitempty"`
	OpenCodeExitIP      string `json:"openCodeExitIp,omitempty"`
}

type trayLogEntry struct {
	Seq   uint64 `json:"seq"`
	Time  string `json:"time"`
	Level string `json:"level"`
	Msg   string `json:"msg"`
}

type trayLogsResp struct {
	Seq   uint64         `json:"seq"`
	Lines []trayLogEntry `json:"lines"`
}

func (a *App) GetLiveStatus() LiveStatus {
	a.markUIReady()
	cfg, dataDir, _ := config.Load()
	return a.getLiveStatusWithConfig(&cfg, dataDir)
}

func (a *App) getLiveStatusWithConfig(cfg *config.Config, dataDir string) LiveStatus {
	return a.getLiveStatusWithConfigCtx(context.Background(), cfg, dataDir)
}

func (a *App) getLiveStatusWithConfigCtx(ctx context.Context, cfg *config.Config, dataDir string) LiveStatus {
	var c config.Config
	if cfg != nil {
		c = *cfg
	} else {
		c, dataDir, _ = config.Load()
	}
	if dataDir == "" {
		dataDir, _ = config.DefaultDataDir()
	}

	pOpen := isLoopbackOpenCtx(ctx, c.ProxyPort, 150*time.Millisecond)
	pacOpen := isLoopbackOpenCtx(ctx, c.PACPort, 150*time.Millisecond)

	a.stateMu.Lock()
	pendingDel := a.pendingSelfDelete
	a.stateMu.Unlock()

	rsStat := engine.RuleSetsStatus(dataDir)
	pacCoveredByVPN := isBrowserPACCoveredByVPN(c)
	ocPort := c.OpenCodeProxyPort
	if ocPort <= 0 {
		ocPort = config.DefaultOpenCodeProxyPt
	}
	ls := LiveStatus{
		Installed:       isInstalledInDir(dataDir, pOpen, pendingDel),
		ProxyRunning:    pOpen,
		PACRunning:      pacOpen,
		PinnedNode:      c.PinnedNode,
		CanRepick:       c.Mode == "smartdns" || strings.TrimSpace(c.SubscriptionURL) != "",
		Mode:            c.Mode,
		PACState:        "off",
		YouTubePAC:      c.Components.YouTubePAC && c.Mode != "smartdns" && !pacCoveredByVPN,
		VPNTun:          pacCoveredByVPN,
		VPNMode:         engine.NormalizeVPNMode(c.VPNMode),
		RuleSetsReady:   rsStat.Ready,
		RuleSetsTotal:   rsStat.Total,
		OpenCodeEnabled: c.Components.OpenCode,
		OpenCodePort:    ocPort,
	}

	if pacOpen {
		if st := a.queryTrayStatusCtx(ctx, dataDir, c.PACPort); st != nil {
			if s, ok := st["endpoint"].(string); ok {
				ls.ActiveNode = s
			}
			if k, ok := st["endpointKey"].(string); ok {
				ls.ActiveNodeKey = k
			}
			if sb, ok := st["stability"].(string); ok {
				ls.ActiveStability = sb
			}
			if pn, ok := st["pinnedNode"].(bool); ok {
				ls.PinnedNode = pn
			}
			if m, ok := st["mode"].(string); ok && m != "" {
				ls.Mode = m
			}
			if p, ok := st["paused"].(bool); ok {
				ls.Paused = p
			}
			if yt, ok := st["youtubePac"].(bool); ok {
				ls.YouTubePAC = yt
			}
			if vt, ok := st["vpnTun"].(bool); ok {
				ls.VPNTun = vt
			}
			if vm, ok := st["vpnMode"].(string); ok && vm != "" {
				ls.VPNMode = vm
			}
			if ta, ok := st["tunActive"].(bool); ok {
				ls.TUNActive = ta
			}
			if adm, ok := st["isAdmin"].(bool); ok {
				ls.TrayAdmin = adm
			}
			if rsr, ok := st["rulesetsReady"].(float64); ok {
				ls.RuleSetsReady = int(rsr)
			}
			if rst, ok := st["rulesetsTotal"].(float64); ok {
				ls.RuleSetsTotal = int(rst)
			}
			if up, ok := st["uptimeSec"].(float64); ok {
				ls.UptimeSec = int64(up)
			}
			if lc, ok := st["lastCheckAt"].(string); ok {
				ls.LastCheckAt = lc
			}
			if lo, ok := st["lastCheckOk"].(bool); ok {
				ls.LastCheckOk = lo
			}
			if oe, ok := st["openCodeEnabled"].(bool); ok {
				ls.OpenCodeEnabled = oe
			}
			if op, ok := st["openCodePort"].(float64); ok && op > 0 {
				ls.OpenCodePort = int(op)
			}
			if or, ok := st["openCodeRunning"].(bool); ok {
				ls.OpenCodeRunning = or
			}
			if oep, ok := st["openCodeEndpoint"].(string); ok {
				ls.OpenCodeEndpoint = oep
			}
			if oek, ok := st["openCodeEndpointKey"].(string); ok {
				ls.OpenCodeEndpointKey = oek
			}
			if oip, ok := st["openCodeExitIp"].(string); ok {
				ls.OpenCodeExitIP = oip
			}
		}
	}

	if pacCoveredByVPN {
		ls.YouTubePAC = false
		ls.PACState = "off"
	} else if c.Components.BrowserPAC {
		if c.PACMode == "browser" {
			if pacOpen && patcher.QueryBrowserPACState(dataDir).Active {
				ls.PACState = "browser"
			} else {
				ls.PACState = "missing"
			}
		} else {
			st := pac.QuerySystemPACState(c.PACPort)
			switch {
			case st.ExternalProxyActive:
				ls.PACState = "external"
			case st.OurPACActive:
				ls.PACState = "ok"
			default:
				ls.PACState = "missing"
			}
		}
	}
	return ls
}

func (a *App) RepickNode() ActionResult {
	if !a.acquireOp() {
		return ActionResult{OK: false, Message: errOpAlreadyRunning, Issues: 1}
	}
	defer a.releaseOp()

	cfg, dataDir, _ := config.Load()
	if !isLoopbackOpen(cfg.PACPort, 200*time.Millisecond) {
		msg := "Служба трея GravProxy не запущена"
		a.log("  [FAIL] " + msg)
		return ActionResult{OK: false, Message: msg, Issues: 1}
	}
	a.log("== Переключение на рабочий узел...")
	if err := a.sendTrayControlTimeout(dataDir, cfg.PACPort, "/_ctl/recheck", 55*time.Second); err != nil {
		a.log("  [FAIL] " + err.Error())
		return ActionResult{OK: false, Message: err.Error(), Issues: 1}
	}
	if st := a.queryTrayStatus(dataDir, cfg.PACPort); st != nil {
		if ep, ok := st["endpoint"].(string); ok && ep != "" {
			a.log("  [OK] Активен узел: " + ep)
		}
	}
	return ActionResult{OK: true, Message: "Узел переключён"}
}

func (a *App) ResetOpenCodeLimit() ActionResult {
	if !a.acquireOp() {
		return ActionResult{OK: false, Message: errOpAlreadyRunning, Issues: 1}
	}
	defer a.releaseOp()

	cfg, dataDir, _ := config.Load()
	cfg.Normalize()
	if !cfg.Components.OpenCode {
		return ActionResult{OK: false, Message: "Компонент OpenCode отключён в настройках", Issues: 1}
	}
	a.log("== Сброс лимита и перезапуск OpenCode...")

	a.stateMu.Lock()
	selfExe := a.selfExe
	a.stateMu.Unlock()
	installedExe := filepath.Join(dataDir, "GravProxy.exe")
	if _, err := os.Stat(installedExe); err != nil {
		installedExe = selfExe
	}

	_, cfgStatErr := os.Stat(filepath.Join(dataDir, config.ConfigFileName))
	cfgExists := cfgStatErr == nil
	trayUp := isLoopbackOpen(cfg.PACPort, 200*time.Millisecond)
	if !trayUp && cfgExists && cfg.Components.Tray && !isBrowserPACCoveredByVPN(cfg) && installedExe != "" {
		a.log("  [INFO] Служба трея не запущена — пробую запустить прокси в трее...")
		if a.startPlainTrayProxy(installedExe, dataDir, cfg.ProxyPort) {
			deadline := time.Now().Add(1500 * time.Millisecond)
			for {
				if isLoopbackOpen(cfg.PACPort, 150*time.Millisecond) {
					trayUp = true
					break
				}
				if time.Now().After(deadline) {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
		}
	}

	if trayUp {
		body, status, err := a.doTrayRequest(dataDir, cfg.PACPort, http.MethodPost, "/_ctl/opencode-reset", 70*time.Second)
		if err != nil {
			a.log("  [FAIL] " + err.Error())
			return ActionResult{OK: false, Message: err.Error(), Issues: 1}
		}
		if status < 200 || status >= 300 {
			msg := parseTrayErrorMessage(body, status)
			a.log("  [FAIL] " + msg)
			return ActionResult{OK: false, Message: msg, Issues: 1}
		}
		var resp struct {
			Message   string `json:"message"`
			AllBurned bool   `json:"allBurned"`
		}
		_ = json.Unmarshal(body, &resp)
		msg := strings.TrimSpace(resp.Message)
		if msg == "" {
			msg = "OpenCode сброшен и перезапущен"
		}
		if resp.AllBurned {
			a.log("  [WARN] " + msg)
		} else {
			a.log("  [OK] " + msg)
		}
		return ActionResult{OK: true, Message: msg}
	}

	if raw := strings.TrimSpace(cfg.OpenCodeEndpointURL); raw != "" {
		if ep, ok := happ.ParseProxyEndpointURL(raw); ok {
			_, _ = opencode.RecordBurned(dataDir, time.Now(), engine.StabilityKey(ep), "")
		}
	}
	if a.stopOpenCodeFn != nil {
		a.stopOpenCodeFn()
	} else {
		patcher.StopOpenCodeProcesses()
	}

	ocPort := cfg.OpenCodeProxyPort
	if installedExe != "" {
		proxyURL := fmt.Sprintf("http://127.0.0.1:%d", ocPort)
		if a.configureOpenCodeFn != nil {
			_, _ = a.configureOpenCodeFn(dataDir, installedExe, proxyURL)
		} else {
			_, _ = patcher.ConfigureOpenCode(dataDir, installedExe, proxyURL)
		}
	}
	var cleanRes opencode.CleanupResult
	if a.cleanOpenCodeStateFn != nil {
		cleanRes = a.cleanOpenCodeStateFn()
	} else {
		cleanRes = opencode.CleanDefaultState()
	}
	a.log(fmt.Sprintf("  [OK] Очистка БД OpenCode: drafts=%d, msg=%d, inbox=%d, sessions=%d",
		cleanRes.DraftsCleared, cleanRes.MessagesCleared, cleanRes.InboxCleared, cleanRes.SessionsReset))
	for _, e := range cleanRes.Errors {
		a.log("  [WARN] " + e)
	}

	msg := "Локальный кэш сброшен и OpenCode остановлен, но служба трея не запущена — запустите GravProxy и откройте OpenCode"
	a.log("  [WARN] " + msg)
	return ActionResult{OK: false, Message: msg, Issues: 1}
}

func (a *App) TogglePause() ActionResult {
	if !a.acquireOp() {
		return ActionResult{OK: false, Message: errOpAlreadyRunning, Issues: 1}
	}
	defer a.releaseOp()

	cfg, dataDir, _ := config.Load()
	if !isLoopbackOpen(cfg.PACPort, 200*time.Millisecond) {
		return ActionResult{OK: false, Message: "Служба трея GravProxy не запущена", Issues: 1}
	}
	if err := a.sendTrayControlTimeout(dataDir, cfg.PACPort, "/_ctl/toggle", 45*time.Second); err != nil {
		return ActionResult{OK: false, Message: err.Error(), Issues: 1}
	}
	return ActionResult{OK: true}
}

func (a *App) UpdateRuleSets() ActionResult {
	if !a.acquireOp() {
		return ActionResult{OK: false, Message: errOpAlreadyRunning, Issues: 1}
	}
	defer a.releaseOp()

	cfg, dataDir, err := config.Load()
	if err != nil {
		return ActionResult{OK: false, Message: err.Error(), Issues: 1}
	}
	a.log("== Обновление списков маршрутизации VPN (.srs)")
	a.setProgress(25, "Загрузка списков с GitHub...")
	proxyURL := ""
	if isLoopbackOpen(cfg.ProxyPort, 200*time.Millisecond) {
		proxyURL = fmt.Sprintf("http://127.0.0.1:%d", cfg.ProxyPort)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	sum := engine.EnsureRuleSets(ctx, dataDir, proxyURL, true)
	issues := 0
	for _, f := range sum.Files {
		if f.Error != "" {
			issues++
			a.log(fmt.Sprintf("  [WARN] %-18s %s", f.Tag, f.Error))
		} else {
			a.log(fmt.Sprintf("  [OK]   %-18s %d КБ", f.Tag, f.SizeBytes/1024))
		}
	}
	if sum.Updated > 0 && cfg.Components.VPNTun && isLoopbackOpen(cfg.PACPort, 200*time.Millisecond) {
		a.setProgress(85, "Применение обновлённых списков...")
		_ = a.sendTrayControlTimeout(dataDir, cfg.PACPort, "/_ctl/reload", 45*time.Second)
	}
	a.setProgress(100, "Готово")
	if sum.Ready == 0 {
		return ActionResult{OK: false, Message: "Не удалось скачать списки .srs", Issues: issues}
	}
	return ActionResult{OK: issues == 0, Message: fmt.Sprintf("Списки готовы: %d/%d", sum.Ready, sum.Total), Issues: issues}
}

func (a *App) RequestElevation() ActionResult {
	if !a.acquireOp() {
		return ActionResult{OK: false, Message: errOpAlreadyRunning, Issues: 1}
	}
	defer a.releaseOp()

	return a.requestElevationWith(
		a.isElevated,
		patcher.ElevatedBinaryPath,
		patcher.IsAdminProtectedPath,
		patcher.LaunchElevated,
	)
}

func (a *App) requestElevationWith(
	isElevated func() bool,
	elevatedBinaryPath func() string,
	isAdminProtected func(string) bool,
	launchElevated func(string, ...string) error,
) ActionResult {
	if isElevated != nil && isElevated() {
		return ActionResult{OK: true, Message: "Уже запущено с правами администратора"}
	}
	a.stateMu.Lock()
	selfExe := a.selfExe
	cleanupTemp := a.cleanupTempExe
	pendingDel := a.pendingSelfDelete
	a.stateMu.Unlock()

	targetExe := selfExe
	usingRelocatedTemp := cleanupTemp != "" && strings.EqualFold(filepath.Clean(selfExe), filepath.Clean(cleanupTemp))
	if (usingRelocatedTemp || pendingDel) && elevatedBinaryPath != nil && isAdminProtected != nil {
		if elevBin := strings.TrimSpace(elevatedBinaryPath()); elevBin != "" {
			if st, err := os.Stat(elevBin); err == nil && !st.IsDir() && isAdminProtected(elevBin) {
				targetExe = elevBin
				usingRelocatedTemp = false
				pendingDel = false
			}
		}
	}

	if err := launchElevated(targetExe); err != nil {
		return ActionResult{OK: false, Message: err.Error(), Issues: 1}
	}

	// Do not schedule self-delete on shutdown for the binary the elevated child is starting from.
	if usingRelocatedTemp || pendingDel {
		a.stateMu.Lock()
		if usingRelocatedTemp && strings.EqualFold(filepath.Clean(a.cleanupTempExe), filepath.Clean(targetExe)) {
			a.cleanupTempExe = ""
		}
		if pendingDel {
			a.pendingSelfDelete = false
			a.pendingDeleteDir = ""
		}
		a.stateMu.Unlock()
	}

	if ctx := a.getContext(); ctx != nil {
		runtime.Quit(ctx)
	}
	return ActionResult{OK: true, Message: "Перезапуск с правами администратора"}
}

func (a *App) EnableElevatedTUN() ActionResult {
	if !a.acquireOp() {
		return ActionResult{OK: false, Message: errOpAlreadyRunning, Issues: 1}
	}
	defer a.releaseOp()

	cfg, dataDir, err := config.Load()
	if err != nil {
		return ActionResult{OK: false, Message: err.Error(), Issues: 1}
	}
	if !isBrowserPACCoveredByVPN(cfg) {
		return ActionResult{OK: false, Message: "Режим VPN (TUN) не включён в конфигурации", Issues: 1}
	}

	a.stateMu.Lock()
	selfExe := a.selfExe
	a.stateMu.Unlock()

	installedExe := filepath.Join(dataDir, "GravProxy.exe")
	if _, statErr := os.Stat(installedExe); statErr != nil {
		installedExe = selfExe
	}

	if a.isElevated() {
		a.log("== Активация VPN (TUN) с правами администратора")
		elevExe, copyErr := a.ensureElevatedBinaryCopy(selfExe)
		if copyErr != nil {
			msg := "Не удалось установить защищённую копию в Program Files: " + copyErr.Error()
			a.log("  [FAIL] " + msg)
			return ActionResult{OK: false, Message: msg, Issues: 1}
		}
		if cfg.Components.Tray {
			if err := a.setElevatedTrayAutostart(elevExe); err != nil {
				a.log("  [WARN] Автозапуск с правами UAC (Планировщик): " + err.Error())
			}
		}
		a.stopRunningTray(dataDir, cfg.ProxyPort, cfg.PACPort)
		if !a.startElevatedTrayProxy(elevExe, dataDir, cfg.ProxyPort, cfg.PACPort) {
			msg := fmt.Sprintf("Не удалось запустить службу трея на :%d", cfg.ProxyPort)
			a.log("  [FAIL] " + msg)
			return ActionResult{OK: false, Message: msg, Issues: 1}
		}
		if !a.waitForTUNActive(dataDir, cfg.PACPort, 4*time.Second) {
			msg := "Служба запущена с правами администратора, но TUN-адаптер не активен (проверьте журнал)"
			a.log("  [WARN] " + msg)
			return ActionResult{OK: false, Message: msg, Issues: 1}
		}
		a.log("  [OK] VPN (TUN) активирован")
		return ActionResult{OK: true, Message: "VPN (TUN) активирован"}
	}

	a.log("== Запрос прав администратора (UAC) для запуска VPN (TUN)...")
	a.stopRunningTray(dataDir, cfg.ProxyPort, cfg.PACPort)
	up, exitCode, elevErr := a.runElevatedVPNSetup(selfExe, cfg.Components.Tray, cfg.ProxyPort, cfg.PACPort)
	if !up || elevErr != nil {
		var msg string
		if patcher.IsUACCancelled(elevErr) {
			msg = "Запрос прав администратора (UAC) отменён"
		} else if elevErr != nil {
			msg = elevErr.Error()
		} else {
			msg = fmt.Sprintf("Локальный прокси на :%d не запустился после настройки UAC", cfg.ProxyPort)
		}
		a.log("  [WARN] " + msg + " — браузеры работают напрямую без проксирования")
		if cfg.Components.Tray {
			_ = a.startPlainTrayProxy(installedExe, dataDir, cfg.ProxyPort)
		}
		return ActionResult{OK: false, Message: msg, Issues: 1}
	}
	if exitCode == setupVPNExitAutostartWarn {
		a.log("  [WARN] TUN VPN запущен, но не удалось создать задачу автозапуска в Планировщике")
		if cfg.Components.Tray {
			_ = a.setTrayAutostart(installedExe)
		}
	}
	if !a.waitForTUNActive(dataDir, cfg.PACPort, 4*time.Second) {
		msg := "Служба трея запущена, но TUN-адаптер не активен (проверьте журнал)"
		a.log("  [WARN] " + msg)
		return ActionResult{OK: false, Message: msg, Issues: 1}
	}
	a.log("  [OK] VPN (TUN) активирован")
	return ActionResult{OK: true, Message: "VPN (TUN) активирован"}
}

func (a *App) resolveNodesForInput(ctx context.Context, cfg config.Config, sourceInput string) ([]happ.Endpoint, string, error) {
	in := strings.TrimSpace(sourceInput)
	sources := happ.SplitSources(in)
	if len(sources) == 1 {
		if ep, ok := happ.ParseProxyEndpointURL(sources[0]); ok {
			return []happ.Endpoint{ep}, "ручной ключ", nil
		}
	}
	subURL := ""
	if len(sources) > 1 {
		subURL = happ.JoinSources(sources)
	} else if len(sources) == 1 && happ.IsMultiSource(sources[0]) {
		subURL = sources[0]
	}
	if subURL == "" {
		subURL = strings.TrimSpace(cfg.SubscriptionURL)
	}
	if subURL == "" {
		disc := happ.FindHappConfig()
		if disc.SubURL != "" {
			subURL = disc.SubURL
		} else if disc.EndpointURL != "" {
			if ep, ok := happ.ParseVlessURL(disc.EndpointURL); ok {
				return []happ.Endpoint{ep}, disc.Source, nil
			}
		}
	}
	if subURL == "" {
		if cfg.EndpointURL != "" {
			if ep, ok := happ.ParseProxyEndpointURL(cfg.EndpointURL); ok {
				return []happ.Endpoint{ep}, "config.json", nil
			}
		}
		return nil, "", fmt.Errorf("подписка или Blook VPN не заданы")
	}
	sub := happ.FetchSubscriptionDetailed(ctx, subURL)
	if len(sub.Nodes) == 0 {
		return nil, sub.Via, fmt.Errorf("не удалось загрузить узлы: %s", sub.Error)
	}
	return sub.Nodes, sub.Via, nil
}

func dedupeUsableNodes(nodes []happ.Endpoint) []happ.Endpoint {
	var out []happ.Endpoint
	seen := make(map[string]struct{}, len(nodes))
	for _, n := range nodes {
		if !happ.IsUsableNode(n) {
			continue
		}
		k := engine.StabilityKey(n)
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, n)
	}
	return out
}

func nodeOptionStabRank(st string) int {
	switch engine.NodeStabilityState(st) {
	case engine.StabilityStable:
		return 2
	case engine.StabilityCut60s:
		return 0
	default:
		return 1
	}
}

func buildNodeOptions(dataDir string, nodes []happ.Endpoint, probes []engine.VlessProbeResult, activeKey string) []NodeOption {
	cache := engine.LoadStabilityCache(dataDir)
	probeMap := make(map[string]engine.VlessProbeResult, len(probes))
	for _, p := range probes {
		probeMap[engine.StabilityKey(p.Endpoint)] = p
	}

	unique := dedupeUsableNodes(nodes)
	opts := make([]NodeOption, 0, len(unique))
	for _, n := range unique {
		key := engine.StabilityKey(n)
		opt := NodeOption{
			Key:       key,
			Raw:       n.Raw,
			Name:      n.Name,
			Server:    n.Server,
			Port:      n.Port,
			Stability: string(engine.StabilityUnknown),
			Active:    activeKey != "" && key == activeKey,
		}
		if opt.Name == "" {
			opt.Name = n.Server
		}
		if rec, ok := cache[key]; ok {
			if rec.State != "" {
				opt.Stability = string(rec.State)
			}
			opt.HoldMs = rec.HoldMs
			if rec.Country != "" {
				opt.Country = rec.Country
			}
			if rec.LatencyMs > 0 {
				opt.LatencyMs = rec.LatencyMs
				opt.GoogleClean = rec.GoogleClean
				opt.Reachable = true
				opt.Probed = true
			}
		}
		if p, ok := probeMap[key]; ok {
			opt.Probed = true
			opt.Reachable = p.Reachable
			opt.GoogleClean = p.GoogleClean
			if p.Country != "" {
				opt.Country = p.Country
			}
			if p.LatencyMs > 0 {
				opt.LatencyMs = p.LatencyMs
			}
			if p.Stability != "" {
				opt.Stability = string(p.Stability)
			}
			if p.HoldMs > 0 {
				opt.HoldMs = p.HoldMs
			}
		}
		opts = append(opts, opt)
	}

	sort.SliceStable(opts, func(i, j int) bool {
		tier := func(o NodeOption) int {
			if o.Probed {
				if o.GoogleClean {
					return 3
				}
				if o.Reachable {
					return 1
				}
				return 0
			}
			return 2
		}
		ti, tj := tier(opts[i]), tier(opts[j])
		si, sj := nodeOptionStabRank(opts[i].Stability), nodeOptionStabRank(opts[j].Stability)
		if (ti >= 2) != (tj >= 2) {
			return ti >= 2
		}
		if si != sj {
			return si > sj
		}
		if ti != tj {
			return ti > tj
		}
		li, lj := opts[i].LatencyMs, opts[j].LatencyMs
		if li > 0 && lj > 0 && li != lj {
			return li < lj
		}
		if (li > 0) != (lj > 0) {
			return li > 0
		}
		return false
	})
	return opts
}

func (a *App) activeKeyForUI(cfg config.Config, dataDir string) string {
	if isLoopbackOpen(cfg.PACPort, 150*time.Millisecond) {
		if st := a.queryTrayStatus(dataDir, cfg.PACPort); st != nil {
			if k, ok := st["endpointKey"].(string); ok && k != "" {
				return k
			}
		}
	}
	if cfg.EndpointURL != "" {
		if ep, ok := happ.ParseProxyEndpointURL(cfg.EndpointURL); ok {
			return engine.StabilityKey(ep)
		}
	}
	return ""
}

func (a *App) ListNodes(sourceInput string, probeGeo bool) []NodeOption {
	if probeGeo {
		if !a.acquireOp() {
			a.log("  [WARN] " + errOpAlreadyRunning)
			return nil
		}
		defer a.releaseOp()
	}
	cfg, dataDir, _ := config.Load()
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	nodes, via, err := a.resolveNodesForInput(ctx, cfg, sourceInput)
	if err != nil {
		if probeGeo {
			a.log("  [WARN] Список узлов: " + err.Error())
		}
		return nil
	}
	activeKey := a.activeKeyForUI(cfg, dataDir)
	if !probeGeo {
		return buildNodeOptions(dataDir, nodes, nil, activeKey)
	}

	unique := dedupeUsableNodes(nodes)
	toProbe := unique
	if len(toProbe) > 28 {
		toProbe = toProbe[:28]
	}
	a.log(fmt.Sprintf("== Проверка узлов (%d из %d, источник: %s)", len(toProbe), len(unique), via))
	a.setProgress(25, "Проверка узлов...")
	probes, err := engine.ProbeVlessNodesCached(ctx, dataDir, toProbe, true)
	if err != nil {
		a.log("  [FAIL] Проверка узлов: " + err.Error())
		a.setProgress(100, "Ошибка")
		return buildNodeOptions(dataDir, unique, nil, activeKey)
	}
	opts := buildNodeOptions(dataDir, unique, probes, activeKey)
	cleanCnt, stableCnt, cutCnt := 0, 0, 0
	for _, o := range opts {
		if o.GoogleClean {
			cleanCnt++
		}
		switch engine.NodeStabilityState(o.Stability) {
		case engine.StabilityStable:
			stableCnt++
		case engine.StabilityCut60s:
			cutCnt++
		}
	}
	a.log(fmt.Sprintf("  [OK] Проверено: чистых=%d, стабильных (>68с)=%d, обрыв 60с=%d", cleanCnt, stableCnt, cutCnt))
	a.setProgress(100, "Готово")
	return opts
}

func (a *App) TestNodesStability(sourceInput string) []NodeOption {
	if !a.acquireOp() {
		a.log("  [WARN] " + errOpAlreadyRunning)
		return nil
	}
	defer a.releaseOp()

	cfg, dataDir, _ := config.Load()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	nodes, via, err := a.resolveNodesForInput(ctx, cfg, sourceInput)
	if err != nil {
		a.log("  [FAIL] Тест стабильности: " + err.Error())
		return nil
	}
	unique := dedupeUsableNodes(nodes)
	if len(unique) == 0 {
		a.log("  [FAIL] Нет пригодных узлов для проверки")
		return nil
	}

	a.log(fmt.Sprintf("== Тест стабильности долгих стримов (68с) · %s", via))
	a.setProgress(10, "Подбор чистых узлов...")

	toGeo := unique
	if len(toGeo) > 24 {
		toGeo = toGeo[:24]
	}
	geoCtx, geoCancel := context.WithTimeout(ctx, 25*time.Second)
	probes, _ := engine.ProbeVlessNodesCached(geoCtx, dataDir, toGeo, true)
	geoCancel()

	var cands []happ.Endpoint
	seenCand := make(map[string]bool)
	addCand := func(ep happ.Endpoint) {
		k := engine.StabilityKey(ep)
		if seenCand[k] || len(cands) >= 12 {
			return
		}
		seenCand[k] = true
		cands = append(cands, ep)
	}
	if cfg.EndpointURL != "" {
		if curEp, ok := happ.ParseVlessURL(cfg.EndpointURL); ok {
			addCand(curEp)
		}
	}
	for _, p := range probes {
		if p.Reachable && p.GoogleClean {
			addCand(p.Endpoint)
		}
	}
	for _, n := range toGeo {
		addCand(n)
	}

	a.log(fmt.Sprintf("  [NET] Параллельный тест удержания (68с) на %d узлах — ждём ~70 сек...", len(cands)))
	a.setProgress(20, "Тест 68с (0/68с)...")

	tickStop := make(chan struct{})
	tickDone := make(chan struct{})
	go func() {
		defer close(tickDone)
		start := time.Now()
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-tickStop:
				return
			case <-ctx.Done():
				return
			case <-t.C:
				sec := int(time.Since(start).Seconds())
				if sec > 68 {
					sec = 68
				}
				pct := 20 + (sec*72)/68
				a.setProgress(pct, fmt.Sprintf("Тест 68с (%d/68с)...", sec))
			}
		}
	}()

	recs, err := engine.ProbeIdleStability(ctx, cands, engine.DefaultIdleHold, func(done, total int, rec engine.NodeStabilityRecord) {
		tag := "INFO"
		switch rec.State {
		case engine.StabilityStable:
			tag = "OK"
		case engine.StabilityCut60s:
			tag = "WARN"
		}
		a.log(fmt.Sprintf("  [%s] %-32s %s (%d/%d)", tag, rec.Key, rec.Detail, done, total))
	})
	close(tickStop)
	<-tickDone
	if err != nil {
		a.log("  [FAIL] Тест стабильности: " + err.Error())
		a.setProgress(100, "Ошибка")
		return buildNodeOptions(dataDir, unique, probes, a.activeKeyForUI(cfg, dataDir))
	}
	_, _ = engine.MergeStabilityCache(dataDir, recs)

	activeKey := a.activeKeyForUI(cfg, dataDir)
	opts := buildNodeOptions(dataDir, unique, probes, activeKey)
	stableCnt, cutCnt := 0, 0
	for _, r := range recs {
		switch r.State {
		case engine.StabilityStable:
			stableCnt++
		case engine.StabilityCut60s:
			cutCnt++
		}
	}
	a.log(fmt.Sprintf("  [OK] Итог теста 68с: стабильных=%d, с обрывом 60с=%d", stableCnt, cutCnt))

	if !cfg.PinnedNode && len(opts) > 0 && opts[0].Stability == string(engine.StabilityStable) && opts[0].Key != activeKey {
		if isLoopbackOpen(cfg.PACPort, 150*time.Millisecond) {
			for _, r := range recs {
				if r.Key == activeKey && r.State == engine.StabilityCut60s {
					a.log("  [INFO] Текущий узел режет соединения — переключаю на лучший стабильный: " + opts[0].Name)
					_ = a.selectNodeUnlocked("", false)
					opts = buildNodeOptions(dataDir, unique, probes, a.activeKeyForUI(cfg, dataDir))
					break
				}
			}
		}
	}
	a.setProgress(100, "Готово")
	return opts
}

func (a *App) SelectNode(endpointRaw string, pinned bool) ActionResult {
	if !a.acquireOp() {
		return ActionResult{OK: false, Message: errOpAlreadyRunning, Issues: 1}
	}
	defer a.releaseOp()
	return a.selectNodeUnlocked(endpointRaw, pinned)
}

func (a *App) selectNodeUnlocked(endpointRaw string, pinned bool) ActionResult {
	cfg, dataDir, err := config.Load()
	if err != nil {
		return ActionResult{OK: false, Message: err.Error(), Issues: 1}
	}
	raw := strings.TrimSpace(endpointRaw)
	if pinned && raw != "" {
		ep, ok := happ.ParseProxyEndpointURL(raw)
		if !ok {
			return ActionResult{OK: false, Message: "Некорректный адрес узла", Issues: 1}
		}
		cfg.EndpointURL = ep.Raw
		cfg.PinnedNode = true
		if ep.Kind == happ.KindUpstream {
			cfg.Mode = "upstream"
		} else {
			cfg.Mode = "vless"
		}
	} else {
		pinned = false
		raw = ""
		cfg.PinnedNode = false
	}

	if isLoopbackOpen(cfg.PACPort, 200*time.Millisecond) {
		payload := map[string]any{"endpointUrl": raw, "pinned": pinned}
		body, status, err := a.doTrayJSONRequest(dataDir, cfg.PACPort, http.MethodPost, "/_ctl/switch", payload, 55*time.Second)
		if err != nil {
			a.log("  [FAIL] Переключение узла: " + err.Error())
			return ActionResult{OK: false, Message: err.Error(), Issues: 1}
		}
		if status < 200 || status >= 300 {
			msg := parseTrayErrorMessage(body, status)
			a.log("  [FAIL] Переключение узла: " + msg)
			return ActionResult{OK: false, Message: msg, Issues: 1}
		}
		var resp struct {
			Endpoint string `json:"endpoint"`
		}
		_ = json.Unmarshal(body, &resp)
		if resp.Endpoint != "" {
			if pinned {
				a.log("  [OK] Активен выбранный узел: " + resp.Endpoint)
			} else {
				a.log("  [OK] Автовыбор стабильного узла: " + resp.Endpoint)
			}
			return ActionResult{OK: true, Message: resp.Endpoint}
		}
		return ActionResult{OK: true, Message: "Узел переключён"}
	}

	if _, statErr := os.Stat(filepath.Join(dataDir, config.ConfigFileName)); statErr == nil {
		if err := config.SaveToDir(dataDir, cfg); err != nil {
			a.log("  [FAIL] Ошибка сохранения config.json: " + err.Error())
			return ActionResult{OK: false, Message: err.Error(), Issues: 1}
		}
	}
	return ActionResult{OK: true, Message: "Узел выбран для установки"}
}

func (a *App) liveStreamLoop() {
	if a.liveDone != nil {
		defer close(a.liveDone)
	}
	a.stateMu.Lock()
	liveCtx := a.liveCtx
	a.stateMu.Unlock()
	if liveCtx == nil {
		liveCtx = context.Background()
	}

	if a.uiReady != nil {
		select {
		case <-a.uiReady:
		case <-liveCtx.Done():
			return
		}
	}

	var lastSeq uint64
	var lastStatus LiveStatus
	var hasLastStatus bool
	emitTick := func() {
		if (a.getContext() == nil && a.emitFn == nil) || liveCtx.Err() != nil {
			return
		}
		cfg, dataDir, _ := config.Load()
		var pacOpen bool
		if !a.opRunning.Load() {
			st := a.getLiveStatusWithConfigCtx(liveCtx, &cfg, dataDir)
			if liveCtx.Err() != nil {
				return
			}
			if !hasLastStatus || st != lastStatus {
				a.emitEvent("status:live", st)
				lastStatus = st
				hasLastStatus = true
			}
			pacOpen = st.PACRunning
		} else {
			pacOpen = isLoopbackOpenCtx(liveCtx, cfg.PACPort, 150*time.Millisecond)
		}
		if !pacOpen || liveCtx.Err() != nil {
			return
		}
		res := a.queryTrayLogsCtx(liveCtx, dataDir, cfg.PACPort, lastSeq)
		if res == nil || liveCtx.Err() != nil {
			return
		}
		if res.Seq < lastSeq {
			lastSeq = 0
			res = a.queryTrayLogsCtx(liveCtx, dataDir, cfg.PACPort, 0)
			if res == nil || liveCtx.Err() != nil {
				return
			}
		}
		for _, e := range res.Lines {
			if liveCtx.Err() != nil {
				return
			}
			a.emitEvent("log:line", fmt.Sprintf("[%s] [%s] %s", e.Time, e.Level, e.Msg))
		}
		lastSeq = res.Seq
	}

	emitTick()
	t := time.NewTicker(1500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-liveCtx.Done():
			return
		case <-t.C:
			emitTick()
		}
	}
}

func (a *App) queryTrayLogs(dataDir string, pacPort int, since uint64) *trayLogsResp {
	return a.queryTrayLogsCtx(context.Background(), dataDir, pacPort, since)
}

func (a *App) queryTrayLogsCtx(ctx context.Context, dataDir string, pacPort int, since uint64) *trayLogsResp {
	body, status, err := a.doTrayRequestCtx(ctx, dataDir, pacPort, http.MethodGet, fmt.Sprintf("/_ctl/logs?since=%d", since), 800*time.Millisecond)
	if err != nil || status < 200 || status >= 300 {
		return nil
	}
	var out trayLogsResp
	if err := json.Unmarshal(body, &out); err != nil {
		return nil
	}
	return &out
}

func (a *App) queryTrayStatus(dataDir string, pacPort int) map[string]any {
	return a.queryTrayStatusCtx(context.Background(), dataDir, pacPort)
}

func (a *App) queryTrayStatusCtx(ctx context.Context, dataDir string, pacPort int) map[string]any {
	body, status, err := a.doTrayRequestCtx(ctx, dataDir, pacPort, http.MethodGet, "/_ctl/status", 800*time.Millisecond)
	if err != nil || status < 200 || status >= 300 {
		return nil
	}
	var m map[string]any
	_ = json.Unmarshal(body, &m)
	return m
}
