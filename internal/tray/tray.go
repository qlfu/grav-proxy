package tray

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/qlfu/grav-proxy/assets"
	"github.com/qlfu/grav-proxy/internal/config"
	"github.com/qlfu/grav-proxy/internal/engine"
	"github.com/qlfu/grav-proxy/internal/happ"
	"github.com/qlfu/grav-proxy/internal/opencode"
	"github.com/qlfu/grav-proxy/internal/pac"
	"github.com/qlfu/grav-proxy/internal/patcher"
	"github.com/qlfu/grav-proxy/internal/updater"
)

const (
	wmNull          = 0x0000
	wmAppTray       = 0x8000 + 1
	wmCommand       = 0x0111
	wmDestroy       = 0x0002
	wmClose         = 0x0010
	wmEndSession    = 0x0016
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205

	nimAdd        = 0x00000000
	nimModify     = 0x00000001
	nimDelete     = 0x00000002
	nifMessage    = 0x00000001
	nifIcon       = 0x00000002
	nifTip        = 0x00000004
	nifInfo       = 0x00000010
	niifInfo      = 0x00000001

	mfString     = 0x00000000
	mfSeparator  = 0x00000800
	mfGrayed     = 0x00000001
	tpmRightBtn  = 0x0002
	tpmBottomAln = 0x0020

	imageIcon    = 1
	lrLoadFile   = 0x0010
	lrDefaultSz  = 0x0040

	idStatus     = 100
	idToggle     = 101
	idRepick     = 102
	idOpenUI     = 103
	idLaunchAG   = 104
	idLaunchOC   = 105
	idLaunchCl   = 106
	idOpenGem    = 107
	idOpenNB     = 108
	idOpenV0     = 109
	idCheckUpd   = 110
	idApplyUpd   = 111
	idExit       = 112
	idElevateVPN = 113
	idRefreshRS  = 114
	idResetOC    = 115

	failedNodeTTL           = 5 * time.Minute
	happScanCooldown        = 2 * time.Minute
	trayMutexName           = `Local\GravProxyTrayMutex`
	trayMutexReplaceTimeout = 25 * time.Second
	trayMutexPollInterval   = 100 * time.Millisecond
	msgfltAllow             = 1
)

var (
	user32                          = windows.NewLazySystemDLL("user32.dll")
	shell32                         = windows.NewLazySystemDLL("shell32.dll")
	kernel32                        = windows.NewLazySystemDLL("kernel32.dll")
	procRegisterClassExW            = user32.NewProc("RegisterClassExW")
	procCreateWindowExW             = user32.NewProc("CreateWindowExW")
	procDefWindowProcW              = user32.NewProc("DefWindowProcW")
	procGetMessageW                 = user32.NewProc("GetMessageW")
	procTranslateMessage            = user32.NewProc("TranslateMessage")
	procDispatchMessageW            = user32.NewProc("DispatchMessageW")
	procPostQuitMessage             = user32.NewProc("PostQuitMessage")
	procDestroyWindow               = user32.NewProc("DestroyWindow")
	procPostMessageW                = user32.NewProc("PostMessageW")
	procSetForegroundWindow         = user32.NewProc("SetForegroundWindow")
	procGetCursorPos                = user32.NewProc("GetCursorPos")
	procCreatePopupMenu             = user32.NewProc("CreatePopupMenu")
	procAppendMenuW                 = user32.NewProc("AppendMenuW")
	procTrackPopupMenuEx            = user32.NewProc("TrackPopupMenuEx")
	procDestroyMenu                 = user32.NewProc("DestroyMenu")
	procLoadImageW                  = user32.NewProc("LoadImageW")
	procDestroyIcon                 = user32.NewProc("DestroyIcon")
	procRegisterWindowMessageW      = user32.NewProc("RegisterWindowMessageW")
	procChangeWindowMessageFilterEx = user32.NewProc("ChangeWindowMessageFilterEx")
	procShellNotifyIconW            = shell32.NewProc("Shell_NotifyIconW")
	procGetModuleHandleW            = kernel32.NewProc("GetModuleHandleW")
	trayWndProcOnce                 sync.Once
	trayWndProcPtr                  uintptr
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type point struct {
	x int32
	y int32
}

type msg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

type notifyIconDataW struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         [16]byte
	hBalloonIcon     uintptr
}

type Service struct {
	dataDir               string
	selfExe               string
	token                 string
	cfg                   config.Config
	mgr                   *engine.Manager
	ocMgr                 *engine.Manager
	pacSrv                *pac.Server
	logs                  *LogBuffer
	watcher               *appWatcher
	startedAt             time.Time
	hwnd                  atomic.Uintptr
	wmTaskbarCreated      atomic.Uint32
	hIcon                 uintptr
	iconRemoved           atomic.Bool
	pacSrvStarted         atomic.Bool
	paused                atomic.Bool
	toggleInFlight        atomic.Bool
	repickInFlight        atomic.Bool
	ocResetInFlight       atomic.Bool
	elevateInFlight       atomic.Bool
	watchInFlight         atomic.Bool
	stabilityInFlight     atomic.Bool
	rulesetInFlight       atomic.Bool
	updateCheckInFlight   atomic.Bool
	updateInstallInFlight atomic.Bool
	mu                    sync.Mutex
	recoverSemOnce        sync.Once
	recoverSem            chan struct{}
	pacMu                 sync.Mutex
	trayIconMu            sync.Mutex
	activeInfo            string
	ocLastExitIP          string
	ocBindPhys            bool
	lastPACState          string
	lastCheckAt           string
	lastCheckOk           bool
	availUpd              *updater.ReleaseInfo
	failedNodes           map[string]time.Time
	recoverFailures       int
	lastRecoverFail       time.Time
	lastHappScanAt        time.Time
	lastVPNProbeAt        time.Time
	startupTimers         []*time.Timer
	stopCh                chan struct{}
	stopOnce              sync.Once
	pacRestoreOnce        sync.Once
	loadConfigFn          func() (config.Config, error)
	probeVlessFn          func(context.Context, []happ.Endpoint) ([]engine.VlessProbeResult, error)
	probeSmartDNSFn       func(context.Context, []happ.Endpoint) ([]engine.SmartDNSProbeResult, error)
	probeStabilityFn      func(context.Context, []happ.Endpoint, time.Duration) ([]engine.NodeStabilityRecord, error)
	findHappFn            func(...string) happ.HappDiscovery
	detectVPNFn           func() string
	checkDirectVPNFn      func(context.Context) (bool, string)
	checkProxyFn          func(int) (bool, int, string)
	checkInternetFn       func(context.Context) bool
	checkUpdateElevFn     func(string, bool) error
	downloadUpdateFn      func(context.Context, *updater.ReleaseInfo, string) (string, error)
	applyUpdateFn         func(string, string) error
	querySystemPACFn      func(int) pac.SystemPACState
	ensureSystemPACFn     func(string, string, int) (bool, error)
	restoreSystemPACFn    func(string, int) error
	isElevatedFn          func() bool
	deElevatedStartFn     func(bool, string, ...string) error
	directStartFn         func(bool, string, ...string) error
	startEngineFn            func(happ.Endpoint, int, engine.VPNOptions) error
	startOCEngineFn          func(happ.Endpoint, int, engine.VPNOptions) error
	probeOCExitFn            func(context.Context, int) opencode.ExitProbe
	cleanOCStateFn           func() opencode.CleanupResult
	stopOCFn                 func() []string
	configureOCFn            func(string, string, string) (string, error)
	launchOCFn               func()
	activePhysIfaceFn        func() string
	defaultPhysIfaceFn       func() string
	tunActiveFn              func() bool
	fetchSubFn               func(context.Context, string) happ.SubscriptionResult
	balloonFn                func(string, string)
	notifyIconFn             func(uint32, *notifyIconDataW)
	retryDelay               time.Duration
	postRestartDelay         time.Duration
	wakeInternetWaitInterval time.Duration
	wakeInternetWaitAttempts int
}

var activeService atomic.Pointer[Service]

type RunOptions struct {
	Replace        bool
	ReplaceTimeout time.Duration
}

func acquireTrayMutex(name string, replace bool, timeout time.Duration) (windows.Handle, bool, error) {
	return acquireTrayMutexWith(
		name,
		replace,
		timeout,
		trayMutexPollInterval,
		func(ptr *uint16) (windows.Handle, error) {
			return windows.CreateMutex(nil, false, ptr)
		},
		windows.CloseHandle,
	)
}

func acquireTrayMutexWith(
	name string,
	replace bool,
	timeout time.Duration,
	pollInterval time.Duration,
	createFn func(*uint16) (windows.Handle, error),
	closeFn func(windows.Handle) error,
) (windows.Handle, bool, error) {
	if strings.TrimSpace(name) == "" {
		return 0, false, fmt.Errorf("empty mutex name")
	}
	mutName, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, false, err
	}
	if pollInterval <= 0 {
		pollInterval = trayMutexPollInterval
	}

	deadline := time.Now().Add(timeout)
	for {
		h, err := createFn(mutName)
		if err == nil {
			if h == 0 {
				return 0, false, fmt.Errorf("CreateMutex returned null handle")
			}
			return h, true, nil
		}
		if h != 0 {
			_ = closeFn(h)
		}
		if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) && !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return 0, false, err
		}
		if !replace {
			return 0, false, nil
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return 0, false, nil
		}
		sleep := pollInterval
		if rem < sleep {
			sleep = rem
		}
		time.Sleep(sleep)
	}
}

func Run(selfExe string) error {
	return RunWithOptions(selfExe, RunOptions{})
}

func RunWithOptions(selfExe string, opts RunOptions) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	timeout := opts.ReplaceTimeout
	if timeout <= 0 {
		timeout = trayMutexReplaceTimeout
	}
	hMut, acquired, err := acquireTrayMutex(trayMutexName, opts.Replace, timeout)
	if err != nil {
		return err
	}
	if !acquired {
		return nil
	}
	// Registered before svc.pacSrv.Stop and svc.mgr.Stop so LIFO defers release ports/TUN before releasing the mutex.
	defer windows.CloseHandle(hMut)

	if patcher.StopLegacyAgProxyProcesses() > 0 {
		time.Sleep(250 * time.Millisecond)
	}

	cfg, dataDir, err := config.Load()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return err
	}
	icoPath := filepath.Join(dataDir, "app.ico")
	_ = os.WriteFile(icoPath, assets.AppIconICO, 0644)

	tok, err := config.EnsureControlToken(dataDir)
	if err != nil {
		return err
	}

	svc := &Service{
		dataDir:     dataDir,
		selfExe:     selfExe,
		token:       tok,
		cfg:         cfg,
		mgr:         engine.NewManager(),
		ocMgr:       engine.NewManager(),
		logs:        NewLogBuffer(filepath.Join(dataDir, "gravproxy.log"), 250),
		watcher:     newAppWatcher(dataDir, selfExe),
		startedAt:   time.Now(),
		activeInfo:  "Запуск...",
		failedNodes: make(map[string]time.Time),
		recoverSem:  make(chan struct{}, 1),
		stopCh:      make(chan struct{}),
	}
	svc.mgr.SetLogSink(func(level, msg string) {
		svc.logf(level, "[sing-box] %s", msg)
	})
	svc.ocMgr.SetLogSink(func(level, msg string) {
		svc.logf(level, "[sing-box-oc] %s", msg)
	})
	activeService.Store(svc)
	defer activeService.Store(nil)

	svc.pacSrv = pac.NewServer(cfg.PACPort, "127.0.0.1", cfg.ProxyPort, tok, func() bool {
		return !svc.paused.Load() && svc.mgr.Running()
	}, pac.ControlHooks{
		Status: func() map[string]any {
			ep, pt, running, lastErr := svc.mgr.Active()
			svc.mu.Lock()
			pacMode := svc.cfg.PACMode
			pacCoveredByTUN := isBrowserPACCoveredByTUN(svc.cfg)
			pacEnabled := svc.cfg.Components.BrowserPAC && !pacCoveredByTUN
			youtubePAC := svc.cfg.Components.YouTubePAC && svc.cfg.Mode != "smartdns" && !pacCoveredByTUN
			vpnTun := pacCoveredByTUN
			vpnMode := engine.NormalizeVPNMode(svc.cfg.VPNMode)
			pinnedNode := svc.cfg.PinnedNode
			checkAt := svc.lastCheckAt
			checkOk := svc.lastCheckOk
			svc.mu.Unlock()
			pacPort := svc.activePACPort()
			rsStat := engine.RuleSetsStatus(svc.dataDir)
			pacActive := false
			extProxy := false
			if pacMode == "browser" {
				pacActive = running && pacEnabled
			} else {
				pacSt := svc.querySystemPACState(pacPort)
				pacActive = pacSt.OurPACActive
				extProxy = pacSt.ExternalProxyActive
			}
			epKey := engine.StabilityKey(ep)
			curStab := string(engine.StabilityUnknown)
			if ep.Kind == happ.KindVLESS {
				if rec, ok := engine.LoadStabilityCache(svc.dataDir)[epKey]; ok && rec.State != "" {
					curStab = string(rec.State)
				}
			}
			statusMap := map[string]any{
				"active":        running && !svc.paused.Load(),
				"running":       running,
				"paused":        svc.paused.Load(),
				"port":          pt,
				"mode":          string(ep.Kind),
				"endpoint":      ep.Summary(),
				"endpointKey":   epKey,
				"endpointRaw":   ep.Raw,
				"pinnedNode":    pinnedNode,
				"stability":     curStab,
				"lastErr":       lastErr,
				"version":       config.AppVersion,
				"uptimeSec":     int64(time.Since(svc.startedAt).Seconds()),
				"pacMode":       pacMode,
				"pacActive":     pacActive,
				"youtubePac":    youtubePAC,
				"vpnTun":        vpnTun,
				"vpnMode":       vpnMode,
				"tunActive":     svc.mgr.TUNActive(),
				"isAdmin":       patcher.IsProcessElevated(),
				"rulesetsReady": rsStat.Ready,
				"rulesetsTotal": rsStat.Total,
				"externalProxy": extProxy,
				"lastCheckAt":   checkAt,
				"lastCheckOk":   checkOk,
			}
			for k, v := range svc.openCodeStatusFields() {
				statusMap[k] = v
			}
			return statusMap
		},
		Logs: func(since uint64) map[string]any {
			entries, seq := svc.logs.Since(since)
			return map[string]any{"seq": seq, "lines": entries}
		},
		ToggleCtx: func(ctx context.Context) (bool, error) {
			ctx, cancel := svc.withStopContext(ctx)
			defer cancel()
			return svc.togglePauseCtx(ctx)
		},
		ReloadCtx: func(ctx context.Context) error {
			ctx, cancel := svc.withStopContext(ctx)
			defer cancel()
			return svc.reloadConfigCtx(ctx)
		},
		RecheckCtx: func(ctx context.Context) error {
			ctx, cancel := svc.withStopContext(ctx)
			defer cancel()
			return svc.failoverOrRepickCtx(ctx)
		},
		SwitchCtx: func(ctx context.Context, endpointURL string, pinned bool) (string, error) {
			ctx, cancel := svc.withStopContext(ctx)
			defer cancel()
			return svc.switchNodeCtx(ctx, endpointURL, pinned)
		},
		ResetOpenCodeCtx: func(ctx context.Context) (map[string]any, error) {
			ctx, cancel := svc.withStopContext(ctx)
			defer cancel()
			return svc.resetOpenCodeLimitCtx(ctx)
		},
		Stop: func() {
			svc.logf("INFO", "Остановка службы трея GravProxy")
			svc.shutdown()
		},
	})
	svc.pacSrv.SetCustomDomains(pacCustomDomainsForConfig(cfg))
	if err := svc.pacSrv.Start(); err != nil {
		svc.logf("ERR", "Ошибка PAC-сервера :%d: %v", cfg.PACPort, err)
	} else {
		svc.pacSrvStarted.Store(true)
		svc.logf("INFO", "Служба трея GravProxy v%s запущена (прокси :%d, PAC :%d)", config.AppVersion, cfg.ProxyPort, svc.activePACPort())
	}
	// LIFO order: markStopping -> pacSrv.Stop -> ocMgr.Stop/mgr.Stop -> restoreSystemPACOnExit -> CloseHandle(hMut).
	defer svc.restoreSystemPACOnExit()
	defer func() {
		if svc.ocMgr != nil {
			svc.ocMgr.Stop()
		}
	}()
	defer svc.mgr.Stop()
	defer svc.pacSrv.Stop()
	defer svc.markStopping()

	return svc.runMessageLoop(icoPath, func() {
		svc.startBackgroundWorkers()
	})
}

func (s *Service) runStartupProxy(ctx context.Context) {
	if s.isStopping() {
		return
	}
	if err := s.acquireRecover(ctx); err != nil {
		return
	}
	if s.isStopping() {
		s.releaseRecover()
		return
	}
	if s.paused.Load() {
		s.releaseRecover()
		s.syncStoppedState("Приостановлено")
		s.logf("INFO", "Автозапуск прокси пропущен — служба поставлена на паузу")
		return
	}
	err := s.startProxyFromConfigLockedCtx(ctx)
	s.releaseRecover()
	if err != nil {
		if !s.isStopping() && !s.paused.Load() {
			s.setActiveInfo("Ошибка старта: " + err.Error())
			s.updateTrayTooltip("GravProxy v" + config.AppVersion + " · Ошибка старта")
			s.logf("ERR", "Ошибка запуска прокси: %v", err)
		}
		return
	}
	s.ensureBrowserPAC()
}

func (s *Service) startBackgroundWorkers() {
	if s.isStopping() {
		return
	}
	go func() {
		ctx, cancel := s.stopContext()
		defer cancel()
		s.runStartupProxy(ctx)
		if s.isStopping() {
			return
		}
		startCheckDelay := 2 * time.Second
		if s.mgr != nil && s.mgr.TUNActive() {
			startCheckDelay = 5 * time.Second
		}
		s.registerTimer(time.AfterFunc(startCheckDelay, func() {
			if s.isStopping() {
				return
			}
			if !s.paused.Load() && s.mgr != nil && s.mgr.Running() {
				s.recoverProxy("Стартовая проверка узла")
			}
		}))
		s.registerTimer(time.AfterFunc(4*time.Second, func() {
			if s.isStopping() {
				return
			}
			s.syncRuleSetsIfNeeded(false)
		}))
		s.registerTimer(time.AfterFunc(12*time.Second, func() {
			if s.isStopping() {
				return
			}
			s.autoVerifyStreamStability()
		}))
	}()

	go s.backgroundLoop()
}

func (s *Service) registerTimer(t *time.Timer) {
	if t == nil {
		return
	}
	if s.isStopping() {
		t.Stop()
		return
	}
	s.mu.Lock()
	if s.isStopping() {
		s.mu.Unlock()
		t.Stop()
		return
	}
	s.startupTimers = append(s.startupTimers, t)
	s.mu.Unlock()
}

func (s *Service) stopAllTimers() {
	s.mu.Lock()
	timers := s.startupTimers
	s.startupTimers = nil
	s.mu.Unlock()
	for _, t := range timers {
		if t != nil {
			t.Stop()
		}
	}
}

func (s *Service) markStopping() {
	if s == nil {
		return
	}
	if s.stopCh != nil {
		s.stopOnce.Do(func() {
			close(s.stopCh)
		})
	}
	s.stopAllTimers()
}

func (s *Service) withStopContext(parent context.Context) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	if s == nil || s.stopCh == nil {
		return ctx, cancel
	}
	select {
	case <-s.stopCh:
		cancel()
		return ctx, cancel
	default:
	}
	go func() {
		select {
		case <-s.stopCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

func (s *Service) stopContext() (context.Context, context.CancelFunc) {
	return s.withStopContext(context.Background())
}

func (s *Service) stopContextWithTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	if s == nil || s.stopCh == nil {
		return ctx, cancel
	}
	select {
	case <-s.stopCh:
		cancel()
		return ctx, cancel
	default:
	}
	go func() {
		select {
		case <-s.stopCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

func (s *Service) activePACPort() int {
	if s.pacSrv != nil {
		if p := s.pacSrv.Port(); p > 0 {
			return p
		}
	}
	s.mu.Lock()
	p := s.cfg.PACPort
	s.mu.Unlock()
	return p
}

func (s *Service) querySystemPACState(pacPort int) pac.SystemPACState {
	if s.querySystemPACFn != nil {
		return s.querySystemPACFn(pacPort)
	}
	return pac.QuerySystemPACState(pacPort)
}

func (s *Service) ensureSystemPAC(pacURL, dataDir string, pacPort int) (bool, error) {
	if s.ensureSystemPACFn != nil {
		return s.ensureSystemPACFn(pacURL, dataDir, pacPort)
	}
	return pac.EnsureSystemPAC(pacURL, dataDir, pacPort)
}

func (s *Service) restoreSystemPAC(dataDir string, pacPort int) error {
	if s.restoreSystemPACFn != nil {
		return s.restoreSystemPACFn(dataDir, pacPort)
	}
	return pac.RestoreSystemPAC(dataDir, pacPort)
}

func (s *Service) initRecoverSem() chan struct{} {
	s.recoverSemOnce.Do(func() {
		if s.recoverSem == nil {
			s.recoverSem = make(chan struct{}, 1)
		}
	})
	return s.recoverSem
}

func (s *Service) acquireRecover(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	sem := s.initRecoverSem()
	// Recheck ctx.Err() after select so an already-canceled ctx never steals an open slot.
	select {
	case sem <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-sem
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Service) tryAcquireRecover() bool {
	sem := s.initRecoverSem()
	select {
	case sem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *Service) releaseRecover() {
	sem := s.initRecoverSem()
	<-sem
}

func (s *Service) isProcessElevated() bool {
	if s.isElevatedFn != nil {
		return s.isElevatedFn()
	}
	return patcher.IsProcessElevated()
}

func (s *Service) checkUpdateElevation(curExe string, elevated bool) error {
	if s.checkUpdateElevFn != nil {
		return s.checkUpdateElevFn(curExe, elevated)
	}
	return patcher.CheckUpdateElevation(curExe, elevated)
}

func (s *Service) activePhysicalIface() string {
	if s.activePhysIfaceFn != nil {
		return s.activePhysIfaceFn()
	}
	if s.mgr == nil {
		return ""
	}
	return s.mgr.ActivePhysicalIface()
}

func (s *Service) defaultPhysicalIface() string {
	if s.defaultPhysIfaceFn != nil {
		return s.defaultPhysIfaceFn()
	}
	return engine.DefaultPhysicalInterfaceName()
}

func (s *Service) isTUNActive() bool {
	if s.tunActiveFn != nil {
		return s.tunActiveFn()
	}
	return s.mgr != nil && s.mgr.TUNActive()
}

func (s *Service) postRestartWait() time.Duration {
	if s.postRestartDelay > 0 {
		return s.postRestartDelay
	}
	return 1500 * time.Millisecond
}

func (s *Service) recordProxyCheck(ok bool) {
	s.mu.Lock()
	s.lastCheckAt = time.Now().Format("15:04:05")
	s.lastCheckOk = ok
	s.mu.Unlock()
}

func (s *Service) waitForPhysicalInternet(ctx context.Context) bool {
	attempts := s.wakeInternetWaitAttempts
	if attempts <= 0 {
		attempts = 8
	}
	interval := s.wakeInternetWaitInterval
	if interval <= 0 {
		interval = 1500 * time.Millisecond
	}
	for i := 0; i < attempts; i++ {
		if s.isStopping() || s.paused.Load() || ctx.Err() != nil {
			return false
		}
		probeCtx, probeCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		up := s.checkInternet(probeCtx)
		probeCancel()
		if up {
			return true
		}
		if i+1 < attempts {
			if s.waitOrStopped(interval) || s.paused.Load() || ctx.Err() != nil {
				return false
			}
		}
	}
	return false
}

func (s *Service) restoreSystemPACOnExit() {
	if s == nil {
		return
	}
	s.pacRestoreOnce.Do(func() {
		s.pacMu.Lock()
		defer s.pacMu.Unlock()
		s.mu.Lock()
		dataDir := s.dataDir
		s.mu.Unlock()
		pacPort := s.activePACPort()
		if dataDir != "" {
			if err := s.restoreSystemPAC(dataDir, pacPort); err != nil {
				s.logf("WARN", "Не удалось восстановить системный PAC при выходе: %v", err)
			}
		}
	})
}

func (s *Service) loadConfig() (config.Config, error) {
	if s.loadConfigFn != nil {
		return s.loadConfigFn()
	}
	if strings.TrimSpace(s.dataDir) != "" {
		return config.LoadFromDir(s.dataDir)
	}
	c, _, err := config.Load()
	return c, err
}

func (s *Service) persistConfigPatch(mutate func(c *config.Config)) config.Config {
	s.mu.Lock()
	mutate(&s.cfg)
	memCfg := s.cfg
	dataDir := s.dataDir
	s.mu.Unlock()

	if dataDir == "" {
		return memCfg
	}

	cfgPath := filepath.Join(dataDir, config.ConfigFileName)
	var diskCfg config.Config
	_, statErr := os.Stat(cfgPath)
	switch {
	case statErr == nil:
		loaded, err := config.LoadFromDir(dataDir)
		if err != nil {
			s.logf("WARN", "Не удалось прочитать конфигурацию с диска (%v) — запись патча пропущена", err)
			return memCfg
		}
		diskCfg = loaded
		mutate(&diskCfg)
	case errors.Is(statErr, os.ErrNotExist):
		diskCfg = memCfg
	default:
		s.logf("WARN", "Не удалось проверить конфигурацию на диске (%v) — запись патча пропущена", statErr)
		return memCfg
	}

	if err := config.SaveToDir(dataDir, diskCfg); err != nil {
		s.logf("WARN", "Не удалось сохранить патч конфигурации: %v", err)
	}
	return memCfg
}

func (s *Service) reloadConfigCtx(ctx context.Context) error {
	ctx, cancel := s.withStopContext(ctx)
	defer cancel()
	if err := s.acquireRecover(ctx); err != nil {
		return err
	}
	defer s.releaseRecover()
	if err := ctx.Err(); err != nil {
		return err
	}
	s.logf("INFO", "Перезагрузка конфигурации прокси...")
	c, err := s.loadConfig()
	if err != nil {
		s.logf("ERR", "Ошибка чтения конфигурации: %v", err)
		return err
	}
	s.mu.Lock()
	prevPACMode := s.cfg.PACMode
	s.cfg = c
	s.failedNodes = make(map[string]time.Time)
	s.recoverFailures = 0
	s.lastRecoverFail = time.Time{}
	s.mu.Unlock()

	shouldRestoreSystemPAC := prevPACMode == "system" &&
		(c.PACMode != "system" || !c.Components.BrowserPAC || isBrowserPACCoveredByTUN(c))
	if shouldRestoreSystemPAC && s.dataDir != "" {
		pacPort := s.activePACPort()
		s.pacMu.Lock()
		_ = s.restoreSystemPAC(s.dataDir, pacPort)
		s.pacMu.Unlock()
	}
	if s.paused.Load() {
		if s.pacSrv != nil {
			s.pacSrv.SetProxyPort(c.ProxyPort)
			s.pacSrv.SetCustomDomains(pacCustomDomainsForConfig(c))
		}
		s.stopOpenCodeEngine()
		s.logf("INFO", "Конфигурация обновлена (прокси остаётся на паузе)")
		return nil
	}
	if err := s.startProxyFromConfigLockedCtx(ctx); err != nil {
		s.logf("ERR", "Ошибка перезагрузки: %v", err)
		return err
	}
	s.ensureOpenCodeEngineCtx(ctx, c)
	if s.pacSrv != nil {
		port := c.ProxyPort
		if s.mgr != nil {
			if _, activePort, running, _ := s.mgr.Active(); running && activePort > 0 {
				port = activePort
			}
		}
		s.pacSrv.SetProxyPort(port)
		s.pacSrv.SetCustomDomains(pacCustomDomainsForConfig(c))
	}
	s.ensureBrowserPAC()
	return nil
}

func isBrowserPACCoveredByTUN(c config.Config) bool {
	return c.Components.VPNTun && c.Mode != "smartdns"
}

func pacCustomDomainsForConfig(c config.Config) []string {
	if !c.Components.YouTubePAC || c.Mode == "smartdns" || isBrowserPACCoveredByTUN(c) {
		return nil
	}
	return pac.CustomDomainsForConfig(c.Components.YouTubePAC)
}

func (s *Service) logf(level, format string, args ...any) {
	if s == nil || s.logs == nil {
		return
	}
	s.logs.Add(level, fmt.Sprintf(format, args...))
}

func (s *Service) detectVPN() string {
	if s.detectVPNFn != nil {
		return s.detectVPNFn()
	}
	return detectExternalVPNTunnel()
}

func (s *Service) checkDirectVPN(ctx context.Context) (bool, string) {
	if s.checkDirectVPNFn != nil {
		return s.checkDirectVPNFn(ctx)
	}
	return checkDirectVPNRoute(ctx)
}

func (s *Service) checkProxyCtx(ctx context.Context, port int) (bool, int, string) {
	if s.checkProxyFn != nil {
		return s.checkProxyFn(port)
	}
	return quickProxyCheck(ctx, port)
}

func (s *Service) checkInternet(ctx context.Context) bool {
	if s.checkInternetFn != nil {
		return s.checkInternetFn(ctx)
	}
	return engine.CheckPhysicalInternet(ctx)
}

func (s *Service) waitOrStopped(d time.Duration) bool {
	if d <= 0 {
		return false
	}
	t := time.NewTimer(d)
	defer t.Stop()
	if s.stopCh == nil {
		<-t.C
		return false
	}
	select {
	case <-s.stopCh:
		return true
	case <-t.C:
		return false
	}
}

func (s *Service) directVPNEndpoint() (happ.Endpoint, string, bool) {
	ctx, cancel := s.stopContext()
	defer cancel()
	return s.directVPNEndpointCtx(ctx)
}

func (s *Service) directVPNEndpointCtx(parentCtx context.Context) (happ.Endpoint, string, bool) {
	parentCtx, stopCancel := s.withStopContext(parentCtx)
	defer stopCancel()
	if s.activeFailedNodes()["direct://system-vpn"] {
		return happ.Endpoint{}, "", false
	}
	vpnName := strings.TrimSpace(s.detectVPN())
	if vpnName == "" {
		return happ.Endpoint{}, "", false
	}
	ctx, cancel := context.WithTimeout(parentCtx, 7*time.Second)
	defer cancel()
	ok, detail := s.checkDirectVPN(ctx)
	if !ok {
		return happ.Endpoint{}, detail, false
	}
	return happ.Endpoint{
		Kind: happ.KindDirect,
		Raw:  "direct://system-vpn",
		Name: vpnName,
	}, detail, true
}

func (s *Service) vpnOptionsForConfig(c config.Config) engine.VPNOptions {
	if !c.Components.VPNTun || c.Mode == "smartdns" {
		return engine.VPNOptions{}
	}
	return engine.VPNOptions{
		Enabled:       true,
		Mode:          engine.NormalizeVPNMode(c.VPNMode),
		DataDir:       s.dataDir,
		InterfaceName: engine.DefaultTUNInterfaceName,
	}
}

func (s *Service) isStopping() bool {
	if s == nil || s.stopCh == nil {
		return false
	}
	select {
	case <-s.stopCh:
		return true
	default:
		return false
	}
}

func (s *Service) syncStoppedState(statusText string) {
	if s.mgr != nil && s.mgr.Running() {
		return
	}
	if strings.TrimSpace(statusText) == "" {
		statusText = "Остановлено"
	}
	s.setActiveInfo(statusText)
	s.updateTrayTooltip("GravProxy v" + config.AppVersion + " · " + statusText)
}

func (s *Service) currentTooltip() string {
	s.mu.Lock()
	info := strings.TrimSpace(s.activeInfo)
	s.mu.Unlock()
	base := "GravProxy v" + config.AppVersion
	if info == "" {
		return base
	}
	return base + " · " + info
}

func (s *Service) startEngineWithPolicy(ep happ.Endpoint, c config.Config) error {
	ctx, cancel := s.stopContext()
	defer cancel()
	return s.startEngineWithPolicyCtx(ctx, ep, c)
}

func (s *Service) startEngineWithPolicyCtx(ctx context.Context, ep happ.Endpoint, c config.Config) error {
	ctx, cancel := s.withStopContext(ctx)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.isStopping() {
		return fmt.Errorf("service stopping")
	}
	vpnOpts := s.vpnOptionsForConfig(c)
	if s.startEngineFn != nil {
		if err := s.startEngineFn(ep, c.ProxyPort, vpnOpts); err != nil {
			return err
		}
		if s.isStopping() || ctx.Err() != nil {
			if s.mgr != nil {
				s.mgr.Stop()
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			return fmt.Errorf("service stopping")
		}
		return nil
	}
	var err error
	if !vpnOpts.Enabled || ep.Kind == happ.KindDirect || ep.Kind == happ.KindSmartDNS {
		err = s.mgr.StartContext(ctx, ep, c.ProxyPort)
	} else if !s.isProcessElevated() {
		s.logf("WARN", "Режим VPN (TUN) требует прав администратора — запущен обычный прокси 127.0.0.1:%d (нажмите «Обновить» или выберите в трее «Включить VPN с UAC»)", c.ProxyPort)
		err = s.mgr.StartContext(ctx, ep, c.ProxyPort)
	} else if tunErr := s.mgr.StartWithOptionsContext(ctx, ep, c.ProxyPort, vpnOpts); tunErr != nil {
		if s.isStopping() || ctx.Err() != nil {
			if err := ctx.Err(); err != nil {
				return err
			}
			return fmt.Errorf("service stopping")
		}
		s.logf("WARN", "Не удалось поднять TUN-адаптер (%v) — откат на обычный прокси 127.0.0.1:%d", tunErr, c.ProxyPort)
		err = s.mgr.StartContext(ctx, ep, c.ProxyPort)
	}
	if err != nil {
		return err
	}
	if s.isStopping() || ctx.Err() != nil {
		s.mgr.Stop()
		if err := ctx.Err(); err != nil {
			return err
		}
		return fmt.Errorf("service stopping")
	}
	return nil
}

func (s *Service) tunSuffix(c config.Config) string {
	if !s.isTUNActive() {
		return ""
	}
	if engine.NormalizeVPNMode(c.VPNMode) == engine.VPNModeGlobal {
		return " + TUN VPN (Весь мир)"
	}
	return " + TUN VPN (РФ)"
}

func (s *Service) syncRuleSetsIfNeeded(force bool) {
	if s.isStopping() {
		return
	}
	s.mu.Lock()
	c := s.cfg
	s.mu.Unlock()
	if !c.Components.VPNTun || c.Mode == "smartdns" {
		return
	}
	if !s.rulesetInFlight.CompareAndSwap(false, true) {
		return
	}
	defer s.rulesetInFlight.Store(false)

	proxyURL := ""
	if s.mgr != nil && s.mgr.Running() && !s.paused.Load() {
		proxyURL = fmt.Sprintf("http://127.0.0.1:%d", c.ProxyPort)
	}
	ctx, cancel := s.stopContextWithTimeout(45 * time.Second)
	defer cancel()
	sum := engine.EnsureRuleSets(ctx, s.dataDir, proxyURL, force)
	if s.isStopping() {
		return
	}
	if sum.Updated > 0 {
		s.logf("NET", "Списки маршрутизации VPN обновлены: %d/%d (.srs готовы: %d/%d)", sum.Updated, sum.Total, sum.Ready, sum.Total)
		lockCtx, lockCancel := s.stopContext()
		defer lockCancel()
		if err := s.acquireRecover(lockCtx); err != nil {
			return
		}
		defer s.releaseRecover()
		if s.isStopping() || s.paused.Load() || s.mgr == nil || !s.mgr.TUNActive() {
			return
		}
		ep, _, running, _ := s.mgr.Active()
		s.mu.Lock()
		curCfg := s.cfg
		s.mu.Unlock()
		if running && curCfg.Components.VPNTun && curCfg.Mode != "smartdns" && (ep.Kind == happ.KindVLESS || ep.Kind == happ.KindUpstream) {
			if err := s.startEngineWithPolicyCtx(lockCtx, ep, curCfg); err == nil {
				info := ep.Summary() + s.tunSuffix(curCfg)
				s.setActiveInfo(info)
				s.updateTrayTooltip("GravProxy v" + config.AppVersion + " · " + info)
				if s.mgr.TUNActive() {
					s.logf("OK", "TUN-правила перезагружены с актуальными списками (%d/%d .srs)", sum.Ready, sum.Total)
				} else {
					s.ensureBrowserPAC()
					s.logf("WARN", "TUN не поднялся после обновления списков .srs — работа продолжена в режиме обычного прокси (%s)", info)
				}
			} else {
				s.syncStoppedState("Ошибка запуска")
			}
		}
	} else if force {
		s.logf("WARN", "Не удалось обновить списки .srs (готовы локально: %d/%d)", sum.Ready, sum.Total)
	}
}

func (s *Service) startProxyFromConfig() error {
	return s.startProxyFromConfigCtx(context.Background())
}

func (s *Service) startProxyFromConfigCtx(ctx context.Context) error {
	ctx, cancel := s.withStopContext(ctx)
	defer cancel()
	if err := s.acquireRecover(ctx); err != nil {
		return err
	}
	defer s.releaseRecover()
	return s.startProxyFromConfigLockedCtx(ctx)
}

func (s *Service) startProxyFromConfigLockedCtx(ctx context.Context) error {
	ctx, cancel := s.withStopContext(ctx)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.isStopping() {
		return fmt.Errorf("service stopping")
	}
	s.mu.Lock()
	c := s.cfg
	s.mu.Unlock()

	if (c.Mode == "vless" || c.Mode == "smartdns") && !c.Components.VPNTun {
		if ep, detail, ok := s.directVPNEndpointCtx(ctx); ok {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := s.startEngineWithPolicyCtx(ctx, ep, c); err == nil {
				s.paused.Store(false)
				s.setActiveInfo(ep.Summary())
				s.updateTrayTooltip("GravProxy v" + config.AppVersion + " · " + ep.Summary())
				s.logf("NET", "Обнаружен системный VPN (%s, %s) — включён прямой режим без двойного туннеля (127.0.0.1:%d)", ep.Name, detail, c.ProxyPort)
				s.ensureOpenCodeEngineCtx(ctx, c)
				return nil
			}
		}
	}

	ep, err := s.resolveEndpointForConfigCtx(ctx, c, "")
	if err != nil {
		s.syncStoppedState("Ошибка запуска")
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.startEngineWithPolicyCtx(ctx, ep, c); err != nil {
		s.syncStoppedState("Ошибка запуска")
		return err
	}
	s.paused.Store(false)
	if !c.PinnedNode && ep.Kind == happ.KindVLESS && ep.Raw != "" && ep.Raw != c.EndpointURL {
		c = s.persistConfigPatch(func(cfg *config.Config) {
			if !cfg.PinnedNode && cfg.Mode == "vless" {
				cfg.EndpointURL = ep.Raw
			}
		})
	}
	info := ep.Summary() + s.tunSuffix(c)
	s.setActiveInfo(info)
	s.updateTrayTooltip("GravProxy v" + config.AppVersion + " · " + info)
	if s.mgr != nil && s.mgr.TUNActive() {
		rs := engine.RuleSetsStatus(s.dataDir)
		s.logf("OK", "Прокси и TUN VPN запущены: %s (127.0.0.1:%d, списки .srs: %d/%d)", info, c.ProxyPort, rs.Ready, rs.Total)
	} else {
		s.logf("OK", "Прокси запущен: %s (127.0.0.1:%d)", ep.Summary(), c.ProxyPort)
	}
	s.ensureOpenCodeEngineCtx(ctx, c)
	return nil
}

func (s *Service) fetchSubscription(ctx context.Context, subURL string) happ.SubscriptionResult {
	if s.fetchSubFn != nil {
		return s.fetchSubFn(ctx, subURL)
	}
	return happ.FetchSubscriptionDetailed(ctx, subURL)
}

func (s *Service) probeVless(ctx context.Context, nodes []happ.Endpoint) ([]engine.VlessProbeResult, error) {
	if s.probeVlessFn != nil {
		return s.probeVlessFn(ctx, nodes)
	}
	return engine.ProbeVlessNodesCached(ctx, s.dataDir, nodes, false)
}

func (s *Service) probeSmartDNS(ctx context.Context, nodes []happ.Endpoint) ([]engine.SmartDNSProbeResult, error) {
	if s.probeSmartDNSFn != nil {
		return s.probeSmartDNSFn(ctx, nodes)
	}
	return engine.ProbeSmartDNS(ctx, nodes)
}

func (s *Service) resolveSmartDNSAuto(ctx context.Context, exclude string, failed map[string]bool) (happ.Endpoint, error) {
	excludeSet := make(map[string]bool, len(failed)+1)
	if trimmed := strings.TrimSpace(exclude); trimmed != "" {
		excludeSet[strings.ToLower(trimmed)] = true
	}
	for k := range failed {
		if trimmed := strings.TrimSpace(k); trimmed != "" {
			excludeSet[strings.ToLower(trimmed)] = true
		}
	}

	presets := happ.SmartDNSPresets()
	cands := make([]happ.Endpoint, 0, len(presets))
	for _, pr := range presets {
		if excludeSet[strings.ToLower(strings.TrimSpace(pr.URL))] {
			continue
		}
		ep, ok := happ.ParseSmartDNSURL(pr.URL)
		if !ok {
			continue
		}
		if excludeSet[strings.ToLower(strings.TrimSpace(ep.Raw))] {
			continue
		}
		cands = append(cands, ep)
	}
	if len(cands) == 0 {
		return happ.Endpoint{}, fmt.Errorf("все встроенные SmartDNS временно исключены")
	}

	results, err := s.probeSmartDNS(ctx, cands)
	if err != nil {
		return happ.Endpoint{}, err
	}
	var working []engine.SmartDNSProbeResult
	for _, r := range results {
		if r.Score >= 2 {
			working = append(working, r)
		}
	}
	if len(working) == 0 {
		for _, r := range results {
			if r.Score >= 1 {
				working = append(working, r)
			}
		}
	}
	sort.SliceStable(working, func(i, j int) bool {
		if working[i].Score != working[j].Score {
			return working[i].Score > working[j].Score
		}
		return working[i].LatencyMs < working[j].LatencyMs
	})
	if len(working) == 0 {
		var parts []string
		for _, r := range results {
			parts = append(parts, fmt.Sprintf("%s(AG=%v/NB=%v/Ant=%v)", r.Name, r.AgOk, r.NotebookOk, r.AnthOk))
		}
		return happ.Endpoint{}, fmt.Errorf("ни один из доступных SmartDNS не отвечает (%s)", strings.Join(parts, ", "))
	}
	return working[0].Endpoint, nil
}

func (s *Service) probeStability(ctx context.Context, nodes []happ.Endpoint, hold time.Duration) ([]engine.NodeStabilityRecord, error) {
	if s.probeStabilityFn != nil {
		return s.probeStabilityFn(ctx, nodes, hold)
	}
	return engine.ProbeIdleStability(ctx, nodes, hold, nil)
}

func (s *Service) switchNode(endpointURL string, pinned bool) (string, error) {
	return s.switchNodeCtx(context.Background(), endpointURL, pinned)
}

func (s *Service) switchNodeCtx(ctx context.Context, endpointURL string, pinned bool) (string, error) {
	ctx, cancel := s.withStopContext(ctx)
	defer cancel()
	if err := s.acquireRecover(ctx); err != nil {
		return "", err
	}
	defer s.releaseRecover()
	if err := ctx.Err(); err != nil {
		return "", err
	}

	s.mu.Lock()
	c := s.cfg
	s.mu.Unlock()
	prevMode := c.Mode

	var target happ.Endpoint
	saveSmartDNSURL := ""
	if pinned && strings.TrimSpace(endpointURL) != "" {
		ep, ok := happ.ParseProxyEndpointURL(endpointURL)
		if !ok {
			return "", fmt.Errorf("некорректный URL узла")
		}
		if ep.Kind == happ.KindSmartDNS {
			if ep.IsAuto {
				resolved, err := s.resolveSmartDNSAuto(ctx, "", nil)
				if err != nil {
					return "", err
				}
				target = resolved
				saveSmartDNSURL = "smartdns://auto"
			} else {
				target = ep
				saveSmartDNSURL = ep.Raw
			}
		} else {
			target = ep
		}
	} else {
		pinned = false
		s.clearFailedNodes()
		cLookup := c
		cLookup.PinnedNode = false
		if strings.TrimSpace(cLookup.SubscriptionURL) != "" {
			cLookup.EndpointURL = ""
		}
		ep, err := s.resolveEndpointForConfigCtx(ctx, cLookup, "")
		if err != nil {
			return "", err
		}
		target = ep
		if target.Kind == happ.KindSmartDNS {
			saveSmartDNSURL = strings.TrimSpace(c.SmartDNSURL)
			if saveSmartDNSURL == "" {
				saveSmartDNSURL = "smartdns://auto"
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return "", err
	}
	c.PinnedNode = pinned
	switch target.Kind {
	case happ.KindSmartDNS:
		c.Mode = "smartdns"
	case happ.KindUpstream:
		c.Mode = "upstream"
	case happ.KindVLESS:
		c.Mode = "vless"
	}
	if err := s.startEngineWithPolicyCtx(ctx, target, c); err != nil {
		s.syncStoppedState("Ошибка подключения")
		return "", err
	}
	s.paused.Store(false)
	updatedCfg := s.persistConfigPatch(func(cfg *config.Config) {
		cfg.PinnedNode = pinned
		switch target.Kind {
		case happ.KindSmartDNS:
			cfg.Mode = "smartdns"
			if saveSmartDNSURL != "" {
				cfg.SmartDNSURL = saveSmartDNSURL
			} else if target.Raw != "" {
				cfg.SmartDNSURL = target.Raw
			}
		case happ.KindUpstream:
			cfg.Mode = "upstream"
			cfg.EndpointURL = target.Raw
		case happ.KindVLESS:
			cfg.Mode = "vless"
			cfg.EndpointURL = target.Raw
		}
	})
	s.mu.Lock()
	s.failedNodes = make(map[string]time.Time)
	s.recoverFailures = 0
	s.lastRecoverFail = time.Time{}
	s.mu.Unlock()

	if prevMode == "smartdns" && updatedCfg.PACMode == "system" &&
		isBrowserPACCoveredByTUN(updatedCfg) &&
		s.dataDir != "" {
		pacPort := s.activePACPort()
		s.pacMu.Lock()
		_ = s.restoreSystemPAC(s.dataDir, pacPort)
		s.pacMu.Unlock()
	}

	if s.pacSrv != nil {
		s.pacSrv.SetCustomDomains(pacCustomDomainsForConfig(updatedCfg))
	}
	s.ensureBrowserPAC()

	info := target.Summary() + s.tunSuffix(updatedCfg)
	s.setActiveInfo(info)
	s.updateTrayTooltip("GravProxy v" + config.AppVersion + " · " + info)
	if updatedCfg.PinnedNode {
		s.logf("OK", "Выбран узел: %s", target.Summary())
	} else {
		s.logf("OK", "Автовыбор стабильного узла: %s", target.Summary())
	}
	return target.Summary(), nil
}

func (s *Service) autoVerifyStreamStability() {
	if s.isStopping() {
		return
	}
	if !s.stabilityInFlight.CompareAndSwap(false, true) {
		return
	}
	defer s.stabilityInFlight.Store(false)

	if s.paused.Load() || !s.mgr.Running() {
		return
	}
	s.mu.Lock()
	c := s.cfg
	s.mu.Unlock()
	if c.Mode != "vless" || c.PinnedNode {
		return
	}
	curEp, _, running, _ := s.mgr.Active()
	if !running || curEp.Kind != happ.KindVLESS {
		return
	}
	cache := engine.LoadStabilityCache(s.dataDir)
	curKey := engine.StabilityKey(curEp)
	if rec, ok := cache[curKey]; ok && rec.State == engine.StabilityStable {
		return
	}

	cands := []happ.Endpoint{curEp}
	seen := map[string]bool{curKey: true}
	if strings.TrimSpace(c.SubscriptionURL) != "" {
		subCtx, subCancel := s.stopContextWithTimeout(15 * time.Second)
		sub := s.fetchSubscription(subCtx, c.SubscriptionURL)
		subCancel()
		if s.isStopping() {
			return
		}
		if len(sub.Nodes) > 0 {
			ordered := engine.OrderNodesByStability(sub.Nodes, cache)
			for _, n := range ordered {
				if !happ.IsUsableNode(n) {
					continue
				}
				k := engine.StabilityKey(n)
				if seen[k] {
					continue
				}
				if rec, ok := cache[k]; ok && rec.State == engine.StabilityCut60s {
					continue
				}
				seen[k] = true
				cands = append(cands, n)
				if len(cands) >= 6 {
					break
				}
			}
		}
	}

	s.logf("NET", "Фоновая проверка стабильности долгих стримов (68с) для %d узлов...", len(cands))
	ctx, cancel := s.stopContextWithTimeout(95 * time.Second)
	defer cancel()

	recs, err := s.probeStability(ctx, cands, engine.DefaultIdleHold)
	if err != nil || len(recs) == 0 || s.isStopping() {
		return
	}
	merged, _ := engine.MergeStabilityCache(s.dataDir, recs)

	recByKey := make(map[string]engine.NodeStabilityRecord, len(recs))
	for _, r := range recs {
		recByKey[r.Key] = r
	}
	curRec := recByKey[curKey]
	if curRec.State == engine.StabilityStable {
		s.logf("OK", "Текущий узел %s стабилен (>68с без обрыва, %d ms)", curEp.Summary(), curRec.RTT2Ms)
		return
	}

	var stableCands []happ.Endpoint
	for _, ep := range cands {
		k := engine.StabilityKey(ep)
		if k == curKey {
			continue
		}
		if r, ok := recByKey[k]; ok && r.State == engine.StabilityStable {
			stableCands = append(stableCands, ep)
		}
	}
	if len(stableCands) == 0 {
		if curRec.State == engine.StabilityCut60s {
			s.logf("WARN", "Узел %s обрывает тихие соединения (%s); альтернатив без 60с-обрыва в выборке не найдено", curEp.Summary(), curRec.Detail)
		}
		return
	}

	geoCtx, geoCancel := s.stopContextWithTimeout(20 * time.Second)
	probes, pErr := s.probeVless(geoCtx, stableCands)
	geoCancel()
	if s.isStopping() {
		return
	}
	var best happ.Endpoint
	if pErr == nil && len(probes) > 0 {
		engine.ApplyStabilityAndSort(probes, merged)
		for _, p := range probes {
			if p.Reachable && p.GoogleClean {
				best = p.Endpoint
				break
			}
		}
	}
	if best.Raw == "" {
		return
	}

	lockCtx, lockCancel := s.stopContext()
	defer lockCancel()
	if err := s.acquireRecover(lockCtx); err != nil {
		return
	}
	defer s.releaseRecover()
	if s.isStopping() || s.paused.Load() || !s.mgr.Running() {
		return
	}
	s.mu.Lock()
	curCfg := s.cfg
	s.mu.Unlock()
	if curCfg.PinnedNode || curCfg.Mode != "vless" {
		return
	}
	nowEp, _, _, _ := s.mgr.Active()
	if engine.StabilityKey(nowEp) != curKey {
		return
	}

	if err := s.startEngineWithPolicyCtx(lockCtx, best, curCfg); err != nil {
		s.syncStoppedState("Ошибка подключения")
		s.logf("WARN", "Не удалось перейти на стабильный узел %s: %v", best.Summary(), err)
		return
	}
	updatedCfg := s.persistConfigPatch(func(cfg *config.Config) {
		if !cfg.PinnedNode && cfg.Mode == "vless" {
			cfg.EndpointURL = best.Raw
		}
	})
	info := best.Summary() + s.tunSuffix(updatedCfg)
	s.setActiveInfo(info)
	s.updateTrayTooltip("GravProxy v" + config.AppVersion + " · " + info)
	s.showBalloon("Выбран стабильный узел", best.Summary())
	s.logf("OK", "Автопереключение на стабильный узел без 60с-обрыва: %s (вместо %s: %s)", best.Summary(), curEp.Summary(), curRec.Detail)
}

func (s *Service) findHapp() happ.HappDiscovery {
	if s.findHappFn != nil {
		return s.findHappFn()
	}
	return happ.FindHappConfig()
}

func (s *Service) pruneFailedNodesLocked(now time.Time) {
	for k, ts := range s.failedNodes {
		if now.Sub(ts) >= failedNodeTTL {
			delete(s.failedNodes, k)
		}
	}
}

func (s *Service) markNodeFailed(raw string) {
	key := strings.TrimSpace(raw)
	if key == "" {
		return
	}
	now := time.Now()
	s.mu.Lock()
	if s.failedNodes == nil {
		s.failedNodes = make(map[string]time.Time)
	}
	s.pruneFailedNodesLocked(now)
	s.failedNodes[key] = now
	s.mu.Unlock()
}

func (s *Service) clearFailedNodes() {
	s.mu.Lock()
	s.failedNodes = make(map[string]time.Time)
	s.mu.Unlock()
}

func (s *Service) activeFailedNodes() map[string]bool {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.failedNodes) == 0 {
		return nil
	}
	s.pruneFailedNodesLocked(now)
	if len(s.failedNodes) == 0 {
		return nil
	}
	out := make(map[string]bool, len(s.failedNodes))
	for k := range s.failedNodes {
		out[k] = true
	}
	return out
}

func (s *Service) resetRecoverBackoff() {
	s.mu.Lock()
	s.recoverFailures = 0
	s.lastRecoverFail = time.Time{}
	s.mu.Unlock()
}

func (s *Service) recordRecoverFailure() {
	s.mu.Lock()
	s.recoverFailures++
	s.lastRecoverFail = time.Now()
	s.mu.Unlock()
}

func recoverBackoff(failures int) time.Duration {
	if failures <= 0 {
		return 0
	}
	d := 15 * time.Second
	for i := 1; i < failures && d < 120*time.Second; i++ {
		d *= 2
	}
	if d > 120*time.Second {
		d = 120 * time.Second
	}
	return d
}

func (s *Service) resolveEndpointForConfig(c config.Config, exclude string) (happ.Endpoint, error) {
	return s.resolveEndpointForConfigCtx(context.Background(), c, exclude)
}

func (s *Service) resolveEndpointForConfigCtx(parentCtx context.Context, c config.Config, exclude string) (happ.Endpoint, error) {
	parentCtx, stopCancel := s.withStopContext(parentCtx)
	defer stopCancel()
	ctx, cancel := context.WithTimeout(parentCtx, 30*time.Second)
	defer cancel()

	failed := s.activeFailedNodes()
	isExcluded := func(raw string) bool {
		r := strings.TrimSpace(raw)
		if r == "" {
			return false
		}
		if exclude != "" && r == exclude {
			return true
		}
		return failed[r]
	}

	switch c.Mode {
	case "smartdns":
		raw := strings.TrimSpace(c.SmartDNSURL)
		if raw == "" || strings.EqualFold(raw, "smartdns://auto") {
			return s.resolveSmartDNSAuto(ctx, exclude, failed)
		}
		ep, ok := happ.ParseSmartDNSURL(raw)
		if !ok {
			return happ.Endpoint{}, fmt.Errorf("некорректный адрес SmartDNS: %s", raw)
		}
		if ep.IsAuto {
			return s.resolveSmartDNSAuto(ctx, exclude, failed)
		}
		if isExcluded(ep.Raw) {
			return happ.Endpoint{}, fmt.Errorf("узел SmartDNS временно исключён: %s", ep.Summary())
		}
		return ep, nil

	case "upstream":
		ep, ok := happ.ParseUpstreamProxyURL(c.EndpointURL)
		if !ok {
			return happ.Endpoint{}, fmt.Errorf("некорректный адрес upstream-прокси")
		}
		if isExcluded(ep.Raw) {
			return happ.Endpoint{}, fmt.Errorf("upstream-прокси временно исключён: %s", ep.Summary())
		}
		return ep, nil

	default:
		if exclude == "" && strings.TrimSpace(c.EndpointURL) != "" {
			if ep, ok := happ.ParseProxyEndpointURL(c.EndpointURL); ok && !failed[ep.Raw] {
				skipCut := !c.PinnedNode && strings.TrimSpace(c.SubscriptionURL) != "" &&
					engine.LoadStabilityCache(s.dataDir)[engine.StabilityKey(ep)].State == engine.StabilityCut60s
				if !skipCut {
					return ep, nil
				}
			}
		}
		if strings.TrimSpace(c.SubscriptionURL) != "" {
			sub := s.fetchSubscription(ctx, c.SubscriptionURL)
			if len(sub.Nodes) > 0 {
				probes, err := s.probeVless(ctx, sub.Nodes)
				if err == nil && len(probes) > 0 {
					var chosen *engine.VlessProbeResult
					for i := range probes {
						if !probes[i].Reachable {
							continue
						}
						if !isExcluded(probes[i].Endpoint.Raw) {
							chosen = &probes[i]
							break
						}
					}
					if chosen != nil {
						if err := ctx.Err(); err != nil {
							return happ.Endpoint{}, err
						}
						if s.logs != nil && exclude != "" {
							s.logf("INFO", "Подобран кандидат %s (%s, %d ms, clean=%v)", chosen.Endpoint.Summary(), chosen.Country, chosen.LatencyMs, chosen.GoogleClean)
						}
						return chosen.Endpoint, nil
					}
				}
			}
			disc := s.findHapp()
			if disc.EndpointURL != "" {
				if ep, ok := happ.ParseVlessURL(disc.EndpointURL); ok && !isExcluded(ep.Raw) {
					return ep, nil
				}
			}
			if len(sub.Nodes) == 0 && sub.Error != "" {
				return happ.Endpoint{}, fmt.Errorf("не удалось загрузить подписку: %s", sub.Error)
			}
			return happ.Endpoint{}, fmt.Errorf("нет доступных узлов (проверено %d)", len(sub.Nodes))
		}
		disc := s.findHapp()
		if disc.EndpointURL != "" {
			if ep, ok := happ.ParseVlessURL(disc.EndpointURL); ok && !isExcluded(ep.Raw) {
				return ep, nil
			}
		}
		if disc.SubURL != "" {
			sub := s.fetchSubscription(ctx, disc.SubURL)
			if len(sub.Nodes) > 0 {
				if probes, err := s.probeVless(ctx, sub.Nodes); err == nil && len(probes) > 0 {
					for i := range probes {
						if probes[i].Reachable && !isExcluded(probes[i].Endpoint.Raw) {
							return probes[i].Endpoint, nil
						}
					}
				}
			}
		}
		return happ.Endpoint{}, fmt.Errorf("VLESS/SmartDNS конфигурация не задана")
	}
}

func (s *Service) failoverOrRepick() error {
	return s.failoverOrRepickCtx(context.Background())
}

func (s *Service) failoverOrRepickCtx(ctx context.Context) error {
	ctx, cancel := s.withStopContext(ctx)
	defer cancel()
	if err := s.acquireRecover(ctx); err != nil {
		return err
	}
	defer s.releaseRecover()
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := s.failoverOrRepickLockedCtx(ctx, "", true, true)
	if err == nil {
		s.resetRecoverBackoff()
	}
	return err
}

func (s *Service) failoverOrRepickLockedCtx(ctx context.Context, explicitExclude string, allowUnpause bool, banDirectVPN bool) (bool, error) {
	ctx, cancel := s.withStopContext(ctx)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !allowUnpause && (s.isStopping() || s.paused.Load()) {
		return false, fmt.Errorf("service paused or stopping")
	}
	exclude := strings.TrimSpace(explicitExclude)
	if exclude == "" && s.mgr != nil {
		ep, _, _, _ := s.mgr.Active()
		exclude = ep.Raw
	}
	if exclude != "" && exclude != "direct://system-vpn" {
		s.markNodeFailed(exclude)
	}
	s.mu.Lock()
	c := s.cfg
	s.mu.Unlock()

	cLookup := c
	cLookup.PinnedNode = false

	s.logf("INFO", "Подбор рабочего узла...")
	nextEp, err := s.resolveEndpointForConfigCtx(ctx, cLookup, exclude)
	reusedOriginal := false
	if err != nil && ctx.Err() == nil {
		hasConfiguredSource := strings.TrimSpace(c.EndpointURL) != "" ||
			strings.TrimSpace(c.SubscriptionURL) != "" ||
			c.Mode == "smartdns"
		if hasConfiguredSource && (exclude != "" || len(s.activeFailedNodes()) > 0) {
			s.clearFailedNodes()
			s.logf("WARN", "Нет альтернативных узлов — сбрасываю список сбоев и повторяю запуск исходного узла...")
			nextEp, err = s.resolveEndpointForConfigCtx(ctx, cLookup, "")
			if err == nil {
				reusedOriginal = true
			}
		}
	}
	if err != nil {
		s.syncStoppedState("Нет доступных узлов")
		s.logf("ERR", "Не удалось подобрать узел: %v", err)
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !allowUnpause && (s.isStopping() || s.paused.Load()) {
		return false, fmt.Errorf("service paused or stopping")
	}
	if err := s.startEngineWithPolicyCtx(ctx, nextEp, c); err != nil {
		if nextEp.Raw != "" && nextEp.Raw != "direct://system-vpn" {
			s.markNodeFailed(nextEp.Raw)
		}
		s.syncStoppedState("Ошибка подключения")
		s.logf("ERR", "Ошибка запуска узла %s: %v", nextEp.Summary(), err)
		return reusedOriginal, err
	}
	if allowUnpause {
		s.paused.Store(false)
	}
	if banDirectVPN && exclude == "direct://system-vpn" && nextEp.Kind != happ.KindDirect {
		s.markNodeFailed("direct://system-vpn")
		s.mu.Lock()
		s.lastVPNProbeAt = time.Now()
		s.mu.Unlock()
	}

	switchedAway := exclude != "" && nextEp.Raw != exclude
	updatedCfg := s.persistConfigPatch(func(cfg *config.Config) {
		if switchedAway || (!reusedOriginal && allowUnpause) {
			cfg.PinnedNode = false
		}
		switch nextEp.Kind {
		case happ.KindVLESS:
			if nextEp.Raw != "" && !cfg.PinnedNode {
				cfg.EndpointURL = nextEp.Raw
			}
		case happ.KindUpstream:
			if nextEp.Raw != "" && !cfg.PinnedNode {
				cfg.EndpointURL = nextEp.Raw
			}
		}
	})
	if allowUnpause {
		s.ensureBrowserPAC()
	}

	info := nextEp.Summary() + s.tunSuffix(updatedCfg)
	s.setActiveInfo(info)
	s.updateTrayTooltip("GravProxy v" + config.AppVersion + " · " + info)
	s.showBalloon("GravProxy переключён", nextEp.Summary())
	s.logf("OK", "Активен узел: %s", nextEp.Summary())
	return reusedOriginal, nil
}

func (s *Service) togglePause() (bool, error) {
	return s.togglePauseCtx(context.Background())
}

func (s *Service) togglePauseCtx(ctx context.Context) (bool, error) {
	ctx, cancel := s.withStopContext(ctx)
	defer cancel()
	if err := s.acquireRecover(ctx); err != nil {
		return !s.paused.Load(), err
	}
	defer s.releaseRecover()
	if err := ctx.Err(); err != nil {
		return !s.paused.Load(), err
	}
	if s.paused.Load() {
		err := s.startProxyFromConfigLockedCtx(ctx)
		if err == nil {
			s.ensureBrowserPAC()
			s.logf("INFO", "Прокси возобновлён")
		} else {
			s.syncStoppedState("Приостановлено")
			s.logf("ERR", "Не удалось возобновить прокси: %v", err)
		}
		return err == nil, err
	}
	s.paused.Store(true)
	if s.mgr != nil {
		s.mgr.Stop()
	}
	s.stopOpenCodeEngine()
	s.setActiveInfo("Приостановлено")
	s.updateTrayTooltip("GravProxy v" + config.AppVersion + " · Приостановлено")
	s.logf("INFO", "Прокси приостановлен пользователем")
	return false, nil
}

func (s *Service) setPACStateOnce(state string, level, msg string) {
	s.mu.Lock()
	prev := s.lastPACState
	s.lastPACState = state
	s.mu.Unlock()
	if prev != state && msg != "" {
		s.logf(level, "%s", msg)
	}
}

func (s *Service) ensureBrowserPAC() bool {
	s.pacMu.Lock()
	defer s.pacMu.Unlock()

	if s.isStopping() || s.paused.Load() || s.mgr == nil || !s.mgr.Running() {
		return false
	}
	s.mu.Lock()
	c := s.cfg
	dataDir := s.dataDir
	s.mu.Unlock()
	// Do not fall back to System PAC when TUN is configured, even if TUN failed without UAC.
	if !c.Components.BrowserPAC || isBrowserPACCoveredByTUN(c) {
		s.setPACStateOnce("off", "", "")
		return false
	}
	if c.PACMode == "browser" {
		s.setPACStateOnce("browser", "PAC", "Browser PAC работает через флаги браузеров (без WinINet)")
		return false
	}
	if c.PACMode != "system" {
		s.setPACStateOnce("off", "", "")
		return false
	}
	if !s.pacSrvStarted.Load() {
		s.setPACStateOnce("pac_down", "WARN", "PAC-сервер не запущен — системный PAC не включается")
		return false
	}
	pacPort := s.activePACPort()
	st := s.querySystemPACState(pacPort)
	if st.ExternalProxyActive {
		s.setPACStateOnce("external", "PAC", "Обнаружен внешний системный прокси/VPN — PAC не перезаписывается")
		return false
	}
	if st.OurPACActive {
		s.setPACStateOnce("ok", "", "")
		return false
	}
	if s.isStopping() || s.paused.Load() || !s.mgr.Running() {
		return false
	}
	restored, err := s.ensureSystemPAC(pac.DefaultPACURL(pacPort), dataDir, pacPort)
	if err != nil {
		s.setPACStateOnce("err", "ERR", "Ошибка восстановления Browser PAC: "+err.Error())
		return false
	}
	if restored {
		s.setPACStateOnce("restored", "PAC", "Browser PAC восстановлен в WinINet")
		return true
	}
	return false
}

func (s *Service) recoverProxy(reason string) {
	if !s.tryAcquireRecover() {
		return
	}
	defer s.releaseRecover()

	if s.isStopping() || s.paused.Load() || s.mgr == nil {
		return
	}
	ctx, cancel := s.stopContext()
	defer cancel()

	s.mu.Lock()
	c := s.cfg
	fails := s.recoverFailures
	lastFail := s.lastRecoverFail
	lastVPNProbe := s.lastVPNProbeAt
	s.mu.Unlock()

	if !s.mgr.Running() {
		if strings.TrimSpace(c.EndpointURL) == "" && strings.TrimSpace(c.SubscriptionURL) == "" && c.Mode != "smartdns" {
			return
		}
		if backoff := recoverBackoff(fails); backoff > 0 && !lastFail.IsZero() && time.Since(lastFail) < backoff {
			return
		}
		netCtx, netCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		internetUp := s.checkInternet(netCtx)
		netCancel()
		if !internetUp || s.isStopping() || s.paused.Load() {
			return
		}
		s.logf("NET", "%s: движок остановлен — восстанавливаю подключение...", reason)
		if err := s.startProxyFromConfigLockedCtx(ctx); err != nil {
			reused, fErr := s.failoverOrRepickLockedCtx(ctx, "", false, false)
			if fErr != nil {
				s.recordRecoverFailure()
				s.syncStoppedState("Ошибка подключения")
				s.logf("ERR", "Восстановление не удалось: %v", fErr)
				return
			}
			if reused {
				s.recordRecoverFailure()
				return
			}
		}
		s.resetRecoverBackoff()
		return
	}

	curEp, _, _, _ := s.mgr.Active()
	if prevIface := strings.TrimSpace(s.activePhysicalIface()); prevIface != "" && curEp.Kind != "" {
		if curIface := strings.TrimSpace(s.defaultPhysicalIface()); curIface != "" && !strings.EqualFold(prevIface, curIface) {
			if backoff := recoverBackoff(fails); backoff > 0 && !lastFail.IsZero() && time.Since(lastFail) < backoff {
				return
			}
			s.logf("NET", "%s: смена физического адаптера TUN (%s → %s) — перезапуск текущего узла %s...", reason, prevIface, curIface, curEp.Summary())
			if err := s.startEngineWithPolicyCtx(ctx, curEp, c); err != nil {
				s.recordRecoverFailure()
				s.syncStoppedState("Ошибка подключения")
				s.logf("ERR", "Не удалось перепривязать TUN к %s: %v", curIface, err)
				return
			}
			info := curEp.Summary() + s.tunSuffix(c)
			s.setActiveInfo(info)
			s.updateTrayTooltip("GravProxy v" + config.AppVersion + " · " + info)
			if !s.isTUNActive() {
				s.ensureBrowserPAC()
			}
			s.resetRecoverBackoff()
			s.ensureOpenCodeEngineCtx(ctx, c)
			s.logf("OK", "TUN перепривязан к адаптеру %s (%s)", curIface, info)
			return
		}
	}

	vpnName := strings.TrimSpace(s.detectVPN())
	if curEp.Kind == happ.KindDirect && vpnName == "" {
		if backoff := recoverBackoff(fails); backoff > 0 && !lastFail.IsZero() && time.Since(lastFail) < backoff {
			return
		}
		s.logf("NET", "%s: системный VPN отключён — возврат на настроенный маршрут...", reason)
		if err := s.startProxyFromConfigLockedCtx(ctx); err != nil {
			reused, fErr := s.failoverOrRepickLockedCtx(ctx, "direct://system-vpn", false, false)
			if fErr != nil {
				s.recordRecoverFailure()
				s.syncStoppedState("Ошибка подключения")
				s.logf("ERR", "Не удалось вернуться на узел после отключения VPN: %v", fErr)
				return
			}
			if reused {
				s.recordRecoverFailure()
				return
			}
		}
		s.resetRecoverBackoff()
		return
	}
	if curEp.Kind != happ.KindDirect && vpnName != "" && !c.Components.VPNTun && (c.Mode == "vless" || c.Mode == "smartdns") {
		shouldProbeVPN := reason == "Смена сети" || reason == "Выход из сна" || reason == "Стартовая проверка узла" ||
			lastVPNProbe.IsZero() || time.Since(lastVPNProbe) >= 3*time.Minute
		if shouldProbeVPN {
			s.mu.Lock()
			s.lastVPNProbeAt = time.Now()
			s.mu.Unlock()
			if ep, detail, ok := s.directVPNEndpointCtx(ctx); ok {
				if s.isStopping() || s.paused.Load() {
					return
				}
				if err := s.startEngineWithPolicyCtx(ctx, ep, c); err == nil {
					s.setActiveInfo(ep.Summary())
					s.updateTrayTooltip("GravProxy v" + config.AppVersion + " · " + ep.Summary())
					s.logf("NET", "%s: обнаружен системный VPN (%s, %s) — включён прямой режим без двойного туннеля", reason, ep.Name, detail)
					s.resetRecoverBackoff()
					return
				}
			}
		}
	}

	if backoff := recoverBackoff(fails); backoff > 0 && !lastFail.IsZero() && time.Since(lastFail) < backoff {
		return
	}

	if s.isTUNActive() && curEp.Kind != "" && curEp.Kind != happ.KindDirect && (reason == "Выход из сна" || reason == "Смена сети") {
		if !s.waitForPhysicalInternet(ctx) {
			if s.isStopping() || s.paused.Load() {
				return
			}
			s.logf("WARN", "%s: сеть ещё не восстановилась — повторю позже", reason)
			return
		}
		if s.isStopping() || s.paused.Load() || !s.mgr.Running() {
			return
		}
		s.logf("NET", "%s: проверка подключения через 127.0.0.1:%d...", reason, c.ProxyPort)
		ok, lat, detail := s.checkProxyCtx(ctx, c.ProxyPort)
		s.recordProxyCheck(ok)
		if ok {
			s.resetRecoverBackoff()
			s.logf("OK", "%s: маршрут работает (%s, %d ms)", reason, detail, lat)
			return
		}
		if s.isStopping() || s.paused.Load() {
			return
		}
		// Wintun/sing-box can stay bound to a stale interface after sleep even on the same adapter; rebind curEp before banning it.
		s.logf("NET", "%s: сбой TUN после восстановления сети (%s) — переподключаю текущий узел %s...", reason, detail, curEp.Summary())
		ok2, lat2, detail2, aborted, startErr := s.restartCurrentEndpointCtx(ctx, curEp, c)
		if aborted {
			return
		}
		if startErr != nil {
			s.logf("WARN", "%s: не удалось перезапустить TUN на %s: %v", reason, curEp.Summary(), startErr)
		} else if ok2 {
			s.resetRecoverBackoff()
			s.logf("OK", "%s: TUN переподключён после восстановления сети (%s, %d ms)", reason, detail2, lat2)
			return
		} else if detail2 != "" {
			detail = detail2
		}
		s.failoverAfterCheckFailure(ctx, reason, curEp, c, detail)
		return
	}

	s.logf("NET", "%s: проверка подключения через 127.0.0.1:%d...", reason, c.ProxyPort)
	ok, lat, detail := s.checkProxyCtx(ctx, c.ProxyPort)
	if !ok {
		if s.isStopping() || s.paused.Load() {
			return
		}
		retryWait := s.retryDelay
		if retryWait <= 0 {
			retryWait = 2500 * time.Millisecond
		}
		if s.waitOrStopped(retryWait) {
			return
		}
		if s.isStopping() || s.paused.Load() || !s.mgr.Running() {
			return
		}
		ok, lat, detail = s.checkProxyCtx(ctx, c.ProxyPort)
	}
	s.recordProxyCheck(ok)
	if ok {
		s.resetRecoverBackoff()
		s.logf("OK", "%s: маршрут работает (%s, %d ms)", reason, detail, lat)
		return
	}
	if s.isStopping() || s.paused.Load() {
		return
	}

	netCtx, netCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	internetUp := s.checkInternet(netCtx)
	netCancel()
	if !internetUp {
		s.logf("WARN", "%s: нет связи с интернетом (Wi-Fi/сеть недоступна) — сохраняю текущий узел, повторю проверку позже", reason)
		return
	}
	if s.isStopping() || s.paused.Load() {
		return
	}

	ep, _, _, _ := s.mgr.Active()
	if (c.PinnedNode || s.isTUNActive()) && ep.Kind != "" && ep.Kind != happ.KindDirect {
		if c.PinnedNode {
			s.logf("WARN", "%s: сбой на закреплённом узле %s (%s) — пересоздаю подключение...", reason, ep.Summary(), detail)
		} else {
			s.logf("WARN", "%s: сбой TUN на узле %s (%s) — переподключаю текущий узел...", reason, ep.Summary(), detail)
		}
		ok2, lat2, detail2, aborted, _ := s.restartCurrentEndpointCtx(ctx, ep, c)
		if aborted {
			return
		}
		if ok2 {
			s.resetRecoverBackoff()
			if c.PinnedNode {
				s.logf("OK", "%s: закреплённый узел %s восстановлен (%s, %d ms)", reason, ep.Summary(), detail2, lat2)
			} else {
				s.logf("OK", "%s: TUN переподключён на узле %s (%s, %d ms)", reason, ep.Summary(), detail2, lat2)
			}
			return
		}
		if detail2 != "" {
			detail = detail2
		}
	}

	s.failoverAfterCheckFailure(ctx, reason, ep, c, detail)
}

func (s *Service) restartCurrentEndpointCtx(ctx context.Context, ep happ.Endpoint, c config.Config) (ok bool, lat int, detail string, aborted bool, startErr error) {
	if err := s.startEngineWithPolicyCtx(ctx, ep, c); err != nil {
		if s.isStopping() || s.paused.Load() || ctx.Err() != nil {
			return false, 0, "", true, err
		}
		s.syncStoppedState("Ошибка подключения")
		return false, 0, "", false, err
	}
	info := ep.Summary() + s.tunSuffix(c)
	s.setActiveInfo(info)
	s.updateTrayTooltip("GravProxy v" + config.AppVersion + " · " + info)
	if !s.isTUNActive() {
		s.ensureBrowserPAC()
	}
	if s.waitOrStopped(s.postRestartWait()) || s.isStopping() || s.paused.Load() || ctx.Err() != nil {
		return false, 0, "", true, nil
	}
	ok, lat, detail = s.checkProxyCtx(ctx, c.ProxyPort)
	s.recordProxyCheck(ok)
	if s.isStopping() || s.paused.Load() || ctx.Err() != nil {
		return ok, lat, detail, true, nil
	}
	return ok, lat, detail, false, nil
}

func (s *Service) failoverAfterCheckFailure(ctx context.Context, reason string, ep happ.Endpoint, c config.Config, detail string) {
	excludeRaw := ep.Raw
	if ep.Raw != "" {
		if ep.Kind != happ.KindDirect {
			s.markNodeFailed(ep.Raw)
		}
	} else if strings.TrimSpace(c.EndpointURL) != "" {
		if parsed, ok := happ.ParseProxyEndpointURL(c.EndpointURL); ok {
			excludeRaw = parsed.Raw
			if parsed.Kind != happ.KindDirect {
				s.markNodeFailed(parsed.Raw)
			}
		}
	}

	s.logf("WARN", "%s: сбой подключения (%s) — переподключаю...", reason, detail)
	if c.Mode == "vless" && strings.TrimSpace(c.SubscriptionURL) == "" {
		s.mu.Lock()
		canScanHapp := s.lastHappScanAt.IsZero() || time.Since(s.lastHappScanAt) >= happScanCooldown
		if canScanHapp {
			s.lastHappScanAt = time.Now()
		}
		s.mu.Unlock()
		if canScanHapp {
			if disc := s.findHapp(); disc.SubURL != "" {
				c = s.persistConfigPatch(func(cfg *config.Config) {
					if strings.TrimSpace(cfg.SubscriptionURL) == "" {
						cfg.SubscriptionURL = disc.SubURL
					}
				})
				s.logf("NET", "Подписка автоматически подхвачена из %s", disc.Source)
			}
		}
	}
	if s.isTUNActive() {
		s.logf("NET", "Временно отключаю нерабочий TUN для чистого подбора узлов...")
		s.mgr.Stop()
		s.syncStoppedState("Переподключение...")
		if s.waitOrStopped(150 * time.Millisecond) {
			return
		}
	}
	reused, err := s.failoverOrRepickLockedCtx(ctx, excludeRaw, false, true)
	if err != nil {
		s.recordRecoverFailure()
		s.syncStoppedState("Ошибка подключения")
		s.logf("ERR", "Восстановление не удалось: %v", err)
		return
	}
	if reused {
		s.recordRecoverFailure()
		return
	}
	s.resetRecoverBackoff()
}

func (s *Service) backgroundLoop() {
	updTimer := time.NewTimer(25 * time.Second)
	rsTicker := time.NewTicker(6 * time.Hour)
	pacTicker := time.NewTicker(5 * time.Second)
	watchTicker := time.NewTicker(15 * time.Second)
	healthTicker := time.NewTicker(90 * time.Second)
	defer updTimer.Stop()
	defer rsTicker.Stop()
	defer pacTicker.Stop()
	defer watchTicker.Stop()
	defer healthTicker.Stop()

	runWatchTick := func() {
		if s.watcher == nil || !s.watchInFlight.CompareAndSwap(false, true) {
			return
		}
		s.mu.Lock()
		c := s.cfg
		s.mu.Unlock()
		go func(cfg config.Config) {
			defer s.watchInFlight.Store(false)
			s.watcher.Tick(cfg, s.logf, s.showBalloon)
		}(c)
	}

	watchInitTimer := time.AfterFunc(6*time.Second, func() {
		if s.isStopping() {
			return
		}
		runWatchTick()
	})
	defer watchInitTimer.Stop()

	var netDebounceTimer *time.Timer
	var netDebounceCh <-chan time.Time
	var pendingNetReason string
	defer func() {
		if netDebounceTimer != nil {
			netDebounceTimer.Stop()
		}
	}()

	scheduleNetRecover := func(reason string) {
		if pendingNetReason != "Выход из сна" {
			pendingNetReason = reason
		}
		if netDebounceTimer == nil {
			netDebounceTimer = time.NewTimer(3 * time.Second)
		} else {
			if !netDebounceTimer.Stop() {
				select {
				case <-netDebounceTimer.C:
				default:
				}
			}
			netDebounceTimer.Reset(3 * time.Second)
		}
		netDebounceCh = netDebounceTimer.C
	}

	lastNetFP := networkFingerprint()
	lastPhysIface := strings.TrimSpace(s.defaultPhysicalIface())
	lastTick := time.Now()

	for {
		select {
		case <-s.stopCh:
			return
		case <-updTimer.C:
			go s.checkUpdates(false)
			updTimer.Reset(6 * time.Hour)
		case <-rsTicker.C:
			go s.syncRuleSetsIfNeeded(false)
		case <-watchTicker.C:
			runWatchTick()
		case <-netDebounceCh:
			netDebounceCh = nil
			reason := pendingNetReason
			pendingNetReason = ""
			if !s.paused.Load() && reason != "" {
				go s.recoverProxy(reason)
			}
		case <-pacTicker.C:
			s.ensureBrowserPAC()
			now := time.Now()
			slept := now.Sub(lastTick) > 25*time.Second
			lastTick = now
			curFP := networkFingerprint()
			netChanged := curFP != "" && curFP != lastNetFP
			lastNetFP = curFP
			curPhys := strings.TrimSpace(s.defaultPhysicalIface())
			physChanged := curPhys != "" && lastPhysIface != "" && !strings.EqualFold(curPhys, lastPhysIface)
			if curPhys != "" {
				lastPhysIface = curPhys
			}
			if (slept || netChanged || physChanged) && !s.paused.Load() {
				s.resetRecoverBackoff()
				s.clearFailedNodes()
				why := "Смена сети"
				if slept {
					why = "Выход из сна"
				}
				scheduleNetRecover(why)
			} else if !s.paused.Load() && s.mgr != nil && !s.mgr.Running() && curFP != "" {
				go s.recoverProxy("Автовосстановление")
			}
		case <-healthTicker.C:
			if s.paused.Load() {
				continue
			}
			go s.recoverProxy("Плановая проверка")
		}
	}
}

func (s *Service) checkUpdates(interactive bool) {
	if !s.updateCheckInFlight.CompareAndSwap(false, true) {
		return
	}
	defer s.updateCheckInFlight.Store(false)

	ctx, cancel := s.stopContextWithTimeout(15 * time.Second)
	defer cancel()
	s.mu.Lock()
	port := s.cfg.ProxyPort
	s.mu.Unlock()
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	info, err := updater.CheckLatest(ctx, config.GitHubRepo, config.AppVersion, proxyURL)
	if err != nil {
		if interactive && !s.isStopping() {
			s.showBalloon("Проверка обновлений", "Ошибка: "+err.Error())
		}
		return
	}
	if info.IsNewer {
		s.mu.Lock()
		s.availUpd = info
		s.mu.Unlock()
		s.showBalloon("Доступно обновление GravProxy "+info.Tag, "Откройте меню трея → «Установить обновление»")
	} else {
		s.mu.Lock()
		s.availUpd = nil
		s.mu.Unlock()
		if interactive {
			s.showBalloon("GravProxy актуален", fmt.Sprintf("Установлена последняя версия v%s", config.AppVersion))
		}
	}
}

func (s *Service) runAndInstallUpdate() {
	if !s.updateInstallInFlight.CompareAndSwap(false, true) {
		return
	}
	defer s.updateInstallInFlight.Store(false)

	s.mu.Lock()
	info := s.availUpd
	port := s.cfg.ProxyPort
	s.mu.Unlock()
	if info == nil {
		s.checkUpdates(true)
		return
	}
	if err := s.checkUpdateElevation(s.selfExe, s.isProcessElevated()); err != nil {
		s.logf("WARN", "Обновление требует прав администратора: %v", err)
		s.showBalloon("Требуются права администратора", err.Error())
		return
	}
	if s.isStopping() {
		return
	}
	s.showBalloon("Обновление GravProxy", "Скачивание "+info.Tag+"...")
	ctx, cancel := s.stopContextWithTimeout(3 * time.Minute)
	defer cancel()
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	var (
		dlPath string
		err    error
	)
	if s.downloadUpdateFn != nil {
		dlPath, err = s.downloadUpdateFn(ctx, info, proxyURL)
	} else {
		dlPath, err = updater.DownloadAndVerify(ctx, info, proxyURL, 1048576, nil)
	}
	if err != nil {
		if !s.isStopping() {
			s.showBalloon("Ошибка обновления", err.Error())
		}
		return
	}
	if s.isStopping() {
		if strings.TrimSpace(dlPath) != "" {
			_ = os.Remove(dlPath)
		}
		return
	}
	if s.applyUpdateFn != nil {
		err = s.applyUpdateFn(dlPath, info.ExpectedSHA256)
	} else {
		err = updater.ApplyUpdateAndRestartVerified(dlPath, info.ExpectedSHA256, "--tray", "--replace")
	}
	if err != nil {
		s.logf("ERR", "Ошибка применения обновления: %v", err)
		s.showBalloon("Ошибка обновления", err.Error())
		return
	}
	s.shutdown()
}

func (s *Service) setActiveInfo(info string) {
	s.mu.Lock()
	s.activeInfo = info
	s.mu.Unlock()
}

func getTrayWndProcPtr() uintptr {
	trayWndProcOnce.Do(func() {
		trayWndProcPtr = syscall.NewCallback(trayWndProc)
	})
	return trayWndProcPtr
}

func (s *Service) runMessageLoop(icoPath string, onReady func()) error {
	hInst, _, _ := procGetModuleHandleW.Call(0)
	clsName, _ := windows.UTF16PtrFromString("GravProxyTrayWnd")
	wndProc := getTrayWndProcPtr()

	if tbName, err := windows.UTF16PtrFromString("TaskbarCreated"); err == nil {
		if id, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(tbName))); id != 0 {
			s.wmTaskbarCreated.Store(uint32(id))
		}
	}

	var hIcon uintptr
	if strings.TrimSpace(icoPath) != "" {
		icoPtr, _ := windows.UTF16PtrFromString(icoPath)
		hIcon, _, _ = procLoadImageW.Call(0, uintptr(unsafe.Pointer(icoPtr)), imageIcon, 0, 0, lrLoadFile|lrDefaultSz)
	}
	s.trayIconMu.Lock()
	s.hIcon = hIcon
	s.trayIconMu.Unlock()
	defer func() {
		if hIcon != 0 {
			_, _, _ = procDestroyIcon.Call(hIcon)
		}
	}()

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   wndProc,
		hInstance:     hInst,
		lpszClassName: clsName,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	hwnd, _, err := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(clsName)),
		uintptr(unsafe.Pointer(clsName)),
		0, 0, 0, 0, 0, 0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return err
	}
	if tbMsg := s.wmTaskbarCreated.Load(); tbMsg != 0 && procChangeWindowMessageFilterEx.Find() == nil {
		_, _, _ = procChangeWindowMessageFilterEx.Call(hwnd, uintptr(tbMsg), msgfltAllow, 0)
	}
	s.trayIconMu.Lock()
	s.hwnd.Store(hwnd)
	s.trayIconMu.Unlock()
	defer func() {
		s.removeTrayIcon()
		s.clearHwndForDestroy()
	}()

	if s.isStopping() {
		_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
	} else {
		s.addTrayIcon(s.currentTooltip())
		if onReady != nil {
			onReady()
		}
	}

	var m msg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	return nil
}

func (s *Service) handleEndSession(timeout time.Duration, stopWork func()) {
	s.markStopping()
	s.removeTrayIcon()
	s.restoreSystemPACOnExit()
	if stopWork != nil {
		done := make(chan struct{})
		go func() {
			defer close(done)
			stopWork()
		}()
		timer := time.NewTimer(timeout)
		select {
		case <-done:
			timer.Stop()
		case <-timer.C:
		}
	}
	s.clearHwndForDestroy()
}

func trayWndProc(hwnd uintptr, umsg uint32, wParam, lParam uintptr) uintptr {
	s := activeService.Load()
	if s != nil {
		if tbMsg := s.wmTaskbarCreated.Load(); tbMsg != 0 && umsg == tbMsg {
			if !s.isStopping() {
				s.addTrayIcon(s.currentTooltip())
			}
			return 0
		}
	}
	switch umsg {
	case wmAppTray:
		switch uint32(lParam) {
		case wmLButtonDblClk:
			if s != nil {
				go s.launchUserApp(false, s.selfExe)
			}
		case wmRButtonUp:
			if s != nil {
				s.showContextMenu()
			}
		}
		return 0
	case wmCommand:
		if s != nil {
			s.handleMenuCommand(int(wParam & 0xffff))
		}
		return 0
	case wmEndSession:
		if wParam != 0 && s != nil {
			s.handleEndSession(2500*time.Millisecond, func() {
				if s.pacSrv != nil {
					s.pacSrv.Stop()
				}
				if s.mgr != nil {
					s.mgr.Stop()
				}
			})
			_, _, _ = procDestroyWindow.Call(hwnd)
		}
		return 0
	case wmClose:
		if s != nil {
			s.markStopping()
			s.removeTrayIcon()
			s.clearHwndForDestroy()
		}
		_, _, _ = procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		if s != nil {
			s.markStopping()
			s.removeTrayIcon()
			s.clearHwndForDestroy()
		}
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(umsg), wParam, lParam)
	return ret
}

func (s *Service) handleMenuCommand(id int) {
	switch id {
	case idToggle:
		if !s.toggleInFlight.CompareAndSwap(false, true) {
			return
		}
		go func() {
			defer s.toggleInFlight.Store(false)
			ctx, cancel := s.stopContext()
			defer cancel()
			if _, err := s.togglePauseCtx(ctx); err != nil && !s.isStopping() {
				s.showBalloon("Не удалось возобновить прокси", err.Error())
			}
		}()
	case idRepick:
		if !s.repickInFlight.CompareAndSwap(false, true) {
			return
		}
		go func() {
			defer s.repickInFlight.Store(false)
			ctx, cancel := s.stopContext()
			defer cancel()
			_ = s.failoverOrRepickCtx(ctx)
		}()
	case idOpenUI:
		go s.launchUserApp(false, s.selfExe)
	case idLaunchAG:
		go s.launchUserApp(false, s.selfExe, "--launch", "antigravity")
	case idLaunchOC:
		go s.launchUserApp(false, s.selfExe, "--launch", "opencode")
	case idResetOC:
		if !s.ocResetInFlight.CompareAndSwap(false, true) {
			return
		}
		go func() {
			defer s.ocResetInFlight.Store(false)
			ctx, cancel := s.stopContextWithTimeout(65 * time.Second)
			defer cancel()
			if _, err := s.resetOpenCodeLimitCtx(ctx); err != nil && !s.isStopping() {
				s.showBalloon("Не удалось сбросить OpenCode", err.Error())
			}
		}()
	case idLaunchCl:
		go s.launchUserApp(true, resolveSystemExe("cmd.exe"), "/c", "start", "", "Claude:")
	case idOpenGem:
		go s.launchUserApp(false, resolveSystemExe("rundll32.exe"), "url.dll,FileProtocolHandler", "https://gemini.google.com/app")
	case idOpenNB:
		go s.launchUserApp(false, resolveSystemExe("rundll32.exe"), "url.dll,FileProtocolHandler", "https://notebooklm.google.com/")
	case idOpenV0:
		go s.launchUserApp(false, resolveSystemExe("rundll32.exe"), "url.dll,FileProtocolHandler", "https://v0.app")
	case idElevateVPN:
		if !s.elevateInFlight.CompareAndSwap(false, true) {
			return
		}
		go func() {
			defer s.elevateInFlight.Store(false)
			s.mu.Lock()
			wantAutostart := s.cfg.Components.Tray
			s.mu.Unlock()
			targetExe, targetArgs := elevateVPNTarget(s.selfExe, wantAutostart, patcher.ElevatedBinaryPath, patcher.IsAdminProtectedPath)
			if targetExe == "" {
				s.logf("WARN", "Не удалось определить путь к GravProxy.exe для запуска с правами администратора")
				s.showBalloon("Запрос UAC не выполнен", "Не удалось определить путь к GravProxy.exe")
				return
			}
			if err := patcher.LaunchElevated(targetExe, targetArgs...); err == nil {
				s.shutdown()
			} else {
				s.logf("WARN", "Запрос прав администратора отменён: %v", err)
				s.showBalloon("Запрос прав администратора отменён", "Для запуска VPN (TUN) подтвердите запрос UAC")
			}
		}()
	case idRefreshRS:
		go s.syncRuleSetsIfNeeded(true)
	case idCheckUpd:
		go s.checkUpdates(true)
	case idApplyUpd:
		go s.runAndInstallUpdate()
	case idExit:
		s.shutdown()
	}
}

func elevateVPNTarget(selfExe string, wantAutostart bool, elevBinPath func() string, isProtected func(string) bool) (string, []string) {
	if elevBinPath != nil && isProtected != nil {
		if cand := strings.TrimSpace(elevBinPath()); cand != "" && isProtected(cand) {
			return cand, []string{"--tray", "--replace"}
		}
	}
	self := strings.TrimSpace(selfExe)
	if self == "" {
		return "", nil
	}
	if isProtected != nil && isProtected(self) {
		return self, []string{"--tray", "--replace"}
	}
	args := []string{"--setup-vpn"}
	if !wantAutostart {
		args = append(args, "--no-autostart")
	}
	return self, args
}

func resolveSystemExe(exe string) string {
	trimmed := strings.TrimSpace(exe)
	if trimmed == "" || filepath.IsAbs(trimmed) {
		return trimmed
	}
	switch strings.ToLower(trimmed) {
	case "cmd.exe", "rundll32.exe":
		if sysDir, err := windows.GetSystemDirectory(); err == nil && strings.TrimSpace(sysDir) != "" {
			return filepath.Join(sysDir, trimmed)
		}
	}
	return trimmed
}

func (s *Service) launchUserApp(hideWindow bool, exe string, args ...string) {
	exe = resolveSystemExe(exe)
	if exe == "" {
		return
	}
	if s.isProcessElevated() {
		startFn := patcher.StartProcessDeElevated
		if s.deElevatedStartFn != nil {
			startFn = s.deElevatedStartFn
		}
		if err := startFn(hideWindow, exe, args...); err != nil {
			name := filepath.Base(exe)
			s.logf("WARN", "Не удалось запустить %s без прав администратора (запуск с повышенными правами отклонён): %v", name, err)
			s.showBalloon("Запуск отклонён", "Не удалось запустить "+name+" без прав администратора")
		}
		return
	}
	if s.directStartFn != nil {
		_ = s.directStartFn(hideWindow, exe, args...)
		return
	}
	cmd := exec.Command(exe, args...)
	if hideWindow {
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	}
	if err := cmd.Start(); err == nil && cmd.Process != nil {
		_ = cmd.Process.Release()
	}
}

func (s *Service) showContextMenu() {
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	s.mu.Lock()
	info := s.activeInfo
	upd := s.availUpd
	wantVPN := s.cfg.Components.VPNTun && s.cfg.Mode != "smartdns"
	wantOC := s.cfg.Components.OpenCode
	s.mu.Unlock()
	if info == "" {
		info = "Активен"
	}
	toggleText := "Приостановить прокси"
	if s.paused.Load() {
		toggleText = "Включить прокси"
	}

	appendMenuItem(hMenu, mfString|mfGrayed, idStatus, "GravProxy v"+config.AppVersion+" · "+info)
	appendMenuItem(hMenu, mfSeparator, 0, "")
	appendMenuItem(hMenu, mfString, idToggle, toggleText)
	appendMenuItem(hMenu, mfString, idRepick, "Переподключить / подобрать узел")
	if wantVPN && !patcher.IsProcessElevated() {
		appendMenuItem(hMenu, mfString, idElevateVPN, "Перезапустить VPN (TUN) с правами UAC")
	}
	if wantVPN {
		appendMenuItem(hMenu, mfString, idRefreshRS, "Обновить списки обхода РФ (.srs)")
	}
	appendMenuItem(hMenu, mfString, idOpenUI, "Открыть окно GravProxy")
	appendMenuItem(hMenu, mfSeparator, 0, "")
	appendMenuItem(hMenu, mfString, idLaunchAG, "Открыть Antigravity 2.0")
	appendMenuItem(hMenu, mfString, idLaunchOC, "Открыть OpenCode")
	if wantOC {
		appendMenuItem(hMenu, mfString, idResetOC, "Сбросить лимит OpenCode")
	}
	appendMenuItem(hMenu, mfString, idLaunchCl, "Открыть Claude Desktop")
	appendMenuItem(hMenu, mfString, idOpenGem, "Открыть Gemini")
	appendMenuItem(hMenu, mfString, idOpenNB, "Открыть NotebookLM")
	appendMenuItem(hMenu, mfString, idOpenV0, "Открыть v0.app")
	appendMenuItem(hMenu, mfSeparator, 0, "")
	if upd != nil {
		appendMenuItem(hMenu, mfString, idApplyUpd, "Установить обновление "+upd.Tag)
	} else {
		appendMenuItem(hMenu, mfString, idCheckUpd, "Проверить обновления")
	}
	appendMenuItem(hMenu, mfString, idExit, "Выход")

	h := s.hwnd.Load()
	var pt point
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(h)
	_, _, _ = procTrackPopupMenuEx.Call(hMenu, tpmRightBtn|tpmBottomAln, uintptr(pt.x), uintptr(pt.y), h, 0)
	_, _, _ = procPostMessageW.Call(h, wmNull, 0, 0)
}

func appendMenuItem(hMenu uintptr, flags, id uint32, text string) {
	if flags == mfSeparator {
		_, _, _ = procAppendMenuW.Call(hMenu, uintptr(flags), 0, 0)
		return
	}
	ptr, _ := windows.UTF16PtrFromString(text)
	_, _, _ = procAppendMenuW.Call(hMenu, uintptr(flags), uintptr(id), uintptr(unsafe.Pointer(ptr)))
}

func (s *Service) notifyIcon(action uint32, nid *notifyIconDataW) {
	if s.notifyIconFn != nil {
		s.notifyIconFn(action, nid)
		return
	}
	_, _, _ = procShellNotifyIconW.Call(uintptr(action), uintptr(unsafe.Pointer(nid)))
}

func (s *Service) clearHwndForDestroy() {
	s.trayIconMu.Lock()
	s.iconRemoved.Store(true)
	s.hwnd.Store(0)
	s.trayIconMu.Unlock()
}

func (s *Service) addTrayIcon(tip string) {
	s.trayIconMu.Lock()
	defer s.trayIconMu.Unlock()
	h := s.hwnd.Load()
	if h == 0 || s.isStopping() {
		return
	}
	s.iconRemoved.Store(false)
	nid := notifyIconDataW{
		cbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:             h,
		uID:              1,
		uFlags:           nifMessage | nifIcon | nifTip,
		uCallbackMessage: wmAppTray,
		hIcon:            s.hIcon,
	}
	copyUTF16(nid.szTip[:], tip)
	s.notifyIcon(nimAdd, &nid)
}

func (s *Service) updateTrayTooltip(tip string) {
	s.trayIconMu.Lock()
	defer s.trayIconMu.Unlock()
	h := s.hwnd.Load()
	if h == 0 || s.iconRemoved.Load() || s.isStopping() {
		return
	}
	nid := notifyIconDataW{
		cbSize: uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:   h,
		uID:    1,
		uFlags: nifTip,
	}
	copyUTF16(nid.szTip[:], tip)
	s.notifyIcon(nimModify, &nid)
}

func (s *Service) showBalloon(title, body string) {
	if s.balloonFn != nil {
		s.balloonFn(title, body)
		return
	}
	s.trayIconMu.Lock()
	defer s.trayIconMu.Unlock()
	h := s.hwnd.Load()
	if h == 0 || s.iconRemoved.Load() || s.isStopping() {
		return
	}
	nid := notifyIconDataW{
		cbSize:      uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:        h,
		uID:         1,
		uFlags:      nifInfo,
		dwInfoFlags: niifInfo,
	}
	copyUTF16(nid.szInfoTitle[:], title)
	copyUTF16(nid.szInfo[:], body)
	s.notifyIcon(nimModify, &nid)
}

func (s *Service) removeTrayIcon() {
	s.trayIconMu.Lock()
	defer s.trayIconMu.Unlock()
	h := s.hwnd.Load()
	if h == 0 {
		s.iconRemoved.Store(true)
		return
	}
	if !s.iconRemoved.CompareAndSwap(false, true) {
		return
	}
	nid := notifyIconDataW{
		cbSize: uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:   h,
		uID:    1,
	}
	s.notifyIcon(nimDelete, &nid)
}

func (s *Service) shutdown() {
	s.markStopping()
	if h := s.hwnd.Load(); h != 0 {
		_, _, _ = procPostMessageW.Call(h, wmClose, 0, 0)
	}
}

func copyUTF16(dst []uint16, s string) {
	if len(dst) == 0 {
		return
	}
	clear(dst)
	if strings.ContainsRune(s, 0) {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	u16, err := windows.UTF16FromString(s)
	if err != nil {
		return
	}
	n := len(u16)
	if n > len(dst) {
		n = len(dst)
		// Drop trailing UTF-16 high surrogate so truncation never leaves an unpaired code unit.
		if n >= 2 && u16[n-2] >= 0xD800 && u16[n-2] <= 0xDBFF {
			n--
		}
		u16[n-1] = 0
	}
	copy(dst, u16[:n])
}
