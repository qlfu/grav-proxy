package tray

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
	"github.com/qlfu/grav-proxy/internal/pac"
	"github.com/qlfu/grav-proxy/internal/patcher"
	"github.com/qlfu/grav-proxy/internal/updater"
)

const (
	wmAppTray       = 0x8000 + 1
	wmCommand       = 0x0111
	wmDestroy       = 0x0002
	wmClose         = 0x0010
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

	failedNodeTTL    = 5 * time.Minute
	happScanCooldown = 2 * time.Minute
)

var (
	user32                  = windows.NewLazySystemDLL("user32.dll")
	shell32                 = windows.NewLazySystemDLL("shell32.dll")
	kernel32                = windows.NewLazySystemDLL("kernel32.dll")
	procRegisterClassExW    = user32.NewProc("RegisterClassExW")
	procCreateWindowExW     = user32.NewProc("CreateWindowExW")
	procDefWindowProcW      = user32.NewProc("DefWindowProcW")
	procGetMessageW         = user32.NewProc("GetMessageW")
	procTranslateMessage    = user32.NewProc("TranslateMessage")
	procDispatchMessageW    = user32.NewProc("DispatchMessageW")
	procPostQuitMessage     = user32.NewProc("PostQuitMessage")
	procDestroyWindow       = user32.NewProc("DestroyWindow")
	procPostMessageW        = user32.NewProc("PostMessageW")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	procGetCursorPos        = user32.NewProc("GetCursorPos")
	procCreatePopupMenu     = user32.NewProc("CreatePopupMenu")
	procAppendMenuW         = user32.NewProc("AppendMenuW")
	procTrackPopupMenuEx    = user32.NewProc("TrackPopupMenuEx")
	procDestroyMenu         = user32.NewProc("DestroyMenu")
	procLoadImageW          = user32.NewProc("LoadImageW")
	procDestroyIcon         = user32.NewProc("DestroyIcon")
	procShellNotifyIconW    = shell32.NewProc("Shell_NotifyIconW")
	procGetModuleHandleW    = kernel32.NewProc("GetModuleHandleW")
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
	dataDir         string
	selfExe         string
	token           string
	cfg             config.Config
	mgr             *engine.Manager
	pacSrv          *pac.Server
	logs            *LogBuffer
	watcher         *appWatcher
	startedAt       time.Time
	hwnd            atomic.Uintptr
	hIcon           uintptr
	iconRemoved     atomic.Bool
	paused            atomic.Bool
	watchInFlight     atomic.Bool
	stabilityInFlight atomic.Bool
	rulesetInFlight   atomic.Bool
	mu                sync.Mutex
	recoverMu         sync.Mutex
	activeInfo        string
	lastPACState      string
	lastCheckAt       string
	lastCheckOk       bool
	availUpd          *updater.ReleaseInfo
	failedNodes       map[string]time.Time
	recoverFailures   int
	lastRecoverFail   time.Time
	lastHappScanAt    time.Time
	lastVPNProbeAt    time.Time
	stopCh            chan struct{}
	stopOnce          sync.Once
	probeVlessFn      func(context.Context, []happ.Endpoint) ([]engine.VlessProbeResult, error)
	probeStabilityFn  func(context.Context, []happ.Endpoint, time.Duration) ([]engine.NodeStabilityRecord, error)
	findHappFn        func(...string) happ.HappDiscovery
	detectVPNFn       func() string
	checkDirectVPNFn  func(context.Context) (bool, string)
}

var activeService atomic.Pointer[Service]

func Run(selfExe string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	mutName, _ := windows.UTF16PtrFromString(`Local\GravProxyTrayMutex`)
	hMut, err := windows.CreateMutex(nil, false, mutName)
	if hMut != 0 {
		defer windows.CloseHandle(hMut)
	}
	if err == windows.ERROR_ALREADY_EXISTS {
		return nil
	}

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
		logs:        NewLogBuffer(filepath.Join(dataDir, "gravproxy.log"), 250),
		watcher:     newAppWatcher(dataDir, selfExe),
		startedAt:   time.Now(),
		failedNodes: make(map[string]time.Time),
		stopCh:      make(chan struct{}),
	}
	activeService.Store(svc)
	defer activeService.Store(nil)

	if err := svc.startProxyFromConfig(); err != nil {
		svc.setActiveInfo("Ошибка старта: " + err.Error())
		svc.logf("ERR", "Ошибка запуска прокси: %v", err)
	}

	svc.pacSrv = pac.NewServer(cfg.PACPort, "127.0.0.1", cfg.ProxyPort, tok, func() bool {
		return !svc.paused.Load() && svc.mgr.Running()
	}, pac.ControlHooks{
		Status: func() map[string]any {
			ep, pt, running, lastErr := svc.mgr.Active()
			svc.mu.Lock()
			pacPort := svc.cfg.PACPort
			pacMode := svc.cfg.PACMode
			pacEnabled := svc.cfg.Components.BrowserPAC
			youtubePAC := svc.cfg.Components.YouTubePAC && svc.cfg.Mode != "smartdns"
			vpnTun := svc.cfg.Components.VPNTun && svc.cfg.Mode != "smartdns"
			vpnMode := engine.NormalizeVPNMode(svc.cfg.VPNMode)
			pinnedNode := svc.cfg.PinnedNode
			checkAt := svc.lastCheckAt
			checkOk := svc.lastCheckOk
			svc.mu.Unlock()
			rsStat := engine.RuleSetsStatus(svc.dataDir)
			pacActive := false
			extProxy := false
			if pacMode == "browser" {
				pacActive = running && pacEnabled
			} else {
				pacSt := pac.QuerySystemPACState(pacPort)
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
			return map[string]any{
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
		},
		Logs: func(since uint64) map[string]any {
			entries, seq := svc.logs.Since(since)
			return map[string]any{"seq": seq, "lines": entries}
		},
		Toggle: func() (bool, error) {
			return svc.togglePause()
		},
		Reload: func() error {
			svc.logf("INFO", "Перезагрузка конфигурации прокси...")
			c, _, _ := config.Load()
			svc.mu.Lock()
			svc.cfg = c
			svc.failedNodes = make(map[string]time.Time)
			svc.recoverFailures = 0
			svc.lastRecoverFail = time.Time{}
			svc.mu.Unlock()
			if svc.pacSrv != nil {
				svc.pacSrv.SetCustomDomains(pacCustomDomainsForConfig(c))
			}
			if err := svc.startProxyFromConfig(); err != nil {
				svc.logf("ERR", "Ошибка перезагрузки: %v", err)
				return err
			}
			svc.ensureBrowserPAC()
			return nil
		},
		Recheck: func() error {
			return svc.failoverOrRepick()
		},
		Switch: func(endpointURL string, pinned bool) (string, error) {
			return svc.switchNode(endpointURL, pinned)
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
		svc.logf("INFO", "Служба трея GravProxy v%s запущена (прокси :%d, PAC :%d)", config.AppVersion, cfg.ProxyPort, cfg.PACPort)
	}
	svc.ensureBrowserPAC()
	defer svc.pacSrv.Stop()
	defer svc.mgr.Stop()

	time.AfterFunc(2*time.Second, func() {
		select {
		case <-svc.stopCh:
			return
		default:
		}
		if !svc.paused.Load() && svc.mgr.Running() {
			svc.recoverProxy("Стартовая проверка узла")
		}
	})
	time.AfterFunc(4*time.Second, func() {
		select {
		case <-svc.stopCh:
			return
		default:
		}
		svc.syncRuleSetsIfNeeded(false)
	})
	time.AfterFunc(12*time.Second, func() {
		select {
		case <-svc.stopCh:
			return
		default:
		}
		svc.autoVerifyStreamStability()
	})

	go svc.backgroundLoop()

	return svc.runMessageLoop(icoPath)
}

func pacCustomDomainsForConfig(c config.Config) []string {
	if c.Mode == "smartdns" {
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

func (s *Service) directVPNEndpoint() (happ.Endpoint, string, bool) {
	if s.activeFailedNodes()["direct://system-vpn"] {
		return happ.Endpoint{}, "", false
	}
	vpnName := strings.TrimSpace(s.detectVPN())
	if vpnName == "" {
		return happ.Endpoint{}, "", false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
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

func (s *Service) startEngineWithPolicy(ep happ.Endpoint, c config.Config) error {
	vpnOpts := s.vpnOptionsForConfig(c)
	if !vpnOpts.Enabled || ep.Kind == happ.KindDirect || ep.Kind == happ.KindSmartDNS {
		return s.mgr.Start(ep, c.ProxyPort)
	}
	if !patcher.IsProcessElevated() {
		s.logf("WARN", "Режим VPN (TUN) требует прав администратора — запущен обычный прокси 127.0.0.1:%d (нажмите «Обновить» или выберите в трее «Включить VPN с UAC»)", c.ProxyPort)
		return s.mgr.Start(ep, c.ProxyPort)
	}
	if err := s.mgr.StartWithOptions(ep, c.ProxyPort, vpnOpts); err != nil {
		s.logf("WARN", "Не удалось поднять TUN-адаптер (%v) — откат на обычный прокси 127.0.0.1:%d", err, c.ProxyPort)
		return s.mgr.Start(ep, c.ProxyPort)
	}
	return nil
}

func (s *Service) tunSuffix(c config.Config) string {
	if !s.mgr.TUNActive() {
		return ""
	}
	if engine.NormalizeVPNMode(c.VPNMode) == engine.VPNModeGlobal {
		return " + TUN VPN (Весь мир)"
	}
	return " + TUN VPN (РФ)"
}

func (s *Service) syncRuleSetsIfNeeded(force bool) {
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
	if s.mgr.Running() && !s.paused.Load() {
		proxyURL = fmt.Sprintf("http://127.0.0.1:%d", c.ProxyPort)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	sum := engine.EnsureRuleSets(ctx, s.dataDir, proxyURL, force)
	if sum.Updated > 0 {
		s.logf("NET", "Списки маршрутизации VPN обновлены: %d/%d (.srs готовы: %d/%d)", sum.Updated, sum.Total, sum.Ready, sum.Total)
		if s.mgr.TUNActive() && !s.paused.Load() {
			ep, _, running, _ := s.mgr.Active()
			if running && (ep.Kind == happ.KindVLESS || ep.Kind == happ.KindUpstream) {
				s.mu.Lock()
				curCfg := s.cfg
				s.mu.Unlock()
				if err := s.startEngineWithPolicy(ep, curCfg); err == nil {
					s.logf("OK", "TUN-правила перезагружены с актуальными списками (%d/%d .srs)", sum.Ready, sum.Total)
				}
			}
		}
	} else if force {
		s.logf("WARN", "Не удалось обновить списки .srs (готовы локально: %d/%d)", sum.Ready, sum.Total)
	}
}

func (s *Service) startProxyFromConfig() error {
	s.mu.Lock()
	c := s.cfg
	s.mu.Unlock()

	if (c.Mode == "vless" || c.Mode == "smartdns") && !c.Components.VPNTun {
		if ep, detail, ok := s.directVPNEndpoint(); ok {
			if err := s.mgr.Start(ep, c.ProxyPort); err == nil {
				s.paused.Store(false)
				s.setActiveInfo(ep.Summary())
				s.updateTrayTooltip("GravProxy v" + config.AppVersion + " · " + ep.Summary())
				s.logf("NET", "Обнаружен системный VPN (%s, %s) — включён прямой режим без двойного туннеля (127.0.0.1:%d)", ep.Name, detail, c.ProxyPort)
				return nil
			}
		}
	}

	ep, err := s.resolveEndpointForConfig(c, "")
	if err != nil {
		return err
	}
	if err := s.startEngineWithPolicy(ep, c); err != nil {
		return err
	}
	s.paused.Store(false)
	info := ep.Summary() + s.tunSuffix(c)
	s.setActiveInfo(info)
	s.updateTrayTooltip("GravProxy v" + config.AppVersion + " · " + info)
	if s.mgr.TUNActive() {
		rs := engine.RuleSetsStatus(s.dataDir)
		s.logf("OK", "Прокси и TUN VPN запущены: %s (127.0.0.1:%d, списки .srs: %d/%d)", info, c.ProxyPort, rs.Ready, rs.Total)
	} else {
		s.logf("OK", "Прокси запущен: %s (127.0.0.1:%d)", ep.Summary(), c.ProxyPort)
	}
	return nil
}

func (s *Service) probeVless(ctx context.Context, nodes []happ.Endpoint) ([]engine.VlessProbeResult, error) {
	if s.probeVlessFn != nil {
		return s.probeVlessFn(ctx, nodes)
	}
	return engine.ProbeVlessNodesCached(ctx, s.dataDir, nodes, false)
}

func (s *Service) probeStability(ctx context.Context, nodes []happ.Endpoint, hold time.Duration) ([]engine.NodeStabilityRecord, error) {
	if s.probeStabilityFn != nil {
		return s.probeStabilityFn(ctx, nodes, hold)
	}
	return engine.ProbeIdleStability(ctx, nodes, hold, nil)
}

func (s *Service) switchNode(endpointURL string, pinned bool) (string, error) {
	s.recoverMu.Lock()
	defer s.recoverMu.Unlock()

	s.mu.Lock()
	c := s.cfg
	s.mu.Unlock()

	var target happ.Endpoint
	if pinned && strings.TrimSpace(endpointURL) != "" {
		ep, ok := happ.ParseProxyEndpointURL(endpointURL)
		if !ok {
			return "", fmt.Errorf("некорректный URL узла")
		}
		target = ep
		c.PinnedNode = true
	} else {
		c.PinnedNode = false
		s.mu.Lock()
		s.failedNodes = make(map[string]time.Time)
		s.mu.Unlock()
		cLookup := c
		if strings.TrimSpace(cLookup.SubscriptionURL) != "" {
			cLookup.EndpointURL = ""
		}
		ep, err := s.resolveEndpointForConfig(cLookup, "")
		if err != nil {
			return "", err
		}
		target = ep
	}

	if err := s.startEngineWithPolicy(target, c); err != nil {
		return "", err
	}
	s.paused.Store(false)
	c.EndpointURL = target.Raw
	if target.Kind == happ.KindUpstream {
		c.Mode = "upstream"
	} else if target.Kind == happ.KindVLESS {
		c.Mode = "vless"
	}
	_ = config.SaveToDir(s.dataDir, c)
	s.mu.Lock()
	s.cfg = c
	s.failedNodes = make(map[string]time.Time)
	s.recoverFailures = 0
	s.lastRecoverFail = time.Time{}
	s.mu.Unlock()

	info := target.Summary() + s.tunSuffix(c)
	s.setActiveInfo(info)
	s.updateTrayTooltip("GravProxy v" + config.AppVersion + " · " + info)
	if c.PinnedNode {
		s.logf("OK", "Выбран узел: %s", target.Summary())
	} else {
		s.logf("OK", "Автовыбор стабильного узла: %s", target.Summary())
	}
	return target.Summary(), nil
}

func (s *Service) autoVerifyStreamStability() {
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
		subCtx, subCancel := context.WithTimeout(context.Background(), 15*time.Second)
		sub := happ.FetchSubscriptionDetailed(subCtx, c.SubscriptionURL)
		subCancel()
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
	ctx, cancel := context.WithTimeout(context.Background(), 95*time.Second)
	defer cancel()
	if s.stopCh != nil {
		go func() {
			select {
			case <-s.stopCh:
				cancel()
			case <-ctx.Done():
			}
		}()
	}

	recs, err := s.probeStability(ctx, cands, engine.DefaultIdleHold)
	if err != nil || len(recs) == 0 {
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

	geoCtx, geoCancel := context.WithTimeout(context.Background(), 20*time.Second)
	probes, pErr := s.probeVless(geoCtx, stableCands)
	geoCancel()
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

	s.recoverMu.Lock()
	defer s.recoverMu.Unlock()
	if s.paused.Load() || !s.mgr.Running() {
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

	if err := s.startEngineWithPolicy(best, curCfg); err != nil {
		s.logf("WARN", "Не удалось перейти на стабильный узел %s: %v", best.Summary(), err)
		return
	}
	curCfg.EndpointURL = best.Raw
	_ = config.SaveToDir(s.dataDir, curCfg)
	s.mu.Lock()
	s.cfg = curCfg
	s.mu.Unlock()
	info := best.Summary() + s.tunSuffix(curCfg)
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
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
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
			ep, _, err := engine.ResolveSmartDNSAuto(ctx, exclude)
			return ep, err
		}
		ep, ok := happ.ParseSmartDNSURL(raw)
		if !ok {
			return happ.Endpoint{}, fmt.Errorf("некорректный адрес SmartDNS: %s", raw)
		}
		if ep.IsAuto {
			ep2, _, err := engine.ResolveSmartDNSAuto(ctx, exclude)
			return ep2, err
		}
		return ep, nil

	case "upstream":
		ep, ok := happ.ParseUpstreamProxyURL(c.EndpointURL)
		if !ok {
			return happ.Endpoint{}, fmt.Errorf("некорректный адрес upstream-прокси")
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
			sub := happ.FetchSubscriptionDetailed(ctx, c.SubscriptionURL)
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
						if (exclude != "" || failed[c.EndpointURL] || chosen.Endpoint.Raw != c.EndpointURL) && !c.PinnedNode {
							c.EndpointURL = chosen.Endpoint.Raw
							_ = config.SaveToDir(s.dataDir, c)
							s.mu.Lock()
							s.cfg = c
							s.mu.Unlock()
						}
						return chosen.Endpoint, nil
					}
				}
			}
		}
		disc := s.findHapp()
		if disc.EndpointURL != "" {
			if ep, ok := happ.ParseVlessURL(disc.EndpointURL); ok && !isExcluded(ep.Raw) {
				return ep, nil
			}
		} else if disc.SubURL != "" {
			sub := happ.FetchSubscriptionDetailed(ctx, disc.SubURL)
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
	s.recoverMu.Lock()
	defer s.recoverMu.Unlock()
	err := s.failoverOrRepickLocked()
	if err == nil {
		s.resetRecoverBackoff()
	}
	return err
}

func (s *Service) failoverOrRepickLocked() error {
	ep, _, _, _ := s.mgr.Active()
	exclude := ep.Raw
	if exclude != "" {
		s.markNodeFailed(exclude)
	}
	s.mu.Lock()
	c := s.cfg
	c.PinnedNode = false
	s.cfg = c
	s.mu.Unlock()
	s.logf("INFO", "Подбор рабочего узла...")
	nextEp, err := s.resolveEndpointForConfig(c, exclude)
	if err != nil {
		s.logf("ERR", "Не удалось подобрать узел: %v", err)
		return err
	}
	if err := s.startEngineWithPolicy(nextEp, c); err != nil {
		s.markNodeFailed(nextEp.Raw)
		s.logf("ERR", "Ошибка запуска узла %s: %v", nextEp.Summary(), err)
		return err
	}
	info := nextEp.Summary() + s.tunSuffix(c)
	s.setActiveInfo(info)
	s.updateTrayTooltip("GravProxy · " + info)
	s.showBalloon("GravProxy переключён", nextEp.Summary())
	s.logf("OK", "Активен узел: %s", nextEp.Summary())
	return nil
}

func (s *Service) togglePause() (bool, error) {
	if s.paused.Load() {
		err := s.startProxyFromConfig()
		if err == nil {
			s.ensureBrowserPAC()
			s.logf("INFO", "Прокси возобновлён")
		} else {
			s.logf("ERR", "Не удалось возобновить прокси: %v", err)
		}
		return err == nil, err
	}
	s.paused.Store(true)
	s.mgr.Stop()
	s.setActiveInfo("Приостановлено")
	s.updateTrayTooltip("GravProxy · Приостановлено")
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
	if s.paused.Load() || !s.mgr.Running() {
		return false
	}
	s.mu.Lock()
	c := s.cfg
	s.mu.Unlock()
	if !c.Components.BrowserPAC {
		s.setPACStateOnce("off", "", "")
		return false
	}
	if c.PACMode == "browser" {
		s.setPACStateOnce("browser", "PAC", "Browser PAC работает через флаги браузеров (без WinINet)")
		return false
	}
	st := pac.QuerySystemPACState(c.PACPort)
	if st.ExternalProxyActive {
		s.setPACStateOnce("external", "PAC", "Обнаружен внешний системный прокси/VPN — PAC не перезаписывается")
		return false
	}
	if st.OurPACActive {
		s.setPACStateOnce("ok", "", "")
		return false
	}
	restored, err := pac.EnsureSystemPAC(pac.DefaultPACURL(c.PACPort), s.dataDir, c.PACPort)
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
	if !s.recoverMu.TryLock() {
		return
	}
	defer s.recoverMu.Unlock()

	if s.paused.Load() || !s.mgr.Running() {
		return
	}
	s.mu.Lock()
	c := s.cfg
	fails := s.recoverFailures
	lastFail := s.lastRecoverFail
	lastVPNProbe := s.lastVPNProbeAt
	s.mu.Unlock()

	curEp, _, _, _ := s.mgr.Active()
	vpnName := strings.TrimSpace(s.detectVPN())
	if curEp.Kind == happ.KindDirect && vpnName == "" {
		s.logf("NET", "%s: системный VPN отключён — возврат на настроенный маршрут...", reason)
		if err := s.startProxyFromConfig(); err != nil {
			if fErr := s.failoverOrRepickLocked(); fErr != nil {
				s.logf("ERR", "Не удалось вернуться на узел после отключения VPN: %v", fErr)
				return
			}
		}
		s.resetRecoverBackoff()
		return
	}
	if curEp.Kind != happ.KindDirect && vpnName != "" && !c.Components.VPNTun && (c.Mode == "vless" || c.Mode == "smartdns") {
		shouldProbeVPN := reason == "Смена сети" || reason == "Стартовая проверка узла" ||
			lastVPNProbe.IsZero() || time.Since(lastVPNProbe) >= 3*time.Minute
		if shouldProbeVPN {
			s.mu.Lock()
			s.lastVPNProbeAt = time.Now()
			s.mu.Unlock()
			if ep, detail, ok := s.directVPNEndpoint(); ok {
				if err := s.mgr.Start(ep, c.ProxyPort); err == nil {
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

	s.logf("NET", "%s: проверка подключения через 127.0.0.1:%d...", reason, c.ProxyPort)
	ok, lat, detail := quickProxyCheck(c.ProxyPort)
	s.mu.Lock()
	s.lastCheckAt = time.Now().Format("15:04:05")
	s.lastCheckOk = ok
	s.mu.Unlock()
	if ok {
		s.resetRecoverBackoff()
		s.logf("OK", "%s: маршрут работает (%s, %d ms)", reason, detail, lat)
		return
	}

	ep, _, _, _ := s.mgr.Active()
	if ep.Raw != "" {
		s.markNodeFailed(ep.Raw)
	} else if strings.TrimSpace(c.EndpointURL) != "" {
		if parsed, ok := happ.ParseProxyEndpointURL(c.EndpointURL); ok {
			s.markNodeFailed(parsed.Raw)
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
				c.SubscriptionURL = disc.SubURL
				_ = config.SaveToDir(s.dataDir, c)
				s.mu.Lock()
				s.cfg = c
				s.mu.Unlock()
				s.logf("NET", "Подписка автоматически подхвачена из %s", disc.Source)
			}
		}
	}
	if err := s.failoverOrRepickLocked(); err != nil {
		s.mu.Lock()
		s.recoverFailures++
		s.lastRecoverFail = time.Now()
		s.mu.Unlock()
		s.logf("ERR", "Восстановление не удалось: %v", err)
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

	time.AfterFunc(6*time.Second, func() {
		select {
		case <-s.stopCh:
			return
		default:
		}
		runWatchTick()
	})

	lastNetFP := networkFingerprint()
	lastTick := time.Now()

	for {
		select {
		case <-s.stopCh:
			return
		case <-updTimer.C:
			s.checkUpdates(false)
			updTimer.Reset(6 * time.Hour)
		case <-rsTicker.C:
			go s.syncRuleSetsIfNeeded(false)
		case <-watchTicker.C:
			runWatchTick()
		case <-pacTicker.C:
			s.ensureBrowserPAC()
			now := time.Now()
			slept := now.Sub(lastTick) > 25*time.Second
			lastTick = now
			curFP := networkFingerprint()
			netChanged := curFP != "" && lastNetFP != "" && curFP != lastNetFP
			if curFP != "" {
				lastNetFP = curFP
			}
			if (slept || netChanged) && !s.paused.Load() && s.mgr.Running() {
				if netChanged {
					s.resetRecoverBackoff()
					s.mu.Lock()
					delete(s.failedNodes, "direct://system-vpn")
					s.mu.Unlock()
				}
				why := "Смена сети"
				if slept {
					why = "Выход из сна"
				}
				go func(reason string) {
					time.Sleep(2 * time.Second)
					select {
					case <-s.stopCh:
						return
					default:
					}
					s.recoverProxy(reason)
				}(why)
			}
		case <-healthTicker.C:
			if s.paused.Load() || !s.mgr.Running() {
				continue
			}
			go s.recoverProxy("Плановая проверка")
		}
	}
}

func (s *Service) checkUpdates(interactive bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	s.mu.Lock()
	port := s.cfg.ProxyPort
	s.mu.Unlock()
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	info, err := updater.CheckLatest(ctx, config.GitHubRepo, config.AppVersion, proxyURL)
	if err != nil {
		if interactive {
			s.showBalloon("Проверка обновлений", "Ошибка: "+err.Error())
		}
		return
	}
	if info.IsNewer {
		s.mu.Lock()
		s.availUpd = info
		s.mu.Unlock()
		s.showBalloon("Доступно обновление GravProxy "+info.Tag, "Откройте меню трея → «Установить обновление»")
	} else if interactive {
		s.showBalloon("GravProxy актуален", fmt.Sprintf("Установлена последняя версия v%s", config.AppVersion))
	}
}

func (s *Service) runAndInstallUpdate() {
	s.mu.Lock()
	info := s.availUpd
	port := s.cfg.ProxyPort
	s.mu.Unlock()
	if info == nil {
		s.checkUpdates(true)
		return
	}
	s.showBalloon("Обновление GravProxy", "Скачивание "+info.Tag+"...")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	dlPath, err := updater.DownloadAndVerify(ctx, info, proxyURL, 1048576, nil)
	if err != nil {
		s.showBalloon("Ошибка обновления", err.Error())
		return
	}
	if err := updater.ApplyUpdateAndRestart(dlPath, "--tray"); err == nil {
		s.shutdown()
	}
}

func (s *Service) setActiveInfo(info string) {
	s.mu.Lock()
	s.activeInfo = info
	s.mu.Unlock()
}

func (s *Service) runMessageLoop(icoPath string) error {
	hInst, _, _ := procGetModuleHandleW.Call(0)
	clsName, _ := windows.UTF16PtrFromString("GravProxyTrayWnd")
	wndProc := syscall.NewCallback(trayWndProc)

	icoPtr, _ := windows.UTF16PtrFromString(icoPath)
	hIcon, _, _ := procLoadImageW.Call(0, uintptr(unsafe.Pointer(icoPtr)), imageIcon, 0, 0, lrLoadFile|lrDefaultSz)
	s.hIcon = hIcon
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
	s.hwnd.Store(hwnd)
	select {
	case <-s.stopCh:
		_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
	default:
	}
	s.addTrayIcon("GravProxy v" + config.AppVersion)
	defer s.removeTrayIcon()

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

func trayWndProc(hwnd uintptr, umsg uint32, wParam, lParam uintptr) uintptr {
	s := activeService.Load()
	switch umsg {
	case wmAppTray:
		switch uint32(lParam) {
		case wmLButtonDblClk:
			if s != nil {
				_ = exec.Command(s.selfExe).Start()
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
	case wmClose:
		if s != nil {
			s.removeTrayIcon()
		}
		_, _, _ = procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		if s != nil {
			s.removeTrayIcon()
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
		_, _ = s.togglePause()
	case idRepick:
		go func() { _ = s.failoverOrRepick() }()
	case idOpenUI:
		_ = exec.Command(s.selfExe).Start()
	case idLaunchAG:
		_ = exec.Command(s.selfExe, "--launch", "antigravity").Start()
	case idLaunchOC:
		_ = exec.Command(s.selfExe, "--launch", "opencode").Start()
	case idLaunchCl:
		cmd := exec.Command("cmd.exe", "/c", "start", "", "Claude:")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		_ = cmd.Start()
	case idOpenGem:
		_ = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", "https://gemini.google.com/app").Start()
	case idOpenNB:
		_ = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", "https://notebooklm.google.com/").Start()
	case idOpenV0:
		_ = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", "https://v0.app").Start()
	case idElevateVPN:
		go func() {
			if err := patcher.LaunchElevated(s.selfExe, "--tray"); err == nil {
				s.shutdown()
			} else {
				s.logf("WARN", "Запрос прав администратора отменён: %v", err)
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
}

func appendMenuItem(hMenu uintptr, flags, id uint32, text string) {
	if flags == mfSeparator {
		_, _, _ = procAppendMenuW.Call(hMenu, uintptr(flags), 0, 0)
		return
	}
	ptr, _ := windows.UTF16PtrFromString(text)
	_, _, _ = procAppendMenuW.Call(hMenu, uintptr(flags), uintptr(id), uintptr(unsafe.Pointer(ptr)))
}

func (s *Service) addTrayIcon(tip string) {
	nid := notifyIconDataW{
		cbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:             s.hwnd.Load(),
		uID:              1,
		uFlags:           nifMessage | nifIcon | nifTip,
		uCallbackMessage: wmAppTray,
		hIcon:            s.hIcon,
	}
	copyUTF16(nid.szTip[:], tip)
	_, _, _ = procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
}

func (s *Service) updateTrayTooltip(tip string) {
	h := s.hwnd.Load()
	if h == 0 {
		return
	}
	nid := notifyIconDataW{
		cbSize: uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:   h,
		uID:    1,
		uFlags: nifTip,
	}
	copyUTF16(nid.szTip[:], tip)
	_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (s *Service) showBalloon(title, body string) {
	h := s.hwnd.Load()
	if h == 0 {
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
	_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (s *Service) removeTrayIcon() {
	h := s.hwnd.Load()
	if h == 0 || !s.iconRemoved.CompareAndSwap(false, true) {
		return
	}
	nid := notifyIconDataW{
		cbSize: uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:   h,
		uID:    1,
	}
	_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

func (s *Service) shutdown() {
	if s.stopCh != nil {
		s.stopOnce.Do(func() {
			close(s.stopCh)
		})
	}
	if h := s.hwnd.Load(); h != 0 {
		_, _, _ = procPostMessageW.Call(h, wmClose, 0, 0)
	}
}

func copyUTF16(dst []uint16, s string) {
	u16, err := windows.UTF16FromString(s)
	if err != nil {
		return
	}
	n := len(u16)
	if n > len(dst) {
		n = len(dst)
		u16[n-1] = 0
	}
	copy(dst, u16[:n])
}
