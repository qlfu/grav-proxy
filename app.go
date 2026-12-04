package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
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
	"github.com/qlfu/grav-proxy/internal/pac"
	"github.com/qlfu/grav-proxy/internal/patcher"
	"github.com/qlfu/grav-proxy/internal/updater"
)

type App struct {
	ctx               context.Context
	stateMu           sync.Mutex
	selfExe           string
	logFn             func(string)
	pendingSelfDelete bool
	cleanupTempExe    string
	stopLive          chan struct{}
	uiReady           chan struct{}
	readyOnce         sync.Once
	opRunning         atomic.Bool
	trayClient        *http.Client
}

func newTrayClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives:   false,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     30 * time.Second,
		},
	}
}

func NewApp(selfExe string) *App {
	return &App{
		selfExe:    selfExe,
		stopLive:   make(chan struct{}),
		uiReady:    make(chan struct{}),
		trayClient: newTrayClient(),
	}
}

func (a *App) markUIReady() {
	if a.uiReady != nil {
		a.readyOnce.Do(func() {
			close(a.uiReady)
		})
	}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	go a.liveStreamLoop()
}

func (a *App) shutdown(ctx context.Context) {
	if a.stopLive != nil {
		select {
		case <-a.stopLive:
		default:
			close(a.stopLive)
		}
	}
	patcher.RemoveGUIPidFile()

	a.stateMu.Lock()
	cleanupTemp := a.cleanupTempExe
	pendingDel := a.pendingSelfDelete
	selfExe := a.selfExe
	a.cleanupTempExe = ""
	a.pendingSelfDelete = false
	a.stateMu.Unlock()

	if cleanupTemp != "" {
		scheduleSelfCleanup(cleanupTemp, "", "", false)
		return
	}
	if !pendingDel {
		return
	}
	_, dataDir, err := config.Load()
	if err != nil || dataDir == "" {
		return
	}
	scheduleSelfCleanup("", selfExe, dataDir, true)
}

func scheduleSelfCleanup(cleanupTempExe, selfExe, dataDir string, pendingSelfDelete bool) {
	var cmdLine string
	switch {
	case cleanupTempExe != "":
		cmdLine = fmt.Sprintf(`ping 127.0.0.1 -n 2 >nul & del /f /q "%s"`, cleanupTempExe)
	case pendingSelfDelete && dataDir != "" && selfExe != "":
		cmdLine = fmt.Sprintf(`ping 127.0.0.1 -n 2 >nul & del /f /q "%s" & rmdir "%s"`, selfExe, dataDir)
	default:
		return
	}
	c := exec.Command("cmd.exe", "/c", cmdLine)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	_ = c.Start()
}

func (a *App) log(line string) {
	if a.logFn != nil {
		a.logFn(line)
	}
	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "log:line", line)
	}
}

func (a *App) setProgress(pct int, header string) {
	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "progress:update", map[string]any{
			"percent": pct,
			"header":  header,
		})
	}
}

func (a *App) setStep(key, state, text string) {
	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "step:update", map[string]any{
			"key":   key,
			"state": state,
			"text":  text,
		})
	}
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
	AntigravityOK  bool                  `json:"antigravityOk"`
	OpenCodeOK     bool                  `json:"openCodeOk"`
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
	if pacOpen {
		if st := a.queryTrayStatus(dataDir, cfg.PACPort); st != nil {
			if s, ok := st["endpoint"].(string); ok {
				activeSummary = s
			}
		}
	}
	var disc happ.HappDiscovery
	if cfg.EndpointURL == "" && cfg.SubscriptionURL == "" {
		disc = happ.FindHappConfig()
	}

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
		AntigravityOK:  len(patcher.FindAntigravityRoots()) > 0,
		OpenCodeOK:     patcher.FindOpenCodeCLI() != "" || patcher.FindOpenCodeGUI() != "",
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

type SmartDNSTestSummary struct {
	OK          bool                         `json:"ok"`
	SelectedURL string                       `json:"selectedUrl"`
	Summary     string                       `json:"summary"`
	Results     []engine.SmartDNSProbeResult `json:"results"`
	Error       string                       `json:"error,omitempty"`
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
	var best *engine.SmartDNSProbeResult
	working := 0
	for i := range res {
		r := &res[i]
		if r.Score >= 2 {
			working++
		}
		if r.Score > 0 && (best == nil || r.Score > best.Score || (r.Score == best.Score && r.LatencyMs < best.LatencyMs)) {
			best = r
		}
	}
	if best == nil {
		return SmartDNSTestSummary{
			OK:      false,
			Results: res,
			Error:   "Ни один из проверенных SmartDNS не открывает AI-сервисы",
		}
	}
	return SmartDNSTestSummary{
		OK:          true,
		SelectedURL: best.URL,
		Summary:     fmt.Sprintf("%s (%d ms, рабочих %d/%d)", best.Name, best.LatencyMs, working, len(res)),
		Results:     res,
	}
}

type InstallRequest struct {
	Mode            string `json:"mode"` // "vless" | "smartdns" | "upstream"
	EndpointInput   string `json:"endpointInput"`
	SubscriptionURL string `json:"subscriptionUrl"`
	SmartDNSURL     string `json:"smartDnsUrl"`
	Tray            bool   `json:"tray"`
	Antigravity     bool   `json:"antigravity"`
	BrowserPAC      bool   `json:"browserPac"`
	YouTubePAC      bool   `json:"youtubePac"`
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
}

func (a *App) Install(req InstallRequest) ActionResult {
	a.opRunning.Store(true)
	defer a.opRunning.Store(false)

	a.stateMu.Lock()
	a.pendingSelfDelete = false
	a.cleanupTempExe = ""
	selfExe := a.selfExe
	a.stateMu.Unlock()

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
		OpenCode:      req.OpenCode,
		ClaudeDesktop: req.ClaudeDesktop,
	}
	if strings.EqualFold(strings.TrimSpace(req.PACMode), "system") {
		cfg.PACMode = "system"
	} else {
		cfg.PACMode = "browser"
	}
	cfg.ClaudeBaseURL = strings.TrimSpace(req.ClaudeBaseURL)
	cfg.ClaudeAuthScheme = req.ClaudeScheme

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

		var directEp happ.Endpoint
		hasDirectEp := false
		if subIn == "" || (in != "" && !strings.EqualFold(in, strings.TrimSpace(cfg.EndpointURL))) {
			directEp, hasDirectEp = happ.ParseProxyEndpointURL(in)
		}
		if hasDirectEp {
			nextMode := "vless"
			if directEp.Kind == happ.KindUpstream {
				nextMode = "upstream"
			}
			applyEndpointSelection(&cfg, nextMode, directEp.Raw, "")
			a.log("  [OK] Выбран узел: " + directEp.Summary())
		} else {
			if subIn == "" && (strings.HasPrefix(strings.ToLower(in), "http") || happ.IsBlookAutoURL(in)) {
				subIn = in
			}
			if subIn == "" {
				disc := happ.FindHappConfig()
				if disc.EndpointURL != "" {
					applyEndpointSelection(&cfg, "", disc.EndpointURL, "")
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
				sub := happ.FetchSubscriptionDetailed(ctx, subIn)
				if len(sub.Nodes) == 0 {
					msg := "Не удалось получить узлы подписки: " + sub.Error
					a.log("  [FAIL] " + msg)
					a.setStep("files", "fail", "ошибка")
					return ActionResult{OK: false, Message: msg, Issues: 1}
				}
				a.setProgress(32, "Проверка узлов подписки...")
				a.log(fmt.Sprintf("  [INFO] Найдено узлов: %d (%s), проверяю Google GeoIP...", len(sub.Nodes), sub.Via))
				probes, err := engine.ProbeVlessNodes(ctx, sub.Nodes)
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
				a.log(fmt.Sprintf("  [OK] Выбран узел: %s (%s, %d ms, clean=%v, gemini=%v, nb=%v; чистых=%d, Gemini=%d)",
					chosen.Endpoint.Summary(), chosen.Country, chosen.LatencyMs, chosen.GoogleClean, chosen.GeminiClean, chosen.NotebookOk, cleanCnt, gemCnt))
				if cleanCnt == 0 {
					a.log("  [WARN] Ни один узел не прошёл Google GeoIP (чистых=0) — Antigravity и NotebookLM могут вернуть 400/unsupported")
				}
			}
		}
		if cfg.EndpointURL == "" {
			msg := "Не найдена конфигурация VLESS / Happ / Blook. Вставьте ключ vless://, подписку https://, blook://auto или выберите SmartDNS."
			a.log("  [FAIL] " + msg)
			a.setStep("files", "fail", "не задан")
			return ActionResult{OK: false, Message: msg, Issues: 1}
		}
	}

	if err := config.SaveToDir(dataDir, cfg); err != nil {
		a.log("  [FAIL] Ошибка сохранения config.json: " + err.Error())
		a.setStep("files", "fail", "ошибка")
		return ActionResult{OK: false, Message: err.Error(), Issues: 1}
	}

	a.setProgress(42, "Остановка предыдущего прокси...")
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
	waitPortsClosed(cfg.ProxyPort, cfg.PACPort, 1500*time.Millisecond)
	patcher.CleanupLegacyStartupEntries()

	a.setProgress(48, "Копирование GravProxy.exe...")
	installedExe := filepath.Join(dataDir, "GravProxy.exe")
	if err := copySelfExe(selfExe, installedExe); err != nil {
		a.log("  [WARN] Не удалось обновить копию в каталоге данных: " + err.Error())
	} else {
		a.log("  [OK] Установлен " + installedExe)
	}
	a.setStep("files", "ok", "готово")

	issues := 0
	if req.Tray {
		a.setProgress(55, "Запуск встроенного прокси и трея...")
		a.setStep("tray", "active", "...")
		if err := patcher.SetTrayAutostart(installedExe); err != nil {
			a.log("  [WARN] Автозапуск: " + err.Error())
		} else {
			a.log("  [OK] Настроен автозапуск GravProxy (--tray)")
		}
		if ensureTrayProxyUp(installedExe, dataDir, cfg.ProxyPort) {
			a.log(fmt.Sprintf("  [OK] Локальный прокси запущен: 127.0.0.1:%d", cfg.ProxyPort))
			a.setStep("tray", "ok", "готово")
		} else {
			a.log(fmt.Sprintf("  [FAIL] Не удалось запустить локальный прокси на :%d", cfg.ProxyPort))
			a.setStep("tray", "fail", "ошибка")
			issues++
		}
	} else {
		a.setStep("tray", "skip", "пропущено")
	}

	issues += len(a.applyTargetPatches(dataDir, installedExe, &cfg, req, true))

	a.setProgress(94, "Проверка подключения...")
	a.setStep("tests", "active", "...")
	if isLoopbackOpen(cfg.ProxyPort, 300*time.Millisecond) {
		items := a.RunConnectivityTest()
		reqOk, reqTot := 0, 0
		for _, it := range items {
			if !it.Optional {
				reqTot++
				if it.OK {
					reqOk++
				}
			}
		}
		if reqTot > 0 && reqOk == reqTot {
			a.setStep("tests", "ok", fmt.Sprintf("%d/%d OK", reqOk, reqTot))
		} else if reqOk > 0 {
			a.setStep("tests", "ok", fmt.Sprintf("%d/%d OK", reqOk, reqTot))
		} else {
			a.setStep("tests", "fail", "ошибка")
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
			a.setProgress(65, "Патч Antigravity 2.0...")
			a.setStep("patch", "active", "...")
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
			a.log(fmt.Sprintf("  [OK] Antigravity: пропатчено=%d, уже пропатчено=%d", p, alr))
			if emitSteps {
				a.setStep("patch", "ok", "готово")
			}
		} else {
			a.log("  [SKIP] Antigravity не найден")
			if emitSteps {
				a.setStep("patch", "skip", "не найден")
			}
		}
	} else if emitSteps {
		a.setStep("patch", "skip", "пропущено")
	}

	if req.OpenCode {
		if emitSteps {
			a.setProgress(75, "Настройка OpenCode...")
			a.setStep("opencode", "active", "...")
		}
		msg, err := patcher.ConfigureOpenCode(dataDir, installedExe, fmt.Sprintf("http://127.0.0.1:%d", cfg.ProxyPort))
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
	if req.BrowserPAC {
		if emitSteps {
			a.setProgress(88, "Настройка Browser PAC...")
			a.setStep("pac", "active", "...")
		}
		if err := a.configurePACMode(dataDir, *cfg); err != nil {
			a.log("  [FAIL] PAC: " + err.Error())
			issues = append(issues, "PAC: "+err.Error())
			if emitSteps {
				a.setStep("pac", "fail", "ошибка")
			}
		} else {
			pacStepOk = true
		}
	} else {
		_ = pac.RestoreSystemPAC(dataDir, cfg.PACPort)
		_, _ = patcher.RestoreBrowserPACFlags(dataDir)
	}
	if req.Antigravity || req.OpenCode {
		cnt := patcher.PatchShortcuts(dataDir, installedExe, req.Antigravity, req.OpenCode)
		if cnt > 0 {
			a.log(fmt.Sprintf("  [OK] Обновлено ярлыков: %d", cnt))
			pacStepOk = true
		}
	}
	if emitSteps {
		if req.BrowserPAC || req.Antigravity || req.OpenCode {
			if pacStepOk {
				a.setStep("pac", "ok", "готово")
			}
		} else {
			a.setStep("pac", "skip", "пропущено")
		}
	}
	return issues
}

func (a *App) Repatch(req InstallRequest) ActionResult {
	a.setProgress(10, "Подготовка перепатча...")
	cfg, dataDir, _ := config.Load()
	oldPACMode := cfg.PACMode
	oldBrowserPAC := cfg.Components.BrowserPAC
	oldYouTubePAC := cfg.Components.YouTubePAC
	if strings.EqualFold(strings.TrimSpace(req.PACMode), "system") {
		cfg.PACMode = "system"
	} else {
		cfg.PACMode = "browser"
	}
	cfg.Components.BrowserPAC = req.BrowserPAC
	cfg.Components.YouTubePAC = req.YouTubePAC
	pacChanged := cfg.PACMode != oldPACMode || cfg.Components.BrowserPAC != oldBrowserPAC || cfg.Components.YouTubePAC != oldYouTubePAC
	if pacChanged {
		_ = config.SaveToDir(dataDir, cfg)
	}

	a.stateMu.Lock()
	selfExe := a.selfExe
	a.stateMu.Unlock()

	installedExe := filepath.Join(dataDir, "GravProxy.exe")
	if _, err := os.Stat(installedExe); err != nil {
		installedExe = selfExe
	}
	a.log("== Перепатч приложений")
	issues := a.applyTargetPatches(dataDir, installedExe, &cfg, req, false)
	if pacChanged && isLoopbackOpen(cfg.PACPort, 150*time.Millisecond) {
		_ = a.sendTrayControlTimeout(dataDir, cfg.PACPort, "/_ctl/reload", 20*time.Second)
	}
	a.setProgress(100, "Готово")
	return ActionResult{OK: len(issues) == 0, Issues: len(issues), Message: "Перепатч завершён"}
}

func (a *App) RunConnectivityTest() []engine.ConnectivityCheckItem {
	cfg, dataDir, _ := config.Load()
	if !isLoopbackOpen(cfg.ProxyPort, 250*time.Millisecond) {
		a.log(fmt.Sprintf("  [FAIL] Порт 127.0.0.1:%d не отвечает", cfg.ProxyPort))
		return nil
	}
	a.log("== Проверка подключения через 127.0.0.1:" + fmt.Sprintf("%d", cfg.ProxyPort))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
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
	if cfg.Components.BrowserPAC {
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

func (a *App) Uninstall() ActionResult {
	a.opRunning.Store(true)
	defer a.opRunning.Store(false)

	cfg, dataDir, _ := config.Load()
	a.log("== Удаление GravProxy")
	if isLoopbackOpen(cfg.PACPort, 150*time.Millisecond) {
		_ = a.sendTrayControl(dataDir, cfg.PACPort, "/_ctl/stop")
		time.Sleep(350 * time.Millisecond)
	}
	_ = patcher.StopGravProxyTrayProcesses(dataDir)
	if n := patcher.StopLegacyAgProxyProcesses(); n > 0 {
		a.log(fmt.Sprintf("  [OK] Остановлены процессы v1.x (%d)", n))
	}
	if waitPortsClosed(cfg.ProxyPort, cfg.PACPort, 2*time.Second) {
		a.log("  [OK] Локальный прокси и значок в трее остановлены")
	} else {
		a.log("  [WARN] Порты локального прокси не освободились полностью")
	}

	patcher.RemoveTrayAutostart()
	patcher.CleanupLegacyStartupEntries()
	_ = pac.RestoreSystemPAC(dataDir, cfg.PACPort)
	if bSum, err := patcher.RestoreBrowserPACFlags(dataDir); err == nil && (bSum.Shortcuts > 0 || bSum.Handlers > 0 || bSum.RunEntries > 0) {
		a.log(fmt.Sprintf("  [OK] Флаги Browser PAC сняты (ярлыков=%d, URL=%d, автозапуск=%d)", bSum.Shortcuts, bSum.Handlers, bSum.RunEntries))
	}
	a.log("  [OK] Системный Browser PAC снят")

	if closed := patcher.StopTargetApps(true, true, true); len(closed) > 0 {
		a.log("  [OK] Закрыты приложения перед откатом: " + strings.Join(closed, ", "))
	}

	resCnt, errs := patcher.RestoreAntigravityBinaries(dataDir)
	for _, e := range errs {
		a.log("  [WARN] Откат Antigravity: " + e)
	}
	a.log(fmt.Sprintf("  [OK] Восстановлено бинарников Antigravity: %d", resCnt))

	scCnt := patcher.RestoreShortcuts(dataDir)
	a.log(fmt.Sprintf("  [OK] Восстановлено ярлыков: %d", scCnt))

	patcher.RemoveOpenCode(dataDir)
	_, _ = patcher.RemoveClaudeDesktopProxy("")
	if patcher.CleanupEnvVars() {
		a.log("  [OK] Очищены переменные среды AG_PROXY_*")
	}
	a.log("  [OK] Настройки OpenCode и Claude Desktop очищены")
	if restored, err := patcher.RestoreHappSettings(dataDir); err == nil && restored {
		a.log("  [OK] Настройки Happ (System Proxy / TUN) восстановлены")
	}

	issues := len(errs)
	if dataDir != "" {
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

		if a.ctx == nil {
			a.stateMu.Lock()
			cleanupTemp := a.cleanupTempExe
			curSelf := a.selfExe
			pendingDel := a.pendingSelfDelete
			a.cleanupTempExe = ""
			a.pendingSelfDelete = false
			a.stateMu.Unlock()
			scheduleSelfCleanup(cleanupTemp, curSelf, dataDir, pendingDel)
		}
	}

	a.setProgress(100, "Удалено")
	if issues > 0 {
		return ActionResult{OK: false, Issues: issues, Message: "Откат завершён с замечаниями"}
	}
	return ActionResult{OK: true, Issues: 0, Message: "Откат завершён"}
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

func (a *App) CheckUpdates() (*updater.ReleaseInfo, error) {
	cfg, _, _ := config.Load()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return updater.CheckLatest(ctx, config.GitHubRepo, config.AppVersion, fmt.Sprintf("http://127.0.0.1:%d", cfg.ProxyPort))
}

func (a *App) DownloadAndApplyUpdate(info updater.ReleaseInfo) error {
	cfg, _, _ := config.Load()
	a.log("== Загрузка обновления " + info.Tag)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", cfg.ProxyPort)
	dlPath, err := updater.DownloadAndVerify(ctx, &info, proxyURL, 1048576, func(p updater.DownloadProgress) {
		if a.ctx != nil {
			runtime.EventsEmit(a.ctx, "update:progress", p)
		}
	})
	if err != nil {
		a.log("  [FAIL] " + err.Error())
		return err
	}
	if strings.TrimSpace(info.ExpectedSHA256) != "" {
		a.log("  [OK] SHA-256 подтверждён, перезапуск...")
	} else {
		a.log("  [OK] Файл проверен (PE), перезапуск...")
	}
	if err := updater.ApplyUpdateAndRestart(dlPath); err != nil {
		return err
	}
	if a.ctx != nil {
		runtime.Quit(a.ctx)
	}
	return nil
}

func (a *App) OpenDataFolder() {
	_, dataDir, _ := config.Load()
	if dataDir != "" {
		_ = exec.Command("explorer.exe", dataDir).Start()
	}
}

func (a *App) OpenExternalURL(u string) {
	low := strings.ToLower(strings.TrimSpace(u))
	if strings.HasPrefix(low, "https://") {
		_ = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", u).Start()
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

func (a *App) doTrayRequest(dataDir string, pacPort int, method, path string, timeout time.Duration) ([]byte, int, error) {
	tok := config.ReadControlToken(dataDir)
	if tok == "" {
		return nil, 0, fmt.Errorf("missing token")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, fmt.Sprintf("http://127.0.0.1:%d%s", pacPort, path), nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("X-GravProxy-Token", tok)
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
	_, status, err := a.doTrayRequest(dataDir, pacPort, http.MethodPost, path, timeout)
	if err != nil {
		return err
	}
	if status >= 400 {
		return fmt.Errorf("tray control %s returned HTTP %d", path, status)
	}
	return nil
}

type LiveStatus struct {
	Installed    bool   `json:"installed"`
	ProxyRunning bool   `json:"proxyRunning"`
	PACRunning   bool   `json:"pacRunning"`
	Paused       bool   `json:"paused"`
	ActiveNode   string `json:"activeNode"`
	Mode         string `json:"mode"`
	PACState     string `json:"pacState"`
	YouTubePAC   bool   `json:"youtubePac"`
	UptimeSec    int64  `json:"uptimeSec"`
	LastCheckAt  string `json:"lastCheckAt"`
	LastCheckOk  bool   `json:"lastCheckOk"`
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
	var c config.Config
	if cfg != nil {
		c = *cfg
	} else {
		c, dataDir, _ = config.Load()
	}
	if dataDir == "" {
		dataDir, _ = config.DefaultDataDir()
	}

	pOpen := isLoopbackOpen(c.ProxyPort, 150*time.Millisecond)
	pacOpen := isLoopbackOpen(c.PACPort, 150*time.Millisecond)

	a.stateMu.Lock()
	pendingDel := a.pendingSelfDelete
	a.stateMu.Unlock()

	ls := LiveStatus{
		Installed:    isInstalledInDir(dataDir, pOpen, pendingDel),
		ProxyRunning: pOpen,
		PACRunning:   pacOpen,
		Mode:         c.Mode,
		PACState:     "off",
		YouTubePAC:   c.Components.YouTubePAC && c.Mode != "smartdns",
	}

	if pacOpen {
		if st := a.queryTrayStatus(dataDir, c.PACPort); st != nil {
			if s, ok := st["endpoint"].(string); ok {
				ls.ActiveNode = s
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
			if up, ok := st["uptimeSec"].(float64); ok {
				ls.UptimeSec = int64(up)
			}
			if lc, ok := st["lastCheckAt"].(string); ok {
				ls.LastCheckAt = lc
			}
			if lo, ok := st["lastCheckOk"].(bool); ok {
				ls.LastCheckOk = lo
			}
		}
	}

	if c.Components.BrowserPAC {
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
	cfg, dataDir, _ := config.Load()
	if !isLoopbackOpen(cfg.PACPort, 200*time.Millisecond) {
		msg := "Служба трея GravProxy не запущена"
		a.log("  [FAIL] " + msg)
		return ActionResult{OK: false, Message: msg, Issues: 1}
	}
	a.log("== Переключение на рабочий узел...")
	if err := a.sendTrayControlTimeout(dataDir, cfg.PACPort, "/_ctl/recheck", 35*time.Second); err != nil {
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

func (a *App) TogglePause() ActionResult {
	cfg, dataDir, _ := config.Load()
	if !isLoopbackOpen(cfg.PACPort, 200*time.Millisecond) {
		return ActionResult{OK: false, Message: "Служба трея GravProxy не запущена", Issues: 1}
	}
	if err := a.sendTrayControl(dataDir, cfg.PACPort, "/_ctl/toggle"); err != nil {
		return ActionResult{OK: false, Message: err.Error(), Issues: 1}
	}
	return ActionResult{OK: true}
}

func (a *App) liveStreamLoop() {
	if a.uiReady != nil {
		select {
		case <-a.uiReady:
		case <-a.stopLive:
			return
		}
	}

	var lastSeq uint64
	var lastStatus LiveStatus
	var hasLastStatus bool
	emitTick := func() {
		if a.ctx == nil {
			return
		}
		cfg, dataDir, _ := config.Load()
		var pacOpen bool
		if !a.opRunning.Load() {
			st := a.getLiveStatusWithConfig(&cfg, dataDir)
			if !hasLastStatus || st != lastStatus {
				runtime.EventsEmit(a.ctx, "status:live", st)
				lastStatus = st
				hasLastStatus = true
			}
			pacOpen = st.PACRunning
		} else {
			pacOpen = isLoopbackOpen(cfg.PACPort, 150*time.Millisecond)
		}
		if !pacOpen {
			return
		}
		res := a.queryTrayLogs(dataDir, cfg.PACPort, lastSeq)
		if res == nil {
			return
		}
		if res.Seq < lastSeq {
			lastSeq = 0
			res = a.queryTrayLogs(dataDir, cfg.PACPort, 0)
			if res == nil {
				return
			}
		}
		for _, e := range res.Lines {
			runtime.EventsEmit(a.ctx, "log:line", fmt.Sprintf("[%s] [%s] %s", e.Time, e.Level, e.Msg))
		}
		lastSeq = res.Seq
	}

	emitTick()
	t := time.NewTicker(1500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-a.stopLive:
			return
		case <-t.C:
			emitTick()
		}
	}
}

func (a *App) queryTrayLogs(dataDir string, pacPort int, since uint64) *trayLogsResp {
	body, status, err := a.doTrayRequest(dataDir, pacPort, http.MethodGet, fmt.Sprintf("/_ctl/logs?since=%d", since), 800*time.Millisecond)
	if err != nil || status >= 400 {
		return nil
	}
	var out trayLogsResp
	if err := json.Unmarshal(body, &out); err != nil {
		return nil
	}
	return &out
}

func (a *App) queryTrayStatus(dataDir string, pacPort int) map[string]any {
	body, status, err := a.doTrayRequest(dataDir, pacPort, http.MethodGet, "/_ctl/status", 800*time.Millisecond)
	if err != nil || status >= 400 {
		return nil
	}
	var m map[string]any
	_ = json.Unmarshal(body, &m)
	return m
}
