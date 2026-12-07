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
	AntigravityOK  bool                  `json:"antigravityOk"`
	OpenCodeOK     bool                  `json:"openCodeOk"`
	IsAdmin        bool                  `json:"isAdmin"`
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
	if pacOpen {
		if st := a.queryTrayStatus(dataDir, cfg.PACPort); st != nil {
			if s, ok := st["endpoint"].(string); ok {
				activeSummary = s
			}
			if k, ok := st["endpointKey"].(string); ok {
				activeKey = k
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
		AntigravityOK:  len(patcher.FindAntigravityRoots()) > 0,
		OpenCodeOK:     patcher.FindOpenCodeCLI() != "" || patcher.FindOpenCodeGUI() != "",
		IsAdmin:        patcher.IsProcessElevated(),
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
	SelectedNodeRaw string `json:"selectedNodeRaw"`
	PinnedNode      bool   `json:"pinnedNode"`
	SmartDNSURL     string `json:"smartDnsUrl"`
	Tray            bool   `json:"tray"`
	Antigravity     bool   `json:"antigravity"`
	BrowserPAC      bool   `json:"browserPac"`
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
				if req.PinnedNode && strings.TrimSpace(req.SelectedNodeRaw) != "" {
					if selEp, ok := happ.ParseProxyEndpointURL(req.SelectedNodeRaw); ok {
						cfg.EndpointURL = selEp.Raw
						cfg.PinnedNode = true
						a.log("  [OK] Выбран узел вручную: " + selEp.Summary())
					} else {
						cfg.PinnedNode = false
					}
				} else {
					cfg.PinnedNode = false
				}
				if !cfg.PinnedNode {
					sub := happ.FetchSubscriptionDetailed(ctx, subIn)
					if len(sub.Nodes) == 0 {
						msg := "Не удалось получить узлы подписки: " + sub.Error
						a.log("  [FAIL] " + msg)
						a.setStep("files", "fail", "ошибка")
						return ActionResult{OK: false, Message: msg, Issues: 1}
					}
					a.setProgress(32, "Проверка узлов подписки...")
					a.log(fmt.Sprintf("  [INFO] Найдено узлов: %d (%s), проверяю Google GeoIP и стабильность...", len(sub.Nodes), sub.Via))
					probes, err := engine.ProbeVlessNodesCached(ctx, dataDir, sub.Nodes, false)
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
					a.log(fmt.Sprintf("  [OK] Выбран узел: %s (%s, %d ms, stability=%s, clean=%v, gemini=%v, nb=%v; чистых=%d, Gemini=%d)",
						chosen.Endpoint.Summary(), chosen.Country, chosen.LatencyMs, chosen.Stability, chosen.GoogleClean, chosen.GeminiClean, chosen.NotebookOk, cleanCnt, gemCnt))
					if cleanCnt == 0 {
						a.log("  [WARN] Ни один узел не прошёл Google GeoIP (чистых=0) — Antigravity и NotebookLM могут вернуть 400/unsupported")
					}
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

	wantVPNTun := cfg.Components.VPNTun && cfg.Mode != "smartdns"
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
		rsSum := engine.EnsureRuleSets(rsCtx, dataDir, proxyForRS, false)
		rsCancel()
		if rsSum.Ready > 0 {
			a.log(fmt.Sprintf("  [OK] Списки маршрутизации VPN (.srs): готовы %d/%d (обновлено: %d)", rsSum.Ready, rsSum.Total, rsSum.Updated))
		} else {
			a.log("  [WARN] Списки .srs ещё не скачаны — будут использованы встроенные домены и докачка в фоне после запуска")
		}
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
		if wantVPNTun {
			if patcher.IsProcessElevated() {
				if err := patcher.SetElevatedTrayAutostart(installedExe); err != nil {
					a.log("  [WARN] Автозапуск с правами UAC (Планировщик): " + err.Error())
					_ = patcher.SetTrayAutostart(installedExe)
				} else {
					a.log("  [OK] Настроен автозапуск GravProxy (TUN VPN, задача Планировщика без окна UAC)")
				}
			} else {
				if err := patcher.SetTrayAutostart(installedExe); err != nil {
					a.log("  [WARN] Автозапуск: " + err.Error())
				} else {
					a.log("  [INFO] Автозапуск без UAC; для автостарта TUN при входе в Windows нажмите «Обновить» один раз от администратора")
				}
			}
		} else {
			if err := patcher.SetTrayAutostart(installedExe); err != nil {
				a.log("  [WARN] Автозапуск: " + err.Error())
			} else {
				a.log("  [OK] Настроен автозапуск GravProxy (--tray)")
			}
		}

		trayUp := false
		if wantVPNTun && !patcher.IsProcessElevated() {
			a.log("  [INFO] Запрашиваю права администратора (UAC) для создания виртуального TUN-адаптера...")
			trayUp = ensureElevatedTrayProxyUp(installedExe, dataDir, cfg.ProxyPort)
			if !trayUp {
				a.log("  [WARN] Права UAC не предоставлены — запускаю обычный локальный прокси без TUN")
				trayUp = ensureTrayProxyUp(installedExe, dataDir, cfg.ProxyPort)
			}
		} else {
			trayUp = ensureTrayProxyUp(installedExe, dataDir, cfg.ProxyPort)
		}

		if trayUp {
			if wantVPNTun {
				st := a.queryTrayStatus(dataDir, cfg.PACPort)
				if ta, _ := st["tunActive"].(bool); ta {
					modeLbl := "Заблокированное в РФ"
					if cfg.VPNMode == engine.VPNModeGlobal {
						modeLbl = "Весь мир, кроме РФ"
					}
					a.log(fmt.Sprintf("  [OK] Прокси 127.0.0.1:%d и системный TUN VPN (%s) запущены", cfg.ProxyPort, modeLbl))
				} else {
					a.log(fmt.Sprintf("  [WARN] Локальный прокси 127.0.0.1:%d запущен, но TUN-адаптер не активен (проверьте права администратора в журнале)", cfg.ProxyPort))
				}
			} else {
				a.log(fmt.Sprintf("  [OK] Локальный прокси запущен: 127.0.0.1:%d", cfg.ProxyPort))
			}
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
		a.log("  [OK] Очищены переменные среды AG_LS_PROXY / AG_PROXY_*")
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
	return a.doTrayJSONRequest(dataDir, pacPort, method, path, nil, timeout)
}

func (a *App) doTrayJSONRequest(dataDir string, pacPort int, method, path string, payload any, timeout time.Duration) ([]byte, int, error) {
	tok := config.ReadControlToken(dataDir)
	if tok == "" {
		return nil, 0, fmt.Errorf("missing token")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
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
	LastCheckAt     string `json:"lastCheckAt"`
	LastCheckOk     bool   `json:"lastCheckOk"`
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

	rsStat := engine.RuleSetsStatus(dataDir)
	ls := LiveStatus{
		Installed:     isInstalledInDir(dataDir, pOpen, pendingDel),
		ProxyRunning:  pOpen,
		PACRunning:    pacOpen,
		PinnedNode:    c.PinnedNode,
		CanRepick:     c.Mode == "smartdns" || strings.TrimSpace(c.SubscriptionURL) != "",
		Mode:          c.Mode,
		PACState:      "off",
		YouTubePAC:    c.Components.YouTubePAC && c.Mode != "smartdns",
		VPNTun:        c.Components.VPNTun && c.Mode != "smartdns",
		VPNMode:       engine.NormalizeVPNMode(c.VPNMode),
		RuleSetsReady: rsStat.Ready,
		RuleSetsTotal: rsStat.Total,
	}

	if pacOpen {
		if st := a.queryTrayStatus(dataDir, c.PACPort); st != nil {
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

func (a *App) UpdateRuleSets() ActionResult {
	a.opRunning.Store(true)
	defer a.opRunning.Store(false)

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
		_ = a.sendTrayControlTimeout(dataDir, cfg.PACPort, "/_ctl/reload", 20*time.Second)
	}
	a.setProgress(100, "Готово")
	if sum.Ready == 0 {
		return ActionResult{OK: false, Message: "Не удалось скачать списки .srs", Issues: issues}
	}
	return ActionResult{OK: issues == 0, Message: fmt.Sprintf("Списки готовы: %d/%d", sum.Ready, sum.Total), Issues: issues}
}

func (a *App) RequestElevation() ActionResult {
	if patcher.IsProcessElevated() {
		return ActionResult{OK: true, Message: "Уже запущено с правами администратора"}
	}
	a.stateMu.Lock()
	selfExe := a.selfExe
	a.stateMu.Unlock()
	if err := patcher.LaunchElevated(selfExe); err != nil {
		return ActionResult{OK: false, Message: err.Error(), Issues: 1}
	}
	if a.ctx != nil {
		runtime.Quit(a.ctx)
	}
	return ActionResult{OK: true, Message: "Перезапуск с правами администратора"}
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
	a.log(fmt.Sprintf("  [OK] Проверено: чистых=%d, стабильных (>65с)=%d, обрыв 60с=%d", cleanCnt, stableCnt, cutCnt))
	a.setProgress(100, "Готово")
	return opts
}

func (a *App) TestNodesStability(sourceInput string) []NodeOption {
	a.opRunning.Store(true)
	defer a.opRunning.Store(false)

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

	tickDone := make(chan struct{})
	go func() {
		start := time.Now()
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-tickDone:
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
	close(tickDone)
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
					_ = a.SelectNode("", false)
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
		body, status, err := a.doTrayJSONRequest(dataDir, cfg.PACPort, http.MethodPost, "/_ctl/switch", payload, 35*time.Second)
		if err != nil {
			a.log("  [FAIL] Переключение узла: " + err.Error())
			return ActionResult{OK: false, Message: err.Error(), Issues: 1}
		}
		if status >= 400 {
			msg := strings.TrimSpace(string(body))
			if msg == "" {
				msg = fmt.Sprintf("HTTP %d", status)
			}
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
		_ = config.SaveToDir(dataDir, cfg)
	}
	return ActionResult{OK: true, Message: "Узел выбран для установки"}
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
