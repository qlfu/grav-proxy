package tray

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/qlfu/grav-proxy/internal/config"
	"github.com/qlfu/grav-proxy/internal/engine"
	"github.com/qlfu/grav-proxy/internal/happ"
	"github.com/qlfu/grav-proxy/internal/opencode"
	"github.com/qlfu/grav-proxy/internal/patcher"
)

const maxOCRotationAttempts = 5

func openCodeProxyPort(c config.Config) int {
	if c.OpenCodeProxyPort > 0 && c.OpenCodeProxyPort <= 65535 {
		return c.OpenCodeProxyPort
	}
	return config.DefaultOpenCodeProxyPt
}

func (s *Service) ocProbeExit(ctx context.Context, port int) opencode.ExitProbe {
	if s.probeOCExitFn != nil {
		return s.probeOCExitFn(ctx, port)
	}
	return opencode.ProbeExit(ctx, port)
}

func (s *Service) ocCleanState() opencode.CleanupResult {
	if s.cleanOCStateFn != nil {
		return s.cleanOCStateFn()
	}
	return opencode.CleanDefaultState()
}

func (s *Service) ocStopProcesses() []string {
	if s.stopOCFn != nil {
		return s.stopOCFn()
	}
	return patcher.StopOpenCodeProcesses()
}

func (s *Service) ocConfigureProxy(dataDir, selfExe, proxyURL string) error {
	if s.configureOCFn != nil {
		_, err := s.configureOCFn(dataDir, selfExe, proxyURL)
		return err
	}
	if strings.TrimSpace(selfExe) == "" {
		return nil
	}
	_, err := patcher.ConfigureOpenCode(dataDir, selfExe, proxyURL)
	return err
}

func (s *Service) ocLaunch() {
	if s.launchOCFn != nil {
		s.launchOCFn()
		return
	}
	if strings.TrimSpace(s.selfExe) != "" {
		s.launchUserApp(false, s.selfExe, "--launch", "opencode")
	}
}

func (s *Service) startOpenCodeEngineCtx(ctx context.Context, ep happ.Endpoint, c config.Config) error {
	if s.isStopping() {
		return fmt.Errorf("service stopping")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ocPort := openCodeProxyPort(c)
	wantBindPhys := s.isTUNActive()
	vpnOpts := engine.VPNOptions{BindPhysical: wantBindPhys}
	if s.startOCEngineFn != nil {
		if err := s.startOCEngineFn(ep, ocPort, vpnOpts); err != nil {
			return err
		}
		if s.isStopping() || ctx.Err() != nil {
			if s.ocMgr != nil {
				s.ocMgr.Stop()
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			return fmt.Errorf("service stopping")
		}
		s.mu.Lock()
		s.ocBindPhys = wantBindPhys
		s.mu.Unlock()
		return nil
	}
	if s.ocMgr == nil {
		return nil
	}
	if err := s.ocMgr.StartWithOptionsContext(ctx, ep, ocPort, vpnOpts); err != nil {
		return err
	}
	if s.isStopping() || ctx.Err() != nil {
		s.ocMgr.Stop()
		if err := ctx.Err(); err != nil {
			return err
		}
		return fmt.Errorf("service stopping")
	}
	s.mu.Lock()
	s.ocBindPhys = wantBindPhys
	s.mu.Unlock()
	return nil
}

func (s *Service) stopOpenCodeEngine() {
	if s.ocMgr != nil {
		s.ocMgr.Stop()
	}
}

func ocStabilityRank(st engine.NodeStabilityState) int {
	switch st {
	case engine.StabilityStable:
		return 2
	case engine.StabilityCut60s:
		return 0
	default:
		return 1
	}
}

func (s *Service) resolveOpenCodeCandidatesCtx(ctx context.Context, c config.Config) []happ.Endpoint {
	var rawCands []happ.Endpoint
	appendValid := func(nodes ...happ.Endpoint) {
		for _, n := range nodes {
			if n.Kind == happ.KindVLESS || n.Kind == happ.KindUpstream {
				if happ.IsUsableNode(n) {
					rawCands = append(rawCands, n)
				}
			} else if n.Kind == happ.KindSmartDNS && !n.IsAuto {
				rawCands = append(rawCands, n)
			}
		}
	}

	if strings.TrimSpace(c.SubscriptionURL) != "" {
		sub := s.fetchSubscription(ctx, c.SubscriptionURL)
		appendValid(sub.Nodes...)
	}
	if len(rawCands) == 0 {
		disc := s.findHapp()
		if disc.SubURL != "" {
			sub := s.fetchSubscription(ctx, disc.SubURL)
			appendValid(sub.Nodes...)
		}
		if disc.EndpointURL != "" {
			if ep, ok := happ.ParseProxyEndpointURL(disc.EndpointURL); ok {
				appendValid(ep)
			}
		}
	}
	if strings.TrimSpace(c.OpenCodeEndpointURL) != "" {
		if ep, ok := happ.ParseProxyEndpointURL(c.OpenCodeEndpointURL); ok {
			appendValid(ep)
		}
	}
	if strings.TrimSpace(c.EndpointURL) != "" {
		if ep, ok := happ.ParseProxyEndpointURL(c.EndpointURL); ok {
			appendValid(ep)
		}
	}
	if s.mgr != nil {
		if mainEp, _, running, _ := s.mgr.Active(); running && mainEp.Kind != happ.KindDirect {
			appendValid(mainEp)
		}
	}

	seen := make(map[string]struct{}, len(rawCands))
	out := make([]happ.Endpoint, 0, len(rawCands))
	for _, n := range rawCands {
		key := engine.StabilityKey(n)
		if key == "" {
			key = strings.TrimSpace(n.Raw)
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, n)
	}

	cache := engine.LoadStabilityCache(s.dataDir)
	sort.SliceStable(out, func(i, j int) bool {
		ri := ocStabilityRank(cache[engine.StabilityKey(out[i])].State)
		rj := ocStabilityRank(cache[engine.StabilityKey(out[j])].State)
		return ri > rj
	})
	return out
}

func (s *Service) ensureOpenCodeEngineCtx(ctx context.Context, c config.Config) {
	if s.isStopping() || s.paused.Load() || !c.Components.OpenCode {
		s.stopOpenCodeEngine()
		return
	}
	if s.ocMgr == nil && s.startOCEngineFn == nil {
		return
	}
	ledger := opencode.LoadLedger(s.dataDir, time.Now())

	var target happ.Endpoint
	if strings.TrimSpace(c.OpenCodeEndpointURL) != "" {
		if ep, ok := happ.ParseProxyEndpointURL(c.OpenCodeEndpointURL); ok {
			key := engine.StabilityKey(ep)
			if !opencode.IsBurned(ledger, key, "") {
				target = ep
			}
		}
	}
	if target.Kind == "" && s.mgr != nil {
		if mainEp, _, running, _ := s.mgr.Active(); running && mainEp.Kind != "" && mainEp.Kind != happ.KindDirect {
			if !opencode.IsBurned(ledger, engine.StabilityKey(mainEp), "") {
				target = mainEp
			}
		}
	}
	if target.Kind == "" {
		for _, cand := range s.resolveOpenCodeCandidatesCtx(ctx, c) {
			if !opencode.IsBurned(ledger, engine.StabilityKey(cand), "") {
				target = cand
				break
			}
		}
	}
	if target.Kind == "" {
		if ep, ok := happ.ParseProxyEndpointURL(c.EndpointURL); ok {
			target = ep
		}
	}
	if target.Kind == "" {
		return
	}

	ocPort := openCodeProxyPort(c)
	wantBindPhys := s.isTUNActive()
	if s.ocMgr != nil {
		curEp, curPort, running, _ := s.ocMgr.Active()
		s.mu.Lock()
		curBindPhys := s.ocBindPhys
		s.mu.Unlock()
		if running && curPort == ocPort && curBindPhys == wantBindPhys && strings.TrimSpace(curEp.Raw) == strings.TrimSpace(target.Raw) {
			return
		}
	}

	if err := s.startOpenCodeEngineCtx(ctx, target, c); err != nil {
		s.logf("WARN", "[OpenCode] Ошибка запуска выделенного прокси :%d (%s): %v", ocPort, target.Summary(), err)
		return
	}
	s.mu.Lock()
	s.ocBindPhys = wantBindPhys
	s.mu.Unlock()
	s.logf("INFO", "[OpenCode] Выделенный прокси активен на 127.0.0.1:%d (%s)", ocPort, target.Summary())
}

func (s *Service) openCodeStatusFields() map[string]any {
	s.mu.Lock()
	enabled := s.cfg.Components.OpenCode
	ocPort := openCodeProxyPort(s.cfg)
	lastIP := s.ocLastExitIP
	s.mu.Unlock()

	var ocEp happ.Endpoint
	var ocRunning bool
	var activePort int
	if s.ocMgr != nil {
		ocEp, activePort, ocRunning, _ = s.ocMgr.Active()
		if activePort > 0 {
			ocPort = activePort
		}
	}
	return map[string]any{
		"openCodeEnabled":     enabled,
		"openCodePort":        ocPort,
		"openCodeRunning":     ocRunning && !s.paused.Load(),
		"openCodeEndpoint":    ocEp.Summary(),
		"openCodeEndpointKey": engine.StabilityKey(ocEp),
		"openCodeExitIp":      lastIP,
	}
}

func (s *Service) resetOpenCodeLimitCtx(parentCtx context.Context) (map[string]any, error) {
	ctx, cancel := s.withStopContext(parentCtx)
	defer cancel()
	if err := s.acquireRecover(ctx); err != nil {
		return nil, err
	}
	defer s.releaseRecover()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.Lock()
	c := s.cfg
	cachedIP := s.ocLastExitIP
	s.mu.Unlock()
	if !c.Components.OpenCode {
		return nil, fmt.Errorf("компонент OpenCode отключён в настройках")
	}
	if s.paused.Load() {
		return nil, fmt.Errorf("прокси на паузе — сначала возобновите работу")
	}

	ocPort := openCodeProxyPort(c)
	now := time.Now()

	var curEp happ.Endpoint
	curRunning := false
	if s.ocMgr != nil {
		curEp, _, curRunning, _ = s.ocMgr.Active()
	}
	if curEp.Kind == "" && strings.TrimSpace(c.OpenCodeEndpointURL) != "" {
		if ep, ok := happ.ParseProxyEndpointURL(c.OpenCodeEndpointURL); ok {
			curEp = ep
		}
	}
	if curEp.Kind == "" && s.mgr != nil {
		if ep, _, r, _ := s.mgr.Active(); r && ep.Kind != happ.KindDirect {
			curEp = ep
		}
	}
	if curEp.Kind == "" && strings.TrimSpace(c.EndpointURL) != "" {
		if ep, ok := happ.ParseProxyEndpointURL(c.EndpointURL); ok {
			curEp = ep
		}
	}

	curKey := engine.StabilityKey(curEp)
	curIP := cachedIP
	if curRunning || s.probeOCExitFn != nil {
		pCtx, pCancel := context.WithTimeout(ctx, 3*time.Second)
		p := s.ocProbeExit(pCtx, ocPort)
		pCancel()
		if p.IP != "" {
			curIP = p.IP
		}
	} else if curIP == "" && s.mgr != nil && s.mgr.Running() && c.ProxyPort > 0 {
		pCtx, pCancel := context.WithTimeout(ctx, 3*time.Second)
		p := s.ocProbeExit(pCtx, c.ProxyPort)
		pCancel()
		if p.IP != "" {
			curIP = p.IP
		}
	}
	if curKey != "" || curIP != "" {
		if _, err := opencode.RecordBurned(s.dataDir, now, curKey, curIP); err != nil {
			s.logf("WARN", "[OpenCode] Не удалось обновить кэш выходов: %v", err)
		} else {
			s.logf("INFO", "[OpenCode] Текущий выход отмечен исчерпанным до 00:00 UTC: %s (IP %s)", curEp.Summary(), emptyFallback(curIP, "?"))
		}
	}

	rotCtx, rotCancel := context.WithTimeout(ctx, 30*time.Second)
	defer rotCancel()

	ledger := opencode.LoadLedger(s.dataDir, now)
	cands := s.resolveOpenCodeCandidatesCtx(rotCtx, c)
	var unburned []happ.Endpoint
	for _, ep := range cands {
		if !opencode.IsBurned(ledger, engine.StabilityKey(ep), "") {
			unburned = append(unburned, ep)
		}
	}

	// Prioritize live-reachable nodes when multiple unburned VLESS/Upstream candidates exist.
	var probeable, nonProbeable []happ.Endpoint
	for _, ep := range unburned {
		if ep.Kind == happ.KindVLESS {
			probeable = append(probeable, ep)
		} else {
			nonProbeable = append(nonProbeable, ep)
		}
	}
	orderedCands := make([]happ.Endpoint, 0, len(unburned))
	if len(probeable) > 1 {
		probeCtx, probeCancel := context.WithTimeout(rotCtx, 12*time.Second)
		probes, pErr := s.probeVless(probeCtx, probeable)
		probeCancel()
		if pErr == nil && len(probes) > 0 {
			seenOrdered := make(map[string]struct{}, len(probeable))
			for _, pr := range probes {
				if !pr.Reachable {
					continue
				}
				k := engine.StabilityKey(pr.Endpoint)
				if _, dup := seenOrdered[k]; !dup {
					seenOrdered[k] = struct{}{}
					orderedCands = append(orderedCands, pr.Endpoint)
				}
			}
			for _, ep := range probeable {
				k := engine.StabilityKey(ep)
				if _, dup := seenOrdered[k]; !dup {
					orderedCands = append(orderedCands, ep)
				}
			}
		} else {
			orderedCands = append(orderedCands, probeable...)
		}
	} else {
		orderedCands = append(orderedCands, probeable...)
	}
	orderedCands = append(orderedCands, nonProbeable...)

	var (
		chosen      happ.Endpoint
		chosenProbe opencode.ExitProbe
		switched    bool
		attempts    int
	)
	for _, cand := range orderedCands {
		if attempts >= maxOCRotationAttempts || rotCtx.Err() != nil {
			break
		}
		candKey := engine.StabilityKey(cand)
		if opencode.IsBurned(ledger, candKey, "") {
			continue
		}
		attempts++
		if err := s.startOpenCodeEngineCtx(rotCtx, cand, c); err != nil {
			s.logf("WARN", "[OpenCode] Узел %s не запустился: %v", cand.Summary(), err)
			continue
		}
		pCtx, pCancel := context.WithTimeout(rotCtx, 5*time.Second)
		pr := s.ocProbeExit(pCtx, ocPort)
		pCancel()
		if pr.IP != "" && opencode.IsBurned(ledger, "", pr.IP) {
			ledger, _ = opencode.RecordBurned(s.dataDir, now, candKey, pr.IP)
			s.logf("INFO", "[OpenCode] Пропуск %s — общий IP %s уже исчерпан сегодня", cand.Summary(), pr.IP)
			continue
		}
		if !pr.OpenCodeOK && pr.IP == "" {
			s.logf("WARN", "[OpenCode] Пропуск %s — выход недоступен (%s)", cand.Summary(), pr.Err)
			continue
		}
		chosen = cand
		chosenProbe = pr
		switched = true
		break
	}

	allBurned := !switched
	if !switched {
		restoreEp := curEp
		fallbackSwitched := false
		if restoreEp.Kind == "" && len(cands) > 0 {
			restoreEp = cands[0]
			fallbackSwitched = true
		}
		if restoreEp.Kind != "" {
			if err := s.startOpenCodeEngineCtx(ctx, restoreEp, c); err != nil {
				s.logf("WARN", "[OpenCode] Не удалось восстановить прокси %s: %v", restoreEp.Summary(), err)
				s.stopOpenCodeEngine()
				s.mu.Lock()
				s.ocLastExitIP = ""
				s.mu.Unlock()
			} else {
				chosen = restoreEp
				if fallbackSwitched {
					s.mu.Lock()
					s.ocLastExitIP = ""
					s.mu.Unlock()
				}
			}
		} else {
			s.stopOpenCodeEngine()
			s.mu.Lock()
			s.ocLastExitIP = ""
			s.mu.Unlock()
		}
	} else {
		s.persistConfigPatch(func(cfg *config.Config) {
			cfg.OpenCodeEndpointURL = chosen.Raw
			cfg.OpenCodePinnedNode = true
		})
		s.mu.Lock()
		s.ocLastExitIP = chosenProbe.IP
		s.mu.Unlock()
		_, _ = opencode.RecordActiveExit(s.dataDir, now, engine.StabilityKey(chosen), chosenProbe.IP)
	}

	stopped := s.ocStopProcesses()
	ocProxyURL := fmt.Sprintf("http://127.0.0.1:%d", ocPort)
	if cfgErr := s.ocConfigureProxy(s.dataDir, s.selfExe, ocProxyURL); cfgErr != nil {
		s.logf("WARN", "[OpenCode] Настройка прокси :%d: %v", ocPort, cfgErr)
	}

	cleanRes := s.ocCleanState()
	if len(cleanRes.Errors) > 0 {
		s.logf("WARN", "[OpenCode] Очистка БД с замечаниями: %s", strings.Join(cleanRes.Errors, "; "))
	} else {
		s.logf("OK", "[OpenCode] Очистка БД: drafts=%d, msg=%d, inbox=%d, sessions=%d",
			cleanRes.DraftsCleared, cleanRes.MessagesCleared, cleanRes.InboxCleared, cleanRes.SessionsReset)
	}

	if !s.isStopping() && !s.paused.Load() {
		s.ocLaunch()
	}

	nextReset := opencode.NextResetUTC(now).Local().Format("15:04")
	var message string
	if switched {
		ipLabel := ""
		if chosenProbe.IP != "" {
			ipLabel = " · IP " + chosenProbe.IP
		}
		message = fmt.Sprintf("Новый узел: %s%s · OpenCode перезапущен", chosen.Summary(), ipLabel)
		s.logf("OK", "[OpenCode] %s", message)
		s.showBalloon("OpenCode сброшен и перезапущен", chosen.Summary()+ipLabel)
	} else {
		message = fmt.Sprintf("Локальный кэш очищен и OpenCode перезапущен, но свежих незабаненных IP в пуле до %s (00:00 UTC) не найдено", nextReset)
		s.logf("WARN", "[OpenCode] %s", message)
		s.showBalloon("OpenCode перезапущен (пул IP исчерпан)", fmt.Sprintf("Добавьте новые узлы или дождитесь сброса в %s", nextReset))
	}

	return map[string]any{
		"endpoint":        chosen.Summary(),
		"endpointKey":     engine.StabilityKey(chosen),
		"exitIp":          chosenProbe.IP,
		"port":            ocPort,
		"switched":        switched,
		"allBurned":       allBurned,
		"draftsCleared":   cleanRes.DraftsCleared,
		"messagesCleared": cleanRes.MessagesCleared,
		"inboxCleared":    cleanRes.InboxCleared,
		"sessionsReset":   cleanRes.SessionsReset,
		"stopped":         stopped,
		"restarted":       true,
		"message":         message,
	}, nil
}

func emptyFallback(v, fb string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fb
}
