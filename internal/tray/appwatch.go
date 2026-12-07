package tray

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/qlfu/grav-proxy/internal/config"
	"github.com/qlfu/grav-proxy/internal/pac"
	"github.com/qlfu/grav-proxy/internal/patcher"
)

const watchStateFileName = "watch-state.json"

type fileStamp struct {
	Size        int64 `json:"size"`
	ModTimeUnix int64 `json:"modTimeUnix"`
}

type appWatchState struct {
	AntigravityVersion string               `json:"antigravityVersion,omitempty"`
	Files              map[string]fileStamp `json:"files,omitempty"`
}

type appWatcher struct {
	dataDir string
	selfExe string

	mu          sync.Mutex
	initialized bool
	state       appWatchState
	pending     map[string]fileStamp

	findAGRootsFn func() []string
	findOCGUIFn   func() string
	isAGRunningFn func() bool
	patchSCFn     func(dataDir, selfExe string, ag, oc bool) int
	applyBPACFn   func(dataDir, pacURL string) (patcher.BrowserPACSummary, error)
	setAGEnvFn    func(proxyURL string) error
}

func newAppWatcher(dataDir, selfExe string) *appWatcher {
	w := &appWatcher{
		dataDir: dataDir,
		selfExe: selfExe,
		state:   loadWatchState(filepath.Join(dataDir, watchStateFileName)),
		pending: make(map[string]fileStamp),
		findAGRootsFn: patcher.FindAntigravityRoots,
		findOCGUIFn:   patcher.FindOpenCodeGUI,
		isAGRunningFn: func() bool {
			return patcher.IsAnyProcessRunning("antigravity.exe", "antigravity ide.exe", "language_server.exe", "language_server_windows_x64.exe", "agy.exe")
		},
		patchSCFn:   patcher.PatchShortcuts,
		applyBPACFn: patcher.ApplyBrowserPACFlags,
		setAGEnvFn:  patcher.SetAntigravityProxyEnv,
	}
	if w.state.Files == nil {
		w.state.Files = make(map[string]fileStamp)
	}
	return w
}

func loadWatchState(path string) appWatchState {
	var st appWatchState
	raw, err := os.ReadFile(path)
	if err != nil {
		return appWatchState{Files: make(map[string]fileStamp)}
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return appWatchState{Files: make(map[string]fileStamp)}
	}
	if st.Files == nil {
		st.Files = make(map[string]fileStamp)
	}
	return st
}

func saveWatchState(path string, st appWatchState) {
	if strings.TrimSpace(path) == "" {
		return
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	_ = patcher.WriteFileAtomicWithRenameFallback(path, append(raw, '\n'))
}

func statFileStamp(path string) (fileStamp, bool) {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() {
		return fileStamp{}, false
	}
	return fileStamp{
		Size:        fi.Size(),
		ModTimeUnix: fi.ModTime().UnixNano(),
	}, true
}

func readAntigravityVersion(roots []string) string {
	for _, r := range roots {
		raw, err := os.ReadFile(filepath.Join(r, "version"))
		if err == nil {
			if v := strings.TrimSpace(string(raw)); v != "" {
				return v
			}
		}
	}
	return ""
}

func collectSplitShortcutPaths(includeAG, includeOC bool) (agPaths, ocPaths []string) {
	if !includeAG && !includeOC {
		return nil, nil
	}
	var dirs []string
	if up := os.Getenv("USERPROFILE"); up != "" {
		dirs = append(dirs, filepath.Join(up, "Desktop"))
	}
	if ad := os.Getenv("APPDATA"); ad != "" {
		dirs = append(dirs, filepath.Join(ad, "Microsoft", "Windows", "Start Menu", "Programs"))
	}
	for _, d := range dirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if ent.IsDir() || !strings.EqualFold(filepath.Ext(ent.Name()), ".lnk") {
				continue
			}
			low := strings.ToLower(ent.Name())
			full := filepath.Join(d, ent.Name())
			if includeAG && strings.Contains(low, "antigravity") {
				agPaths = append(agPaths, full)
			}
			if includeOC && strings.Contains(low, "opencode") {
				ocPaths = append(ocPaths, full)
			}
		}
	}
	return agPaths, ocPaths
}

func stampKey(prefix, path string) string {
	return prefix + strings.ToLower(filepath.Clean(path))
}

func (w *appWatcher) recordStamps(prefix string, paths []string) {
	for _, p := range paths {
		if st, ok := statFileStamp(p); ok {
			key := stampKey(prefix, p)
			w.state.Files[key] = st
			delete(w.pending, key)
		}
	}
}

func (w *appWatcher) applyStamps(stamps map[string]fileStamp) {
	for key, st := range stamps {
		w.state.Files[key] = st
		delete(w.pending, key)
	}
}

func (w *appWatcher) Tick(cfg config.Config, logf func(level, format string, args ...any), balloonFn func(title, text string)) {
	w.mu.Lock()
	defer w.mu.Unlock()

	immediate := !w.initialized
	w.initialized = true

	dirtyState := false
	agShortcuts, ocShortcuts := collectSplitShortcutPaths(cfg.Components.Antigravity, cfg.Components.OpenCode)

	if cfg.Components.Antigravity {
		if w.checkAntigravity(cfg, immediate, agShortcuts, logf, balloonFn) {
			dirtyState = true
		}
	}
	if cfg.Components.OpenCode {
		if w.checkOpenCode(cfg, immediate, ocShortcuts, logf) {
			dirtyState = true
		}
	}
	if cfg.Components.BrowserPAC && cfg.PACMode == "browser" {
		if w.checkBrowserPAC(cfg, immediate, logf) {
			dirtyState = true
		}
	}

	if dirtyState {
		saveWatchState(filepath.Join(w.dataDir, watchStateFileName), w.state)
	}
}

func (w *appWatcher) isStableChange(key string, cur fileStamp, immediate bool) (ready, pending bool) {
	prev, known := w.state.Files[key]
	if known && prev == cur {
		delete(w.pending, key)
		return false, false
	}
	if immediate {
		return true, false
	}
	if p, has := w.pending[key]; has && p == cur {
		return true, false
	}
	w.pending[key] = cur
	return false, true
}

func (w *appWatcher) checkAntigravity(cfg config.Config, immediate bool, agShortcuts []string, logf func(level, format string, args ...any), balloonFn func(title, text string)) bool {
	roots := w.findAGRootsFn()
	if len(roots) == 0 {
		return false
	}

	curVer := readAntigravityVersion(roots)
	verChanged := curVer != "" && w.state.AntigravityVersion != "" && curVer != w.state.AntigravityVersion

	targets := patcher.CollectAntigravityTargets(roots)

	binNeedsCheck := false
	scNeedsCheck := false
	anyBinPending := false

	verStamps := make(map[string]fileStamp, len(roots))
	binStamps := make(map[string]fileStamp, len(targets))
	lnkStamps := make(map[string]fileStamp, len(agShortcuts))

	for _, r := range roots {
		vp := filepath.Join(r, "version")
		if st, ok := statFileStamp(vp); ok {
			key := stampKey("ag-ver:", vp)
			verStamps[key] = st
			ready, pend := w.isStableChange(key, st, immediate)
			if pend {
				anyBinPending = true
			} else if ready && verChanged {
				binNeedsCheck = true
				scNeedsCheck = true
			}
		}
	}
	if verChanged && !anyBinPending && !binNeedsCheck {
		binNeedsCheck = true
		scNeedsCheck = true
	}

	for _, p := range targets {
		st, ok := statFileStamp(p)
		if !ok {
			continue
		}
		key := stampKey("ag-bin:", p)
		binStamps[key] = st
		ready, pend := w.isStableChange(key, st, immediate)
		if pend {
			anyBinPending = true
		} else if ready {
			binNeedsCheck = true
		}
	}
	for _, p := range agShortcuts {
		st, ok := statFileStamp(p)
		if !ok {
			continue
		}
		key := stampKey("ag-lnk:", p)
		lnkStamps[key] = st
		if ready, _ := w.isStableChange(key, st, immediate); ready {
			scNeedsCheck = true
		}
	}

	if anyBinPending {
		return false
	}
	if !binNeedsCheck && !scNeedsCheck {
		if curVer != "" && w.state.AntigravityVersion == "" {
			w.state.AntigravityVersion = curVer
			return true
		}
		return false
	}

	patchedBins := 0
	hadBinErr := false
	if binNeedsCheck {
		p, _, errs := patcher.PatchAntigravityBinaries(w.dataDir, roots)
		patchedBins = p
		if len(errs) > 0 {
			hadBinErr = true
			for _, e := range errs {
				if logf != nil {
					logf("WARN", "Автоперепатч Antigravity: %s", e)
				}
			}
		}
	}

	patchedSC := 0
	if (scNeedsCheck || patchedBins > 0) && w.selfExe != "" && w.patchSCFn != nil {
		patchedSC = w.patchSCFn(w.dataDir, w.selfExe, true, false)
	}
	if patchedBins > 0 && w.setAGEnvFn != nil {
		port := cfg.ProxyPort
		if port <= 0 {
			port = config.DefaultProxyPt
		}
		_ = w.setAGEnvFn(fmt.Sprintf("http://127.0.0.1:%d", port))
	}

	if !hadBinErr {
		w.applyStamps(verStamps)
		if patchedBins > 0 {
			w.recordStamps("ag-bin:", targets)
		} else {
			w.applyStamps(binStamps)
		}
	}
	if patchedSC > 0 {
		w.recordStamps("ag-lnk:", agShortcuts)
	} else {
		w.applyStamps(lnkStamps)
	}
	prevVer := w.state.AntigravityVersion
	if curVer != "" && !hadBinErr {
		w.state.AntigravityVersion = curVer
	}

	if patchedBins > 0 {
		verNote := curVer
		if prevVer != "" && curVer != "" && prevVer != curVer {
			verNote = fmt.Sprintf("v%s -> v%s", prevVer, curVer)
		} else if verNote != "" {
			verNote = "v" + verNote
		} else {
			verNote = "обновление"
		}
		if logf != nil {
			logf("PATCH", "Обнаружено обновление Antigravity (%s) — перепатчено=%d, ярлыков=%d", verNote, patchedBins, patchedSC)
		}
		if balloonFn != nil {
			if w.isAGRunningFn != nil && w.isAGRunningFn() {
				balloonFn("Antigravity обновлён и перепатчен", "Перезапустите Antigravity один раз, чтобы применился патч ("+verNote+")")
			} else {
				balloonFn("Antigravity обновлён и перепатчен", "Готово к запуску ("+verNote+")")
			}
		}
	}
	return true
}

func (w *appWatcher) checkOpenCode(cfg config.Config, immediate bool, ocShortcuts []string, logf func(level, format string, args ...any)) bool {
	guiExe := ""
	if w.findOCGUIFn != nil {
		guiExe = w.findOCGUIFn()
	}
	if guiExe == "" && len(ocShortcuts) == 0 {
		return false
	}

	changed := false
	binStamps := make(map[string]fileStamp, 1)
	lnkStamps := make(map[string]fileStamp, len(ocShortcuts))
	if guiExe != "" {
		if st, ok := statFileStamp(guiExe); ok {
			key := stampKey("oc-bin:", guiExe)
			binStamps[key] = st
			if ready, _ := w.isStableChange(key, st, immediate); ready {
				changed = true
			}
		}
	}
	for _, p := range ocShortcuts {
		if st, ok := statFileStamp(p); ok {
			key := stampKey("oc-lnk:", p)
			lnkStamps[key] = st
			if ready, _ := w.isStableChange(key, st, immediate); ready {
				changed = true
			}
		}
	}
	if !changed {
		return false
	}

	patchedSC := 0
	if w.selfExe != "" {
		_, _ = patcher.ConfigureOpenCode(w.dataDir, w.selfExe, fmt.Sprintf("http://127.0.0.1:%d", cfg.ProxyPort))
		if w.patchSCFn != nil {
			patchedSC = w.patchSCFn(w.dataDir, w.selfExe, false, true)
			if patchedSC > 0 && logf != nil {
				logf("PATCH", "OpenCode обновлён — ярлыки (%d) и CLI-обёртки восстановлены", patchedSC)
			}
		}
	}

	w.applyStamps(binStamps)
	if patchedSC > 0 {
		w.recordStamps("oc-lnk:", ocShortcuts)
	} else {
		w.applyStamps(lnkStamps)
	}
	return true
}

func (w *appWatcher) checkBrowserPAC(cfg config.Config, immediate bool, logf func(level, format string, args ...any)) bool {
	pacURL := pac.DefaultPACURL(cfg.PACPort)
	tracked := patcher.BrowserPACTrackedShortcuts(w.dataDir)
	needReapply := patcher.BrowserPACNeedsReapply(w.dataDir, pacURL)

	lnkStamps := make(map[string]fileStamp, len(tracked))
	for _, p := range tracked {
		if st, ok := statFileStamp(p); ok {
			key := stampKey("bpac-lnk:", p)
			lnkStamps[key] = st
			if ready, _ := w.isStableChange(key, st, immediate); ready {
				needReapply = true
			}
		}
	}
	if !needReapply {
		return false
	}
	patched := false
	if w.applyBPACFn != nil {
		if sum, err := w.applyBPACFn(w.dataDir, pacURL); err == nil && sum.Active {
			patched = true
			if logf != nil {
				logf("PATCH", "Флаги Browser PAC восстановлены (ярлыков=%d, URL=%d, автозапуск=%d)", sum.Shortcuts, sum.Handlers, sum.RunEntries)
			}
		}
	}
	if patched {
		w.recordStamps("bpac-lnk:", patcher.BrowserPACTrackedShortcuts(w.dataDir))
	} else {
		w.applyStamps(lnkStamps)
	}
	return true
}
