package tray

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/qlfu/grav-proxy/internal/config"
	"github.com/qlfu/grav-proxy/internal/pac"
	"github.com/qlfu/grav-proxy/internal/patcher"
)

const (
	watchStateFileName      = "watch-state.json"
	startMenuMaxDepth       = 3
	appWatchBackoffBase     = 30 * time.Second
	appWatchBackoffMax      = 10 * time.Minute
	browserPACCheckInterval = 5 * time.Minute
)

type fileStamp struct {
	Size        int64 `json:"size"`
	ModTimeUnix int64 `json:"modTimeUnix"`
}

type appWatchState struct {
	AntigravityVersion string               `json:"antigravityVersion,omitempty"`
	Files              map[string]fileStamp `json:"files,omitempty"`
}

type appBackoffEntry struct {
	failures  int
	nextRetry time.Time
}

type appWatcher struct {
	dataDir string
	selfExe string

	mu            sync.Mutex
	initialized   bool
	state         appWatchState
	pending       map[string]fileStamp
	backoff       map[string]appBackoffEntry
	lastBpacCheck time.Time

	nowFn              func() time.Time
	collectShortcutsFn func(includeAG, includeOC bool) ([]string, []string)
	findAGRootsFn      func() []string
	findOCGUIFn        func() string
	isAGRunningFn      func() bool
	patchAGBinsFn      func(dataDir string, roots []string) (int, int, []string)
	configureOCFn      func(dataDir, selfExe, proxyURL string) (string, error)
	patchSCFn          func(dataDir, selfExe string, ag, oc bool) int
	applyBPACFn        func(dataDir, pacURL string) (patcher.BrowserPACSummary, error)
	bpacTrackedFn      func(dataDir string) []string
	bpacNeedsFn        func(dataDir, pacURL string) bool
	setAGEnvFn         func(proxyURL string) error
}

func newAppWatcher(dataDir, selfExe string) *appWatcher {
	w := &appWatcher{
		dataDir:            dataDir,
		selfExe:            selfExe,
		state:              loadWatchState(filepath.Join(dataDir, watchStateFileName)),
		pending:            make(map[string]fileStamp),
		backoff:            make(map[string]appBackoffEntry),
		nowFn:              time.Now,
		collectShortcutsFn: collectSplitShortcutPaths,
		findAGRootsFn:      patcher.FindAntigravityRoots,
		findOCGUIFn:        patcher.FindOpenCodeGUI,
		isAGRunningFn:      isAntigravityProcessRunning,
		patchAGBinsFn:      patcher.PatchAntigravityBinaries,
		configureOCFn:      patcher.ConfigureOpenCode,
		patchSCFn:          patcher.PatchShortcuts,
		applyBPACFn:        patcher.ApplyBrowserPACFlags,
		bpacTrackedFn:      patcher.BrowserPACTrackedShortcuts,
		bpacNeedsFn:        patcher.BrowserPACNeedsReapply,
		setAGEnvFn:         patcher.SetAntigravityProxyEnv,
	}
	if w.state.Files == nil {
		w.state.Files = make(map[string]fileStamp)
	}
	return w
}

func isAntigravityProcessName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(filepath.Base(name)))
	switch low {
	case "antigravity.exe", "antigravity ide.exe", "agy.exe":
		return true
	}
	if strings.HasPrefix(low, "agy-") && strings.HasSuffix(low, ".exe") {
		return true
	}
	if strings.HasPrefix(low, "language_server") && strings.HasSuffix(low, ".exe") {
		return true
	}
	return false
}

func isAntigravityProcessRunning() bool {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return false
	}
	for {
		if isAntigravityProcessName(windows.UTF16ToString(pe.ExeFile[:])) {
			return true
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return false
}

func appWatchBackoffDelay(failures int) time.Duration {
	if failures <= 0 {
		return 0
	}
	d := appWatchBackoffBase
	for i := 1; i < failures && d < appWatchBackoffMax; i++ {
		d *= 2
	}
	if d > appWatchBackoffMax {
		d = appWatchBackoffMax
	}
	return d
}

func (w *appWatcher) now() time.Time {
	if w.nowFn != nil {
		return w.nowFn()
	}
	return time.Now()
}

func (w *appWatcher) inBackoff(app string) bool {
	ent, ok := w.backoff[app]
	if !ok || ent.nextRetry.IsZero() {
		return false
	}
	return w.now().Before(ent.nextRetry)
}

func (w *appWatcher) recordError(app string) {
	if w.backoff == nil {
		w.backoff = make(map[string]appBackoffEntry)
	}
	ent := w.backoff[app]
	ent.failures++
	ent.nextRetry = w.now().Add(appWatchBackoffDelay(ent.failures))
	w.backoff[app] = ent
}

func (w *appWatcher) clearError(app string) {
	delete(w.backoff, app)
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
	var desktopDir, startMenuDir string
	if up := os.Getenv("USERPROFILE"); up != "" {
		desktopDir = filepath.Join(up, "Desktop")
	}
	if ad := os.Getenv("APPDATA"); ad != "" {
		startMenuDir = filepath.Join(ad, "Microsoft", "Windows", "Start Menu", "Programs")
	}
	return collectSplitShortcutPathsInDirs(desktopDir, startMenuDir, includeAG, includeOC)
}

func collectSplitShortcutPathsInDirs(desktopDir, startMenuDir string, includeAG, includeOC bool) (agPaths, ocPaths []string) {
	if !includeAG && !includeOC {
		return nil, nil
	}
	classify := func(name, full string) {
		if !strings.EqualFold(filepath.Ext(name), ".lnk") {
			return
		}
		low := strings.ToLower(name)
		if includeAG && strings.Contains(low, "antigravity") {
			agPaths = append(agPaths, full)
		}
		if includeOC && strings.Contains(low, "opencode") {
			ocPaths = append(ocPaths, full)
		}
	}
	if desktopDir != "" {
		if entries, err := os.ReadDir(desktopDir); err == nil {
			for _, ent := range entries {
				if !ent.IsDir() {
					classify(ent.Name(), filepath.Join(desktopDir, ent.Name()))
				}
			}
		}
	}
	if startMenuDir != "" {
		cleanRoot := filepath.Clean(startMenuDir)
		_ = filepath.WalkDir(cleanRoot, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				rel, relErr := filepath.Rel(cleanRoot, path)
				if relErr != nil || rel == "." {
					return nil
				}
				depth := strings.Count(rel, string(os.PathSeparator)) + 1
				if depth > startMenuMaxDepth {
					return filepath.SkipDir
				}
				return nil
			}
			classify(d.Name(), path)
			return nil
		})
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
	var agShortcuts, ocShortcuts []string
	if w.collectShortcutsFn != nil {
		agShortcuts, ocShortcuts = w.collectShortcutsFn(cfg.Components.Antigravity, cfg.Components.OpenCode)
	}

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
	if w.inBackoff("antigravity") {
		return false
	}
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
	if binNeedsCheck && w.patchAGBinsFn != nil {
		p, _, errs := w.patchAGBinsFn(w.dataDir, roots)
		patchedBins = p
		if len(errs) > 0 {
			hadBinErr = true
			w.recordError("antigravity")
			for _, e := range errs {
				if logf != nil {
					logf("WARN", "Автоперепатч Antigravity: %s", e)
				}
			}
		} else {
			w.clearError("antigravity")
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
	} else {
		for key, st := range verStamps {
			w.pending[key] = st
		}
		for key, st := range binStamps {
			w.pending[key] = st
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
	return !hadBinErr || patchedSC > 0
}

func (w *appWatcher) checkOpenCode(cfg config.Config, immediate bool, ocShortcuts []string, logf func(level, format string, args ...any)) bool {
	if w.inBackoff("opencode") {
		return false
	}
	guiExe := ""
	if w.findOCGUIFn != nil {
		guiExe = w.findOCGUIFn()
	}
	if guiExe == "" && len(ocShortcuts) == 0 {
		return false
	}

	changed := false
	anyBinPending := false
	binStamps := make(map[string]fileStamp, 1)
	lnkStamps := make(map[string]fileStamp, len(ocShortcuts))
	if guiExe != "" {
		if st, ok := statFileStamp(guiExe); ok {
			key := stampKey("oc-bin:", guiExe)
			binStamps[key] = st
			ready, pend := w.isStableChange(key, st, immediate)
			if pend {
				anyBinPending = true
			} else if ready {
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
	if anyBinPending {
		return false
	}
	if !changed {
		return false
	}

	patchedSC := 0
	hadErr := false
	if w.selfExe != "" {
		port := cfg.OpenCodeProxyPort
		if port <= 0 {
			port = config.DefaultOpenCodeProxyPt
		}
		if w.configureOCFn != nil {
			if _, err := w.configureOCFn(w.dataDir, w.selfExe, fmt.Sprintf("http://127.0.0.1:%d", port)); err != nil {
				hadErr = true
				w.recordError("opencode")
				if logf != nil {
					logf("WARN", "Автообновление OpenCode: %v", err)
				}
			} else {
				w.clearError("opencode")
			}
		}
		if !hadErr && w.patchSCFn != nil {
			patchedSC = w.patchSCFn(w.dataDir, w.selfExe, false, true)
			if patchedSC > 0 && !immediate && logf != nil {
				logf("PATCH", "OpenCode обновлён — ярлыки (%d) и CLI-обёртки восстановлены", patchedSC)
			}
		}
	}
	if hadErr {
		for key, st := range binStamps {
			w.pending[key] = st
		}
		for key, st := range lnkStamps {
			w.pending[key] = st
		}
		return false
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
	if w.inBackoff("browser_pac") {
		return false
	}
	pacURL := pac.DefaultPACURL(cfg.PACPort)
	var tracked []string
	if w.bpacTrackedFn != nil {
		tracked = w.bpacTrackedFn(w.dataDir)
	}

	stampReady := false
	anyPending := false
	lnkStamps := make(map[string]fileStamp, len(tracked))
	for _, p := range tracked {
		if st, ok := statFileStamp(p); ok {
			key := stampKey("bpac-lnk:", p)
			lnkStamps[key] = st
			ready, pend := w.isStableChange(key, st, immediate)
			if pend {
				anyPending = true
			} else if ready {
				stampReady = true
			}
		}
	}
	if anyPending {
		return false
	}

	now := w.now()
	periodicDue := w.lastBpacCheck.IsZero() || now.Sub(w.lastBpacCheck) >= browserPACCheckInterval
	if !stampReady && !periodicDue {
		return false
	}

	needReapply := stampReady
	if w.bpacNeedsFn != nil {
		needReapply = w.bpacNeedsFn(w.dataDir, pacURL)
	}
	if !needReapply {
		w.lastBpacCheck = now
		if stampReady {
			w.applyStamps(lnkStamps)
			return true
		}
		return false
	}
	patched := false
	hadErr := false
	if w.applyBPACFn != nil {
		sum, err := w.applyBPACFn(w.dataDir, pacURL)
		if err != nil {
			hadErr = true
			w.recordError("browser_pac")
			if logf != nil {
				logf("WARN", "Ошибка восстановления Browser PAC: %v", err)
			}
		} else if sum.Active {
			patched = true
			w.clearError("browser_pac")
			if logf != nil {
				logf("PATCH", "Флаги Browser PAC восстановлены (ярлыков=%d, URL=%d, автозапуск=%d)", sum.Shortcuts, sum.Handlers, sum.RunEntries)
			}
		} else {
			hadErr = true
			w.recordError("browser_pac")
		}
	}
	if hadErr {
		for key, st := range lnkStamps {
			w.pending[key] = st
		}
		return false
	}
	w.lastBpacCheck = now
	if patched {
		if w.bpacTrackedFn != nil {
			w.recordStamps("bpac-lnk:", w.bpacTrackedFn(w.dataDir))
		}
	} else {
		w.applyStamps(lnkStamps)
	}
	return true
}
