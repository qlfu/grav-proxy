package patcher

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	"github.com/qlfu/grav-proxy/internal/pac"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	browserPACBackupFile = "browser-pac-backup.json"
	proxyPacArgPrefix    = "--proxy-pac-url="
)

type BrowserPACShortcutBackup struct {
	ShortcutPath string `json:"shortcutPath"`
	Arguments    string `json:"arguments"`
}

type BrowserPACHandlerBackup struct {
	ProgID  string `json:"progId"`
	HadHKCU bool   `json:"hadHkcu"`
	OrigCmd string `json:"origCmd"`
	ValType uint32 `json:"valType,omitempty"`
}

type BrowserPACRunBackup struct {
	ValueName string `json:"valueName"`
	OrigCmd   string `json:"origCmd"`
	ValType   uint32 `json:"valType,omitempty"`
}

type browserPACBackup struct {
	PACURL     string                     `json:"pacUrl"`
	Shortcuts  []BrowserPACShortcutBackup `json:"shortcuts,omitempty"`
	Handlers   []BrowserPACHandlerBackup  `json:"handlers,omitempty"`
	RunEntries []BrowserPACRunBackup      `json:"runEntries,omitempty"`
}

type BrowserPACSummary struct {
	Shortcuts  int  `json:"shortcuts"`
	Handlers   int  `json:"handlers"`
	RunEntries int  `json:"runEntries"`
	Active     bool `json:"active"`
}

type cmdToken struct {
	raw      string
	unquoted string
}

func tokenizeWindowsCmd(s string) []cmdToken {
	var tokens []cmdToken
	n := len(s)
	i := 0
	for i < n {
		for i < n && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		start := i
		inQuotes := false
		var buf strings.Builder
		for i < n {
			c := s[i]
			if !inQuotes && (c == ' ' || c == '\t') {
				break
			}
			if c == '\\' {
				bsStart := i
				for i < n && s[i] == '\\' {
					i++
				}
				bsCount := i - bsStart
				if i < n && s[i] == '"' {
					for j := 0; j < bsCount/2; j++ {
						buf.WriteByte('\\')
					}
					if bsCount%2 == 1 {
						buf.WriteByte('"')
					} else {
						inQuotes = !inQuotes
					}
					i++
				} else {
					for j := 0; j < bsCount; j++ {
						buf.WriteByte('\\')
					}
				}
				continue
			}
			if c == '"' {
				inQuotes = !inQuotes
				i++
				continue
			}
			buf.WriteByte(c)
			i++
		}
		tokens = append(tokens, cmdToken{
			raw:      s[start:i],
			unquoted: buf.String(),
		})
	}
	return tokens
}

func pacURLPort(raw string) int {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil || p < 1 || p > 65535 {
		return 0
	}
	return p
}

func isGravProxyPacArgForPort(unquoted string, pacPort int) bool {
	if len(unquoted) <= len(proxyPacArgPrefix) {
		return false
	}
	if !strings.EqualFold(unquoted[:len(proxyPacArgPrefix)], proxyPacArgPrefix) {
		return false
	}
	return pac.IsOurPACURL(unquoted[len(proxyPacArgPrefix):], pacPort)
}

func isGravProxyPacArg(unquoted string) bool {
	return isGravProxyPacArgForPort(unquoted, 0)
}

func formatProxyPacFlag(pacURL string) string {
	u := strings.TrimSpace(pacURL)
	if strings.ContainsAny(u, " \t\"") {
		return proxyPacArgPrefix + `"` + strings.ReplaceAll(u, `"`, `\"`) + `"`
	}
	return proxyPacArgPrefix + u
}

func hasExpectedPacFlag(cmdOrArgs, pacURL string) bool {
	want := proxyPacArgPrefix + strings.TrimSpace(pacURL)
	for _, tok := range tokenizeWindowsCmd(cmdOrArgs) {
		if strings.EqualFold(tok.unquoted, want) {
			return true
		}
	}
	return false
}

func isSupportedBrowserExe(targetPath string) bool {
	p := strings.ToLower(strings.Trim(strings.TrimSpace(targetPath), `"`))
	if p == "" {
		return false
	}
	base := filepath.Base(p)
	switch base {
	case "chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe", "opera.exe", "arc.exe", "chromium.exe", "gemini.exe", "geminiapplauncher.exe":
		return true
	case "browser.exe":
		return strings.Contains(p, "yandex")
	case "launcher.exe":
		return strings.Contains(p, "opera")
	default:
		return false
	}
}

func extractExeFromCommand(cmd string) string {
	tokens := tokenizeWindowsCmd(cmd)
	if len(tokens) == 0 {
		return ""
	}
	return tokens[0].unquoted
}

func hasGravProxyPacArg(s string) bool {
	for _, tok := range tokenizeWindowsCmd(s) {
		if isGravProxyPacArg(tok.unquoted) {
			return true
		}
	}
	return false
}

func hasGravProxyPacArgForBackup(args, backupPACURL string) bool {
	if hasGravProxyPacArg(args) {
		return true
	}
	if port := pacURLPort(backupPACURL); port > 0 {
		for _, tok := range tokenizeWindowsCmd(args) {
			if isGravProxyPacArgForPort(tok.unquoted, port) {
				return true
			}
		}
	}
	return false
}

func buildHandlerBackup(progID, cmd string, valType uint32, hadHKCU bool, hklmCmd string) BrowserPACHandlerBackup {
	stripped := stripProxyPacArg(cmd)
	bakHadHKCU := hadHKCU
	orig := ""
	if hadHKCU {
		orig = stripped
		if hasGravProxyPacArg(cmd) && cmd != stripped && strings.TrimSpace(hklmCmd) != "" &&
			strings.EqualFold(strings.TrimSpace(stripped), strings.TrimSpace(hklmCmd)) {
			bakHadHKCU = false
			orig = ""
		}
	}
	return BrowserPACHandlerBackup{
		ProgID:  progID,
		HadHKCU: bakHadHKCU,
		OrigCmd: orig,
		ValType: valType,
	}
}

func buildRunBackup(valueName, rawCmd string, valType uint32) BrowserPACRunBackup {
	return BrowserPACRunBackup{
		ValueName: valueName,
		OrigCmd:   stripProxyPacArg(rawCmd),
		ValType:   valType,
	}
}

func stripGravPACFlag(s string) (string, bool) {
	tokens := tokenizeWindowsCmd(s)
	if len(tokens) == 0 {
		return "", false
	}
	kept := make([]string, 0, len(tokens))
	changed := false
	for _, tok := range tokens {
		if isGravProxyPacArg(tok.unquoted) {
			changed = true
			continue
		}
		kept = append(kept, tok.raw)
	}
	if !changed {
		return s, false
	}
	return strings.Join(kept, " "), true
}

func stripProxyPacArg(s string) string {
	cleaned, _ := stripGravPACFlag(s)
	return cleaned
}

func insertPacFlagInTokens(tokens []cmdToken, pacURL string) []string {
	flag := formatProxyPacFlag(pacURL)
	pacPort := pacURLPort(pacURL)
	cleaned := make([]cmdToken, 0, len(tokens))
	for _, tok := range tokens {
		if isGravProxyPacArgForPort(tok.unquoted, pacPort) {
			continue
		}
		cleaned = append(cleaned, tok)
	}

	insertAt := len(cleaned)
	for i, tok := range cleaned {
		low := strings.ToLower(tok.unquoted)
		if low == "--single-argument" || low == "--" || low == "%1" {
			insertAt = i
			break
		}
	}

	out := make([]string, 0, len(cleaned)+1)
	for i := 0; i < insertAt; i++ {
		out = append(out, cleaned[i].raw)
	}
	out = append(out, flag)
	for i := insertAt; i < len(cleaned); i++ {
		out = append(out, cleaned[i].raw)
	}
	return out
}

func upsertProxyPacArg(args, pacURL string) string {
	tokens := tokenizeWindowsCmd(args)
	return strings.Join(insertPacFlagInTokens(tokens, pacURL), " ")
}

func upsertCommandPacArg(cmd, pacURL string) string {
	tokens := tokenizeWindowsCmd(cmd)
	if len(tokens) == 0 {
		return ""
	}
	exePart := tokens[0].raw
	argParts := insertPacFlagInTokens(tokens[1:], pacURL)
	return exePart + " " + strings.Join(argParts, " ")
}

func isFileWritable(path string) bool {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

func collectBrowserShortcuts(extraDirs ...string) []string {
	var roots []string
	if len(extraDirs) > 0 {
		roots = append(roots, extraDirs...)
	} else {
		if up := os.Getenv("USERPROFILE"); up != "" {
			roots = append(roots, filepath.Join(up, "Desktop"))
		}
		if ad := os.Getenv("APPDATA"); ad != "" {
			roots = append(roots,
				filepath.Join(ad, "Microsoft", "Windows", "Start Menu", "Programs"),
				filepath.Join(ad, "Microsoft", "Internet Explorer", "Quick Launch", "User Pinned", "TaskBar"),
				filepath.Join(ad, "Microsoft", "Internet Explorer", "Quick Launch", "User Pinned", "StartMenu"),
			)
		}
		if pub := os.Getenv("PUBLIC"); pub != "" {
			roots = append(roots, filepath.Join(pub, "Desktop"))
		}
		if pd := os.Getenv("ProgramData"); pd != "" {
			roots = append(roots, filepath.Join(pd, "Microsoft", "Windows", "Start Menu", "Programs"))
		}
	}

	seen := make(map[string]struct{})
	var out []string
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if depth > 3 {
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, ent := range entries {
			p := filepath.Join(dir, ent.Name())
			if ent.IsDir() {
				walk(p, depth+1)
				continue
			}
			if !strings.EqualFold(filepath.Ext(ent.Name()), ".lnk") {
				continue
			}
			low := strings.ToLower(filepath.Clean(p))
			if _, ok := seen[low]; ok {
				continue
			}
			seen[low] = struct{}{}
			out = append(out, p)
		}
	}
	for _, r := range roots {
		if r != "" {
			walk(r, 0)
		}
	}
	return out
}

func loadBrowserPACBackup(dataDir string) (browserPACBackup, error) {
	var b browserPACBackup
	raw, err := os.ReadFile(filepath.Join(dataDir, browserPACBackupFile))
	if err != nil {
		if os.IsNotExist(err) {
			return b, nil
		}
		return b, err
	}
	raw = bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(raw) == 0 {
		return b, nil
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		return browserPACBackup{}, err
	}
	return b, nil
}

func saveBrowserPACBackup(dataDir string, b browserPACBackup) error {
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomicWithRenameFallback(filepath.Join(dataDir, browserPACBackupFile), append(raw, '\n'))
}

func ApplyBrowserPACFlags(dataDir, pacURL string) (BrowserPACSummary, error) {
	return applyBrowserPACFlagsIn(dataDir, pacURL, true, nil)
}

func applyBrowserPACFlagsIn(dataDir, pacURL string, touchRegistry bool, extraShortcutDirs []string) (BrowserPACSummary, error) {
	return applyBrowserPACFlagsWith(dataDir, pacURL, touchRegistry, extraShortcutDirs, withWScriptShell)
}

func applyBrowserPACFlagsWith(
	dataDir, pacURL string,
	touchRegistry bool,
	extraShortcutDirs []string,
	wscriptFn func(func(*ole.IDispatch) error) error,
) (BrowserPACSummary, error) {
	return applyBrowserPACFlagsWithReg(dataDir, pacURL, touchRegistry, extraShortcutDirs, wscriptFn, defaultRegStore)
}

func applyBrowserPACFlagsWithReg(
	dataDir, pacURL string,
	touchRegistry bool,
	extraShortcutDirs []string,
	wscriptFn func(func(*ole.IDispatch) error) error,
	reg regStore,
) (BrowserPACSummary, error) {
	if strings.TrimSpace(dataDir) == "" {
		return BrowserPACSummary{}, fmt.Errorf("dataDir is empty")
	}
	if strings.TrimSpace(pacURL) == "" {
		return BrowserPACSummary{}, fmt.Errorf("pacURL is empty")
	}

	bak, err := loadBrowserPACBackup(dataDir)
	if err != nil {
		return BrowserPACSummary{}, err
	}
	bak.PACURL = pacURL

	scMap := make(map[string]BrowserPACShortcutBackup, len(bak.Shortcuts))
	for _, s := range bak.Shortcuts {
		scMap[strings.ToLower(filepath.Clean(s.ShortcutPath))] = s
	}

	var lnkPaths []string
	if len(extraShortcutDirs) > 0 {
		lnkPaths = collectBrowserShortcuts(extraShortcutDirs...)
	} else {
		lnkPaths = collectBrowserShortcuts()
	}

	type shortcutPlan struct {
		key      string
		path     string
		curArgs  string
		newArgs  string
		addedNew bool
	}
	var scPlans []shortcutPlan
	var errs []error
	if len(lnkPaths) > 0 {
		if scanErr := wscriptFn(func(wshell *ole.IDispatch) error {
			for _, lnkPath := range lnkPaths {
				if !isFileWritable(lnkPath) {
					continue
				}
				scVar, err := oleutil.CallMethod(wshell, "CreateShortcut", lnkPath)
				if err != nil {
					continue
				}
				sc := scVar.ToIDispatch()
				if sc == nil {
					_ = scVar.Clear()
					continue
				}
				target := oleStrProp(sc, "TargetPath")
				if !isSupportedBrowserExe(target) {
					sc.Release()
					continue
				}
				args := oleStrProp(sc, "Arguments")
				sc.Release()

				key := strings.ToLower(filepath.Clean(lnkPath))
				addedNew := false
				if _, exists := scMap[key]; !exists {
					scMap[key] = BrowserPACShortcutBackup{
						ShortcutPath: lnkPath,
						Arguments:    stripProxyPacArg(args),
					}
					addedNew = true
				}
				scPlans = append(scPlans, shortcutPlan{
					key:      key,
					path:     lnkPath,
					curArgs:  args,
					newArgs:  upsertProxyPacArg(args, pacURL),
					addedNew: addedNew,
				})
			}
			return nil
		}); scanErr != nil {
			errs = append(errs, fmt.Errorf("scan browser shortcuts: %w", scanErr))
		}
	}

	type handlerPlan struct {
		key      string
		progID   string
		newCmd   string
		valType  uint32
		addedNew bool
	}
	type runPlan struct {
		key       string
		valueName string
		newCmd    string
		valType   uint32
		addedNew  bool
	}
	hMap := make(map[string]BrowserPACHandlerBackup, len(bak.Handlers))
	for _, h := range bak.Handlers {
		hMap[strings.ToLower(h.ProgID)] = h
	}
	rMap := make(map[string]BrowserPACRunBackup, len(bak.RunEntries))
	for _, r := range bak.RunEntries {
		rMap[strings.ToLower(r.ValueName)] = r
	}

	var hPlans []handlerPlan
	var rPlans []runPlan
	if touchRegistry {
		for _, progID := range discoverChromiumProgIDsWith(reg) {
			cmd, valType, hadHKCU := readProgIDCommandWith(reg, progID)
			if cmd == "" || !isSupportedBrowserExe(extractExeFromCommand(cmd)) {
				continue
			}
			key := strings.ToLower(progID)
			addedNew := false
			if _, exists := hMap[key]; !exists {
				hklmCmd := ""
				if hadHKCU {
					hklmCmd, _, _ = readProgIDCommandFromWith(reg, registry.LOCAL_MACHINE, progID)
				}
				hMap[key] = buildHandlerBackup(progID, cmd, valType, hadHKCU, hklmCmd)
				addedNew = true
			}
			hPlans = append(hPlans, handlerPlan{
				key:      key,
				progID:   progID,
				newCmd:   upsertCommandPacArg(cmd, pacURL),
				valType:  valType,
				addedNew: addedNew,
			})
		}

		if k, err := reg.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.QUERY_VALUE); err == nil {
			if valNames, err := k.ReadValueNames(-1); err == nil {
				for _, vn := range valNames {
					rawCmd, valType, err := k.GetStringValue(vn)
					if err != nil || strings.TrimSpace(rawCmd) == "" {
						continue
					}
					exe := strings.ToLower(filepath.Base(extractExeFromCommand(rawCmd)))
					if exe != "gemini.exe" && exe != "geminiapplauncher.exe" {
						continue
					}
					key := strings.ToLower(vn)
					addedNew := false
					if _, exists := rMap[key]; !exists {
						rMap[key] = buildRunBackup(vn, rawCmd, valType)
						addedNew = true
					}
					rPlans = append(rPlans, runPlan{
						key:       key,
						valueName: vn,
						newCmd:    upsertCommandPacArg(rawCmd, pacURL),
						valType:   valType,
						addedNew:  addedNew,
					})
				}
			}
			_ = k.Close()
		}
	}

	syncBackupSlices := func() {
		bak.Shortcuts = make([]BrowserPACShortcutBackup, 0, len(scMap))
		for _, s := range scMap {
			bak.Shortcuts = append(bak.Shortcuts, s)
		}
		bak.Handlers = make([]BrowserPACHandlerBackup, 0, len(hMap))
		for _, h := range hMap {
			bak.Handlers = append(bak.Handlers, h)
		}
		bak.RunEntries = make([]BrowserPACRunBackup, 0, len(rMap))
		for _, r := range rMap {
			bak.RunEntries = append(bak.RunEntries, r)
		}
	}

	syncBackupSlices()
	if err := saveBrowserPACBackup(dataDir, bak); err != nil {
		return BrowserPACSummary{}, err
	}

	backupDirty := false
	patchedShortcuts := 0
	if len(scPlans) > 0 {
		patchedKeys := make(map[string]bool, len(scPlans))
		scErr := wscriptFn(func(wshell *ole.IDispatch) error {
			for _, p := range scPlans {
				if p.newArgs == p.curArgs {
					patchedShortcuts++
					patchedKeys[p.key] = true
					continue
				}
				scVar, err := oleutil.CallMethod(wshell, "CreateShortcut", p.path)
				if err != nil {
					continue
				}
				sc := scVar.ToIDispatch()
				if sc == nil {
					_ = scVar.Clear()
					continue
				}
				_, putErr := oleutil.PutProperty(sc, "Arguments", p.newArgs)
				var saveErr error
				if putErr == nil {
					_, saveErr = oleutil.CallMethod(sc, "Save")
				}
				sc.Release()
				if putErr == nil && saveErr == nil {
					patchedShortcuts++
					patchedKeys[p.key] = true
				}
			}
			return nil
		})
		if scErr != nil {
			errs = append(errs, fmt.Errorf("patch browser shortcuts: %w", scErr))
		}
		for _, p := range scPlans {
			if p.addedNew && !patchedKeys[p.key] {
				delete(scMap, p.key)
				backupDirty = true
			}
		}
	}

	patchedHandlers := 0
	for _, p := range hPlans {
		if err := writeHKCUProgIDCommandWith(reg, p.progID, p.newCmd, p.valType); err == nil {
			patchedHandlers++
		} else {
			errs = append(errs, fmt.Errorf("patch browser handler %s: %w", p.progID, err))
			if p.addedNew {
				delete(hMap, p.key)
				backupDirty = true
			}
		}
	}

	patchedRuns := 0
	if len(rPlans) > 0 {
		if k, err := reg.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE); err == nil {
			for _, p := range rPlans {
				if err := setRegKeyStringValue(k, p.valueName, p.newCmd, p.valType); err == nil {
					patchedRuns++
				} else {
					errs = append(errs, fmt.Errorf("patch browser run entry %s: %w", p.valueName, err))
					if p.addedNew {
						delete(rMap, p.key)
						backupDirty = true
					}
				}
			}
			_ = k.Close()
		} else {
			errs = append(errs, fmt.Errorf("open browser run registry key: %w", err))
			for _, p := range rPlans {
				if p.addedNew {
					delete(rMap, p.key)
					backupDirty = true
				}
			}
		}
	}

	if backupDirty {
		syncBackupSlices()
		if err := saveBrowserPACBackup(dataDir, bak); err != nil {
			errs = append(errs, err)
			return BrowserPACSummary{}, errors.Join(errs...)
		}
	}

	sum := BrowserPACSummary{
		Shortcuts:  patchedShortcuts,
		Handlers:   patchedHandlers,
		RunEntries: patchedRuns,
		Active:     patchedShortcuts > 0 || patchedHandlers > 0 || patchedRuns > 0,
	}
	if len(errs) > 0 {
		return sum, errors.Join(errs...)
	}
	return sum, nil
}

func oleStrPropChecked(d *ole.IDispatch, name string) (string, error) {
	v, err := oleutil.GetProperty(d, name)
	if err != nil {
		return "", err
	}
	defer v.Clear()
	return v.ToString(), nil
}

func RestoreBrowserPACFlags(dataDir string) (BrowserPACSummary, error) {
	return restoreBrowserPACFlagsWith(dataDir, withWScriptShell, defaultRegStore)
}

func restoreBrowserPACFlagsWith(
	dataDir string,
	wscriptFn func(func(*ole.IDispatch) error) error,
	reg regStore,
) (BrowserPACSummary, error) {
	if strings.TrimSpace(dataDir) == "" {
		return BrowserPACSummary{}, nil
	}
	bakPath := filepath.Join(dataDir, browserPACBackupFile)
	if _, err := os.Stat(bakPath); os.IsNotExist(err) {
		return BrowserPACSummary{}, nil
	}
	bak, err := loadBrowserPACBackup(dataDir)
	if err != nil {
		return BrowserPACSummary{}, err
	}
	var sum BrowserPACSummary
	var firstErr error
	recordErr := func(e error) {
		if e != nil && firstErr == nil {
			firstErr = e
		}
	}

	var remShortcuts []BrowserPACShortcutBackup
	if len(bak.Shortcuts) > 0 {
		restoredIdx := make(map[int]bool, len(bak.Shortcuts))
		wErr := wscriptFn(func(wshell *ole.IDispatch) error {
			for i, s := range bak.Shortcuts {
				if _, statErr := os.Stat(s.ShortcutPath); os.IsNotExist(statErr) {
					restoredIdx[i] = true
					continue
				}
				scVar, err := oleutil.CallMethod(wshell, "CreateShortcut", s.ShortcutPath)
				if err != nil {
					if !isFileWritable(s.ShortcutPath) {
						recordErr(fmt.Errorf("shortcut not writable: %s", s.ShortcutPath))
					} else {
						recordErr(err)
					}
					continue
				}
				sc := scVar.ToIDispatch()
				if sc == nil {
					_ = scVar.Clear()
					recordErr(fmt.Errorf("nil IDispatch for shortcut: %s", s.ShortcutPath))
					continue
				}
				if curArgs, propErr := oleStrPropChecked(sc, "Arguments"); propErr == nil {
					if strings.TrimSpace(curArgs) == strings.TrimSpace(s.Arguments) || !hasGravProxyPacArgForBackup(curArgs, bak.PACURL) {
						sc.Release()
						restoredIdx[i] = true
						continue
					}
				}
				if !isFileWritable(s.ShortcutPath) {
					sc.Release()
					recordErr(fmt.Errorf("shortcut not writable: %s", s.ShortcutPath))
					continue
				}
				_, putErr := oleutil.PutProperty(sc, "Arguments", s.Arguments)
				var saveErr error
				if putErr == nil {
					_, saveErr = oleutil.CallMethod(sc, "Save")
				}
				sc.Release()
				if putErr != nil {
					recordErr(putErr)
					continue
				}
				if saveErr != nil {
					recordErr(saveErr)
					continue
				}
				restoredIdx[i] = true
				sum.Shortcuts++
			}
			return nil
		})
		recordErr(wErr)
		for i, s := range bak.Shortcuts {
			if !restoredIdx[i] {
				remShortcuts = append(remShortcuts, s)
			}
		}
	}

	var remHandlers []BrowserPACHandlerBackup
	for _, h := range bak.Handlers {
		if h.HadHKCU {
			if err := writeHKCUProgIDCommandWith(reg, h.ProgID, h.OrigCmd, h.ValType); err == nil {
				sum.Handlers++
			} else {
				recordErr(err)
				remHandlers = append(remHandlers, h)
			}
		} else {
			if err := deleteHKCUProgIDCommandWith(reg, h.ProgID); err == nil {
				sum.Handlers++
			} else {
				recordErr(err)
				remHandlers = append(remHandlers, h)
			}
		}
	}

	var remRuns []BrowserPACRunBackup
	if len(bak.RunEntries) > 0 {
		k, err := reg.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE)
		if err != nil {
			recordErr(err)
			remRuns = append(remRuns, bak.RunEntries...)
		} else {
			for _, r := range bak.RunEntries {
				if err := setRegKeyStringValue(k, r.ValueName, r.OrigCmd, r.ValType); err == nil {
					sum.RunEntries++
				} else {
					recordErr(err)
					remRuns = append(remRuns, r)
				}
			}
			_ = k.Close()
		}
	}

	if len(remShortcuts) == 0 && len(remHandlers) == 0 && len(remRuns) == 0 {
		_ = os.Remove(bakPath)
		return sum, nil
	}

	bak.Shortcuts = remShortcuts
	bak.Handlers = remHandlers
	bak.RunEntries = remRuns
	if saveErr := saveBrowserPACBackup(dataDir, bak); saveErr != nil {
		recordErr(saveErr)
	}
	return sum, firstErr
}

func QueryBrowserPACState(dataDir string) BrowserPACSummary {
	if strings.TrimSpace(dataDir) == "" {
		return BrowserPACSummary{}
	}
	if _, err := os.Stat(filepath.Join(dataDir, browserPACBackupFile)); err != nil {
		return BrowserPACSummary{}
	}
	bak, err := loadBrowserPACBackup(dataDir)
	if err != nil {
		return BrowserPACSummary{}
	}
	return BrowserPACSummary{
		Shortcuts:  len(bak.Shortcuts),
		Handlers:   len(bak.Handlers),
		RunEntries: len(bak.RunEntries),
		Active:     len(bak.Shortcuts) > 0 || len(bak.Handlers) > 0 || len(bak.RunEntries) > 0,
	}
}

func discoverChromiumProgIDsWith(reg regStore) []string {
	candidates := []string{
		"ChromeHTML",
		"MSEdgeHTM",
		"BraveHTML",
		"VivaldiHTM",
		"OperaStable",
		"YandexHTML",
	}
	for _, assocPath := range []string{
		`Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice`,
		`Software\Microsoft\Windows\Shell\Associations\UrlAssociations\http\UserChoice`,
	} {
		if k, err := reg.OpenKey(registry.CURRENT_USER, assocPath, registry.QUERY_VALUE); err == nil {
			if p, _, err := k.GetStringValue("ProgId"); err == nil && strings.TrimSpace(p) != "" {
				candidates = append(candidates, strings.TrimSpace(p))
			}
			_ = k.Close()
		}
	}
	seen := make(map[string]struct{}, len(candidates))
	out := make([]string, 0, len(candidates))
	for _, c := range candidates {
		low := strings.ToLower(c)
		if _, dup := seen[low]; dup {
			continue
		}
		seen[low] = struct{}{}
		out = append(out, c)
	}
	return out
}

func setRegKeyStringValue(k regKey, name, val string, valType uint32) error {
	if valType == registry.EXPAND_SZ {
		return k.SetExpandStringValue(name, val)
	}
	return k.SetStringValue(name, val)
}

func readProgIDCommandFromWith(reg regStore, root registry.Key, progID string) (cmd string, valType uint32, ok bool) {
	sub := fmt.Sprintf(`Software\Classes\%s\shell\open\command`, progID)
	k, err := reg.OpenKey(root, sub, registry.QUERY_VALUE)
	if err != nil {
		return "", 0, false
	}
	v, vt, gErr := k.GetStringValue("")
	_ = k.Close()
	if gErr == nil && strings.TrimSpace(v) != "" {
		return v, vt, true
	}
	return "", 0, false
}

func readProgIDCommandWith(reg regStore, progID string) (cmd string, valType uint32, hadHKCU bool) {
	if v, vt, ok := readProgIDCommandFromWith(reg, registry.CURRENT_USER, progID); ok {
		return v, vt, true
	}
	if v, vt, ok := readProgIDCommandFromWith(reg, registry.LOCAL_MACHINE, progID); ok {
		return v, vt, false
	}
	return "", 0, false
}

func writeHKCUProgIDCommandWith(reg regStore, progID, cmd string, valType uint32) error {
	sub := fmt.Sprintf(`Software\Classes\%s\shell\open\command`, progID)
	k, _, err := reg.CreateKey(registry.CURRENT_USER, sub, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return setRegKeyStringValue(k, "", cmd, valType)
}

func deleteKeyIfEmptyWith(reg regStore, root registry.Key, subKey string) {
	k, err := reg.OpenKey(root, subKey, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return
	}
	subCount, valCount, err := k.StatCounts()
	_ = k.Close()
	if err != nil {
		return
	}
	if subCount == 0 && valCount == 0 {
		_ = reg.DeleteKey(root, subKey)
	}
}

func deleteHKCUProgIDCommandWith(reg regStore, progID string) error {
	base := fmt.Sprintf(`Software\Classes\%s`, progID)
	cmdSub := base + `\shell\open\command`
	k, err := reg.OpenKey(registry.CURRENT_USER, cmdSub, registry.QUERY_VALUE|registry.SET_VALUE|registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		if !errors.Is(err, registry.ErrNotExist) {
			return err
		}
	} else {
		delErr := k.DeleteValue("")
		if delErr != nil && !errors.Is(delErr, registry.ErrNotExist) {
			_ = k.Close()
			return delErr
		}
		subCount, valCount, statErr := k.StatCounts()
		_ = k.Close()
		if statErr == nil && subCount == 0 && valCount == 0 {
			if err := reg.DeleteKey(registry.CURRENT_USER, cmdSub); err != nil && !errors.Is(err, registry.ErrNotExist) {
				return err
			}
		}
	}
	for _, sub := range []string{
		base + `\shell\open`,
		base + `\shell`,
		base,
	} {
		deleteKeyIfEmptyWith(reg, registry.CURRENT_USER, sub)
	}
	return nil
}

func IsAnyProcessRunning(names ...string) bool {
	if len(names) == 0 {
		return false
	}
	want := make(map[string]bool, len(names))
	for _, n := range names {
		want[strings.ToLower(strings.TrimSpace(n))] = true
	}
	found := false
	enumProcesses(func(_, _ uint32, exe string) bool {
		if want[exe] {
			found = true
			return false
		}
		return true
	})
	return found
}

func IsAnyChromiumBrowserRunning() bool {
	return isAnyChromiumBrowserRunningWith(enumProcesses, queryProcessImagePath)
}

func isAnyChromiumBrowserRunningWith(
	enumFn func(func(pid, parentPID uint32, exeLower string) bool) bool,
	queryPathFn func(uint32) string,
) bool {
	found := false
	enumFn(func(pid, _ uint32, exe string) bool {
		switch exe {
		case "chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe", "opera.exe", "arc.exe", "chromium.exe", "gemini.exe", "geminiapplauncher.exe":
			found = true
			return false
		case "browser.exe", "launcher.exe":
			if pid != 0 && isSupportedBrowserExe(queryPathFn(pid)) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func BrowserPACTrackedShortcuts(dataDir string) []string {
	bak, err := loadBrowserPACBackup(dataDir)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(bak.Shortcuts))
	for _, s := range bak.Shortcuts {
		if strings.TrimSpace(s.ShortcutPath) != "" {
			out = append(out, s.ShortcutPath)
		}
	}
	return out
}

func BrowserPACNeedsReapply(dataDir, pacURL string) bool {
	return browserPACNeedsReapplyWith(dataDir, pacURL, withWScriptShell, defaultRegStore)
}

func browserPACNeedsReapplyWith(
	dataDir, pacURL string,
	wscriptFn func(func(*ole.IDispatch) error) error,
	reg regStore,
) bool {
	if strings.TrimSpace(dataDir) == "" || strings.TrimSpace(pacURL) == "" {
		return false
	}
	bak, err := loadBrowserPACBackup(dataDir)
	if err != nil || (len(bak.Shortcuts) == 0 && len(bak.Handlers) == 0 && len(bak.RunEntries) == 0) {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(bak.PACURL), strings.TrimSpace(pacURL)) {
		return true
	}
	if len(bak.RunEntries) > 0 {
		if k, err := reg.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.QUERY_VALUE); err == nil {
			defer k.Close()
			for _, r := range bak.RunEntries {
				if v, _, err := k.GetStringValue(r.ValueName); err == nil {
					if !hasExpectedPacFlag(v, pacURL) {
						return true
					}
				}
			}
		}
	}
	for _, h := range bak.Handlers {
		sub := fmt.Sprintf(`Software\Classes\%s\shell\open\command`, h.ProgID)
		k, err := reg.OpenKey(registry.CURRENT_USER, sub, registry.QUERY_VALUE)
		if err != nil {
			return true
		}
		v, _, gErr := k.GetStringValue("")
		_ = k.Close()
		if gErr != nil || !hasExpectedPacFlag(v, pacURL) {
			return true
		}
	}
	if len(bak.Shortcuts) > 0 {
		needsShortcut := false
		_ = wscriptFn(func(wshell *ole.IDispatch) error {
			for _, s := range bak.Shortcuts {
				if _, statErr := os.Stat(s.ShortcutPath); os.IsNotExist(statErr) {
					continue
				}
				scVar, err := oleutil.CallMethod(wshell, "CreateShortcut", s.ShortcutPath)
				if err != nil {
					continue
				}
				sc := scVar.ToIDispatch()
				if sc == nil {
					_ = scVar.Clear()
					continue
				}
				args := oleStrProp(sc, "Arguments")
				sc.Release()
				if !hasExpectedPacFlag(args, pacURL) {
					needsShortcut = true
					return nil
				}
			}
			return nil
		})
		if needsShortcut {
			return true
		}
	}
	return false
}

func HasNonWritablePatchedBrowserShortcuts(dataDir string) bool {
	return hasNonWritablePatchedBrowserShortcutsWith(dataDir, withWScriptShell)
}

func hasNonWritablePatchedBrowserShortcutsWith(
	dataDir string,
	wscriptFn func(func(*ole.IDispatch) error) error,
) bool {
	if strings.TrimSpace(dataDir) == "" {
		return false
	}
	bak, err := loadBrowserPACBackup(dataDir)
	if err != nil || len(bak.Shortcuts) == 0 {
		return false
	}
	var nonWritable []BrowserPACShortcutBackup
	for _, s := range bak.Shortcuts {
		if strings.TrimSpace(s.ShortcutPath) == "" {
			continue
		}
		if _, statErr := os.Stat(s.ShortcutPath); os.IsNotExist(statErr) {
			continue
		}
		if !isFileWritable(s.ShortcutPath) {
			nonWritable = append(nonWritable, s)
		}
	}
	if len(nonWritable) == 0 {
		return false
	}

	needsElevation := false
	if err := wscriptFn(func(wshell *ole.IDispatch) error {
		for _, s := range nonWritable {
			scVar, err := oleutil.CallMethod(wshell, "CreateShortcut", s.ShortcutPath)
			if err != nil {
				needsElevation = true
				return nil
			}
			sc := scVar.ToIDispatch()
			if sc == nil {
				_ = scVar.Clear()
				needsElevation = true
				return nil
			}
			curArgs, propErr := oleStrPropChecked(sc, "Arguments")
			sc.Release()
			if propErr != nil {
				needsElevation = true
				return nil
			}
			if strings.TrimSpace(curArgs) != strings.TrimSpace(s.Arguments) && hasGravProxyPacArgForBackup(curArgs, bak.PACURL) {
				needsElevation = true
				return nil
			}
		}
		return nil
	}); err != nil {
		return true
	}
	return needsElevation
}

func programDataBrowserShortcutDirs() []string {
	var dirs []string
	commonPrograms, err := windows.KnownFolderPath(windows.FOLDERID_CommonPrograms, 0)
	if err != nil || strings.TrimSpace(commonPrograms) == "" {
		if pd := strings.TrimSpace(os.Getenv("ProgramData")); pd != "" {
			commonPrograms = filepath.Join(filepath.Clean(pd), "Microsoft", "Windows", "Start Menu", "Programs")
		}
	}
	if commonPrograms != "" {
		dirs = append(dirs, filepath.Clean(commonPrograms))
	}

	publicDesktop, err := windows.KnownFolderPath(windows.FOLDERID_PublicDesktop, 0)
	if err != nil || strings.TrimSpace(publicDesktop) == "" {
		publicDesktop = `C:\Users\Public\Desktop`
	}
	if publicDesktop != "" {
		dirs = append(dirs, filepath.Clean(publicDesktop))
	}
	return dirs
}

func collectShortcutFilesNoReparse(dirs []string) []string {
	seen := make(map[string]struct{})
	var out []string
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if depth > 3 || isReparsePoint(dir) {
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, ent := range entries {
			p := filepath.Join(dir, ent.Name())
			if ent.Type()&os.ModeSymlink != 0 || isReparsePoint(p) {
				continue
			}
			if ent.IsDir() {
				walk(p, depth+1)
				continue
			}
			if !strings.EqualFold(filepath.Ext(ent.Name()), ".lnk") {
				continue
			}
			low := strings.ToLower(filepath.Clean(p))
			if _, ok := seen[low]; ok {
				continue
			}
			seen[low] = struct{}{}
			out = append(out, p)
		}
	}
	for _, d := range dirs {
		if clean := strings.TrimSpace(d); clean != "" {
			walk(filepath.Clean(clean), 0)
		}
	}
	return out
}

// Elevated cleanup scans only fixed system-wide shortcut folders and never trusts user-supplied path lists.
func CleanupProgramDataBrowserPACFlags() (int, error) {
	return cleanupShortcutDirsPACFlagsWith(programDataBrowserShortcutDirs(), withWScriptShell)
}

func cleanupShortcutDirsPACFlagsWith(
	dirs []string,
	wscriptFn func(func(*ole.IDispatch) error) error,
) (int, error) {
	lnkPaths := collectShortcutFilesNoReparse(dirs)
	if len(lnkPaths) == 0 {
		return 0, nil
	}

	cleanedCount := 0
	var errs []error
	wErr := wscriptFn(func(wshell *ole.IDispatch) error {
		for _, lnkPath := range lnkPaths {
			if isReparsePoint(lnkPath) {
				continue
			}
			scVar, err := oleutil.CallMethod(wshell, "CreateShortcut", lnkPath)
			if err != nil {
				continue
			}
			sc := scVar.ToIDispatch()
			if sc == nil {
				_ = scVar.Clear()
				continue
			}
			curArgs, propErr := oleStrPropChecked(sc, "Arguments")
			if propErr != nil {
				sc.Release()
				continue
			}
			cleaned, changed := stripGravPACFlag(curArgs)
			if !changed {
				sc.Release()
				continue
			}
			if isReparsePoint(lnkPath) {
				sc.Release()
				continue
			}
			if !isFileWritable(lnkPath) {
				sc.Release()
				errs = append(errs, fmt.Errorf("shortcut not writable: %s", lnkPath))
				continue
			}
			_, putErr := oleutil.PutProperty(sc, "Arguments", cleaned)
			var saveErr error
			if putErr == nil {
				_, saveErr = oleutil.CallMethod(sc, "Save")
			}
			sc.Release()
			if putErr != nil {
				errs = append(errs, fmt.Errorf("update shortcut %s: %w", lnkPath, putErr))
				continue
			}
			if saveErr != nil {
				errs = append(errs, fmt.Errorf("save shortcut %s: %w", lnkPath, saveErr))
				continue
			}
			cleanedCount++
		}
		return nil
	})
	if wErr != nil {
		errs = append(errs, wErr)
	}
	return cleanedCount, errors.Join(errs...)
}
