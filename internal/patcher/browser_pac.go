package patcher

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows/registry"
)

const (
	browserPACBackupFile = "browser-pac-backup.json"
	proxyPacArgPrefix    = "--proxy-pac-url="
)

var gravPacArgRe = regexp.MustCompile(`(?i)(?:^|\s)--proxy-pac-url=(?:"http://127\.0\.0\.1:\d+/[^"]*"|http://127\.0\.0\.1:\d+/\S*)`)

type BrowserPACShortcutBackup struct {
	ShortcutPath string `json:"shortcutPath"`
	Arguments    string `json:"arguments"`
}

type BrowserPACHandlerBackup struct {
	ProgID  string `json:"progId"`
	HadHKCU bool   `json:"hadHkcu"`
	OrigCmd string `json:"origCmd"`
}

type BrowserPACRunBackup struct {
	ValueName string `json:"valueName"`
	OrigCmd   string `json:"origCmd"`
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
	s := strings.TrimSpace(cmd)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, `"`) {
		if end := strings.Index(s[1:], `"`); end >= 0 {
			return s[1 : 1+end]
		}
		return strings.Trim(s, `"`)
	}
	if sp := strings.IndexAny(s, " \t"); sp >= 0 {
		return s[:sp]
	}
	return s
}

func stripProxyPacArg(s string) string {
	cleaned := gravPacArgRe.ReplaceAllString(s, " ")
	return strings.TrimSpace(strings.Join(strings.Fields(cleaned), " "))
}

func upsertProxyPacArg(args, pacURL string) string {
	flag := proxyPacArgPrefix + strings.TrimSpace(pacURL)
	base := stripProxyPacArg(args)
	if base == "" {
		return flag
	}
	low := strings.ToLower(base)
	if idx := strings.Index(low, "--single-argument"); idx >= 0 {
		before := strings.TrimSpace(base[:idx])
		after := strings.TrimSpace(base[idx:])
		if before == "" {
			return flag + " " + after
		}
		return before + " " + flag + " " + after
	}
	return base + " " + flag
}

func upsertCommandPacArg(cmd, pacURL string) string {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return ""
	}
	var exePart, rest string
	if strings.HasPrefix(trimmed, `"`) {
		if end := strings.Index(trimmed[1:], `"`); end >= 0 {
			exePart = trimmed[:end+2]
			rest = strings.TrimSpace(trimmed[end+2:])
		} else {
			exePart = trimmed
		}
	} else if sp := strings.IndexAny(trimmed, " \t"); sp >= 0 {
		exePart = trimmed[:sp]
		rest = strings.TrimSpace(trimmed[sp+1:])
	} else {
		exePart = trimmed
	}

	flag := proxyPacArgPrefix + strings.TrimSpace(pacURL)
	rest = stripProxyPacArg(rest)
	if rest == "" {
		return exePart + " " + flag
	}
	low := strings.ToLower(rest)
	for _, marker := range []string{"--single-argument", `"%1"`, "%1", "--"} {
		if idx := strings.Index(low, marker); idx >= 0 {
			before := strings.TrimSpace(rest[:idx])
			after := strings.TrimSpace(rest[idx:])
			if before == "" {
				return exePart + " " + flag + " " + after
			}
			return exePart + " " + before + " " + flag + " " + after
		}
	}
	return exePart + " " + rest + " " + flag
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

	patchedShortcuts := 0
	_ = withWScriptShell(func(wshell *ole.IDispatch) error {
		for _, lnkPath := range lnkPaths {
			if !isFileWritable(lnkPath) {
				continue
			}
			scVar, err := oleutil.CallMethod(wshell, "CreateShortcut", lnkPath)
			if err != nil {
				continue
			}
			sc := scVar.ToIDispatch()
			target := oleStrProp(sc, "TargetPath")
			if !isSupportedBrowserExe(target) {
				sc.Release()
				continue
			}
			args := oleStrProp(sc, "Arguments")
			key := strings.ToLower(filepath.Clean(lnkPath))
			if _, exists := scMap[key]; !exists {
				scMap[key] = BrowserPACShortcutBackup{
					ShortcutPath: lnkPath,
					Arguments:    stripProxyPacArg(args),
				}
			}
			newArgs := upsertProxyPacArg(args, pacURL)
			if newArgs != args {
				_, _ = oleutil.PutProperty(sc, "Arguments", newArgs)
				if _, saveErr := oleutil.CallMethod(sc, "Save"); saveErr == nil {
					patchedShortcuts++
				}
			} else {
				patchedShortcuts++
			}
			sc.Release()
		}
		return nil
	})

	bak.Shortcuts = make([]BrowserPACShortcutBackup, 0, len(scMap))
	for _, s := range scMap {
		bak.Shortcuts = append(bak.Shortcuts, s)
	}

	patchedHandlers := 0
	patchedRuns := 0
	if touchRegistry {
		hMap := make(map[string]BrowserPACHandlerBackup, len(bak.Handlers))
		for _, h := range bak.Handlers {
			hMap[strings.ToLower(h.ProgID)] = h
		}
		for _, progID := range discoverChromiumProgIDs() {
			cmd, hadHKCU := readProgIDCommand(progID)
			if cmd == "" || !isSupportedBrowserExe(extractExeFromCommand(cmd)) {
				continue
			}
			key := strings.ToLower(progID)
			if _, exists := hMap[key]; !exists {
				orig := ""
				if hadHKCU {
					orig = cmd
				}
				hMap[key] = BrowserPACHandlerBackup{
					ProgID:  progID,
					HadHKCU: hadHKCU,
					OrigCmd: orig,
				}
			}
			newCmd := upsertCommandPacArg(cmd, pacURL)
			if err := writeHKCUProgIDCommand(progID, newCmd); err == nil {
				patchedHandlers++
			}
		}
		bak.Handlers = make([]BrowserPACHandlerBackup, 0, len(hMap))
		for _, h := range hMap {
			bak.Handlers = append(bak.Handlers, h)
		}

		rMap := make(map[string]BrowserPACRunBackup, len(bak.RunEntries))
		for _, r := range bak.RunEntries {
			rMap[strings.ToLower(r.ValueName)] = r
		}
		if k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.QUERY_VALUE|registry.SET_VALUE); err == nil {
			defer k.Close()
			if valNames, err := k.ReadValueNames(-1); err == nil {
				for _, vn := range valNames {
					rawCmd, _, err := k.GetStringValue(vn)
					if err != nil || strings.TrimSpace(rawCmd) == "" {
						continue
					}
					exe := strings.ToLower(filepath.Base(extractExeFromCommand(rawCmd)))
					if exe != "gemini.exe" && exe != "geminiapplauncher.exe" {
						continue
					}
					key := strings.ToLower(vn)
					if _, exists := rMap[key]; !exists {
						rMap[key] = BrowserPACRunBackup{
							ValueName: vn,
							OrigCmd:   rawCmd,
						}
					}
					newCmd := upsertCommandPacArg(rawCmd, pacURL)
					if err := k.SetStringValue(vn, newCmd); err == nil {
						patchedRuns++
					}
				}
			}
		}
		bak.RunEntries = make([]BrowserPACRunBackup, 0, len(rMap))
		for _, r := range rMap {
			bak.RunEntries = append(bak.RunEntries, r)
		}
	}

	if err := saveBrowserPACBackup(dataDir, bak); err != nil {
		return BrowserPACSummary{}, err
	}
	return BrowserPACSummary{
		Shortcuts:  patchedShortcuts,
		Handlers:   patchedHandlers,
		RunEntries: patchedRuns,
		Active:     patchedShortcuts > 0 || patchedHandlers > 0 || patchedRuns > 0,
	}, nil
}

func RestoreBrowserPACFlags(dataDir string) (BrowserPACSummary, error) {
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
		wErr := withWScriptShell(func(wshell *ole.IDispatch) error {
			for i, s := range bak.Shortcuts {
				if _, statErr := os.Stat(s.ShortcutPath); os.IsNotExist(statErr) {
					restoredIdx[i] = true
					continue
				}
				if !isFileWritable(s.ShortcutPath) {
					recordErr(fmt.Errorf("shortcut not writable: %s", s.ShortcutPath))
					continue
				}
				scVar, err := oleutil.CallMethod(wshell, "CreateShortcut", s.ShortcutPath)
				if err != nil {
					recordErr(err)
					continue
				}
				sc := scVar.ToIDispatch()
				_, _ = oleutil.PutProperty(sc, "Arguments", s.Arguments)
				_, saveErr := oleutil.CallMethod(sc, "Save")
				sc.Release()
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
			if err := writeHKCUProgIDCommand(h.ProgID, h.OrigCmd); err == nil {
				sum.Handlers++
			} else {
				recordErr(err)
				remHandlers = append(remHandlers, h)
			}
		} else {
			if err := deleteHKCUProgIDCommand(h.ProgID); err == nil {
				sum.Handlers++
			} else {
				recordErr(err)
				remHandlers = append(remHandlers, h)
			}
		}
	}

	var remRuns []BrowserPACRunBackup
	if len(bak.RunEntries) > 0 {
		k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE)
		if err != nil {
			recordErr(err)
			remRuns = append(remRuns, bak.RunEntries...)
		} else {
			for _, r := range bak.RunEntries {
				if err := k.SetStringValue(r.ValueName, r.OrigCmd); err == nil {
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

func discoverChromiumProgIDs() []string {
	candidates := []string{
		"ChromeHTML",
		"MSEdgeHTM",
		"BraveHTML",
		"VivaldiHTM",
		"OperaStable",
		"YandexHTML",
	}
	if k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice`, registry.QUERY_VALUE); err == nil {
		if p, _, err := k.GetStringValue("ProgId"); err == nil && strings.TrimSpace(p) != "" {
			candidates = append(candidates, strings.TrimSpace(p))
		}
		_ = k.Close()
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

func readProgIDCommand(progID string) (cmd string, hadHKCU bool) {
	sub := fmt.Sprintf(`Software\Classes\%s\shell\open\command`, progID)
	if k, err := registry.OpenKey(registry.CURRENT_USER, sub, registry.QUERY_VALUE); err == nil {
		v, _, gErr := k.GetStringValue("")
		_ = k.Close()
		if gErr == nil && strings.TrimSpace(v) != "" {
			return v, true
		}
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, sub, registry.QUERY_VALUE); err == nil {
		v, _, gErr := k.GetStringValue("")
		_ = k.Close()
		if gErr == nil && strings.TrimSpace(v) != "" {
			return v, false
		}
	}
	return "", false
}

func writeHKCUProgIDCommand(progID, cmd string) error {
	sub := fmt.Sprintf(`Software\Classes\%s\shell\open\command`, progID)
	k, _, err := registry.CreateKey(registry.CURRENT_USER, sub, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue("", cmd)
}

func deleteHKCUProgIDCommand(progID string) error {
	base := fmt.Sprintf(`Software\Classes\%s`, progID)
	cmdSub := base + `\shell\open\command`
	if err := registry.DeleteKey(registry.CURRENT_USER, cmdSub); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	for _, sub := range []string{
		base + `\shell\open`,
		base + `\shell`,
		base,
	} {
		_ = registry.DeleteKey(registry.CURRENT_USER, sub)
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
	return IsAnyProcessRunning("chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe", "opera.exe", "gemini.exe")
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
	if strings.TrimSpace(dataDir) == "" || strings.TrimSpace(pacURL) == "" {
		return false
	}
	bak, err := loadBrowserPACBackup(dataDir)
	if err != nil || (len(bak.Shortcuts) == 0 && len(bak.RunEntries) == 0) {
		return false
	}
	if len(bak.RunEntries) > 0 {
		if k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.QUERY_VALUE); err == nil {
			defer k.Close()
			for _, r := range bak.RunEntries {
				if v, _, err := k.GetStringValue(r.ValueName); err == nil {
					if !strings.Contains(strings.ToLower(v), strings.ToLower(proxyPacArgPrefix+pacURL)) {
						return true
					}
				}
			}
		}
	}
	return false
}
