package patcher

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	ineligibleFrom = []byte("ineligible")
	ineligibleTo   = []byte("inexigible")
	proxyVarFrom   = []byte("https_proxy")
	proxyVarTo     = []byte("AG_LS_PROXY")

	uuidRe                       = regexp.MustCompile(`^[a-f0-9-]{36}$`)
	targetExeRe                  = regexp.MustCompile(`(?i)^(agy|agy-.+|language_server.*)\.exe$`)
	localProxyURLRe              = regexp.MustCompile(`(?i)^(?:http://)?127\.0\.0\.1:(\d{1,5})/?$`)
	user32DLL                    = windows.NewLazySystemDLL("user32.dll")
	procSendMsgTO                = user32DLL.NewProc("SendMessageTimeoutW")
	procEnumWindows              = user32DLL.NewProc("EnumWindows")
	procGetWindowThreadProcessId = user32DLL.NewProc("GetWindowThreadProcessId")
	procGetClassNameW            = user32DLL.NewProc("GetClassNameW")
	procGetWindowTextW           = user32DLL.NewProc("GetWindowTextW")
	procIsWindowVisible          = user32DLL.NewProc("IsWindowVisible")
	procPostMessageW             = user32DLL.NewProc("PostMessageW")

	enumWindowsMu      sync.Mutex
	enumWindowsHandler func(hwnd uintptr) bool
	enumWindowsCB      = syscall.NewCallback(func(hwnd uintptr, _ uintptr) uintptr {
		if enumWindowsHandler != nil && !enumWindowsHandler(hwnd) {
			return 0
		}
		return 1
	})
)

func enumTopLevelWindows(fn func(hwnd uintptr) bool) {
	enumWindowsMu.Lock()
	defer enumWindowsMu.Unlock()
	enumWindowsHandler = fn
	defer func() { enumWindowsHandler = nil }()
	_, _, _ = procEnumWindows.Call(enumWindowsCB, 0)
}

func enumProcesses(fn func(pid, parentPID uint32, exeLower string) bool) bool {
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
		exeLower := strings.ToLower(windows.UTF16ToString(pe.ExeFile[:]))
		if !fn(pe.ProcessID, pe.ParentProcessID, exeLower) {
			break
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return true
}

const (
	hwndBroadcast = 0xffff
	wmSettingChg  = 0x001A
	wmClose       = 0x0010
	smtoAbortHung = 0x0002
)

func BroadcastEnvChange() {
	ptr, _ := windows.UTF16PtrFromString("Environment")
	_, _, _ = procSendMsgTO.Call(
		uintptr(hwndBroadcast),
		uintptr(wmSettingChg),
		0,
		uintptr(unsafe.Pointer(ptr)),
		uintptr(smtoAbortHung),
		2000,
		0,
	)
}

func uniqueTempSuffix() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return fmt.Sprintf("%d.%s", os.Getpid(), hex.EncodeToString(b[:]))
	}
	return fmt.Sprintf("%d.%d", os.Getpid(), time.Now().UnixNano())
}

func WriteFileAtomicWithRenameFallback(path string, data []byte) error {
	var tmp string
	var f *os.File
	var openErr error
	for attempt := 0; attempt < 8; attempt++ {
		tmp = fmt.Sprintf("%s.tmp.%s", path, uniqueTempSuffix())
		f, openErr = os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
		if openErr == nil {
			break
		}
		if !os.IsExist(openErr) {
			return openErr
		}
	}
	if openErr != nil {
		return openErr
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}

	tmpPtr, err := windows.UTF16PtrFromString(tmp)
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	dstPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	flags := uint32(windows.MOVEFILE_REPLACE_EXISTING | windows.MOVEFILE_WRITE_THROUGH)
	if err := windows.MoveFileEx(tmpPtr, dstPtr, flags); err == nil {
		cleanupOldFiles(path)
		return nil
	} else {
		var errno windows.Errno
		if errors.As(err, &errno) && (errno == windows.ERROR_ACCESS_DENIED || errno == windows.ERROR_SHARING_VIOLATION) {
			oldPath := fmt.Sprintf("%s.old.%s", path, uniqueTempSuffix())
			oldPtr, ptrErr := windows.UTF16PtrFromString(oldPath)
			if ptrErr == nil {
				if mvErr := windows.MoveFileEx(dstPtr, oldPtr, windows.MOVEFILE_REPLACE_EXISTING); mvErr == nil {
					if mv2Err := windows.MoveFileEx(tmpPtr, dstPtr, flags); mv2Err == nil {
						_ = os.Remove(oldPath)
						return nil
					} else {
						_ = windows.MoveFileEx(oldPtr, dstPtr, windows.MOVEFILE_REPLACE_EXISTING)
						_ = os.Remove(tmp)
						return fmt.Errorf("MoveFileExW failed (%v) for %s", mv2Err, path)
					}
				}
			}
		}
		_ = os.Remove(tmp)
		return fmt.Errorf("MoveFileExW failed (%v) for %s", err, path)
	}
}

func cleanupOldFiles(targetPath string) {
	dir := filepath.Dir(targetPath)
	prefix := strings.ToLower(filepath.Base(targetPath) + ".old.")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		if strings.HasPrefix(strings.ToLower(ent.Name()), prefix) {
			_ = os.Remove(filepath.Join(dir, ent.Name()))
		}
	}
}

func isAntigravityIDERoot(root string) bool {
	low := strings.ToLower(filepath.Base(filepath.Clean(root)))
	return strings.Contains(low, "ide")
}

func FindAntigravityRoots() []string {
	var cands []string
	if la := os.Getenv("LOCALAPPDATA"); la != "" {
		cands = append(cands,
			filepath.Join(la, "Programs", "Antigravity"),
			filepath.Join(la, "Programs", "Antigravity IDE"),
			filepath.Join(la, "Programs", "AntigravityIDE"),
			filepath.Join(la, "agy"),
		)
	}
	for _, envName := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
		if pf := os.Getenv(envName); pf != "" {
			cands = append(cands,
				filepath.Join(pf, "Antigravity"),
				filepath.Join(pf, "Antigravity IDE"),
				filepath.Join(pf, "AntigravityIDE"),
				filepath.Join(pf, "agy"),
			)
		}
	}
	var standaloneCLI string
	if cliPath, err := exec.LookPath("agy.exe"); err == nil && cliPath != "" {
		dir := filepath.Dir(cliPath)
		parent := filepath.Dir(dir)
		parentBase := strings.ToLower(filepath.Base(parent))
		if strings.EqualFold(filepath.Base(dir), "bin") && (parentBase == "agy" || strings.Contains(parentBase, "antigravity")) {
			cands = append(cands, parent)
		} else {
			standaloneCLI = filepath.Clean(cliPath)
		}
	}
	var out []string
	seen := make(map[string]struct{})
	for _, c := range cands {
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			low := strings.ToLower(filepath.Clean(c))
			if _, ok := seen[low]; !ok {
				seen[low] = struct{}{}
				out = append(out, c)
			}
		}
	}
	if standaloneCLI != "" {
		if st, err := os.Stat(standaloneCLI); err == nil && !st.IsDir() && !isPathUnderAnyRoot(standaloneCLI, out) {
			low := strings.ToLower(standaloneCLI)
			if _, ok := seen[low]; !ok {
				seen[low] = struct{}{}
				out = append(out, standaloneCLI)
			}
		}
	}
	return out
}

func FindMainAntigravityExe(roots []string) string {
	for _, r := range roots {
		if isAntigravityIDERoot(r) {
			continue
		}
		p := filepath.Join(r, "Antigravity.exe")
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	for _, r := range roots {
		for _, name := range []string{"Antigravity.exe", "Antigravity IDE.exe"} {
			p := filepath.Join(r, name)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p
			}
		}
	}
	return ""
}

func FindAntigravityIDEExe(roots []string) string {
	for _, r := range roots {
		if !isAntigravityIDERoot(r) {
			continue
		}
		for _, name := range []string{"Antigravity IDE.exe", "Antigravity.exe"} {
			p := filepath.Join(r, name)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p
			}
		}
	}
	for _, r := range roots {
		p := filepath.Join(r, "Antigravity IDE.exe")
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func FindAntigravityCLI() string {
	var cands []string
	if la := os.Getenv("LOCALAPPDATA"); la != "" {
		cands = append(cands, filepath.Join(la, "agy", "bin", "agy.exe"))
	}
	if p, err := exec.LookPath("agy.exe"); err == nil && p != "" {
		cands = append(cands, p)
	}
	for _, envName := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
		if pf := os.Getenv(envName); pf != "" {
			cands = append(cands, filepath.Join(pf, "agy", "bin", "agy.exe"))
		}
	}
	for _, c := range cands {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

func SetAntigravityProxyEnv(proxyURL string) error {
	val := strings.TrimSpace(proxyURL)
	if val == "" {
		return nil
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, "Environment", registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if cur, _, gErr := k.GetStringValue("AG_LS_PROXY"); gErr == nil && cur == val {
		return nil
	}
	if err := k.SetStringValue("AG_LS_PROXY", val); err != nil {
		return err
	}
	BroadcastEnvChange()
	return nil
}

func CollectAntigravityTargets(roots []string) []string {
	var files []string
	seen := make(map[string]struct{})
	for _, r := range roots {
		st, err := os.Stat(r)
		if err != nil {
			continue
		}
		if !st.IsDir() {
			if targetExeRe.MatchString(filepath.Base(r)) {
				clean := filepath.Clean(r)
				low := strings.ToLower(clean)
				if _, ok := seen[low]; !ok {
					seen[low] = struct{}{}
					files = append(files, clean)
				}
			}
			continue
		}
		_ = filepath.WalkDir(r, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			rel, _ := filepath.Rel(r, p)
			if strings.Count(rel, string(filepath.Separator)) > 6 {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				return nil
			}
			if targetExeRe.MatchString(d.Name()) {
				clean := filepath.Clean(p)
				low := strings.ToLower(clean)
				if _, ok := seen[low]; !ok {
					seen[low] = struct{}{}
					files = append(files, clean)
				}
			}
			return nil
		})
	}
	return files
}

type BackupManifestEntry struct {
	OriginalPath   string `json:"OriginalPath"`
	BackupFile     string `json:"BackupFile"`
	OriginalSHA256 string `json:"OriginalSha256"`
}

func applyAntigravityBinaryPatch(raw []byte) []byte {
	patched := append([]byte(nil), raw...)
	patched = bytes.ReplaceAll(patched, ineligibleFrom, ineligibleTo)
	patched = bytes.ReplaceAll(patched, proxyVarFrom, proxyVarTo)
	return patched
}

func PatchAntigravityBinaries(dataDir string, roots []string) (patched int, already int, errList []string) {
	if len(roots) == 0 {
		roots = FindAntigravityRoots()
	}
	if len(roots) == 0 {
		return 0, 0, nil
	}
	targets := CollectAntigravityTargets(roots)
	backupsDir := filepath.Join(dataDir, "backups")
	_ = os.MkdirAll(backupsDir, 0755)
	manifestPath := filepath.Join(backupsDir, "manifest.json")
	manifest, err := loadBackupManifest(manifestPath)
	if err != nil {
		errList = append(errList, fmt.Sprintf("manifest.json: %v", err))
		return 0, 0, errList
	}

	for _, path := range targets {
		cleanupOldFiles(path)
		raw, err := os.ReadFile(path)
		if err != nil {
			errList = append(errList, fmt.Sprintf("%s: %v", filepath.Base(path), err))
			continue
		}
		inFrom := bytes.Count(raw, ineligibleFrom)
		pvFrom := bytes.Count(raw, proxyVarFrom)
		if inFrom == 0 && pvFrom == 0 {
			if bytes.Count(raw, ineligibleTo) > 0 || bytes.Count(raw, proxyVarTo) > 0 {
				already++
			}
			continue
		}

		origSum := sha256Hex(raw)
		nextManifest, bakErr := upsertBackup(backupsDir, manifest, path, raw, origSum)
		if bakErr != nil {
			errList = append(errList, fmt.Sprintf("%s backup: %v", filepath.Base(path), bakErr))
			continue
		}
		if err := saveBackupManifest(manifestPath, nextManifest); err != nil {
			errList = append(errList, fmt.Sprintf("manifest.json: %v", err))
			continue
		}
		manifest = nextManifest

		patchedBytes := applyAntigravityBinaryPatch(raw)
		if err := WriteFileAtomicWithRenameFallback(path, patchedBytes); err != nil {
			errList = append(errList, fmt.Sprintf("%s: %v", filepath.Base(path), err))
			continue
		}
		patched++
	}
	return patched, already, errList
}

func RestoreAntigravityBinaries(dataDir string) (restored int, errList []string) {
	backupsDir := filepath.Join(dataDir, "backups")
	manifestPath := filepath.Join(backupsDir, "manifest.json")
	manifest, err := loadBackupManifest(manifestPath)
	if err != nil {
		errList = append(errList, fmt.Sprintf("manifest.json: %v", err))
		return 0, errList
	}
	if len(manifest) == 0 {
		return 0, nil
	}
	var remaining []BackupManifestEntry
	for _, ent := range manifest {
		if ent.OriginalPath == "" || ent.BackupFile == "" {
			continue
		}
		bakPath := filepath.Join(backupsDir, ent.BackupFile)
		bakBytes, err := os.ReadFile(bakPath)
		if err != nil {
			errList = append(errList, fmt.Sprintf("%s backup: %v", filepath.Base(ent.OriginalPath), err))
			remaining = append(remaining, ent)
			continue
		}
		if wantSHA := strings.TrimSpace(ent.OriginalSHA256); wantSHA != "" {
			gotSHA := sha256Hex(bakBytes)
			if !strings.EqualFold(gotSHA, wantSHA) {
				errList = append(errList, fmt.Sprintf("%s backup checksum mismatch", filepath.Base(ent.OriginalPath)))
				remaining = append(remaining, ent)
				continue
			}
		}
		curBytes, err := os.ReadFile(ent.OriginalPath)
		if err != nil {
			if os.IsNotExist(err) {
				_ = os.Remove(bakPath)
				continue
			}
			errList = append(errList, fmt.Sprintf("%s: %v", filepath.Base(ent.OriginalPath), err))
			remaining = append(remaining, ent)
			continue
		}
		if bytes.Equal(curBytes, bakBytes) {
			_ = os.Remove(bakPath)
			continue
		}
		expectedPatched := applyAntigravityBinaryPatch(bakBytes)
		if !bytes.Equal(curBytes, expectedPatched) {
			if bytes.Count(curBytes, ineligibleTo) == 0 && bytes.Count(curBytes, proxyVarTo) == 0 {
				_ = os.Remove(bakPath)
				continue
			}
			errList = append(errList, fmt.Sprintf("%s: binary does not match backed-up version", filepath.Base(ent.OriginalPath)))
			remaining = append(remaining, ent)
			continue
		}
		if err := WriteFileAtomicWithRenameFallback(ent.OriginalPath, bakBytes); err != nil {
			errList = append(errList, fmt.Sprintf("%s: %v", filepath.Base(ent.OriginalPath), err))
			remaining = append(remaining, ent)
			continue
		}
		_ = os.Remove(bakPath)
		restored++
	}
	if len(remaining) == 0 {
		_ = os.Remove(manifestPath)
	} else if err := saveBackupManifest(manifestPath, remaining); err != nil {
		errList = append(errList, fmt.Sprintf("manifest.json: %v", err))
	}
	return restored, errList
}

func loadBackupManifest(path string) ([]BackupManifestEntry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	raw = bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(raw) == 0 {
		return nil, nil
	}
	var list []BackupManifestEntry
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func saveBackupManifest(path string, list []BackupManifestEntry) error {
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomicWithRenameFallback(path, append(b, '\n'))
}

func upsertBackup(backupsDir string, list []BackupManifestEntry, origPath string, origBytes []byte, shaHex string) ([]BackupManifestEntry, error) {
	var found *BackupManifestEntry
	for i := range list {
		if strings.EqualFold(list[i].OriginalPath, origPath) {
			found = &list[i]
			break
		}
	}
	bakName := ""
	if found != nil && found.BackupFile != "" {
		bakName = found.BackupFile
	} else {
		bakName = fmt.Sprintf("%s-%s.orig.bak", filepath.Base(origPath), sha256Hex([]byte(strings.ToLower(origPath)))[:10])
	}
	bakPath := filepath.Join(backupsDir, bakName)
	if err := WriteFileAtomicWithRenameFallback(bakPath, origBytes); err != nil {
		return list, err
	}
	if found != nil {
		found.OriginalSHA256 = shaHex
	} else {
		list = append(list, BackupManifestEntry{
			OriginalPath:   origPath,
			BackupFile:     bakName,
			OriginalSHA256: shaHex,
		})
	}
	return list, nil
}

func ClaudeDesktopDataRoots(localAppData string) []string {
	if strings.TrimSpace(localAppData) == "" {
		localAppData = os.Getenv("LOCALAPPDATA")
	}
	if strings.TrimSpace(localAppData) == "" {
		return nil
	}
	var roots []string
	primary := filepath.Join(localAppData, "Claude-3p")
	roots = append(roots, primary)

	pkgDir := filepath.Join(localAppData, "Packages")
	if entries, err := os.ReadDir(pkgDir); err == nil {
		for _, ent := range entries {
			if ent.IsDir() && strings.HasPrefix(ent.Name(), "Claude_") {
				vfs := filepath.Join(pkgDir, ent.Name(), "LocalCache", "Local", "Claude-3p")
				if st, err := os.Stat(vfs); err == nil && st.IsDir() {
					roots = append(roots, vfs)
				}
			}
		}
	}
	if appData := os.Getenv("APPDATA"); appData != "" && strings.EqualFold(localAppData, os.Getenv("LOCALAPPDATA")) {
		roam := filepath.Join(appData, "Claude-3p")
		if st, err := os.Stat(roam); err == nil && st.IsDir() && !strings.EqualFold(roam, primary) {
			roots = append(roots, roam)
		}
	}
	return roots
}

type ClaudeOptions struct {
	ProxyURL   string
	APIKey     string
	BaseURL    string
	AuthScheme string // "bearer" | "x-api-key"
}

const (
	claudeRootBackupFile = ".gravproxy-backup.json"
	claudeDataBackupFile = "claude-backup.json"
	openCodeBackupFile   = "opencode-backup.json"
)

type claudeRootBackup struct {
	RootDir            string          `json:"rootDir"`
	DataDir            string          `json:"dataDir,omitempty"`
	AppliedID          string          `json:"appliedId,omitempty"`
	ProxyURL           string          `json:"proxyUrl"`
	HadMeta            bool            `json:"hadMeta"`
	OrigMeta           json.RawMessage `json:"origMeta,omitempty"`
	HadProfile         bool            `json:"hadProfile"`
	OrigProxyURL       string          `json:"origProxyUrl,omitempty"`
	HadDesktopCfg      bool            `json:"hadDesktopCfg"`
	TouchedDesktopCfg  bool            `json:"touchedDesktopCfg,omitempty"`
	HadDeploymentMode  bool            `json:"hadDeploymentMode,omitempty"`
	OrigDeploymentMode string          `json:"origDeploymentMode,omitempty"`
}

func normalizeProxyURL(v string) string {
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(v), "/"))
}

func isDefaultGravProxyURL(v string) bool {
	n := normalizeProxyURL(v)
	return n == "http://127.0.0.1:28080" || n == "127.0.0.1:28080"
}

func isGravProxyLoopbackProxyURL(existing, currentProxyURL string) bool {
	if isDefaultGravProxyURL(existing) {
		return true
	}
	return isLocalProxyURL(existing) && normalizeProxyURL(existing) == normalizeProxyURL(currentProxyURL)
}

func readOptionalRawJSON(path string) (json.RawMessage, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	raw = bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(raw) == 0 {
		return nil, true, nil
	}
	if !json.Valid(raw) {
		return nil, true, nil
	}
	return json.RawMessage(raw), true, nil
}

func loadClaudeRootBackup(rootDir string) (claudeRootBackup, bool, error) {
	var b claudeRootBackup
	path := filepath.Join(rootDir, claudeRootBackupFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return b, false, nil
		}
		return b, false, err
	}
	raw = bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(raw) == 0 {
		return claudeRootBackup{}, false, fmt.Errorf("empty claude backup: %s", path)
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		return claudeRootBackup{}, false, fmt.Errorf("parse claude backup %s: %w", path, err)
	}
	return b, true, nil
}

func saveClaudeRootBackup(rootDir string, b claudeRootBackup) error {
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomicWithRenameFallback(filepath.Join(rootDir, claudeRootBackupFile), append(raw, '\n'))
}

func saveClaudeDataBackup(dataDir string, items []claudeRootBackup) error {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomicWithRenameFallback(filepath.Join(dataDir, claudeDataBackupFile), append(raw, '\n'))
}

func pruneClaudeDataBackup(dataDir string, removedRoots map[string]bool) {
	if strings.TrimSpace(dataDir) == "" || len(removedRoots) == 0 {
		return
	}
	bakPath := filepath.Join(dataDir, claudeDataBackupFile)
	raw, err := os.ReadFile(bakPath)
	if err != nil {
		return
	}
	raw = bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	var items []claudeRootBackup
	if err := json.Unmarshal(raw, &items); err != nil {
		return
	}
	remaining := make([]claudeRootBackup, 0, len(items))
	for _, it := range items {
		norm := strings.ToLower(filepath.Clean(it.RootDir))
		if removedRoots[norm] {
			continue
		}
		remaining = append(remaining, it)
	}
	if len(remaining) == 0 {
		_ = os.Remove(bakPath)
		return
	}
	_ = saveClaudeDataBackup(dataDir, remaining)
}

func ConfigureClaudeDesktop(dataDir, localAppData string, opts ClaudeOptions) (string, error) {
	if opts.ProxyURL == "" {
		opts.ProxyURL = "http://127.0.0.1:28080"
	}
	if strings.TrimSpace(opts.BaseURL) != "" {
		low := strings.ToLower(strings.TrimSpace(opts.BaseURL))
		if !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, "https://") {
			return "", fmt.Errorf("некорректный Base URL для Claude Desktop")
		}
	}
	roots := ClaudeDesktopDataRoots(localAppData)
	if len(roots) == 0 {
		return "", fmt.Errorf("не найден каталог LOCALAPPDATA")
	}

	isRealLocal := localAppData == "" || strings.EqualFold(localAppData, os.Getenv("LOCALAPPDATA"))
	if isRealLocal {
		stopClaudeProcesses()
	}

	scheme := "bearer"
	if strings.EqualFold(strings.TrimSpace(opts.AuthScheme), "x-api-key") {
		scheme = "x-api-key"
	}
	key := strings.TrimSpace(opts.APIKey)
	base := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")

	var primaryAppliedID string
	var updated int
	var lastProviderSummary = "proxy only"
	var dataBackups []claudeRootBackup

	for idx, rootDir := range roots {
		libDir := filepath.Join(rootDir, "configLibrary")
		if err := os.MkdirAll(libDir, 0755); err != nil {
			return "", err
		}
		metaPath := filepath.Join(libDir, "_meta.json")
		meta, err := readJSONMap(metaPath)
		if err != nil {
			return "", err
		}
		metaChanged := false
		if _, err := os.Stat(metaPath); os.IsNotExist(err) {
			metaChanged = true
		}
		if _, hasHybrid := meta["hybridPointer"]; hasHybrid {
			delete(meta, "hybridPointer")
			metaChanged = true
		}

		entries := readEntriesList(meta["entries"])
		appliedID := strings.ToLower(strings.TrimSpace(strAny(meta["appliedId"])))
		if !uuidRe.MatchString(appliedID) && primaryAppliedID != "" {
			appliedID = primaryAppliedID
		}
		inEntries := false
		if uuidRe.MatchString(appliedID) {
			for _, en := range entries {
				if strings.EqualFold(strAny(en["id"]), appliedID) {
					inEntries = true
					break
				}
			}
		}
		if !uuidRe.MatchString(appliedID) || !inEntries {
			if !uuidRe.MatchString(appliedID) {
				appliedID = newUUIDv4()
			}
			if !inEntries {
				entries = append(entries, map[string]any{"id": appliedID, "name": "GravProxy"})
			}
			meta["appliedId"] = appliedID
			meta["entries"] = entries
			metaChanged = true
		}
		if idx == 0 || primaryAppliedID == "" {
			primaryAppliedID = appliedID
		}

		profPath := filepath.Join(libDir, appliedID+".json")
		prof, err := readJSONMap(profPath)
		if err != nil {
			return "", err
		}
		desktopCfgPath := filepath.Join(rootDir, "claude_desktop_config.json")

		bak, hasBak, err := loadClaudeRootBackup(rootDir)
		if err != nil {
			return "", err
		}
		cleanDataDir := ""
		if strings.TrimSpace(dataDir) != "" {
			cleanDataDir = filepath.Clean(strings.TrimSpace(dataDir))
		}
		willTouchDesktopCfg := key != "" || strAny(prof["inferenceProvider"]) != ""
		if !hasBak {
			origMeta, hadMeta, bErr := readOptionalRawJSON(metaPath)
			if bErr != nil {
				return "", bErr
			}
			_, statProfErr := os.Stat(profPath)
			if statProfErr != nil && !errors.Is(statProfErr, os.ErrNotExist) {
				return "", statProfErr
			}
			hadProf := statProfErr == nil
			_, statDeskErr := os.Stat(desktopCfgPath)
			if statDeskErr != nil && !errors.Is(statDeskErr, os.ErrNotExist) {
				return "", statDeskErr
			}
			hadDesk := statDeskErr == nil
			hadDeployMode := false
			origDeployMode := ""
			if hadDesk {
				dCfg, dErr := readJSONMap(desktopCfgPath)
				if dErr != nil {
					return "", dErr
				}
				if v, ok := dCfg["deploymentMode"]; ok {
					hadDeployMode = true
					origDeployMode = strAny(v)
				}
			}
			existingProxy := strings.TrimSpace(strAny(prof["egressProxyUrl"]))
			origProxyURL := existingProxy
			if isGravProxyLoopbackProxyURL(existingProxy, opts.ProxyURL) {
				origProxyURL = ""
			}
			bak = claudeRootBackup{
				RootDir:            rootDir,
				DataDir:            cleanDataDir,
				HadMeta:            hadMeta,
				OrigMeta:           origMeta,
				HadProfile:         hadProf,
				OrigProxyURL:       origProxyURL,
				HadDesktopCfg:      hadDesk,
				TouchedDesktopCfg:  willTouchDesktopCfg,
				HadDeploymentMode:  hadDeployMode,
				OrigDeploymentMode: origDeployMode,
			}
		} else {
			if bak.DataDir == "" && cleanDataDir != "" {
				bak.DataDir = cleanDataDir
			}
			if willTouchDesktopCfg {
				bak.TouchedDesktopCfg = true
			}
		}
		bak.AppliedID = appliedID
		bak.ProxyURL = opts.ProxyURL
		if err := saveClaudeRootBackup(rootDir, bak); err != nil {
			return "", err
		}
		dataBackups = append(dataBackups, bak)
		if err := saveClaudeDataBackup(dataDir, dataBackups); err != nil {
			return "", err
		}

		if metaChanged {
			if err := writeJSONMapAtomic(metaPath, meta); err != nil {
				return "", err
			}
		}

		prof["egressProxyUrl"] = opts.ProxyURL

		if key != "" {
			isGW := base != "" || strings.HasPrefix(strings.ToLower(key), "sk-or-")
			if isGW {
				gw := base
				if gw == "" {
					gw = "https://openrouter.ai/api"
				}
				prof["inferenceProvider"] = "gateway"
				prof["inferenceCredentialKind"] = "static"
				prof["inferenceGatewayBaseUrl"] = gw
				prof["inferenceGatewayApiKey"] = key
				prof["inferenceGatewayAuthScheme"] = scheme
				delete(prof, "inferenceAnthropicApiKey")
			} else {
				prof["inferenceProvider"] = "anthropic"
				prof["inferenceCredentialKind"] = "static"
				prof["inferenceAnthropicApiKey"] = key
				delete(prof, "inferenceGatewayBaseUrl")
				delete(prof, "inferenceGatewayApiKey")
				delete(prof, "inferenceGatewayAuthScheme")
			}
		} else if base != "" {
			prof["inferenceGatewayBaseUrl"] = base
			if strAny(prof["inferenceProvider"]) == "gateway" {
				prof["inferenceGatewayAuthScheme"] = scheme
			}
		}

		if err := writeJSONMapAtomic(profPath, prof); err != nil {
			return "", err
		}

		activeProv := strAny(prof["inferenceProvider"])
		if activeProv != "" {
			dCfg, dErr := readJSONMap(desktopCfgPath)
			if dErr == nil {
				dCfg["deploymentMode"] = "3p"
				_ = writeJSONMapAtomic(desktopCfgPath, dCfg)
			}
		}
		if idx == 0 && activeProv != "" {
			lastProviderSummary = activeProv
		}
		updated++
	}

	if updated == 0 {
		return "", fmt.Errorf("не удалось обновить конфигурацию Claude Desktop")
	}
	return fmt.Sprintf("Claude Desktop configured (%s, %s)", opts.ProxyURL, lastProviderSummary), nil
}

func isLocalProxyURL(v string) bool {
	m := localProxyURLRe.FindStringSubmatch(strings.TrimSpace(v))
	if len(m) != 2 {
		return false
	}
	p, err := strconv.Atoi(m[1])
	return err == nil && p >= 1 && p <= 65535
}

func isGravProxyClaudeProxy(curProxyURL string, bak claudeRootBackup, hasBak bool) bool {
	if !isLocalProxyURL(curProxyURL) {
		return false
	}
	if hasBak {
		if strings.TrimSpace(bak.ProxyURL) == "" {
			return false
		}
		return normalizeProxyURL(curProxyURL) == normalizeProxyURL(bak.ProxyURL)
	}
	return isDefaultGravProxyURL(curProxyURL)
}

func RemoveClaudeDesktopProxy(localAppData string) (int, error) {
	isRealLocal := localAppData == "" || strings.EqualFold(localAppData, os.Getenv("LOCALAPPDATA"))
	if isRealLocal {
		stopClaudeProcesses()
	}
	roots := ClaudeDesktopDataRoots(localAppData)
	removed := 0
	removedByDataDir := make(map[string]map[string]bool)
	for _, rootDir := range roots {
		bak, hasBak, err := loadClaudeRootBackup(rootDir)
		if err != nil {
			return removed, err
		}
		libDir := filepath.Join(rootDir, "configLibrary")
		metaPath := filepath.Join(libDir, "_meta.json")
		meta, err := readJSONMap(metaPath)
		if err != nil || len(meta) == 0 {
			continue
		}
		appliedID := strings.ToLower(strings.TrimSpace(strAny(meta["appliedId"])))
		if !uuidRe.MatchString(appliedID) {
			continue
		}
		profPath := filepath.Join(libDir, appliedID+".json")
		prof, err := readJSONMap(profPath)
		if err != nil {
			continue
		}
		pv := strings.TrimSpace(strAny(prof["egressProxyUrl"]))
		if !isGravProxyClaudeProxy(pv, bak, hasBak) {
			continue
		}
		if hasBak && strings.TrimSpace(bak.OrigProxyURL) != "" &&
			!isDefaultGravProxyURL(bak.OrigProxyURL) &&
			normalizeProxyURL(bak.OrigProxyURL) != normalizeProxyURL(pv) {
			prof["egressProxyUrl"] = bak.OrigProxyURL
			if err := writeJSONMapAtomic(profPath, prof); err != nil {
				return removed, err
			}
		} else {
			delete(prof, "egressProxyUrl")
			entries := readEntriesList(meta["entries"])
			isOnlyGP := len(prof) == 0 && len(entries) == 1 && strAny(entries[0]["name"]) == "GravProxy"
			if len(prof) == 0 && hasBak && !bak.HadProfile {
				_ = os.Remove(profPath)
				if !bak.HadMeta {
					_ = os.Remove(metaPath)
				} else if len(bak.OrigMeta) > 0 {
					var pretty bytes.Buffer
					outMeta := bak.OrigMeta
					if json.Indent(&pretty, bak.OrigMeta, "", "  ") == nil {
						outMeta = pretty.Bytes()
					}
					if err := WriteFileAtomicWithRenameFallback(metaPath, append(append([]byte(nil), outMeta...), '\n')); err != nil {
						return removed, err
					}
				}
			} else if isOnlyGP && !hasBak {
				_ = os.Remove(profPath)
				_ = os.Remove(metaPath)
			} else if err := writeJSONMapAtomic(profPath, prof); err != nil {
				return removed, err
			}
		}
		if hasBak && bak.TouchedDesktopCfg && strAny(prof["inferenceProvider"]) == "" {
			desktopCfgPath := filepath.Join(rootDir, "claude_desktop_config.json")
			if dCfg, dErr := readJSONMap(desktopCfgPath); dErr == nil {
				if !bak.HadDesktopCfg {
					delete(dCfg, "deploymentMode")
					if len(dCfg) == 0 {
						_ = os.Remove(desktopCfgPath)
					} else if err := writeJSONMapAtomic(desktopCfgPath, dCfg); err != nil {
						return removed, err
					}
				} else {
					if bak.HadDeploymentMode {
						dCfg["deploymentMode"] = bak.OrigDeploymentMode
					} else {
						delete(dCfg, "deploymentMode")
					}
					if err := writeJSONMapAtomic(desktopCfgPath, dCfg); err != nil {
						return removed, err
					}
				}
			}
		}
		if hasBak {
			_ = os.Remove(filepath.Join(rootDir, claudeRootBackupFile))
			if strings.TrimSpace(bak.DataDir) != "" {
				d := filepath.Clean(bak.DataDir)
				if removedByDataDir[d] == nil {
					removedByDataDir[d] = make(map[string]bool)
				}
				removedByDataDir[d][strings.ToLower(filepath.Clean(rootDir))] = true
			}
		}
		removed++
	}
	for dataDir, removedRoots := range removedByDataDir {
		pruneClaudeDataBackup(dataDir, removedRoots)
	}
	return removed, nil
}

func FindOpenCodeCLI() string {
	if p, err := exec.LookPath("opencode.exe"); err == nil {
		return p
	}
	var cands []string
	if up := os.Getenv("USERPROFILE"); up != "" {
		cands = append(cands,
			filepath.Join(up, ".opencode", "bin", "opencode.exe"),
			filepath.Join(up, ".bun", "bin", "opencode.exe"),
		)
	}
	if la := os.Getenv("LOCALAPPDATA"); la != "" {
		cands = append(cands,
			filepath.Join(la, "Programs", "@opencode-aidesktop", "resources", "opencode-cli.exe"),
			filepath.Join(la, "Programs", "@opencode-aidesktop", "opencode-cli.exe"),
			filepath.Join(la, "Programs", "OpenCode", "resources", "opencode-cli.exe"),
			filepath.Join(la, "Programs", "OpenCode", "resources", "opencode.exe"),
			filepath.Join(la, "Programs", "ai.opencode.desktop", "resources", "opencode-cli.exe"),
			filepath.Join(la, "Programs", "ai.opencode.desktop", "resources", "opencode.exe"),
			filepath.Join(la, "Programs", "ai.opencode.desktop", "opencode-cli.exe"),
		)
	}
	for _, c := range cands {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

func FindOpenCodeGUI() string {
	var cands []string
	if la := os.Getenv("LOCALAPPDATA"); la != "" {
		cands = append(cands,
			filepath.Join(la, "Programs", "@opencode-aidesktop", "OpenCode.exe"),
			filepath.Join(la, "Programs", "OpenCode", "OpenCode.exe"),
			filepath.Join(la, "Programs", "ai.opencode.desktop", "OpenCode.exe"),
		)
	}
	for _, c := range cands {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

type openCodeBackup struct {
	ProxyURL string `json:"proxyUrl"`
}

func isSafeBatchASCIIBase(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c < 0x20 || c >= 0x7f {
			return false
		}
		switch c {
		case '%', '!', '"', '^', '&', '|', '<', '>':
			return false
		}
	}
	return true
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func buildOpenCodeWrapperCmd(dataDir, selfExe string) string {
	cleanData := filepath.Clean(strings.TrimSpace(dataDir))
	cleanExe := filepath.Clean(strings.TrimSpace(selfExe))
	base := filepath.Base(cleanExe)
	if cleanData != "" && cleanExe != "" && strings.EqualFold(filepath.Clean(filepath.Dir(cleanExe)), cleanData) && isSafeBatchASCIIBase(base) {
		return fmt.Sprintf("@echo off\r\nsetlocal DisableDelayedExpansion\r\n\"%%~dp0%s\" --launch opencode %%*\r\nexit /b %%errorlevel%%\r\n", base)
	}
	escapedExe := strings.ReplaceAll(cleanExe, "%", "%%")
	if !isASCII(cleanExe) {
		return fmt.Sprintf("@echo off\r\nsetlocal DisableDelayedExpansion\r\nfor /f \"tokens=2 delims=:.\" %%%%a in ('chcp') do for %%%%b in (%%%%a) do set \"_OLDCP=%%%%b\"\r\nchcp 65001 >nul\r\n\"%s\" --launch opencode %%*\r\nset \"_RC=%%errorlevel%%\"\r\nif defined _OLDCP chcp %%_OLDCP%% >nul\r\nexit /b %%_RC%%\r\n", escapedExe)
	}
	return fmt.Sprintf("@echo off\r\nsetlocal DisableDelayedExpansion\r\n\"%s\" --launch opencode %%*\r\nexit /b %%errorlevel%%\r\n", escapedExe)
}

func writeOpenCodeWrappers(dataDir, selfExe string) error {
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return err
	}
	wrapper := buildOpenCodeWrapperCmd(dataDir, selfExe)
	for _, name := range []string{"opencode.cmd", "oc.cmd"} {
		if err := os.WriteFile(filepath.Join(dataDir, name), []byte(wrapper), 0644); err != nil {
			return err
		}
	}
	return nil
}

func shouldUnsetOpenCodeEnvVar(key, currentVal, trackedProxyURL string, matchedProxy bool) bool {
	cur := strings.TrimSpace(currentVal)
	if cur == "" {
		return false
	}
	lowKey := strings.ToLower(strings.TrimSpace(key))
	if lowKey == "no_proxy" {
		return matchedProxy && strings.EqualFold(cur, "localhost,127.0.0.1,::1")
	}
	if lowKey != "http_proxy" && lowKey != "https_proxy" && lowKey != "all_proxy" {
		return false
	}
	if !isLocalProxyURL(cur) {
		return false
	}
	if tracked := normalizeProxyURL(trackedProxyURL); tracked != "" {
		return normalizeProxyURL(cur) == tracked
	}
	return isDefaultGravProxyURL(cur) ||
		normalizeProxyURL(cur) == "http://127.0.0.1:28082" ||
		normalizeProxyURL(cur) == "127.0.0.1:28082"
}

func ConfigureOpenCode(dataDir, selfExe, proxyURL string) (string, error) {
	if err := writeOpenCodeWrappers(dataDir, selfExe); err != nil {
		return "", err
	}
	_ = addToUserPath(dataDir)

	if cli := FindOpenCodeCLI(); cli != "" {
		if raw, err := json.MarshalIndent(openCodeBackup{ProxyURL: proxyURL}, "", "  "); err == nil {
			_ = WriteFileAtomicWithRenameFallback(filepath.Join(dataDir, openCodeBackupFile), append(raw, '\n'))
		}
		_ = runHiddenTimeout(4*time.Second, cli, "service", "set", "env", "HTTP_PROXY", proxyURL)
		_ = runHiddenTimeout(4*time.Second, cli, "service", "set", "env", "HTTPS_PROXY", proxyURL)
		_ = runHiddenTimeout(4*time.Second, cli, "service", "set", "env", "ALL_PROXY", proxyURL)
		_ = runHiddenTimeout(4*time.Second, cli, "service", "set", "env", "NO_PROXY", "localhost,127.0.0.1,::1")
		return "OpenCode CLI + wrappers configured (" + cli + ")", nil
	}
	return "OpenCode CLI wrappers configured in " + dataDir, nil
}

func RemoveOpenCode(dataDir string) {
	for _, name := range []string{"opencode.cmd", "oc.cmd", "opencode-proxy.cmd"} {
		_ = os.Remove(filepath.Join(dataDir, name))
	}
	_ = removeFromUserPath(dataDir)

	var trackedProxyURL string
	bakPath := filepath.Join(dataDir, openCodeBackupFile)
	if raw, err := os.ReadFile(bakPath); err == nil {
		var bak openCodeBackup
		if json.Unmarshal(bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})), &bak) == nil {
			trackedProxyURL = strings.TrimSpace(bak.ProxyURL)
		}
	}

	if cli := FindOpenCodeCLI(); cli != "" {
		matchedProxy := false
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
			out, err := runHiddenOutput(cli, "service", "get", "env", k)
			if err != nil {
				continue
			}
			if shouldUnsetOpenCodeEnvVar(k, string(out), trackedProxyURL, false) {
				matchedProxy = true
				_ = runHidden(cli, "service", "unset", "env", k)
			}
		}
		if matchedProxy {
			for _, k := range []string{"NO_PROXY", "no_proxy"} {
				out, err := runHiddenOutput(cli, "service", "get", "env", k)
				if err != nil {
					continue
				}
				if shouldUnsetOpenCodeEnvVar(k, string(out), trackedProxyURL, matchedProxy) {
					_ = runHidden(cli, "service", "unset", "env", k)
				}
			}
		}
	}
	_ = os.Remove(bakPath)
	_ = os.Remove(filepath.Join(dataDir, "opencode-egress.json"))
}

type ShortcutBackup struct {
	ShortcutPath string `json:"shortcutPath"`
	TargetPath   string `json:"targetPath"`
	Arguments    string `json:"arguments"`
	WorkingDir   string `json:"workingDir"`
	IconLocation string `json:"iconLocation"`
}

func PatchShortcuts(dataDir, selfExe string, doAntigravity, doOpenCode bool) int {
	var roots []string
	if appData := os.Getenv("APPDATA"); appData != "" {
		roots = append(roots,
			filepath.Join(appData, "Microsoft", "Windows", "Start Menu", "Programs"),
			filepath.Join(appData, "Microsoft", "Internet Explorer", "Quick Launch", "User Pinned", "TaskBar"),
			filepath.Join(appData, "Microsoft", "Internet Explorer", "Quick Launch", "User Pinned", "StartMenu"),
		)
	}
	if up := os.Getenv("USERPROFILE"); up != "" {
		roots = append(roots, filepath.Join(up, "Desktop"))
	}
	if pub := os.Getenv("PUBLIC"); pub != "" {
		roots = append(roots, filepath.Join(pub, "Desktop"))
	}
	if pd := os.Getenv("ProgramData"); pd != "" {
		roots = append(roots, filepath.Join(pd, "Microsoft", "Windows", "Start Menu", "Programs"))
	}
	return PatchShortcutsInRoots(dataDir, selfExe, roots, doAntigravity, doOpenCode)
}

func isAntigravityIDEHint(s string) bool {
	low := strings.ToLower(s)
	return strings.Contains(low, "antigravity ide") || strings.Contains(low, "antigravityide")
}

func isAntigravityAppTarget(target string) bool {
	if !strings.EqualFold(filepath.Ext(target), ".exe") {
		return false
	}
	base := strings.ToLower(filepath.Base(target))
	if strings.HasPrefix(base, "unins") || strings.Contains(base, "uninstall") || base == "msiexec.exe" {
		return false
	}
	return strings.Contains(base, "antigravity") || base == "agy.exe" || base == "ag_launch.exe"
}

func isOpenCodeAppTarget(target string) bool {
	if !strings.EqualFold(filepath.Ext(target), ".exe") {
		return false
	}
	base := strings.ToLower(filepath.Base(target))
	if strings.HasPrefix(base, "unins") || strings.Contains(base, "uninstall") || base == "msiexec.exe" {
		return false
	}
	return base == "opencode.exe" || base == "opencode-cli.exe" || strings.Contains(base, "opencode")
}

func classifyShortcutMode(lnkPath, target, args, selfExe string, existingBak *ShortcutBackup, doAntigravity, doOpenCode bool) string {
	trimmedTarget := strings.TrimSpace(target)
	if trimmedTarget == "" || !strings.EqualFold(filepath.Ext(trimmedTarget), ".exe") {
		return ""
	}
	lowName := strings.ToLower(filepath.Base(lnkPath))
	if strings.Contains(lowName, "uninstall") {
		return ""
	}
	baseExe := strings.ToLower(filepath.Base(trimmedTarget))
	if strings.HasPrefix(baseExe, "unins") || strings.Contains(baseExe, "uninstall") || baseExe == "msiexec.exe" {
		return ""
	}

	isSelf := (selfExe != "" && strings.EqualFold(filepath.Clean(trimmedTarget), filepath.Clean(selfExe))) || baseExe == "gravproxy.exe"
	if isSelf {
		lowArgs := strings.ToLower(strings.TrimSpace(args))
		if strings.Contains(lowArgs, "--launch antigravity-ide") {
			if doAntigravity {
				return "--launch antigravity-ide"
			}
			return ""
		}
		if strings.Contains(lowArgs, "--launch antigravity") {
			if !doAntigravity {
				return ""
			}
			if existingBak != nil && isAntigravityIDEHint(existingBak.TargetPath) {
				return "--launch antigravity-ide"
			}
			return "--launch antigravity"
		}
		if strings.Contains(lowArgs, "--launch opencode") {
			if doOpenCode {
				return "--launch opencode"
			}
			return ""
		}
		if existingBak != nil {
			if doAntigravity && isAntigravityAppTarget(existingBak.TargetPath) {
				if isAntigravityIDEHint(lnkPath) || isAntigravityIDEHint(existingBak.TargetPath) {
					return "--launch antigravity-ide"
				}
				return "--launch antigravity"
			}
			if doOpenCode && isOpenCodeAppTarget(existingBak.TargetPath) {
				return "--launch opencode"
			}
		}
		return ""
	}

	if doAntigravity && isAntigravityAppTarget(trimmedTarget) {
		if isAntigravityIDEHint(lowName) || isAntigravityIDEHint(trimmedTarget) {
			return "--launch antigravity-ide"
		}
		return "--launch antigravity"
	}
	if doOpenCode && isOpenCodeAppTarget(trimmedTarget) {
		return "--launch opencode"
	}
	return ""
}

func saveShortcutBackups(bakPath string, bakMap map[string]ShortcutBackup) error {
	list := make([]ShortcutBackup, 0, len(bakMap))
	for _, b := range bakMap {
		list = append(list, b)
	}
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomicWithRenameFallback(bakPath, append(raw, '\n'))
}

func PatchShortcutsInRoots(dataDir, selfExe string, roots []string, doAntigravity, doOpenCode bool) int {
	var paths []string
	seen := make(map[string]struct{})
	for _, r := range roots {
		_ = filepath.WalkDir(r, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if !strings.EqualFold(filepath.Ext(d.Name()), ".lnk") {
				return nil
			}
			low := strings.ToLower(d.Name())
			if (doAntigravity && strings.Contains(low, "antigravity")) || (doOpenCode && strings.Contains(low, "opencode")) {
				clean := filepath.Clean(p)
				key := strings.ToLower(clean)
				if _, dup := seen[key]; !dup {
					seen[key] = struct{}{}
					paths = append(paths, clean)
				}
			}
			return nil
		})
	}
	if len(paths) == 0 {
		return 0
	}
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return 0
	}

	patched := 0
	err := withWScriptShell(func(wshell *ole.IDispatch) error {
		bakPath := filepath.Join(dataDir, "shortcuts-backup.json")
		backups, err := loadShortcutBackups(bakPath)
		if err != nil {
			return err
		}
		bakMap := make(map[string]ShortcutBackup, len(backups))
		for _, b := range backups {
			bakMap[strings.ToLower(filepath.Clean(b.ShortcutPath))] = b
		}

		type shortcutPatchPlan struct {
			key      string
			lnkPath  string
			target   string
			icon     string
			modeFlag string
			addedNew bool
		}
		var plans []shortcutPatchPlan
		for _, lnkPath := range paths {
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
			args := oleStrProp(sc, "Arguments")
			workDir := oleStrProp(sc, "WorkingDirectory")
			icon := oleStrProp(sc, "IconLocation")
			sc.Release()

			key := strings.ToLower(filepath.Clean(lnkPath))
			var existingPtr *ShortcutBackup
			if ex, ok := bakMap[key]; ok {
				exCopy := ex
				existingPtr = &exCopy
			}
			modeFlag := classifyShortcutMode(lnkPath, target, args, selfExe, existingPtr, doAntigravity, doOpenCode)
			if modeFlag == "" {
				continue
			}
			addedNew := false
			isSelfTarget := (selfExe != "" && strings.EqualFold(filepath.Clean(target), filepath.Clean(selfExe))) ||
				strings.EqualFold(filepath.Base(target), "gravproxy.exe")
			if existingPtr == nil && !isSelfTarget {
				bakMap[key] = ShortcutBackup{
					ShortcutPath: lnkPath,
					TargetPath:   target,
					Arguments:    args,
					WorkingDir:   workDir,
					IconLocation: icon,
				}
				addedNew = true
			}
			plans = append(plans, shortcutPatchPlan{
				key:      key,
				lnkPath:  lnkPath,
				target:   target,
				icon:     icon,
				modeFlag: modeFlag,
				addedNew: addedNew,
			})
		}

		if len(plans) == 0 {
			return nil
		}
		if err := saveShortcutBackups(bakPath, bakMap); err != nil {
			return err
		}

		backupDirty := false
		for _, pl := range plans {
			scVar, err := oleutil.CallMethod(wshell, "CreateShortcut", pl.lnkPath)
			if err != nil {
				if pl.addedNew {
					delete(bakMap, pl.key)
					backupDirty = true
				}
				continue
			}
			sc := scVar.ToIDispatch()
			if sc == nil {
				_ = scVar.Clear()
				if pl.addedNew {
					delete(bakMap, pl.key)
					backupDirty = true
				}
				continue
			}
			_, err1 := oleutil.PutProperty(sc, "TargetPath", selfExe)
			_, err2 := oleutil.PutProperty(sc, "Arguments", pl.modeFlag)
			_, err3 := oleutil.PutProperty(sc, "WorkingDirectory", dataDir)
			var err4 error
			if (pl.icon == "" || strings.EqualFold(pl.icon, ",0")) && pl.target != "" {
				_, err4 = oleutil.PutProperty(sc, "IconLocation", pl.target+",0")
			}
			var saveErr error
			if err1 == nil && err2 == nil && err3 == nil && err4 == nil {
				_, saveErr = oleutil.CallMethod(sc, "Save")
			}
			sc.Release()
			if err1 == nil && err2 == nil && err3 == nil && err4 == nil && saveErr == nil {
				patched++
			} else if pl.addedNew {
				delete(bakMap, pl.key)
				backupDirty = true
			}
		}

		if backupDirty {
			if err := saveShortcutBackups(bakPath, bakMap); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0
	}
	return patched
}

func RestoreShortcuts(dataDir string) int {
	bakPath := filepath.Join(dataDir, "shortcuts-backup.json")
	backups, err := loadShortcutBackups(bakPath)
	if err != nil || len(backups) == 0 {
		return 0
	}
	restored := 0
	var remaining []ShortcutBackup
	err = withWScriptShell(func(wshell *ole.IDispatch) error {
		for _, b := range backups {
			if _, err := os.Stat(b.ShortcutPath); os.IsNotExist(err) {
				continue
			}
			scVar, err := oleutil.CallMethod(wshell, "CreateShortcut", b.ShortcutPath)
			if err != nil {
				remaining = append(remaining, b)
				continue
			}
			sc := scVar.ToIDispatch()
			if sc == nil {
				_ = scVar.Clear()
				remaining = append(remaining, b)
				continue
			}
			_, err1 := oleutil.PutProperty(sc, "TargetPath", b.TargetPath)
			_, err2 := oleutil.PutProperty(sc, "Arguments", b.Arguments)
			_, err3 := oleutil.PutProperty(sc, "WorkingDirectory", b.WorkingDir)
			_, err4 := oleutil.PutProperty(sc, "IconLocation", b.IconLocation)
			var saveErr error
			if err1 == nil && err2 == nil && err3 == nil && err4 == nil {
				_, saveErr = oleutil.CallMethod(sc, "Save")
			}
			sc.Release()
			if err1 != nil || err2 != nil || err3 != nil || err4 != nil || saveErr != nil {
				remaining = append(remaining, b)
				continue
			}
			restored++
		}
		return nil
	})
	if err != nil {
		return 0
	}
	if len(remaining) == 0 {
		_ = os.Remove(bakPath)
	} else if raw, mErr := json.MarshalIndent(remaining, "", "  "); mErr == nil {
		_ = WriteFileAtomicWithRenameFallback(bakPath, append(raw, '\n'))
	}
	return restored
}

func withWScriptShell(fn func(wshell *ole.IDispatch) error) error {
	errCh := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		needUninit := false
		if err := ole.CoInitializeEx(0, ole.COINIT_APARTMENTTHREADED); err == nil {
			needUninit = true
		} else {
			var oleErr *ole.OleError
			if errors.As(err, &oleErr) {
				switch uint32(oleErr.Code()) {
				case 1:
					needUninit = true
				case 0x80010106:
					needUninit = false
				default:
					errCh <- err
					return
				}
			} else {
				errCh <- err
				return
			}
		}
		if needUninit {
			defer ole.CoUninitialize()
		}

		unk, err := oleutil.CreateObject("WScript.Shell")
		if err != nil {
			errCh <- err
			return
		}
		defer unk.Release()
		wshell, err := unk.QueryInterface(ole.IID_IDispatch)
		if err != nil {
			errCh <- err
			return
		}
		defer wshell.Release()
		errCh <- fn(wshell)
	}()
	return <-errCh
}

func SetTrayAutostart(selfExe string) error {
	if err := verifySameInteractiveUserIfElevated(); err != nil {
		return err
	}
	elevErr := RemoveElevatedTrayAutostart()
	k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.SetStringValue("GravProxy", fmt.Sprintf(`"%s" --tray`, selfExe)); err != nil {
		return err
	}
	return elevErr
}

func RemoveTrayAutostartRunKeyOnly() {
	if err := verifySameInteractiveUserIfElevated(); err != nil {
		return
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	for _, name := range []string{"GravProxy", "AntigravityLocalProxy", "AntigravityProxyTray", "ag-proxy"} {
		_ = k.DeleteValue(name)
	}
}

func RemoveTrayAutostart() {
	RemoveTrayAutostartRunKeyOnly()
	_ = RemoveElevatedTrayAutostart()
}

func CleanupLegacyStartupEntries() {
	if appData := os.Getenv("APPDATA"); appData != "" {
		startup := filepath.Join(appData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
		for _, pat := range []string{"Run-Proxy*", "Update-Egress*", "Antigravity Proxy*", "proxy-tray*"} {
			if matches, err := filepath.Glob(filepath.Join(startup, pat)); err == nil {
				for _, m := range matches {
					_ = os.Remove(m)
				}
			}
		}
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE)
	if err == nil {
		defer k.Close()
		for _, legacy := range []string{"AntigravityLocalProxy", "AntigravityProxyTray", "ag-proxy", "Run-Proxy"} {
			_ = k.DeleteValue(legacy)
		}
	}
}

func StopLegacyAgProxyProcesses() int {
	localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	if localApp == "" {
		return 0
	}
	legacyDir := filepath.Join(localApp, "ag-proxy")
	if st, err := os.Stat(legacyDir); err != nil || !st.IsDir() {
		return 0
	}
	legacyPrefix := strings.ToLower(filepath.Clean(legacyDir)) + `\`
	selfPID := uint32(os.Getpid())
	killed := 0
	enumProcesses(func(pid, _ uint32, exeName string) bool {
		if pid != 0 && pid != selfPID {
			if exeName == "proxy-tray.exe" || exeName == "sing-box-bg.exe" || exeName == "sing-box.exe" {
				h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE, false, pid)
				if err == nil {
					buf := make([]uint16, 1024)
					n := uint32(len(buf))
					if qErr := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); qErr == nil {
						imgPath := windows.UTF16ToString(buf[:n])
						if strings.HasPrefix(strings.ToLower(imgPath), legacyPrefix) {
							if windows.TerminateProcess(h, 0) == nil {
								killed++
							}
						}
					}
					_ = windows.CloseHandle(h)
				}
			}
		}
		return true
	})
	return killed
}

type windowMatch struct {
	hwnd uintptr
	pid  uint32
}

func guiPidFilePath() string {
	return filepath.Join(os.TempDir(), "gravproxy-gui.pid")
}

func writeGUIPidFileAt(path string) error {
	return os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())), 0644)
}

func removeGUIPidFileAt(path string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	if strings.TrimSpace(string(raw)) == strconv.Itoa(os.Getpid()) {
		_ = os.Remove(path)
	}
}

func WriteGUIPidFile() {
	_ = writeGUIPidFileAt(guiPidFilePath())
}

func RemoveGUIPidFile() {
	removeGUIPidFileAt(guiPidFilePath())
}

func isGravProxyGUIExeName(imgPath string) bool {
	trimmed := strings.TrimSpace(imgPath)
	if trimmed == "" {
		return false
	}
	return strings.EqualFold(filepath.Base(trimmed), "gravproxy.exe")
}

func CloseExistingGUIInstances() int {
	selfPID := uint32(os.Getpid())

	trayPIDs := make(map[uint32]struct{})
	var allMatches []windowMatch
	enumTopLevelWindows(func(hwnd uintptr) bool {
		var pid uint32
		_, _, _ = procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		if pid == 0 || pid == selfPID {
			return true
		}
		cls := getWindowClass(hwnd)
		if strings.EqualFold(cls, "GravProxyTrayWnd") {
			trayPIDs[pid] = struct{}{}
			return true
		}
		allMatches = append(allMatches, windowMatch{hwnd: hwnd, pid: pid})
		return true
	})

	pids := make(map[uint32]struct{})
	hwndsByPID := make(map[uint32][]uintptr)
	for _, m := range allMatches {
		if _, isTray := trayPIDs[m.pid]; isTray {
			continue
		}
		img := queryProcessImagePath(m.pid)
		cls := strings.ToLower(getWindowClass(m.hwnd))
		title := strings.TrimSpace(getWindowText(m.hwnd))
		vis, _, _ := procIsWindowVisible.Call(m.hwnd)

		isGPName := isGravProxyGUIExeName(img)
		isWailsGP := strings.EqualFold(title, "GravProxy") && strings.Contains(cls, "wails")
		if isWailsGP || (isGPName && (vis != 0 || strings.EqualFold(title, "GravProxy") || strings.Contains(cls, "wails"))) {
			pids[m.pid] = struct{}{}
			hwndsByPID[m.pid] = append(hwndsByPID[m.pid], m.hwnd)
		}
	}

	if raw, err := os.ReadFile(guiPidFilePath()); err == nil {
		if n, pErr := strconv.Atoi(strings.TrimSpace(string(raw))); pErr == nil && n > 0 {
			prevPID := uint32(n)
			if _, isTray := trayPIDs[prevPID]; prevPID != selfPID && !isTray {
				if isGravProxyGUIExeName(queryProcessImagePath(prevPID)) {
					pids[prevPID] = struct{}{}
				}
			}
		}
	}

	if len(pids) == 0 {
		return 0
	}

	for pid := range pids {
		for _, h := range hwndsByPID[pid] {
			_, _, _ = procPostMessageW.Call(h, wmClose, 0, 0)
		}
	}

	deadline := time.Now().Add(1500 * time.Millisecond)
	closed := 0
	for pid := range pids {
		if waitProcessExit(pid, time.Until(deadline)) {
			closed++
			continue
		}
		if terminatePID(pid) {
			_ = waitProcessExit(pid, 500*time.Millisecond)
			closed++
		}
	}
	return closed
}

func StopGravProxyTrayProcesses(dataDir string) int {
	selfPID := uint32(os.Getpid())
	var trayMatches []windowMatch
	enumTopLevelWindows(func(hwnd uintptr) bool {
		var pid uint32
		_, _, _ = procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		if pid == 0 || pid == selfPID {
			return true
		}
		if strings.EqualFold(getWindowClass(hwnd), "GravProxyTrayWnd") {
			trayMatches = append(trayMatches, windowMatch{hwnd: hwnd, pid: pid})
		}
		return true
	})

	trayPIDs := make(map[uint32]struct{})
	for _, m := range trayMatches {
		trayPIDs[m.pid] = struct{}{}
		_, _, _ = procPostMessageW.Call(m.hwnd, wmClose, 0, 0)
	}

	stopped := 0
	aliveTray := make(map[uint32]struct{})
	if len(trayPIDs) > 0 {
		deadline := time.Now().Add(1500 * time.Millisecond)
		for pid := range trayPIDs {
			if waitProcessExit(pid, time.Until(deadline)) {
				stopped++
			} else {
				aliveTray[pid] = struct{}{}
			}
		}
	}

	targets := gravProxyTrayTargetPaths(dataDir, ElevatedBinaryPath())

	enumProcesses(func(pid, _ uint32, exeLower string) bool {
		if pid != 0 && pid != selfPID {
			_, inTray := aliveTray[pid]
			matchKnownExe := false
			if !inTray && len(targets) > 0 && exeLower == "gravproxy.exe" {
				if matchesAnyPath(queryProcessImagePath(pid), targets) {
					matchKnownExe = true
				}
			}
			if inTray || matchKnownExe {
				if terminatePID(pid) {
					_ = waitProcessExit(pid, 500*time.Millisecond)
					stopped++
				}
			}
		}
		return true
	})
	return stopped
}

func gravProxyTrayTargetPaths(dataDir, elevatedBin string) []string {
	var targets []string
	add := func(p string) {
		c := filepath.Clean(strings.TrimSpace(p))
		if c == "" || c == "." {
			return
		}
		for _, existing := range targets {
			if strings.EqualFold(existing, c) {
				return
			}
		}
		targets = append(targets, c)
	}
	if strings.TrimSpace(dataDir) != "" {
		add(filepath.Join(dataDir, "GravProxy.exe"))
	}
	if strings.TrimSpace(elevatedBin) != "" {
		add(elevatedBin)
	}
	return targets
}

func matchesAnyPath(img string, targets []string) bool {
	c := filepath.Clean(strings.TrimSpace(img))
	if c == "" || c == "." {
		return false
	}
	for _, t := range targets {
		if strings.EqualFold(c, t) {
			return true
		}
	}
	return false
}

func CleanupEnvVars() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, "Environment", registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	removed := false
	for _, name := range []string{"AG_LS_PROXY", "AG_PROXY_VLESS", "AG_PROXY_SUB_URL"} {
		if err := k.DeleteValue(name); err == nil {
			removed = true
		}
	}
	if removed {
		BroadcastEnvChange()
	}
	return removed
}

func queryProcessImagePath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func getWindowClass(hwnd uintptr) string {
	var buf [256]uint16
	n, _, _ := procGetClassNameW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func getWindowText(hwnd uintptr) string {
	var buf [256]uint16
	n, _, _ := procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func waitTimeoutMillis(timeout time.Duration) uint32 {
	if timeout <= 0 {
		return 0
	}
	ms := timeout / time.Millisecond
	if ms == 0 {
		return 1
	}
	if ms >= math.MaxUint32 {
		return math.MaxUint32 - 1
	}
	return uint32(ms)
}

func waitProcessExit(pid uint32, timeout time.Duration) bool {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return errors.Is(err, windows.ERROR_INVALID_PARAMETER)
	}
	defer windows.CloseHandle(h)
	res, _ := windows.WaitForSingleObject(h, waitTimeoutMillis(timeout))
	return res == windows.WAIT_OBJECT_0
}

func terminatePID(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	return windows.TerminateProcess(h, 0) == nil
}

func hostsHasConflictingAIDomains(content string) bool {
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		if hashIdx := strings.IndexByte(line, '#'); hashIdx >= 0 {
			line = line[:hashIdx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		for _, host := range fields[1:] {
			h := strings.ToLower(strings.TrimSuffix(host, "."))
			if h == "cloudcode-pa.googleapis.com" || h == "notebook.google.com" {
				return true
			}
		}
	}
	return false
}

func DetectConflictingBypass() []string {
	var warnings []string
	if pd := os.Getenv("ProgramData"); pd != "" {
		if _, err := os.Stat(filepath.Join(pd, "AGUnlocker")); err == nil {
			warnings = append(warnings, "Обнаружен AGUnlocker в %ProgramData%\\AGUnlocker (может конфликтовать с локальным прокси)")
		}
	}
	if sr := os.Getenv("SystemRoot"); sr != "" {
		hostsPath := filepath.Join(sr, "System32", "drivers", "etc", "hosts")
		if raw, err := os.ReadFile(hostsPath); err == nil {
			if hostsHasConflictingAIDomains(string(raw)) {
				warnings = append(warnings, "В файле hosts есть ручные записи AI-доменов Google (могут переопределять прокси/SmartDNS)")
			}
		}
	}
	if IsHappTunAvailable() && IsHappSystemProxyEnabled() {
		warnings = append(warnings, "В Happ включён System Proxy — при установке/перепатче GravProxy переведёт Happ в режим TUN для работы без конфликтов")
	}
	return warnings
}

func addToUserPath(dir string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, "Environment", registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	cur, valType, err := k.GetStringValue("Path")
	if err != nil {
		if !errors.Is(err, registry.ErrNotExist) {
			return err
		}
		cur = ""
		valType = registry.EXPAND_SZ
	}
	var parts []string
	parts = append(parts, dir)
	for _, p := range strings.Split(cur, ";") {
		t := strings.TrimSpace(p)
		if t != "" && !strings.EqualFold(t, dir) {
			parts = append(parts, t)
		}
	}
	newVal := strings.Join(parts, ";")
	if valType == registry.EXPAND_SZ {
		err = k.SetExpandStringValue("Path", newVal)
	} else {
		err = k.SetStringValue("Path", newVal)
	}
	if err == nil {
		BroadcastEnvChange()
	}
	return err
}

func removeFromUserPath(dir string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, "Environment", registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	defer k.Close()
	cur, valType, err := k.GetStringValue("Path")
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	var next []string
	changed := false
	for _, p := range strings.Split(cur, ";") {
		t := strings.TrimSpace(p)
		if t == "" {
			continue
		}
		if strings.EqualFold(t, dir) {
			changed = true
			continue
		}
		next = append(next, t)
	}
	if !changed {
		return nil
	}
	val := strings.Join(next, ";")
	if valType == registry.EXPAND_SZ {
		err = k.SetExpandStringValue("Path", val)
	} else {
		err = k.SetStringValue("Path", val)
	}
	if err == nil {
		BroadcastEnvChange()
	}
	return err
}

func stopClaudeProcesses() {
	_ = StopTargetApps(false, false, true)
}

func StopOpenCodeProcesses() []string {
	if cli := FindOpenCodeCLI(); cli != "" {
		_ = runHiddenTimeout(3*time.Second, cli, "service", "stop")
	}
	return StopTargetApps(false, true, false)
}

func IsOpenCodeRunning() bool {
	found := false
	enumProcesses(func(_, _ uint32, exeLower string) bool {
		if matchTargetApp(exeLower, false, true, false) != "" {
			found = true
			return false
		}
		return true
	})
	return found
}

func runHiddenTimeout(timeout time.Duration, name string, args ...string) error {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	return cmd.Run()
}

func runHidden(name string, args ...string) error {
	return runHiddenTimeout(10*time.Second, name, args...)
}

func runHiddenOutput(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	return cmd.Output()
}

func isPathUnderAnyRoot(imgPath string, roots []string) bool {
	trimmed := strings.TrimSpace(imgPath)
	if trimmed == "" || len(roots) == 0 {
		return false
	}
	cleanImg := strings.ToLower(filepath.Clean(trimmed))
	for _, r := range roots {
		rTrim := strings.TrimSpace(r)
		if rTrim == "" {
			continue
		}
		cleanRoot := strings.ToLower(filepath.Clean(rTrim))
		if cleanImg == cleanRoot {
			return true
		}
		st, err := os.Stat(rTrim)
		if err == nil && !st.IsDir() {
			continue
		}
		prefix := strings.TrimRight(cleanRoot, `\`) + `\`
		if strings.HasPrefix(cleanImg, prefix) {
			return true
		}
	}
	return false
}

func isAntigravityTargetImagePath(imgPath string, agRoots []string, cliPath string) bool {
	trimmed := strings.TrimSpace(imgPath)
	if trimmed == "" {
		return false
	}
	if cli := strings.TrimSpace(cliPath); cli != "" && strings.EqualFold(filepath.Clean(trimmed), filepath.Clean(cli)) {
		return true
	}
	return isPathUnderAnyRoot(trimmed, agRoots)
}

func ancestorsFromParentMap(selfPID uint32, parentMap map[uint32]uint32) map[uint32]struct{} {
	anc := map[uint32]struct{}{selfPID: {}}
	cur := selfPID
	for i := 0; i < 32; i++ {
		p, ok := parentMap[cur]
		if !ok || p == 0 {
			break
		}
		if _, seen := anc[p]; seen {
			break
		}
		anc[p] = struct{}{}
		cur = p
	}
	return anc
}

func ancestorPIDSet() map[uint32]struct{} {
	selfPID := uint32(os.Getpid())
	parentMap := make(map[uint32]uint32)
	enumProcesses(func(pid, parentPID uint32, _ string) bool {
		parentMap[pid] = parentPID
		return true
	})
	return ancestorsFromParentMap(selfPID, parentMap)
}

func matchTargetApp(exeName string, doAntigravity, doOpenCode, doClaude bool) string {
	low := strings.ToLower(strings.TrimSpace(exeName))
	if doAntigravity {
		if low == "antigravity.exe" || low == "antigravity ide.exe" || low == "antigravity cli.exe" || targetExeRe.MatchString(low) {
			return "Antigravity"
		}
	}
	if doOpenCode && (low == "opencode.exe" || low == "opencode-cli.exe") {
		return "OpenCode"
	}
	if doClaude && low == "claude.exe" {
		return "Claude"
	}
	return ""
}

func StopTargetApps(doAntigravity, doOpenCode, doClaude bool) []string {
	if !doAntigravity && !doOpenCode && !doClaude {
		return nil
	}
	var agRoots []string
	var agCLI string
	if doAntigravity {
		agRoots = FindAntigravityRoots()
		agCLI = FindAntigravityCLI()
	}

	type candidate struct {
		pid      uint32
		exeLower string
		label    string
	}
	parentMap := make(map[uint32]uint32)
	var candidates []candidate
	enumProcesses(func(pid, parentPID uint32, exeLower string) bool {
		parentMap[pid] = parentPID
		if pid != 0 {
			if label := matchTargetApp(exeLower, doAntigravity, doOpenCode, doClaude); label != "" {
				candidates = append(candidates, candidate{pid: pid, exeLower: exeLower, label: label})
			}
		}
		return true
	})

	ancestors := ancestorsFromParentMap(uint32(os.Getpid()), parentMap)
	matchedPIDs := make(map[uint32]string)
	labelOrder := make([]string, 0, 3)
	labelSeen := make(map[string]struct{})
	for _, c := range candidates {
		if _, isAnc := ancestors[c.pid]; isAnc {
			continue
		}
		if c.label == "Antigravity" && targetExeRe.MatchString(c.exeLower) {
			imgPath := queryProcessImagePath(c.pid)
			if !isAntigravityTargetImagePath(imgPath, agRoots, agCLI) {
				continue
			}
		}
		matchedPIDs[c.pid] = c.label
		if _, ok := labelSeen[c.label]; !ok {
			labelSeen[c.label] = struct{}{}
			labelOrder = append(labelOrder, c.label)
		}
	}

	if len(matchedPIDs) == 0 {
		return nil
	}

	guiPIDs := make(map[uint32]struct{})
	var hwnds []uintptr
	enumTopLevelWindows(func(hwnd uintptr) bool {
		var pid uint32
		_, _, _ = procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		if _, ok := matchedPIDs[pid]; ok {
			guiPIDs[pid] = struct{}{}
			hwnds = append(hwnds, hwnd)
		}
		return true
	})
	for _, h := range hwnds {
		_, _, _ = procPostMessageW.Call(h, wmClose, 0, 0)
	}

	if len(guiPIDs) > 0 {
		deadline := time.Now().Add(1500 * time.Millisecond)
		for pid := range guiPIDs {
			if waitProcessExit(pid, time.Until(deadline)) {
				continue
			}
			if terminatePID(pid) {
				_ = waitProcessExit(pid, 500*time.Millisecond)
			}
		}
	}

	for pid := range matchedPIDs {
		if _, isGUI := guiPIDs[pid]; isGUI {
			continue
		}
		if waitProcessExit(pid, 0) {
			continue
		}
		if terminatePID(pid) {
			_ = waitProcessExit(pid, 500*time.Millisecond)
		}
	}
	return labelOrder
}

func readJSONMap(path string) (map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]any{}, nil
		}
		return nil, err
	}
	raw = bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(raw) == 0 {
		return map[string]any{}, nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if m == nil {
		m = map[string]any{}
	}
	return m, nil
}

func writeJSONMapAtomic(path string, m map[string]any) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomicWithRenameFallback(path, append(b, '\n'))
}

func readEntriesList(v any) []map[string]any {
	rawList, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []map[string]any
	for _, item := range rawList {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func loadShortcutBackups(path string) ([]ShortcutBackup, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	raw = bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(raw) == 0 {
		return nil, nil
	}
	var list []ShortcutBackup
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func oleStrProp(d *ole.IDispatch, name string) string {
	v, err := oleutil.GetProperty(d, name)
	if err != nil {
		return ""
	}
	defer v.Clear()
	return v.ToString()
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func newUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func strAny(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
