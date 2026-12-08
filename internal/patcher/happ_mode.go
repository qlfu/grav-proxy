package patcher

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	happPrefsRegPath = `Software\Happ\OrganizationDefaults\Preferences`
	happAdvRegPath   = `Software\Happ\OrganizationDefaults\Preferences\AdvancedSettings`
	happInetRegPath  = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	happBackupFile   = "happ-backup.json"
	happWMClose      = 0x0010

	wininetOptRefresh             = 37
	wininetOptSettingsChanged     = 39
	wininetOptPerConnectionOption = 75
	wininetPerConnFlags           = 1
	wininetPerConnProxyServer     = 2
	wininetPerConnFlagsUI         = 10
	wininetProxyTypeDirect        = 0x00000001
	wininetProxyTypeProxy         = 0x00000002
)

type regKey interface {
	GetStringValue(name string) (val string, valType uint32, err error)
	GetIntegerValue(name string) (val uint64, valType uint32, err error)
	SetStringValue(name, value string) error
	SetExpandStringValue(name, value string) error
	SetDWordValue(name string, value uint32) error
	DeleteValue(name string) error
	ReadValueNames(n int) ([]string, error)
	StatCounts() (subKeyCount, valueCount uint32, err error)
	Close() error
}

type regStore interface {
	OpenKey(root registry.Key, path string, access uint32) (regKey, error)
	CreateKey(root registry.Key, path string, access uint32) (regKey, bool, error)
	DeleteKey(root registry.Key, path string) error
}

type winRegKey struct {
	k registry.Key
}

func (w winRegKey) GetStringValue(name string) (string, uint32, error) {
	return w.k.GetStringValue(name)
}
func (w winRegKey) GetIntegerValue(name string) (uint64, uint32, error) {
	return w.k.GetIntegerValue(name)
}
func (w winRegKey) SetStringValue(name, value string) error {
	return w.k.SetStringValue(name, value)
}
func (w winRegKey) SetExpandStringValue(name, value string) error {
	return w.k.SetExpandStringValue(name, value)
}
func (w winRegKey) SetDWordValue(name string, value uint32) error {
	return w.k.SetDWordValue(name, value)
}
func (w winRegKey) DeleteValue(name string) error {
	return w.k.DeleteValue(name)
}
func (w winRegKey) ReadValueNames(n int) ([]string, error) {
	return w.k.ReadValueNames(n)
}
func (w winRegKey) StatCounts() (uint32, uint32, error) {
	st, err := w.k.Stat()
	if err != nil {
		return 0, 0, err
	}
	return st.SubKeyCount, st.ValueCount, nil
}
func (w winRegKey) Close() error {
	return w.k.Close()
}

type winRegStore struct{}

func (winRegStore) OpenKey(root registry.Key, path string, access uint32) (regKey, error) {
	k, err := registry.OpenKey(root, path, access)
	if err != nil {
		return nil, err
	}
	return winRegKey{k: k}, nil
}

func (winRegStore) CreateKey(root registry.Key, path string, access uint32) (regKey, bool, error) {
	k, existed, err := registry.CreateKey(root, path, access)
	if err != nil {
		return nil, false, err
	}
	return winRegKey{k: k}, existed, nil
}

func (winRegStore) DeleteKey(root registry.Key, path string) error {
	return registry.DeleteKey(root, path)
}

var defaultRegStore regStore = winRegStore{}

var (
	modWininetHapp              = windows.NewLazySystemDLL("wininet.dll")
	modKernel32Happ             = windows.NewLazySystemDLL("kernel32.dll")
	procInternetSetOptionHapp   = modWininetHapp.NewProc("InternetSetOptionW")
	procInternetQueryOptionHapp = modWininetHapp.NewProc("InternetQueryOptionW")
	procGlobalFreeHapp          = modKernel32Happ.NewProc("GlobalFree")
)

// value is 8 bytes on both 32-bit and 64-bit because WinINet's union includes FILETIME; uint64 matches natural alignment (4 on 386, 8 on amd64/arm64).
type wininetPerConnOption struct {
	dwOption uint32
	value    uint64
}

type wininetPerConnOptionList struct {
	dwSize        uint32
	pszConnection uintptr
	dwOptionCount uint32
	dwOptionError uint32
	pOptions      uintptr
}

type wininetProxyOps struct {
	query  func() (uint32, string, bool)
	apply  func(flags uint32, setServer bool, proxyServer string) bool
	notify func()
}

func defaultWinINetProxyOps() wininetProxyOps {
	return wininetProxyOps{
		query:  queryWinINetProxySettings,
		apply:  applyWinINetProxyFlags,
		notify: notifyWinINetChanged,
	}
}

type happModeBackup struct {
	HadSystemProxy       bool   `json:"hadSystemProxy"`
	SystemProxy          string `json:"systemProxy"`
	HadTun               bool   `json:"hadTun"`
	Tun                  string `json:"tun"`
	ClearedLoopbackProxy bool   `json:"clearedLoopbackProxy,omitempty"`
	OrigProxyEnable      uint32 `json:"origProxyEnable,omitempty"`
	OrigProxyServer      string `json:"origProxyServer,omitempty"`
	OrigWinINetFlags     uint32 `json:"origWinINetFlags,omitempty"`
}

func IsHappTunAvailable() bool {
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\HappService`, registry.QUERY_VALUE); err == nil {
		_ = k.Close()
		return true
	}
	for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
		if base := strings.TrimSpace(os.Getenv(env)); base != "" {
			if _, err := os.Stat(filepath.Join(base, "FlyFrogLLC", "Happ", "happd.exe")); err == nil {
				return true
			}
		}
	}
	return false
}

func IsHappSystemProxyEnabled() bool {
	pk, err := registry.OpenKey(registry.CURRENT_USER, happPrefsRegPath, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	_ = pk.Close()

	ak, err := registry.OpenKey(registry.CURRENT_USER, happAdvRegPath, registry.QUERY_VALUE)
	if err != nil {
		return true
	}
	defer ak.Close()

	curSys, _, errSys := ak.GetStringValue("systemProxy")
	if errSys != nil {
		return true
	}
	return !strings.EqualFold(strings.TrimSpace(curSys), "false")
}

func ConfigureHappTunOnly(dataDir string) (bool, string, error) {
	if !IsHappTunAvailable() || !IsHappSystemProxyEnabled() {
		return false, "", nil
	}
	return configureHappTunOnlyFlow(
		dataDir,
		findRunningHappExe,
		stopHappGUI,
		func(dir string) (bool, string, error) {
			return configureHappTunOnlyAtKeyWithReg(happPrefsRegPath, happAdvRegPath, dir, true, defaultRegStore)
		},
		func(dir string) {
			clearStaleLoopbackProxyAt(happInetRegPath, dir, true)
		},
		relaunchHappGUI,
	)
}

func configureHappTunOnlyFlow(
	dataDir string,
	findFn func() (string, []uint32),
	stopFn func([]uint32) bool,
	configFn func(string) (bool, string, error),
	clearProxyFn func(string),
	relaunchFn func(string) error,
) (bool, string, error) {
	happExe, pids := findFn()
	stopped := false
	if len(pids) > 0 {
		stopped = stopFn(pids)
	}
	changed, msg, err := configFn(dataDir)
	if err != nil {
		if stopped && happExe != "" {
			_ = relaunchFn(happExe)
		}
		return false, "", err
	}
	if changed && len(pids) > 0 {
		clearProxyFn(dataDir)
	}
	if stopped && happExe != "" {
		if rErr := relaunchFn(happExe); rErr == nil {
			if msg != "" {
				msg += " (Happ перезапущен)"
			}
		} else if msg != "" {
			msg += " (Happ не перезапущен: " + rErr.Error() + ")"
		}
	}
	return changed, msg, nil
}

func RestoreHappSettings(dataDir string) (bool, error) {
	if strings.TrimSpace(dataDir) == "" {
		return false, nil
	}
	if _, err := os.Stat(filepath.Join(dataDir, happBackupFile)); err != nil {
		return false, nil
	}
	happExe, pids := findRunningHappExe()
	stopped := false
	if len(pids) > 0 {
		stopped = stopHappGUI(pids)
	}
	restored, err := restoreHappSettingsAtWithReg(happAdvRegPath, happInetRegPath, dataDir, true, defaultRegStore, defaultWinINetProxyOps())
	if stopped && happExe != "" {
		_ = relaunchHappGUI(happExe)
	}
	return restored, err
}

func loadHappModeBackup(bakPath string) (happModeBackup, bool, error) {
	var bak happModeBackup
	raw, err := os.ReadFile(bakPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return bak, false, nil
		}
		return bak, false, err
	}
	raw = bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(raw) == 0 {
		return happModeBackup{}, false, fmt.Errorf("empty happ backup: %s", bakPath)
	}
	if err := json.Unmarshal(raw, &bak); err != nil {
		return happModeBackup{}, false, fmt.Errorf("parse happ backup %s: %w", bakPath, err)
	}
	return bak, true, nil
}

func configureHappTunOnlyAtKeyWithReg(prefsKeyPath, advKeyPath, dataDir string, tunAvailable bool, reg regStore) (bool, string, error) {
	if !tunAvailable {
		return false, "", nil
	}
	pk, err := reg.OpenKey(registry.CURRENT_USER, prefsKeyPath, registry.QUERY_VALUE)
	if err != nil {
		return false, "", nil
	}
	_ = pk.Close()

	ak, _, err := reg.CreateKey(registry.CURRENT_USER, advKeyPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return false, "", err
	}
	defer ak.Close()

	curSys, _, errSys := ak.GetStringValue("systemProxy")
	curTun, _, errTun := ak.GetStringValue("tun")

	needSys := errSys != nil || !strings.EqualFold(strings.TrimSpace(curSys), "false")
	if !needSys {
		return false, "Happ уже в режиме TUN (System Proxy отключён)", nil
	}
	needTun := errTun == nil && strings.EqualFold(strings.TrimSpace(curTun), "false")

	createdBackup := false
	bakPath := ""
	if strings.TrimSpace(dataDir) != "" {
		bakPath = filepath.Join(dataDir, happBackupFile)
		_, hasBak, bErr := loadHappModeBackup(bakPath)
		if bErr != nil {
			return false, "", bErr
		}
		if !hasBak {
			if err := os.MkdirAll(dataDir, 0755); err != nil {
				return false, "", err
			}
			bak := happModeBackup{
				HadSystemProxy: errSys == nil,
				SystemProxy:    curSys,
				HadTun:         errTun == nil,
				Tun:            curTun,
			}
			raw, mErr := json.MarshalIndent(bak, "", "  ")
			if mErr != nil {
				return false, "", mErr
			}
			if err := WriteFileAtomicWithRenameFallback(bakPath, append(raw, '\n')); err != nil {
				return false, "", err
			}
			createdBackup = true
		}
	}

	if err := ak.SetStringValue("systemProxy", "false"); err != nil {
		if createdBackup {
			_ = os.Remove(bakPath)
		}
		return false, "", err
	}
	if needTun {
		if err := ak.SetStringValue("tun", "true"); err != nil {
			if errSys == nil {
				_ = ak.SetStringValue("systemProxy", curSys)
			} else {
				_ = ak.DeleteValue("systemProxy")
			}
			if createdBackup {
				_ = os.Remove(bakPath)
			}
			return false, "", err
		}
	}
	return true, "Happ переведён в режим TUN (System Proxy отключён)", nil
}

func restoreHappSettingsAtWithReg(advKeyPath, inetRegPath, dataDir string, updateWinINet bool, reg regStore, ops wininetProxyOps) (bool, error) {
	bakPath := filepath.Join(dataDir, happBackupFile)
	bak, exists, err := loadHappModeBackup(bakPath)
	if err != nil {
		return false, err
	}
	if !exists {
		return false, nil
	}

	ak, err := reg.OpenKey(registry.CURRENT_USER, advKeyPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			proxyRestored := false
			if bak.ClearedLoopbackProxy {
				proxyRestored = restoreLoopbackProxyWithReg(inetRegPath, bak, updateWinINet, ops, reg)
			}
			if rmErr := os.Remove(bakPath); rmErr != nil && !os.IsNotExist(rmErr) {
				return proxyRestored, rmErr
			}
			return proxyRestored, nil
		}
		return false, err
	}
	defer ak.Close()

	if bak.HadSystemProxy {
		if err := ak.SetStringValue("systemProxy", bak.SystemProxy); err != nil {
			return false, err
		}
	} else {
		if err := ak.DeleteValue("systemProxy"); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return false, err
		}
	}
	if bak.HadTun {
		if err := ak.SetStringValue("tun", bak.Tun); err != nil {
			return false, err
		}
	} else {
		if err := ak.DeleteValue("tun"); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return false, err
		}
	}

	if bak.ClearedLoopbackProxy {
		_ = restoreLoopbackProxyWithReg(inetRegPath, bak, updateWinINet, ops, reg)
	}

	if err := os.Remove(bakPath); err != nil && !os.IsNotExist(err) {
		return true, err
	}
	return true, nil
}

func trustedHappInstallDirs() []string {
	var roots []string
	add := func(p string) {
		c := filepath.Clean(strings.TrimSpace(p))
		if c != "" && c != "." && filepath.IsAbs(c) {
			roots = append(roots, c)
		}
	}
	if pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0); err == nil && pf != "" {
		add(pf)
	} else if pf := os.Getenv("ProgramFiles"); pf != "" {
		add(pf)
	}
	if pf86, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX86, 0); err == nil && pf86 != "" {
		add(pf86)
	} else if pf86 := os.Getenv("ProgramFiles(x86)"); pf86 != "" {
		add(pf86)
	}
	if localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localApp != "" {
		add(filepath.Join(localApp, "Programs"))
		add(filepath.Join(localApp, "Happ"))
		add(filepath.Join(localApp, "FlyFrogLLC"))
	}
	if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
		add(filepath.Join(appData, "Happ"))
	}
	return roots
}

func isTrustedHappExePath(exePath string) bool {
	return isTrustedHappExePathWith(exePath, trustedHappInstallDirs(), isReparsePoint)
}

func isTrustedHappExePathWith(exePath string, roots []string, isReparse func(string) bool) bool {
	trimmed := strings.TrimSpace(exePath)
	if trimmed == "" {
		return false
	}
	clean := filepath.Clean(trimmed)
	if !filepath.IsAbs(clean) || strings.HasPrefix(clean, `\\`) {
		return false
	}
	if !strings.EqualFold(filepath.Base(clean), "happ.exe") {
		return false
	}
	matchedRoot := ""
	for _, r := range roots {
		rc := filepath.Clean(strings.TrimSpace(r))
		if rc == "" || rc == "." || !filepath.IsAbs(rc) {
			continue
		}
		if isPathInsideDir(clean, rc) && !strings.EqualFold(clean, rc) {
			matchedRoot = rc
			break
		}
	}
	if matchedRoot == "" {
		return false
	}
	for cur := clean; ; {
		if isReparse != nil && isReparse(cur) {
			return false
		}
		if strings.EqualFold(cur, matchedRoot) {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		cur = parent
	}
	return true
}

func findRunningHappExe() (string, []uint32) {
	return findRunningHappExeWith(enumProcesses, queryProcessImagePath, isTrustedHappExePath)
}

func findRunningHappExeWith(
	enumFn func(func(pid, parentPID uint32, exeLower string) bool) bool,
	queryPathFn func(uint32) string,
	trustedFn func(string) bool,
) (string, []uint32) {
	var exePath string
	var pids []uint32
	enumFn(func(pid, _ uint32, name string) bool {
		if name == "happ.exe" && pid != 0 {
			img := queryPathFn(pid)
			if !trustedFn(img) {
				return true
			}
			if exePath == "" {
				exePath = img
			}
			pids = append(pids, pid)
		}
		return true
	})
	return exePath, pids
}

func stopHappGUI(pids []uint32) bool {
	if len(pids) == 0 {
		return true
	}
	pidSet := make(map[uint32]struct{}, len(pids))
	for _, p := range pids {
		pidSet[p] = struct{}{}
	}
	var hwnds []uintptr
	enumTopLevelWindows(func(hwnd uintptr) bool {
		var pid uint32
		_, _, _ = procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		if _, ok := pidSet[pid]; ok {
			hwnds = append(hwnds, hwnd)
		}
		return true
	})
	for _, h := range hwnds {
		_, _, _ = procPostMessageW.Call(h, happWMClose, 0, 0)
	}
	deadline := time.Now().Add(1500 * time.Millisecond)
	allStopped := true
	for _, pid := range pids {
		if waitProcessExit(pid, time.Until(deadline)) {
			continue
		}
		if terminatePID(pid) && waitProcessExit(pid, 1000*time.Millisecond) {
			continue
		}
		allStopped = false
	}
	if allStopped {
		time.Sleep(250 * time.Millisecond)
	}
	return allStopped
}

func relaunchHappGUI(exePath string) error {
	return relaunchHappGUIWith(
		exePath,
		IsProcessElevated(),
		isTrustedHappExePath,
		StartProcessDeElevated,
		startHappDirect,
	)
}

func startHappDirect(exePath string, args ...string) error {
	cmd := exec.Command(exePath, args...)
	cmd.Dir = filepath.Dir(exePath)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	if err := cmd.Start(); err != nil {
		return err
	}
	if cmd.Process != nil {
		_ = cmd.Process.Release()
	}
	return nil
}

func relaunchHappGUIWith(
	exePath string,
	elevated bool,
	trustedFn func(string) bool,
	deElevateFn func(bool, string, ...string) error,
	directStartFn func(string, ...string) error,
) error {
	trimmed := strings.TrimSpace(exePath)
	if trimmed == "" {
		return nil
	}
	if !trustedFn(trimmed) {
		return fmt.Errorf("refusing to launch untrusted Happ executable: %s", trimmed)
	}
	if elevated {
		if err := deElevateFn(false, trimmed, "--autostart"); err != nil {
			return fmt.Errorf("de-elevated Happ launch failed: %w", err)
		}
		return nil
	}
	return directStartFn(trimmed, "--autostart")
}

func parseLoopbackProxyEndpoints(srv string) (allLoopback bool, ports []int) {
	trimmed := strings.TrimSpace(srv)
	if trimmed == "" {
		return false, nil
	}
	parts := strings.Split(trimmed, ";")
	found := 0
	for _, rawPart := range parts {
		p := strings.TrimSpace(rawPart)
		if p == "" {
			continue
		}
		if eq := strings.IndexByte(p, '='); eq >= 0 {
			p = strings.TrimSpace(p[eq+1:])
		}
		low := strings.ToLower(p)
		for _, scheme := range []string{"http://", "https://", "socks5://", "socks4://", "socks://"} {
			if strings.HasPrefix(low, scheme) {
				p = p[len(scheme):]
				break
			}
		}
		p = strings.TrimRight(p, "/")
		host, portStr, err := net.SplitHostPort(p)
		if err != nil {
			return false, nil
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return false, nil
		}
		h := strings.ToLower(strings.TrimSpace(host))
		if h != "127.0.0.1" && h != "localhost" && h != "::1" {
			return false, nil
		}
		ports = append(ports, port)
		found++
	}
	return found > 0, ports
}

func isLoopbackProxyServer(srv string) bool {
	ok, _ := parseLoopbackProxyEndpoints(srv)
	return ok
}

func isGravProxyLoopbackServer(srv string) bool {
	ok, ports := parseLoopbackProxyEndpoints(srv)
	if !ok || len(ports) == 0 {
		return false
	}
	for _, p := range ports {
		if p != 28080 {
			return false
		}
	}
	return true
}

func queryWinINetProxySettings() (flags uint32, proxyServer string, ok bool) {
	return queryWinINetProxySettingsWith(queryWinINetProxySettingsOption)
}

func queryWinINetProxySettingsWith(queryFn func(flagsOption uint32) (uint32, string, bool)) (uint32, string, bool) {
	if flags, srv, ok := queryFn(wininetPerConnFlagsUI); ok {
		return flags, srv, true
	}
	return queryFn(wininetPerConnFlags)
}

func queryWinINetProxySettingsOption(flagsOption uint32) (flags uint32, proxyServer string, ok bool) {
	return queryWinINetProxySettingsOptionWith(
		flagsOption,
		func(list *wininetPerConnOptionList, _ *[2]wininetPerConnOption, bufLen *uint32) uintptr {
			r, _, _ := procInternetQueryOptionHapp.Call(0, wininetOptPerConnectionOption, uintptr(unsafe.Pointer(list)), uintptr(unsafe.Pointer(bufLen)))
			return r
		},
		func(ptr uintptr) {
			_, _, _ = procGlobalFreeHapp.Call(ptr)
		},
	)
}

func queryWinINetProxySettingsOptionWith(
	flagsOption uint32,
	callFn func(list *wininetPerConnOptionList, opts *[2]wininetPerConnOption, bufLen *uint32) uintptr,
	freeFn func(ptr uintptr),
) (flags uint32, proxyServer string, ok bool) {
	var pin runtime.Pinner
	defer pin.Unpin()

	opts := [2]wininetPerConnOption{
		{dwOption: flagsOption},
		{dwOption: wininetPerConnProxyServer},
	}
	pin.Pin(&opts[0])
	list := wininetPerConnOptionList{
		dwSize:        uint32(unsafe.Sizeof(wininetPerConnOptionList{})),
		dwOptionCount: 2,
		pOptions:      uintptr(unsafe.Pointer(&opts[0])),
	}
	pin.Pin(&list)
	bufLen := list.dwSize
	pin.Pin(&bufLen)
	r := callFn(&list, &opts, &bufLen)
	runtime.KeepAlive(opts)
	runtime.KeepAlive(list)
	runtime.KeepAlive(bufLen)
	if uintptr(opts[1].value) != 0 {
		defer freeFn(uintptr(opts[1].value))
	}
	if r == 0 {
		return 0, "", false
	}
	flags = uint32(opts[0].value)
	if uintptr(opts[1].value) != 0 {
		ptr := *(*unsafe.Pointer)(unsafe.Pointer(&opts[1].value))
		proxyServer = windows.UTF16PtrToString((*uint16)(ptr))
	}
	return flags, proxyServer, true
}

func applyWinINetProxyFlags(flags uint32, setServer bool, proxyServer string) bool {
	var pin runtime.Pinner
	defer pin.Unpin()

	var opts [2]wininetPerConnOption
	opts[0] = wininetPerConnOption{dwOption: wininetPerConnFlags, value: uint64(flags)}
	count := uint32(1)
	if setServer {
		var srvPtr uintptr
		if proxyServer != "" {
			if u16, err := windows.UTF16PtrFromString(proxyServer); err == nil {
				pin.Pin(u16)
				srvPtr = uintptr(unsafe.Pointer(u16))
			}
		}
		opts[1] = wininetPerConnOption{dwOption: wininetPerConnProxyServer, value: uint64(srvPtr)}
		count = 2
	}
	pin.Pin(&opts[0])
	list := wininetPerConnOptionList{
		dwSize:        uint32(unsafe.Sizeof(wininetPerConnOptionList{})),
		dwOptionCount: count,
		pOptions:      uintptr(unsafe.Pointer(&opts[0])),
	}
	pin.Pin(&list)
	r, _, _ := procInternetSetOptionHapp.Call(0, wininetOptPerConnectionOption, uintptr(unsafe.Pointer(&list)), uintptr(list.dwSize))
	runtime.KeepAlive(opts)
	runtime.KeepAlive(list)
	if r != 0 {
		notifyWinINetChanged()
		return true
	}
	return false
}

func notifyWinINetChanged() {
	_, _, _ = procInternetSetOptionHapp.Call(0, wininetOptSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOptionHapp.Call(0, wininetOptRefresh, 0, 0)
}

func saveLoopbackProxyBackup(dataDir string, origEnable uint32, origServer string, origFlags uint32) error {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	bakPath := filepath.Join(dataDir, happBackupFile)
	bak, _, err := loadHappModeBackup(bakPath)
	if err != nil {
		return err
	}
	if bak.ClearedLoopbackProxy {
		return nil
	}
	bak.ClearedLoopbackProxy = true
	bak.OrigProxyEnable = origEnable
	bak.OrigProxyServer = origServer
	bak.OrigWinINetFlags = origFlags
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(bak, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomicWithRenameFallback(bakPath, append(raw, '\n'))
}

func clearStaleLoopbackProxyAt(inetRegPath, dataDir string, updateWinINet bool) bool {
	return clearStaleLoopbackProxyWithReg(inetRegPath, dataDir, updateWinINet, defaultWinINetProxyOps(), defaultRegStore)
}

func clearStaleLoopbackProxyWithReg(inetRegPath, dataDir string, updateWinINet bool, ops wininetProxyOps, reg regStore) bool {
	k, err := reg.OpenKey(registry.CURRENT_USER, inetRegPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()

	en, _, errEn := k.GetIntegerValue("ProxyEnable")
	srv, _, errSrv := k.GetStringValue("ProxyServer")

	var winFlags uint32
	var winSrv string
	winOK := false
	if updateWinINet {
		winFlags, winSrv, winOK = ops.query()
	}

	regActive := errEn == nil && en == 1 && errSrv == nil && isLoopbackProxyServer(srv)
	winActive := winOK && (winFlags&wininetProxyTypeProxy != 0) && isLoopbackProxyServer(winSrv)
	if !regActive && !winActive {
		return false
	}

	origSrv := srv
	if origSrv == "" {
		origSrv = winSrv
	}
	origEnable := uint32(0)
	if errEn == nil {
		origEnable = uint32(en)
	} else if winActive {
		origEnable = 1
	}

	if !isGravProxyLoopbackServer(origSrv) {
		if err := saveLoopbackProxyBackup(dataDir, origEnable, origSrv, winFlags); err != nil {
			return false
		}
	}

	if errEn == nil && en == 1 {
		_ = k.SetDWordValue("ProxyEnable", 0)
	}
	if updateWinINet {
		if winOK {
			newFlags := (winFlags &^ wininetProxyTypeProxy) | wininetProxyTypeDirect
			if !ops.apply(newFlags, false, "") {
				ops.notify()
			}
		} else {
			ops.notify()
		}
	}
	return true
}

func restoreLoopbackProxyWithReg(inetRegPath string, bak happModeBackup, updateWinINet bool, ops wininetProxyOps, reg regStore) bool {
	if !bak.ClearedLoopbackProxy {
		return false
	}
	k, err := reg.OpenKey(registry.CURRENT_USER, inetRegPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()

	if bak.OrigProxyServer != "" {
		_ = k.SetStringValue("ProxyServer", bak.OrigProxyServer)
	}
	_ = k.SetDWordValue("ProxyEnable", bak.OrigProxyEnable)

	if updateWinINet {
		if curFlags, _, ok := ops.query(); ok {
			nextFlags := curFlags | wininetProxyTypeDirect
			if bak.OrigProxyEnable != 0 || (bak.OrigWinINetFlags&wininetProxyTypeProxy != 0) {
				nextFlags |= wininetProxyTypeProxy
			}
			if !ops.apply(nextFlags, bak.OrigProxyServer != "", bak.OrigProxyServer) {
				ops.notify()
			}
		} else {
			ops.notify()
		}
	}
	return true
}
