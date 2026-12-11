package main

import (
	"context"
	"crypto/sha256"
	"embed"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	win "golang.org/x/sys/windows"

	"github.com/qlfu/grav-proxy/internal/config"
	"github.com/qlfu/grav-proxy/internal/engine"
	"github.com/qlfu/grav-proxy/internal/happ"
	"github.com/qlfu/grav-proxy/internal/patcher"
	"github.com/qlfu/grav-proxy/internal/tray"
	"github.com/qlfu/grav-proxy/internal/updater"
)

//go:embed all:frontend/dist
var frontendAssets embed.FS

var kernel32DLL = win.NewLazySystemDLL("kernel32.dll")
var procAttachConsole = kernel32DLL.NewProc("AttachConsole")

const (
	guiInitMutexName = `Local\GravProxy.GUI.Init`
	cliUsage         = "Usage: GravProxy.exe [--tray [--replace] | --setup-vpn [--no-autostart] | --cleanup-elevated | --launch antigravity|antigravity-ide|opencode|claude | --cli status|smartdns-test|test|install|repatch|uninstall]\n"

	setupVPNExitOK              = 0
	setupVPNExitNotElevated     = 2
	setupVPNExitOTSMismatch     = 3
	setupVPNExitCopyFailed      = 4
	setupVPNExitTrayStartFailed = 5
	setupVPNExitAutostartWarn   = 10 // Program Files copy + elevated tray succeeded, Task Scheduler failed

	cleanupElevExitOK          = 0
	cleanupElevExitNotElevated = 2
	cleanupElevExitOTSMismatch = 3
	cleanupElevExitFailed      = 4
)

func parseCleanupElevatedArgs(args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("Unknown flag %q for --cleanup-elevated", args[0])
	}
	return nil
}

func parseSetupVPNArgs(args []string) (bool, error) {
	registerAutostart := true
	for _, a := range args {
		if strings.EqualFold(strings.TrimSpace(a), "--no-autostart") {
			registerAutostart = false
		} else {
			return false, fmt.Errorf("Unknown flag %q for --setup-vpn", a)
		}
	}
	return registerAutostart, nil
}

type guiLaunchOptions struct {
	restartTray bool
}

func parseGUIArgs(args []string) (guiLaunchOptions, error) {
	var opts guiLaunchOptions
	for _, a := range args {
		if strings.EqualFold(strings.TrimSpace(a), "--restart-tray") {
			opts.restartTray = true
		} else {
			return guiLaunchOptions{}, fmt.Errorf("Unknown argument: %s", a)
		}
	}
	return opts, nil
}

func main() {
	selfExe, err := os.Executable()
	if err != nil {
		selfExe = os.Args[0]
	}
	cleanupOldUpdateFiles(selfExe)
	updater.CleanupStalePartFiles()

	var guiOpts guiLaunchOptions
	if len(os.Args) > 1 {
		switch strings.ToLower(os.Args[1]) {
		case "--tray":
			_ = patcher.SetProcessAppUserModelID("qlfu.GravProxy.Tray")
			replace := false
			for _, a := range os.Args[2:] {
				if strings.EqualFold(strings.TrimSpace(a), "--replace") {
					replace = true
				} else {
					attachParentConsole()
					_, _ = fmt.Fprintf(os.Stderr, "Unknown flag %q for --tray\n%s", a, cliUsage)
					os.Exit(2)
				}
			}
			if err := tray.RunWithOptions(selfExe, tray.RunOptions{Replace: replace}); err != nil {
				os.Exit(1)
			}
			return
		case "--setup-vpn":
			registerAutostart, parseErr := parseSetupVPNArgs(os.Args[2:])
			if parseErr != nil {
				attachParentConsole()
				_, _ = fmt.Fprintf(os.Stderr, "%v\n%s", parseErr, cliUsage)
				os.Exit(2)
			}
			// Always copy from the kernel-resolved running image, never os.Args[0] or CLI flags.
			realSelf, exeErr := os.Executable()
			if exeErr != nil || strings.TrimSpace(realSelf) == "" {
				os.Exit(setupVPNExitCopyFailed)
			}
			os.Exit(runSetupVPN(realSelf, registerAutostart))
		case "--cleanup-elevated":
			if parseErr := parseCleanupElevatedArgs(os.Args[2:]); parseErr != nil {
				attachParentConsole()
				_, _ = fmt.Fprintf(os.Stderr, "%v\n%s", parseErr, cliUsage)
				os.Exit(2)
			}
			realSelf, exeErr := os.Executable()
			if exeErr != nil || strings.TrimSpace(realSelf) == "" {
				os.Exit(cleanupElevExitFailed)
			}
			os.Exit(runCleanupElevated(realSelf))
		case "--launch":
			attachParentConsole()
			target := ""
			if len(os.Args) > 2 {
				target = os.Args[2]
			}
			_ = patcher.SetProcessAppUserModelID("qlfu.GravProxy.Launcher." + strings.ToLower(strings.TrimSpace(target)))
			var forward []string
			if len(os.Args) > 3 {
				forward = os.Args[3:]
			}
			os.Exit(runLauncher(selfExe, target, forward))
		case "--cli":
			attachParentConsole()
			os.Exit(runCLI(selfExe, os.Args[2:]))
		case "--help", "-h":
			attachParentConsole()
			_, _ = io.WriteString(os.Stdout, cliUsage)
			return
		default:
			var parseErr error
			guiOpts, parseErr = parseGUIArgs(os.Args[1:])
			if parseErr != nil {
				attachParentConsole()
				_, _ = fmt.Fprintf(os.Stderr, "%v\n%s", parseErr, cliUsage)
				os.Exit(2)
			}
		}
	}

	_ = patcher.SetProcessAppUserModelID("qlfu.GravProxy.GUI")
	releaseGUIInit := acquireGUIInitMutex(5 * time.Second)
	patcher.CloseExistingGUIInstances()
	cleanupOldUpdateFiles(selfExe)
	patcher.WriteGUIPidFile()
	releaseGUIInit()
	defer patcher.RemoveGUIPidFile()

	app := NewApp(selfExe)
	if guiOpts.restartTray {
		go func() {
			cfg, dataDir, _ := config.Load()
			wantVPNTun := cfg.Components.VPNTun && cfg.Mode != "smartdns"
			if warn := restartTrayAfterUpdate(selfExe, dataDir, wantVPNTun); warn != "" {
				app.addStartupWarning(warn)
			}
		}()
	}
	err = wails.Run(&options.App{
		Title:     "GravProxy",
		Width:     820,
		Height:    640,
		MinWidth:  780,
		MinHeight: 620,
		Frameless: true,
		AssetServer: &assetserver.Options{
			Assets: frontendAssets,
		},
		BackgroundColour: &options.RGBA{R: 30, G: 30, B: 30, A: 1},
		OnStartup:        app.startup,
		OnShutdown:       app.shutdown,
		Bind: []any{
			app,
		},
		Windows: &windows.Options{
			Theme:               windows.SystemDefault,
			WindowIsTranslucent: false,
		},
	})
	if err != nil {
		patcher.RemoveGUIPidFile()
		_, _ = fmt.Fprintf(os.Stderr, "GravProxy GUI error: %v\n", err)
		os.Exit(1)
	}
}

func currentProcessUserSIDString() (string, error) {
	tu, err := win.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	if tu == nil || tu.User.Sid == nil {
		return "", fmt.Errorf("empty token user SID")
	}
	return tu.User.Sid.String(), nil
}

func guiInitMutexSecurityAttributes(includeMediumLabel bool) (*win.SecurityAttributes, *win.SECURITY_DESCRIPTOR) {
	userSID, err := currentProcessUserSIDString()
	if err != nil || strings.TrimSpace(userSID) == "" {
		return nil, nil
	}
	// Grant the interactive user SID MUTEX_ALL_ACCESS (0x001f0001) so elevated and non-elevated GUIs share the init mutex.
	sddl := fmt.Sprintf("D:(A;;0x001f0001;;;%s)(A;;GA;;;BA)(A;;GA;;;SY)", userSID)
	if includeMediumLabel {
		sddl += "S:(ML;;NW;;;ME)"
	}
	sd, err := win.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, nil
	}
	sa := &win.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(win.SecurityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}
	return sa, sd
}

func acquireGUIInitMutex(timeout time.Duration) func() {
	return acquireGUIInitMutexNamed(guiInitMutexName, timeout)
}

func acquireGUIInitMutexNamed(name string, timeout time.Duration) func() {
	namePtr, err := win.UTF16PtrFromString(name)
	if err != nil {
		return func() {}
	}
	sa, sd := guiInitMutexSecurityAttributes(true)
	// Win32 mutex ownership has OS-thread affinity; keep this goroutine pinned until ReleaseMutex completes.
	runtime.LockOSThread()
	h, _ := win.CreateMutex(sa, false, namePtr)
	runtime.KeepAlive(sd)
	if h == 0 && sa != nil {
		saFallback, sdFallback := guiInitMutexSecurityAttributes(false)
		h, _ = win.CreateMutex(saFallback, false, namePtr)
		runtime.KeepAlive(sdFallback)
	}
	if h == 0 {
		runtime.UnlockOSThread()
		return func() {}
	}
	waitMs := uint32(timeout / time.Millisecond)
	if waitMs == 0 {
		waitMs = 5000
	}
	ev, waitErr := win.WaitForSingleObject(h, waitMs)
	const waitAbandoned = 0x00000080
	owned := waitErr == nil && (ev == win.WAIT_OBJECT_0 || ev == waitAbandoned)
	if !owned {
		_ = win.CloseHandle(h)
		runtime.UnlockOSThread()
		return func() {}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = win.ReleaseMutex(h)
			_ = win.CloseHandle(h)
			runtime.UnlockOSThread()
		})
	}
}

func isValidStdFile(f *os.File) bool {
	if f == nil {
		return false
	}
	h := win.Handle(f.Fd())
	if h == 0 || h == win.InvalidHandle {
		return false
	}
	ft, err := win.GetFileType(h)
	if err != nil || ft == win.FILE_TYPE_UNKNOWN {
		return false
	}
	_, err = f.Stat()
	return err == nil
}

func attachParentConsole() {
	const attachParent = ^uintptr(0)
	r, _, _ := procAttachConsole.Call(attachParent)
	if r == 0 {
		return
	}
	if !isValidStdFile(os.Stdin) {
		f, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
		if err != nil {
			f, err = os.OpenFile("CONIN$", os.O_RDONLY, 0)
		}
		if err == nil {
			os.Stdin = f
			_ = win.SetStdHandle(win.STD_INPUT_HANDLE, win.Handle(f.Fd()))
		}
	}
	if !isValidStdFile(os.Stdout) {
		if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
			os.Stdout = f
			_ = win.SetStdHandle(win.STD_OUTPUT_HANDLE, win.Handle(f.Fd()))
		}
	}
	if !isValidStdFile(os.Stderr) {
		if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
			os.Stderr = f
			_ = win.SetStdHandle(win.STD_ERROR_HANDLE, win.Handle(f.Fd()))
		}
	}
}

func applyNoProxyEnv() {
	// Windows env lookup is case-insensitive; unset lowercase first so Setenv writes canonical NO_PROXY.
	_ = os.Unsetenv("no_proxy")
	_ = os.Setenv("NO_PROXY", "localhost,127.0.0.1,::1")
}

func upsertEnvVar(env []string, key, value string) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if eq := strings.IndexByte(kv, '='); eq > 0 && strings.EqualFold(kv[:eq], key) {
			continue
		}
		out = append(out, kv)
	}
	return append(out, key+"="+value)
}

func buildAntigravityLaunchEnv(baseEnv []string, proxyURL string, isWrapper bool) []string {
	env := append([]string(nil), baseEnv...)
	env = upsertEnvVar(env, "NO_PROXY", "localhost,127.0.0.1,::1")
	env = upsertEnvVar(env, "AG_LS_PROXY", proxyURL)
	if isWrapper {
		env = upsertEnvVar(env, "AGY_GRAVPROXY_URL", proxyURL)
		env = upsertEnvVar(env, "HTTP_PROXY", proxyURL)
		env = upsertEnvVar(env, "HTTPS_PROXY", proxyURL)
	}
	return env
}

func isBatchScript(path string) bool {
	ext := strings.ToLower(strings.TrimSpace(filepath.Ext(path)))
	return ext == ".bat" || ext == ".cmd"
}

func buildAntigravityLaunchCmd(
	cfg config.Config,
	dataDir, proxyURL string,
	preferIDE bool,
	forward []string,
	findRoots func() []string,
	patchBins func(string, []string) (int, int, []string),
) (*exec.Cmd, func(), patcher.AntigravityLaunchTarget, error) {
	var roots []string
	if findRoots != nil {
		roots = findRoots()
	}
	lt, err := patcher.ResolveAntigravityLaunchTarget(cfg.AntigravityLaunchPath, preferIDE, roots)
	if err != nil {
		return nil, nil, patcher.AntigravityLaunchTarget{}, err
	}
	if cfg.Components.Antigravity && len(roots) > 0 && patchBins != nil {
		_, _, patchErrs := patchBins(dataDir, roots)
		for _, pe := range patchErrs {
			_, _ = fmt.Fprintf(os.Stderr, "[WARN] Antigravity patch: %s\n", pe)
		}
	}

	var launchArgs []string
	if !lt.IsWrapper {
		launchArgs = append([]string{
			"--proxy-server=" + proxyURL,
			"--proxy-bypass-list=localhost;127.0.0.1;[::1]",
		}, forward...)
	} else {
		launchArgs = append([]string(nil), forward...)
	}

	var cmd *exec.Cmd
	if isBatchScript(lt.ExePath) {
		cmdArgs := append([]string{"/c", lt.ExePath}, launchArgs...)
		cmd = exec.Command(resolveSystemCmdExe(), cmdArgs...)
	} else {
		cmd = exec.Command(lt.ExePath, launchArgs...)
	}
	if lt.WorkDir != "" {
		cmd.Dir = lt.WorkDir
	} else {
		cmd.Dir = filepath.Dir(lt.ExePath)
	}
	cmd.Env = buildAntigravityLaunchEnv(os.Environ(), proxyURL, lt.IsWrapper)

	cleanup := func() {}
	if lt.IsWrapper && cfg.AntigravityAutoConfirm {
		pr, pw, pipeErr := os.Pipe()
		if pipeErr != nil {
			return nil, nil, lt, pipeErr
		}
		if _, wErr := pw.Write([]byte("1\r\n")); wErr != nil {
			_ = pw.Close()
			_ = pr.Close()
			return nil, nil, lt, wErr
		}
		_ = pw.Close()
		cmd.Stdin = pr
		cmd.SysProcAttr = &syscall.SysProcAttr{
			HideWindow:    true,
			CreationFlags: win.CREATE_NO_WINDOW,
		}
		cleanup = func() {
			_ = pr.Close()
		}
	}
	return cmd, cleanup, lt, nil
}

func resolveSystemCmdExe() string {
	if sysDir, err := win.GetSystemDirectory(); err == nil && strings.TrimSpace(sysDir) != "" {
		return filepath.Join(sysDir, "cmd.exe")
	}
	return "cmd.exe"
}

func runLauncher(selfExe, target string, forward []string) int {
	cfg, dataDir, _ := config.Load()
	proxyPort := cfg.ProxyPort
	if proxyPort <= 0 {
		proxyPort = config.DefaultProxyPt
	}
	pacPort := cfg.PACPort
	if pacPort <= 0 {
		pacPort = config.DefaultPACPt
	}
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", proxyPort)

	wantVPNTun := cfg.Components.VPNTun && cfg.Mode != "smartdns"
	proxyUp := false
	if wantVPNTun {
		if patcher.IsProcessElevated() {
			proxyUp = ensureTrayProxyUpWait(selfExe, dataDir, proxyPort, pacPort, 25*time.Second)
		} else {
			proxyUp = ensureElevatedTrayProxyUp(selfExe, dataDir, proxyPort, pacPort)
		}
		if !proxyUp {
			_, _ = fmt.Fprintln(os.Stderr, "[WARN] TUN-прокси не запущен, пробую обычный прокси")
			proxyUp = ensureTrayProxyUp(selfExe, dataDir, proxyPort)
		}
	} else {
		proxyUp = ensureTrayProxyUp(selfExe, dataDir, proxyPort)
	}
	if !proxyUp {
		_, _ = fmt.Fprintf(os.Stderr, "[ERR] Локальный прокси 127.0.0.1:%d недоступен\n", proxyPort)
		return 2
	}

	switch strings.ToLower(strings.TrimSpace(target)) {
	case "antigravity", "antigravity-ide":
		preferIDE := strings.EqualFold(strings.TrimSpace(target), "antigravity-ide")
		cmd, cleanup, lt, err := buildAntigravityLaunchCmd(
			cfg,
			dataDir,
			proxyURL,
			preferIDE,
			forward,
			patcher.FindAntigravityRoots,
			patcher.PatchAntigravityBinaries,
		)
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "[ERR] %v\n", err)
			return 3
		}
		defer cleanup()
		if err := cmd.Start(); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "[ERR] Не удалось запустить Antigravity (%s): %v\n", lt.ExePath, err)
			return 4
		}
		if cmd.Process != nil {
			_ = cmd.Process.Release()
		}
		return 0

	case "opencode":
		ocProxyURL := proxyURL
		if cfg.Components.OpenCode {
			ocPort := cfg.OpenCodeProxyPort
			if ocPort <= 0 {
				ocPort = config.DefaultOpenCodeProxyPt
			}
			deadline := time.Now().Add(3 * time.Second)
			for !isLoopbackOpen(ocPort, 150*time.Millisecond) && time.Now().Before(deadline) {
				time.Sleep(150 * time.Millisecond)
			}
			if isLoopbackOpen(ocPort, 150*time.Millisecond) {
				ocProxyURL = fmt.Sprintf("http://127.0.0.1:%d", ocPort)
			}
		}
		_ = os.Setenv("HTTP_PROXY", ocProxyURL)
		_ = os.Setenv("HTTPS_PROXY", ocProxyURL)
		_ = os.Setenv("http_proxy", ocProxyURL)
		_ = os.Setenv("https_proxy", ocProxyURL)
		_ = os.Setenv("ALL_PROXY", ocProxyURL)
		_ = os.Setenv("all_proxy", ocProxyURL)
		applyNoProxyEnv()
		if len(forward) == 0 {
			if gui := patcher.FindOpenCodeGUI(); gui != "" {
				cmd := exec.Command(gui,
					"--proxy-server="+ocProxyURL,
					"--proxy-bypass-list=localhost;127.0.0.1;[::1]",
				)
				cmd.Dir = filepath.Dir(gui)
				if err := cmd.Start(); err == nil {
					if cmd.Process != nil {
						_ = cmd.Process.Release()
					}
					return 0
				} else {
					_, _ = fmt.Fprintf(os.Stderr, "[WARN] Не удалось запустить OpenCode GUI (%s): %v\n", gui, err)
				}
			}
		}
		if cli := patcher.FindOpenCodeCLI(); cli != "" {
			cmd := exec.Command(cli, forward...)
			cmd.Stdin = os.Stdin
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
			if err := cmd.Run(); err != nil {
				_, _ = fmt.Fprintf(os.Stderr, "[ERR] Ошибка запуска OpenCode CLI (%s): %v\n", cli, err)
				return 1
			}
			return 0
		}
		_, _ = fmt.Fprintln(os.Stderr, "[ERR] OpenCode не найден")
		return 3

	case "claude":
		cmd := exec.Command("cmd.exe", "/c", "start", "", "Claude:")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: win.CREATE_NO_WINDOW}
		if err := cmd.Start(); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "[ERR] Не удалось запустить Claude Desktop: %v\n", err)
			return 4
		}
		return 0
	}
	_, _ = fmt.Fprintf(os.Stderr, "[ERR] Неизвестная цель запуска: %q\n", target)
	return 2
}

func trayArgs(replace bool) []string {
	if replace {
		return []string{"--tray", "--replace"}
	}
	return []string{"--tray"}
}

type trayProxyStartOps struct {
	isLoopbackOpen   func(port int, timeout time.Duration) bool
	isElevated       func() bool
	elevatedBinPath  func() string
	isAdminProtected func(path string) bool
	filesMatch       func(a, b string) bool
	launchElevated   func(exe string, args ...string) error
	startTray        func(exe string, args ...string) error
}

func startHiddenTrayProcess(exe string, args ...string) error {
	cmd := exec.Command(exe, args...)
	cmd.Dir = filepath.Dir(exe)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: win.CREATE_NO_WINDOW}
	return cmd.Start()
}

type setupVPNOps struct {
	isElevated               func() bool
	verifySameUser           func() error
	ensureElevatedBinaryCopy func(srcExe string) (string, error)
	setElevatedTrayAutostart func(exePath string) error
	startTray                func(exe string, args ...string) error
}

func defaultSetupVPNOps() setupVPNOps {
	return setupVPNOps{
		isElevated:               patcher.IsProcessElevated,
		verifySameUser:           patcher.VerifySameInteractiveUser,
		ensureElevatedBinaryCopy: patcher.EnsureElevatedBinaryCopy,
		setElevatedTrayAutostart: patcher.SetElevatedTrayAutostart,
		startTray:                startHiddenTrayProcess,
	}
}

func runSetupVPN(selfExe string, registerAutostart bool) int {
	return runSetupVPNWith(selfExe, registerAutostart, defaultSetupVPNOps())
}

func runSetupVPNWith(selfExe string, registerAutostart bool, ops setupVPNOps) int {
	if ops.isElevated == nil || !ops.isElevated() {
		return setupVPNExitNotElevated
	}
	if ops.verifySameUser == nil || ops.verifySameUser() != nil {
		return setupVPNExitOTSMismatch
	}
	if ops.ensureElevatedBinaryCopy == nil {
		return setupVPNExitCopyFailed
	}
	elevExe, err := ops.ensureElevatedBinaryCopy(selfExe)
	if err != nil || strings.TrimSpace(elevExe) == "" {
		return setupVPNExitCopyFailed
	}
	var autostartErr error
	if registerAutostart {
		if ops.setElevatedTrayAutostart == nil {
			autostartErr = fmt.Errorf("elevated autostart handler unavailable")
		} else {
			autostartErr = ops.setElevatedTrayAutostart(elevExe)
		}
	}
	if ops.startTray == nil {
		return setupVPNExitTrayStartFailed
	}
	if err := ops.startTray(elevExe, "--tray", "--replace"); err != nil {
		return setupVPNExitTrayStartFailed
	}
	if registerAutostart && autostartErr != nil {
		return setupVPNExitAutostartWarn
	}
	return setupVPNExitOK
}

type cleanupElevatedOps struct {
	isElevated              func() bool
	verifySameUser          func() error
	stopElevatedTray        func() int
	removeElevatedAutostart func() error
	cleanupProgramDataPAC   func() (int, error)
	elevatedInstallDir      func() string
	removeAll               func(path string) error
	scheduleSelfCleanup     func(cleanupTempExe, selfExe, dataDir string, pendingSelfDelete bool)
	sleep                   func(time.Duration)
}

func defaultCleanupElevatedOps() cleanupElevatedOps {
	return cleanupElevatedOps{
		isElevated:              patcher.IsProcessElevated,
		verifySameUser:          patcher.VerifySameInteractiveUser,
		stopElevatedTray:        func() int { return patcher.StopGravProxyTrayProcesses("") },
		removeElevatedAutostart: patcher.RemoveElevatedTrayAutostart,
		cleanupProgramDataPAC:   patcher.CleanupProgramDataBrowserPACFlags,
		elevatedInstallDir:      patcher.ElevatedInstallDir,
		removeAll:               os.RemoveAll,
		scheduleSelfCleanup:     scheduleSelfCleanup,
		sleep:                   time.Sleep,
	}
}

func runCleanupElevated(selfExe string) int {
	return runCleanupElevatedWith(selfExe, defaultCleanupElevatedOps())
}

func runCleanupElevatedWith(selfExe string, ops cleanupElevatedOps) int {
	if ops.isElevated == nil || !ops.isElevated() {
		return cleanupElevExitNotElevated
	}
	if ops.verifySameUser == nil || ops.verifySameUser() != nil {
		return cleanupElevExitOTSMismatch
	}
	sleep := ops.sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	removeAll := ops.removeAll
	if removeAll == nil {
		removeAll = os.RemoveAll
	}
	if ops.stopElevatedTray != nil {
		if stopped := ops.stopElevatedTray(); stopped > 0 {
			sleep(250 * time.Millisecond)
		}
	}

	hadErr := false
	if ops.removeElevatedAutostart == nil || ops.removeElevatedAutostart() != nil {
		hadErr = true
	}
	if ops.cleanupProgramDataPAC == nil {
		hadErr = true
	} else if _, err := ops.cleanupProgramDataPAC(); err != nil {
		hadErr = true
	}

	if ops.elevatedInstallDir == nil {
		hadErr = true
	} else if elevDir := strings.TrimSpace(ops.elevatedInstallDir()); elevDir != "" {
		if _, statErr := os.Lstat(elevDir); statErr == nil {
			if !isSafeCleanupDir(elevDir) {
				hadErr = true
			} else if isInsideDir(selfExe, elevDir) {
				if wd, wdErr := os.Getwd(); wdErr == nil && isInsideDir(wd, elevDir) {
					_ = os.Chdir(os.TempDir())
				}
				if entries, rErr := os.ReadDir(elevDir); rErr == nil {
					for _, ent := range entries {
						p := filepath.Join(elevDir, ent.Name())
						if isInsideDir(selfExe, p) {
							continue
						}
						if err := removeAll(p); err != nil {
							hadErr = true
						}
					}
				} else {
					hadErr = true
				}
				if ops.scheduleSelfCleanup != nil {
					ops.scheduleSelfCleanup("", selfExe, elevDir, true)
				} else {
					hadErr = true
				}
			} else {
				if wd, wdErr := os.Getwd(); wdErr == nil && isInsideDir(wd, elevDir) {
					_ = os.Chdir(os.TempDir())
				}
				var rmErr error
				for i := 0; i < 5; i++ {
					rmErr = removeAll(elevDir)
					if rmErr == nil {
						break
					}
					if i < 4 {
						sleep(200 * time.Millisecond)
					}
				}
				if rmErr != nil {
					hadErr = true
				}
			}
		} else if !os.IsNotExist(statErr) {
			hadErr = true
		}
	}

	if hadErr {
		return cleanupElevExitFailed
	}
	return cleanupElevExitOK
}

type elevatedUninstallCleanupOps struct {
	elevatedInstallDir func() string
	elevatedBinPath    func() string
	fileExists         func(path string) bool
	launchElevatedWait func(exe string, timeout time.Duration, args ...string) (uint32, error)
}

func defaultElevatedUninstallCleanupOps() elevatedUninstallCleanupOps {
	return elevatedUninstallCleanupOps{
		elevatedInstallDir: patcher.ElevatedInstallDir,
		elevatedBinPath:    patcher.ElevatedBinaryPath,
		fileExists: func(path string) bool {
			st, err := os.Stat(path)
			return err == nil && !st.IsDir()
		},
		launchElevatedWait: patcher.LaunchElevatedWait,
	}
}

func formatCleanupElevatedExitError(code uint32) error {
	switch code {
	case cleanupElevExitNotElevated:
		return fmt.Errorf("помощник очистки не получил права администратора (код %d)", code)
	case cleanupElevExitOTSMismatch:
		return fmt.Errorf("учётная запись администратора UAC отличается от текущего пользователя Windows (OTS UAC, код %d)", code)
	case cleanupElevExitFailed:
		return fmt.Errorf("не удалось полностью очистить защищённые системные элементы GravProxy (код %d)", code)
	default:
		return fmt.Errorf("ошибка очистки с правами администратора (код %d)", code)
	}
}

func runElevatedUninstallCleanup(selfExe string) (uint32, error) {
	return runElevatedUninstallCleanupWith(selfExe, defaultElevatedUninstallCleanupOps())
}

func runElevatedUninstallCleanupWith(selfExe string, ops elevatedUninstallCleanupOps) (uint32, error) {
	trimmedSelf := strings.TrimSpace(selfExe)
	elevDir := ""
	if ops.elevatedInstallDir != nil {
		elevDir = strings.TrimSpace(ops.elevatedInstallDir())
	}
	// Prefer selfExe outside Program Files so the elevated helper can delete ElevatedInstallDir synchronously.
	targetBin := ""
	if trimmedSelf != "" && (elevDir == "" || !isInsideDir(trimmedSelf, elevDir)) {
		targetBin = trimmedSelf
	} else {
		if ops.elevatedBinPath != nil {
			if elevBin := strings.TrimSpace(ops.elevatedBinPath()); elevBin != "" && (ops.fileExists == nil || ops.fileExists(elevBin)) {
				targetBin = elevBin
			}
		}
		if targetBin == "" {
			targetBin = trimmedSelf
		}
	}
	if targetBin == "" {
		return 0, fmt.Errorf("не удалось определить путь к GravProxy.exe")
	}
	if ops.launchElevatedWait == nil {
		return 0, fmt.Errorf("elevation launcher unavailable")
	}
	exitCode, err := ops.launchElevatedWait(targetBin, 30*time.Second, "--cleanup-elevated")
	if err != nil {
		return 0, err
	}
	if exitCode != cleanupElevExitOK {
		return exitCode, formatCleanupElevatedExitError(exitCode)
	}
	return exitCode, nil
}

type elevatedVPNSetupOps struct {
	elevatedBinPath    func() string
	fileExists         func(path string) bool
	isAdminProtected   func(path string) bool
	filesMatch         func(a, b string) bool
	launchElevatedWait func(exe string, timeout time.Duration, args ...string) (uint32, error)
	isLoopbackOpen     func(port int, timeout time.Duration) bool
	readyTimeout       time.Duration
	pollInterval       time.Duration
}

func defaultElevatedVPNSetupOps() elevatedVPNSetupOps {
	return elevatedVPNSetupOps{
		elevatedBinPath: patcher.ElevatedBinaryPath,
		fileExists: func(path string) bool {
			st, err := os.Stat(path)
			return err == nil && !st.IsDir()
		},
		isAdminProtected:   patcher.IsAdminProtectedPath,
		filesMatch:         filesMatchSHA256,
		launchElevatedWait: patcher.LaunchElevatedWait,
		isLoopbackOpen:     isLoopbackOpen,
	}
}

func formatSetupVPNExitError(code uint32) error {
	switch code {
	case setupVPNExitNotElevated:
		return fmt.Errorf("помощник настройки VPN не получил права администратора (код %d)", code)
	case setupVPNExitOTSMismatch:
		return fmt.Errorf("учётная запись администратора UAC отличается от текущего пользователя Windows (OTS UAC, код %d)", code)
	case setupVPNExitCopyFailed:
		return fmt.Errorf("не удалось установить защищённую копию GravProxy в Program Files (код %d)", code)
	case setupVPNExitTrayStartFailed:
		return fmt.Errorf("не удалось запустить службу трея GravProxy с правами администратора (код %d)", code)
	default:
		return fmt.Errorf("ошибка настройки TUN VPN с правами администратора (код %d)", code)
	}
}

func runElevatedVPNSetup(selfExe string, registerAutostart bool, proxyPort, pacPort int) (bool, uint32, error) {
	return runElevatedVPNSetupWith(selfExe, registerAutostart, proxyPort, pacPort, defaultElevatedVPNSetupOps())
}

func runElevatedVPNSetupWith(selfExe string, registerAutostart bool, proxyPort, pacPort int, ops elevatedVPNSetupOps) (bool, uint32, error) {
	targetBin := strings.TrimSpace(selfExe)
	if ops.elevatedBinPath != nil && ops.isAdminProtected != nil && ops.filesMatch != nil {
		if elevBin := strings.TrimSpace(ops.elevatedBinPath()); elevBin != "" &&
			(ops.fileExists == nil || ops.fileExists(elevBin)) &&
			ops.isAdminProtected(elevBin) &&
			ops.filesMatch(selfExe, elevBin) {
			targetBin = elevBin
		}
	}
	if targetBin == "" {
		return false, 0, fmt.Errorf("не удалось определить путь к GravProxy.exe")
	}
	if ops.launchElevatedWait == nil {
		return false, 0, fmt.Errorf("elevation launcher unavailable")
	}

	args := []string{"--setup-vpn"}
	if !registerAutostart {
		args = append(args, "--no-autostart")
	}
	exitCode, err := ops.launchElevatedWait(targetBin, 30*time.Second, args...)
	if err != nil {
		return false, 0, err
	}
	if exitCode != setupVPNExitOK && exitCode != setupVPNExitAutostartWarn {
		return false, exitCode, formatSetupVPNExitError(exitCode)
	}

	if ops.isLoopbackOpen == nil {
		return false, exitCode, nil
	}
	readyTimeout := ops.readyTimeout
	if readyTimeout <= 0 {
		readyTimeout = 25 * time.Second
	}
	pollInterval := ops.pollInterval
	if pollInterval <= 0 {
		pollInterval = 250 * time.Millisecond
	}
	deadline := time.Now().Add(readyTimeout)
	for time.Now().Before(deadline) {
		if ops.isLoopbackOpen(proxyPort, 200*time.Millisecond) {
			if pacPort > 0 {
				pacDeadline := time.Now().Add(3 * time.Second)
				for time.Now().Before(pacDeadline) {
					if ops.isLoopbackOpen(pacPort, 150*time.Millisecond) {
						break
					}
					time.Sleep(150 * time.Millisecond)
				}
			}
			return true, exitCode, nil
		}
		time.Sleep(pollInterval)
	}
	return ops.isLoopbackOpen(proxyPort, 300*time.Millisecond), exitCode, nil
}

func defaultTrayProxyStartOps() trayProxyStartOps {
	return trayProxyStartOps{
		isLoopbackOpen:   isLoopbackOpen,
		isElevated:       patcher.IsProcessElevated,
		elevatedBinPath:  patcher.ElevatedBinaryPath,
		isAdminProtected: patcher.IsAdminProtectedPath,
		filesMatch:       filesMatchSHA256,
		launchElevated:   patcher.LaunchElevated,
		startTray:        startHiddenTrayProcess,
	}
}

func fileSHA256(path string) ([32]byte, error) {
	var zero [32]byte
	f, err := os.Open(path)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return zero, err
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

func filesMatchSHA256(a, b string) bool {
	ca := filepath.Clean(strings.TrimSpace(a))
	cb := filepath.Clean(strings.TrimSpace(b))
	if ca == "" || ca == "." || cb == "" || cb == "." {
		return false
	}
	if strings.EqualFold(ca, cb) {
		return true
	}
	sa, err := fileSHA256(ca)
	if err != nil {
		return false
	}
	sb, err := fileSHA256(cb)
	if err != nil {
		return false
	}
	return sa == sb
}

func ensureElevatedTrayProxyUp(selfExe, dataDir string, proxyPort, pacPort int) bool {
	return ensureElevatedTrayProxyUpWithReplace(selfExe, dataDir, proxyPort, pacPort, false)
}

func ensureElevatedTrayProxyUpWithReplace(selfExe, dataDir string, proxyPort, pacPort int, replace bool) bool {
	return ensureElevatedTrayProxyUpWithReplaceOps(selfExe, dataDir, proxyPort, pacPort, replace, defaultTrayProxyStartOps())
}

func ensureElevatedTrayProxyUpWithReplaceOps(selfExe, dataDir string, proxyPort, pacPort int, replace bool, ops trayProxyStartOps) bool {
	if !replace && ops.isLoopbackOpen(proxyPort, 250*time.Millisecond) {
		return true
	}
	trayBin := ""
	if elevBin := ops.elevatedBinPath(); elevBin != "" && ops.isAdminProtected(elevBin) {
		trayBin = elevBin
	} else if ops.isAdminProtected(selfExe) {
		trayBin = selfExe
	}
	if trayBin == "" {
		return false
	}
	if err := ops.launchElevated(trayBin, trayArgs(replace)...); err != nil {
		return false
	}
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		if ops.isLoopbackOpen(proxyPort, 200*time.Millisecond) {
			if pacPort > 0 {
				pacDeadline := time.Now().Add(3 * time.Second)
				for time.Now().Before(pacDeadline) {
					if ops.isLoopbackOpen(pacPort, 150*time.Millisecond) {
						break
					}
					time.Sleep(150 * time.Millisecond)
				}
			}
			return true
		}
		time.Sleep(250 * time.Millisecond)
	}
	return ops.isLoopbackOpen(proxyPort, 300*time.Millisecond)
}

func ensureTrayProxyUp(selfExe, dataDir string, proxyPort int) bool {
	return ensureTrayProxyUpWaitWithReplace(selfExe, dataDir, proxyPort, 0, 6*time.Second, false)
}

func ensureTrayProxyUpWait(selfExe, dataDir string, proxyPort, pacPort int, maxWait time.Duration) bool {
	return ensureTrayProxyUpWaitWithReplace(selfExe, dataDir, proxyPort, pacPort, maxWait, false)
}

func ensureTrayProxyUpWaitWithReplace(selfExe, dataDir string, proxyPort, pacPort int, maxWait time.Duration, replace bool) bool {
	return ensureTrayProxyUpWaitWithReplaceOps(selfExe, dataDir, proxyPort, pacPort, maxWait, replace, defaultTrayProxyStartOps())
}

func ensureTrayProxyUpWaitWithReplaceOps(selfExe, dataDir string, proxyPort, pacPort int, maxWait time.Duration, replace bool, ops trayProxyStartOps) bool {
	if !replace && ops.isLoopbackOpen(proxyPort, 250*time.Millisecond) {
		return true
	}
	var trayBin string
	if ops.isElevated() {
		if ops.isAdminProtected(selfExe) {
			trayBin = selfExe
		} else if elevBin := ops.elevatedBinPath(); elevBin != "" && ops.isAdminProtected(elevBin) && ops.filesMatch(selfExe, elevBin) {
			trayBin = elevBin
		} else {
			return false
		}
	} else {
		trayBin = filepath.Join(dataDir, "GravProxy.exe")
		if _, err := os.Stat(trayBin); err != nil {
			trayBin = selfExe
		}
	}
	if err := ops.startTray(trayBin, trayArgs(replace)...); err != nil {
		return false
	}
	if maxWait <= 0 {
		maxWait = 6 * time.Second
	}
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		if ops.isLoopbackOpen(proxyPort, 200*time.Millisecond) {
			if pacPort > 0 {
				pacDeadline := time.Now().Add(3 * time.Second)
				for time.Now().Before(pacDeadline) {
					if ops.isLoopbackOpen(pacPort, 150*time.Millisecond) {
						break
					}
					time.Sleep(150 * time.Millisecond)
				}
			}
			return true
		}
		time.Sleep(250 * time.Millisecond)
	}
	return ops.isLoopbackOpen(proxyPort, 300*time.Millisecond)
}

type cliCommand struct {
	name       string
	showHelp   bool
	installReq InstallRequest
}

func parseCLIPACMode(val string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(val))
	if v == "browser" || v == "system" {
		return v, nil
	}
	return "", fmt.Errorf("invalid --pac-mode=%q (want browser or system)", val)
}

func parseCLIVPNMode(val string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(val))
	if v == engine.VPNModeRUBlocked || v == engine.VPNModeGlobal {
		return v, nil
	}
	return "", fmt.Errorf("invalid --vpn-mode=%q (want %s or %s)", val, engine.VPNModeRUBlocked, engine.VPNModeGlobal)
}

func parseCLIArgs(args []string, cfg config.Config) (cliCommand, error) {
	sub := "status"
	if len(args) > 0 {
		sub = strings.ToLower(strings.TrimSpace(args[0]))
	}
	switch sub {
	case "--help", "-h", "help":
		return cliCommand{showHelp: true}, nil

	case "status", "smartdns-test", "test", "uninstall":
		if len(args) > 1 {
			return cliCommand{}, fmt.Errorf("unknown flag %q for %s", args[1], sub)
		}
		return cliCommand{name: sub}, nil

	case "repatch":
		req := InstallRequest{
			Tray:                   cfg.Components.Tray,
			Antigravity:            cfg.Components.Antigravity,
			AntigravityLaunchPath:  cfg.AntigravityLaunchPath,
			AntigravityAutoConfirm: cfg.AntigravityAutoConfirm,
			BrowserPAC:             cfg.Components.BrowserPAC,
			YouTubePAC:             cfg.Components.YouTubePAC,
			VPNTun:                 cfg.Components.VPNTun,
			VPNMode:                cfg.VPNMode,
			PACMode:                cfg.PACMode,
			OpenCode:               cfg.Components.OpenCode,
			ClaudeDesktop:          cfg.Components.ClaudeDesktop,
			ClaudeBaseURL:          cfg.ClaudeBaseURL,
			ClaudeScheme:           cfg.ClaudeAuthScheme,
		}
		for _, a := range args[1:] {
			switch {
			case strings.HasPrefix(a, "--pac-mode="):
				pm, err := parseCLIPACMode(strings.TrimPrefix(a, "--pac-mode="))
				if err != nil {
					return cliCommand{}, err
				}
				req.PACMode = pm
			case a == "--youtube-pac":
				req.YouTubePAC = true
			case a == "--no-youtube-pac":
				req.YouTubePAC = false
			case a == "--browser-pac":
				req.BrowserPAC = true
			case a == "--no-browser-pac":
				req.BrowserPAC = false
			case a == "--antigravity":
				req.Antigravity = true
			case a == "--no-antigravity":
				req.Antigravity = false
			case strings.HasPrefix(a, "--ag-launch-path="):
				req.AntigravityLaunchPath = strings.TrimPrefix(a, "--ag-launch-path=")
				req.AntigravityLaunchPathSet = true
			case a == "--ag-auto-confirm":
				req.AntigravityAutoConfirm = true
				req.AntigravityAutoConfirmSet = true
			case a == "--no-ag-auto-confirm":
				req.AntigravityAutoConfirm = false
				req.AntigravityAutoConfirmSet = true
			case a == "--opencode":
				req.OpenCode = true
			case a == "--no-opencode":
				req.OpenCode = false
			case a == "--claude":
				req.ClaudeDesktop = true
			case a == "--no-claude":
				req.ClaudeDesktop = false
			case a == "--vpn-tun":
				req.VPNTun = true
			case a == "--no-vpn-tun":
				req.VPNTun = false
			case strings.HasPrefix(a, "--vpn-mode="):
				vm, err := parseCLIVPNMode(strings.TrimPrefix(a, "--vpn-mode="))
				if err != nil {
					return cliCommand{}, err
				}
				req.VPNTun = true
				req.VPNMode = vm
			default:
				return cliCommand{}, fmt.Errorf("unknown flag %q for repatch", a)
			}
		}
		return cliCommand{name: "repatch", installReq: req}, nil

	case "install":
		selectedRaw := ""
		if cfg.PinnedNode {
			selectedRaw = cfg.EndpointURL
		}
		req := InstallRequest{
			Mode:                   cfg.Mode,
			EndpointInput:          cfg.EndpointURL,
			SubscriptionURL:        cfg.SubscriptionURL,
			SelectedNodeRaw:        selectedRaw,
			PinnedNode:             cfg.PinnedNode,
			SmartDNSURL:            cfg.SmartDNSURL,
			Tray:                   cfg.Components.Tray,
			Antigravity:            cfg.Components.Antigravity,
			AntigravityLaunchPath:  cfg.AntigravityLaunchPath,
			AntigravityAutoConfirm: cfg.AntigravityAutoConfirm,
			BrowserPAC:             cfg.Components.BrowserPAC,
			YouTubePAC:             cfg.Components.YouTubePAC,
			VPNTun:                 cfg.Components.VPNTun,
			VPNMode:                cfg.VPNMode,
			PACMode:                cfg.PACMode,
			OpenCode:               cfg.Components.OpenCode,
			ClaudeDesktop:          cfg.Components.ClaudeDesktop,
			ClaudeBaseURL:          cfg.ClaudeBaseURL,
			ClaudeScheme:           cfg.ClaudeAuthScheme,
		}
		for _, a := range args[1:] {
			switch {
			case a == "--smartdns":
				req.Mode = "smartdns"
			case strings.HasPrefix(a, "--smartdns-url="):
				req.Mode = "smartdns"
				req.SmartDNSURL = strings.TrimPrefix(a, "--smartdns-url=")
			case strings.HasPrefix(a, "--pac-mode="):
				pm, err := parseCLIPACMode(strings.TrimPrefix(a, "--pac-mode="))
				if err != nil {
					return cliCommand{}, err
				}
				req.PACMode = pm
			case a == "--tray":
				req.Tray = true
			case a == "--no-tray":
				req.Tray = false
			case a == "--antigravity":
				req.Antigravity = true
			case a == "--no-antigravity":
				req.Antigravity = false
			case strings.HasPrefix(a, "--ag-launch-path="):
				req.AntigravityLaunchPath = strings.TrimPrefix(a, "--ag-launch-path=")
				req.AntigravityLaunchPathSet = true
			case a == "--ag-auto-confirm":
				req.AntigravityAutoConfirm = true
				req.AntigravityAutoConfirmSet = true
			case a == "--no-ag-auto-confirm":
				req.AntigravityAutoConfirm = false
				req.AntigravityAutoConfirmSet = true
			case a == "--browser-pac":
				req.BrowserPAC = true
			case a == "--no-browser-pac":
				req.BrowserPAC = false
			case a == "--opencode":
				req.OpenCode = true
			case a == "--no-opencode":
				req.OpenCode = false
			case a == "--claude":
				req.ClaudeDesktop = true
			case a == "--no-claude":
				req.ClaudeDesktop = false
			case a == "--youtube-pac":
				req.YouTubePAC = true
			case a == "--no-youtube-pac":
				req.YouTubePAC = false
			case a == "--vpn-tun":
				req.VPNTun = true
			case a == "--no-vpn-tun":
				req.VPNTun = false
			case strings.HasPrefix(a, "--vpn-mode="):
				vm, err := parseCLIVPNMode(strings.TrimPrefix(a, "--vpn-mode="))
				if err != nil {
					return cliCommand{}, err
				}
				req.VPNTun = true
				req.VPNMode = vm
			case a == "--unpin":
				req.PinnedNode = false
				req.SelectedNodeRaw = ""
			default:
				return cliCommand{}, fmt.Errorf("unknown flag %q for install", a)
			}
		}
		return cliCommand{name: "install", installReq: req}, nil

	default:
		return cliCommand{}, fmt.Errorf("unknown command %q", args[0])
	}
}

func runCLI(selfExe string, args []string) int {
	return runCLIWithCode(selfExe, args, os.Stdout, os.Stderr)
}

func runCLIWithCode(selfExe string, args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	cfg, dataDir, _ := config.Load()
	cmd, err := parseCLIArgs(args, cfg)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%v\n%s", err, cliUsage)
		return 2
	}
	if cmd.showHelp {
		_, _ = io.WriteString(stdout, cliUsage)
		return 0
	}

	switch cmd.name {
	case "status":
		pOpen := isLoopbackOpen(cfg.ProxyPort, 250*time.Millisecond)
		pacOpen := isLoopbackOpen(cfg.PACPort, 250*time.Millisecond)
		_, _ = fmt.Fprintf(stdout, "GravProxy v%s\n", config.AppVersion)
		_, _ = fmt.Fprintf(stdout, "DataDir:   %s\n", dataDir)
		_, _ = fmt.Fprintf(stdout, "Mode:      %s\n", cfg.Mode)
		_, _ = fmt.Fprintf(stdout, "VPN TUN:   %v (mode=%s, admin=%v)\n", cfg.Components.VPNTun, cfg.VPNMode, patcher.IsProcessElevated())
		_, _ = fmt.Fprintf(stdout, "Port %d: %v | PAC %d: %v\n", cfg.ProxyPort, pOpen, cfg.PACPort, pacOpen)
		agRoots := patcher.FindAntigravityRoots()
		_, _ = fmt.Fprintf(stdout, "AG roots:  %v\n", agRoots)
		_, _ = fmt.Fprintf(stdout, "AG IDE:    %s\n", patcher.FindAntigravityIDEExe(agRoots))
		_, _ = fmt.Fprintf(stdout, "AG CLI:    %s\n", patcher.FindAntigravityCLI())
		if cfg.AntigravityLaunchPath != "" {
			if lt, ltErr := patcher.ResolveAntigravityLaunchTarget(cfg.AntigravityLaunchPath, false, agRoots); ltErr == nil {
				_, _ = fmt.Fprintf(stdout, "AG launch: %s -> %s (wrapper=%v, auto1=%v)\n", cfg.AntigravityLaunchPath, lt.ExePath, lt.IsWrapper, cfg.AntigravityAutoConfirm)
			} else {
				_, _ = fmt.Fprintf(stdout, "AG launch: %s (ERR: %v)\n", cfg.AntigravityLaunchPath, ltErr)
			}
		} else {
			_, _ = fmt.Fprintf(stdout, "AG launch: auto (auto1=%v)\n", cfg.AntigravityAutoConfirm)
		}
		_, _ = fmt.Fprintf(stdout, "OC CLI:    %s\n", patcher.FindOpenCodeCLI())
		return 0

	case "smartdns-test":
		ctx, cancel := context.WithTimeout(context.Background(), 22*time.Second)
		defer cancel()
		cands := make([]happ.Endpoint, 0, len(happ.SmartDNSPresets()))
		for _, pr := range happ.SmartDNSPresets() {
			if ep, ok := happ.ParseSmartDNSURL(pr.URL); ok {
				cands = append(cands, ep)
			}
		}
		res, err := engine.ProbeSmartDNS(ctx, cands)
		if err != nil {
			_, _ = fmt.Fprintf(stdout, "FAIL: %v\n", err)
			return 1
		}
		_, working := summarizeSmartDNSProbe(res)
		for _, r := range res {
			_, _ = fmt.Fprintf(stdout, "%-12s score=%d ag=%v nb=%v gem=%v anth=%v ms=%d err=%s\n",
				r.Name, r.Score, r.AgOk, r.NotebookOk, r.GeminiOk, r.AnthOk, r.LatencyMs, r.Error)
		}
		_, _ = fmt.Fprintf(stdout, "Working=%d/%d\n", working, len(res))
		if working == 0 {
			return 1
		}
		return 0

	case "test":
		if !isLoopbackOpen(cfg.ProxyPort, 300*time.Millisecond) {
			_, _ = fmt.Fprintf(stdout, "FAIL: port 127.0.0.1:%d is closed\n", cfg.ProxyPort)
			return 1
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		items := engine.TestConnectivity(ctx, fmt.Sprintf("http://127.0.0.1:%d", cfg.ProxyPort), cfg.Mode == "smartdns")
		failed := 0
		for _, it := range items {
			st := "FAIL"
			if it.OK {
				st = "OK"
			} else if it.Optional {
				st = "SKIP"
			} else {
				failed++
			}
			_, _ = fmt.Fprintf(stdout, "[%s] %-24s %s (%d ms)\n", st, it.Name, it.Detail, it.LatencyMs)
		}
		if failed > 0 {
			return 1
		}
		return 0

	case "repatch":
		app := NewApp(selfExe)
		app.logFn = func(s string) { _, _ = fmt.Fprintln(stdout, s) }
		res := app.Repatch(cmd.installReq)
		if !res.OK {
			return 1
		}
		return 0

	case "install":
		app := NewApp(selfExe)
		app.logFn = func(s string) { _, _ = fmt.Fprintln(stdout, s) }
		res := app.Install(cmd.installReq)
		if !res.OK {
			return 1
		}
		return 0

	case "uninstall":
		app := NewApp(selfExe)
		app.logFn = func(s string) { _, _ = fmt.Fprintln(stdout, s) }
		res := app.Uninstall()
		if !res.OK {
			return 1
		}
		return 0

	default:
		_, _ = io.WriteString(stderr, cliUsage)
		return 2
	}
}

func isLoopbackOpen(port int, timeout time.Duration) bool {
	return isLoopbackOpenCtx(context.Background(), port, timeout)
}

func isLoopbackOpenCtx(ctx context.Context, port int, timeout time.Duration) bool {
	if port <= 0 {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func cleanupOldUpdateFiles(exe string) {
	cleanExe := filepath.Clean(strings.TrimSpace(exe))
	if cleanExe == "" || cleanExe == "." {
		return
	}
	dir := filepath.Dir(cleanExe)
	prefix := strings.ToLower(filepath.Base(cleanExe) + ".old.")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if strings.HasPrefix(strings.ToLower(name), prefix) {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}
