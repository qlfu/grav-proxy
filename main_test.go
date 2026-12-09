package main

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	win "golang.org/x/sys/windows"

	"github.com/qlfu/grav-proxy/internal/config"
	"github.com/qlfu/grav-proxy/internal/patcher"
)

func TestCleanupOldUpdateFilesWithBracketsInPath(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "GravProxy [1] (build) [x]")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "GravProxy [1].exe")
	keep := []string{
		exe,
		filepath.Join(dir, "config.json"),
		filepath.Join(dir, "other.exe.old.1"),
	}
	remove := []string{
		exe + ".old.123",
		exe + ".old.4567",
	}
	for _, p := range append(keep, remove...) {
		if err := os.WriteFile(p, []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	cleanupOldUpdateFiles(exe)

	for _, p := range remove {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be removed despite brackets in path", p)
		}
	}
	for _, p := range keep {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected %s to remain intact: %v", p, err)
		}
	}
}

func TestCLIUnknownCommandAndFlagsExitCode2(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())

	cases := []struct {
		name string
		args []string
	}{
		{name: "unknown subcommand", args: []string{"bogus"}},
		{name: "unknown leading flag", args: []string{"--bogus"}},
		{name: "unknown install flag", args: []string{"install", "--bogus"}},
		{name: "unknown repatch flag", args: []string{"repatch", "--bogus"}},
		{name: "unknown status flag", args: []string{"status", "--extra"}},
		{name: "invalid pac mode", args: []string{"install", "--pac-mode=invalid"}},
		{name: "invalid vpn mode", args: []string{"install", "--vpn-mode=invalid"}},
		{name: "invalid repatch pac mode", args: []string{"repatch", "--pac-mode=bogus"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := runCLIWithCode("GravProxy.exe", tc.args, &out, &errBuf)
			if code != 2 {
				t.Fatalf("args %v: expected exit code 2, got %d (stdout=%q stderr=%q)", tc.args, code, out.String(), errBuf.String())
			}
			if out.Len() != 0 {
				t.Fatalf("args %v: expected empty stdout on error, got %q", tc.args, out.String())
			}
			if !strings.Contains(errBuf.String(), "Usage:") {
				t.Fatalf("args %v: expected usage on stderr, got %q", tc.args, errBuf.String())
			}
		})
	}

	var out, errBuf bytes.Buffer
	if code := runCLIWithCode("GravProxy.exe", []string{"--help"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected --help exit 0, got %d", code)
	}
	if !strings.Contains(out.String(), "Usage:") || errBuf.Len() != 0 {
		t.Fatalf("expected usage on stdout and empty stderr, got out=%q err=%q", out.String(), errBuf.String())
	}
}

func TestParseCLIInstallPreservesComponentsAndPinnedNode(t *testing.T) {
	cfg := config.Default()
	cfg.Mode = "vless"
	cfg.EndpointURL = "vless://11111111-1111-1111-1111-111111111111@pinned.example:443#Pinned"
	cfg.SubscriptionURL = "https://sub.example/list"
	cfg.PinnedNode = true
	cfg.PACMode = "system"
	cfg.VPNMode = "global"
	cfg.Components = config.Components{
		Tray:          false,
		Antigravity:   false,
		BrowserPAC:    false,
		YouTubePAC:    true,
		VPNTun:        true,
		OpenCode:      false,
		ClaudeDesktop: true,
	}

	cmd, err := parseCLIArgs([]string{"install"}, cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	req := cmd.installReq
	if req.Tray || req.Antigravity || req.BrowserPAC || req.OpenCode {
		t.Fatalf("expected disabled components to be preserved, got %+v", req)
	}
	if !req.YouTubePAC || !req.VPNTun || !req.ClaudeDesktop {
		t.Fatalf("expected enabled components to be preserved, got %+v", req)
	}
	if !req.PinnedNode || req.SelectedNodeRaw != cfg.EndpointURL {
		t.Fatalf("expected pinned node preserved, got pinned=%v selected=%q", req.PinnedNode, req.SelectedNodeRaw)
	}
	if req.PACMode != "system" || req.VPNMode != "global" {
		t.Fatalf("expected PACMode=system VPNMode=global preserved, got %q / %q", req.PACMode, req.VPNMode)
	}

	cmd2, err := parseCLIArgs([]string{"install", "--antigravity", "--no-vpn-tun", "--unpin", "--pac-mode=browser"}, cfg)
	if err != nil {
		t.Fatalf("unexpected override error: %v", err)
	}
	req2 := cmd2.installReq
	if !req2.Antigravity || req2.VPNTun || req2.PinnedNode || req2.SelectedNodeRaw != "" || req2.PACMode != "browser" {
		t.Fatalf("expected explicit CLI overrides applied, got %+v", req2)
	}
}

func TestParseCLIRepatchPreservesVPNFields(t *testing.T) {
	cfg := config.Default()
	cfg.PACMode = "system"
	cfg.VPNMode = "global"
	cfg.Components.VPNTun = true
	cfg.Components.ClaudeDesktop = true

	cmd, err := parseCLIArgs([]string{"repatch", "--youtube-pac"}, cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cmd.installReq.VPNTun || cmd.installReq.VPNMode != "global" || !cmd.installReq.YouTubePAC || cmd.installReq.PACMode != "system" {
		t.Fatalf("unexpected repatch request: %+v", cmd.installReq)
	}
}

func uniqueTestMutexName(t *testing.T) string {
	t.Helper()
	return fmt.Sprintf(`Local\GravProxy.GUI.Init.Test.%d.%d`, os.Getpid(), time.Now().UnixNano())
}

func TestAcquireGUIInitMutexReentrancyAndRelease(t *testing.T) {
	mutexName := uniqueTestMutexName(t)
	release1 := acquireGUIInitMutexNamed(mutexName, 2*time.Second)
	release1()
	release1()
	release2 := acquireGUIInitMutexNamed(mutexName, 2*time.Second)
	release2()
}

func TestAcquireGUIInitMutexThreadAffinityAndCleanRelease(t *testing.T) {
	mutexName := uniqueTestMutexName(t)
	acquired := make(chan struct{})
	doRelease := make(chan struct{})
	released := make(chan struct{})

	go func() {
		release := acquireGUIInitMutexNamed(mutexName, 2*time.Second)
		close(acquired)
		for i := 0; i < 8; i++ {
			runtime.Gosched()
			time.Sleep(5 * time.Millisecond)
		}
		<-doRelease
		release()
		close(released)
	}()

	<-acquired

	namePtr, err := win.UTF16PtrFromString(mutexName)
	if err != nil {
		t.Fatal(err)
	}
	h, err := win.CreateMutex(nil, false, namePtr)
	if h == 0 {
		t.Fatalf("CreateMutex failed: %v", err)
	}
	defer win.CloseHandle(h)

	ev, waitErr := win.WaitForSingleObject(h, 0)
	if waitErr != nil || ev != uint32(win.WAIT_TIMEOUT) {
		t.Fatalf("expected mutex to be held by other goroutine (WAIT_TIMEOUT), got ev=0x%x err=%v", ev, waitErr)
	}

	close(doRelease)
	<-released

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ev, waitErr = win.WaitForSingleObject(h, 1000)
	if waitErr != nil || ev != win.WAIT_OBJECT_0 {
		t.Fatalf("expected clean WAIT_OBJECT_0 (not WAIT_ABANDONED) after release, got ev=0x%x err=%v", ev, waitErr)
	}
	_ = win.ReleaseMutex(h)
}

func TestAcquireGUIInitMutexGrantsCurrentUserSIDAllAccess(t *testing.T) {
	mutexName := uniqueTestMutexName(t)
	release := acquireGUIInitMutexNamed(mutexName, 2*time.Second)
	defer release()

	namePtr, err := win.UTF16PtrFromString(mutexName)
	if err != nil {
		t.Fatal(err)
	}
	const mutexAllAccess = 0x001f0001
	h, err := win.OpenMutex(win.READ_CONTROL|win.SYNCHRONIZE, false, namePtr)
	if err != nil {
		t.Fatalf("OpenMutex failed: %v", err)
	}
	defer win.CloseHandle(h)

	sd, err := win.GetSecurityInfo(h, win.SE_KERNEL_OBJECT, win.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetSecurityInfo failed: %v", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("expected non-nil mutex DACL, err=%v", err)
	}
	userSID, err := currentProcessUserSIDString()
	if err != nil {
		t.Fatal(err)
	}
	foundUserACE := false
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *win.ACCESS_ALLOWED_ACE
		if err := win.GetAce(dacl, i, &ace); err != nil || ace == nil {
			continue
		}
		if ace.Header.AceType != win.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		sid := (*win.SID)(unsafe.Pointer(&ace.SidStart))
		if strings.EqualFold(sid.String(), userSID) && (ace.Mask&mutexAllAccess) == mutexAllAccess {
			foundUserACE = true
			break
		}
	}
	if !foundUserACE {
		t.Fatalf("expected mutex DACL to grant MUTEX_ALL_ACCESS (0x%x) to current user SID %s", mutexAllAccess, userSID)
	}
}

func TestEnsureTrayProxyReplaceBypassesOpenPortShortCircuit(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	openPort := ln.Addr().(*net.TCPAddr).Port

	var elevCalls int
	var elevArgs []string
	elevOps := trayProxyStartOps{
		isLoopbackOpen:   isLoopbackOpen,
		isElevated:       func() bool { return false },
		elevatedBinPath:  func() string { return `C:\Program Files\GravProxy\GravProxy.exe` },
		isAdminProtected: func(string) bool { return true },
		filesMatch:       func(string, string) bool { return true },
		launchElevated: func(_ string, args ...string) error {
			elevCalls++
			elevArgs = append([]string(nil), args...)
			return nil
		},
	}
	if !ensureElevatedTrayProxyUpWithReplaceOps("self.exe", t.TempDir(), openPort, 0, false, elevOps) {
		t.Fatal("expected replace=false to succeed when port is already open")
	}
	if elevCalls != 0 {
		t.Fatalf("expected replace=false to short-circuit without launching, got %d calls", elevCalls)
	}
	if !ensureElevatedTrayProxyUpWithReplaceOps("self.exe", t.TempDir(), openPort, 0, true, elevOps) {
		t.Fatal("expected replace=true to succeed")
	}
	if elevCalls != 1 || !reflect.DeepEqual(elevArgs, []string{"--tray", "--replace"}) {
		t.Fatalf("expected replace=true to invoke launchElevated with [--tray --replace], got calls=%d args=%v", elevCalls, elevArgs)
	}

	var startCalls int
	var startArgs []string
	stdOps := trayProxyStartOps{
		isLoopbackOpen:   isLoopbackOpen,
		isElevated:       func() bool { return false },
		elevatedBinPath:  func() string { return "" },
		isAdminProtected: func(string) bool { return false },
		filesMatch:       func(string, string) bool { return true },
		startTray: func(_ string, args ...string) error {
			startCalls++
			startArgs = append([]string(nil), args...)
			return nil
		},
	}
	if !ensureTrayProxyUpWaitWithReplaceOps("self.exe", t.TempDir(), openPort, 0, time.Second, false, stdOps) {
		t.Fatal("expected replace=false to short-circuit when port is open")
	}
	if startCalls != 0 {
		t.Fatalf("expected replace=false not to start tray, got %d calls", startCalls)
	}
	if !ensureTrayProxyUpWaitWithReplaceOps("self.exe", t.TempDir(), openPort, 0, time.Second, true, stdOps) {
		t.Fatal("expected replace=true to launch successor tray")
	}
	if startCalls != 1 || !reflect.DeepEqual(startArgs, []string{"--tray", "--replace"}) {
		t.Fatalf("expected replace=true to invoke startTray with [--tray --replace], got calls=%d args=%v", startCalls, startArgs)
	}
}

func TestEnsureTrayProxyElevatedRefusesStaleProgramFilesCopy(t *testing.T) {
	dir := t.TempDir()
	selfExe := filepath.Join(dir, "Downloads-GravProxy.exe")
	elevBin := filepath.Join(dir, "ProgramFiles-GravProxy.exe")
	if err := os.WriteFile(selfExe, []byte("new-binary-v2"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(elevBin, []byte("old-binary-v1"), 0644); err != nil {
		t.Fatal(err)
	}

	var startedExe string
	ops := trayProxyStartOps{
		isLoopbackOpen:   func(int, time.Duration) bool { return startedExe != "" },
		isElevated:       func() bool { return true },
		elevatedBinPath:  func() string { return elevBin },
		isAdminProtected: func(p string) bool { return strings.EqualFold(filepath.Clean(p), filepath.Clean(elevBin)) },
		filesMatch:       filesMatchSHA256,
		startTray: func(exe string, _ ...string) error {
			startedExe = exe
			return nil
		},
	}

	if ok := ensureTrayProxyUpWaitWithReplaceOps(selfExe, dir, 12345, 0, 100*time.Millisecond, true, ops); ok {
		t.Fatalf("expected elevated launch to refuse outdated Program Files copy, started=%q", startedExe)
	}
	if startedExe != "" {
		t.Fatalf("expected startTray not to be invoked for stale copy, got %q", startedExe)
	}

	if err := os.WriteFile(elevBin, []byte("new-binary-v2"), 0644); err != nil {
		t.Fatal(err)
	}
	if ok := ensureTrayProxyUpWaitWithReplaceOps(selfExe, dir, 12345, 0, 100*time.Millisecond, true, ops); !ok {
		t.Fatal("expected elevated launch to succeed when Program Files copy matches selfExe")
	}
	if startedExe != elevBin {
		t.Fatalf("expected elevated launch to run matching %q, got %q", elevBin, startedExe)
	}
}

func TestApplyNoProxyEnvClearsLowercaseAndPreservesUpper(t *testing.T) {
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "*")

	applyNoProxyEnv()

	if got := os.Getenv("NO_PROXY"); got != "localhost,127.0.0.1,::1" {
		t.Fatalf("expected NO_PROXY=localhost,127.0.0.1,::1, got %q", got)
	}
	foundUpper := false
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "no_proxy=") {
			t.Fatalf("expected lowercase no_proxy to be cleared from environment, found %q", kv)
		}
		if kv == "NO_PROXY=localhost,127.0.0.1,::1" {
			foundUpper = true
		}
	}
	if !foundUpper {
		t.Fatal("expected canonical uppercase NO_PROXY entry in os.Environ()")
	}
}

func TestParseGUIArgsAndTrayArgs(t *testing.T) {
	opts, err := parseGUIArgs(nil)
	if err != nil || opts.restartTray {
		t.Fatalf("expected empty GUI args to succeed with restartTray=false, got opts=%+v err=%v", opts, err)
	}
	opts, err = parseGUIArgs([]string{"--restart-tray"})
	if err != nil || !opts.restartTray {
		t.Fatalf("expected --restart-tray to set restartTray=true, got opts=%+v err=%v", opts, err)
	}
	opts, err = parseGUIArgs([]string{" --RESTART-TRAY "})
	if err != nil || !opts.restartTray {
		t.Fatalf("expected case-insensitive --RESTART-TRAY to succeed, got opts=%+v err=%v", opts, err)
	}
	if _, err := parseGUIArgs([]string{"--unknown"}); err == nil {
		t.Fatal("expected unknown GUI arg to fail")
	}
	if _, err := parseGUIArgs([]string{"--restart-tray", "--unknown"}); err == nil {
		t.Fatal("expected mixed valid + unknown GUI args to fail")
	}
	if got := trayArgs(false); !reflect.DeepEqual(got, []string{"--tray"}) {
		t.Fatalf("trayArgs(false) = %v, want [--tray]", got)
	}
	if got := trayArgs(true); !reflect.DeepEqual(got, []string{"--tray", "--replace"}) {
		t.Fatalf("trayArgs(true) = %v, want [--tray --replace]", got)
	}
}

func TestParseSetupVPNArgsRejectsUnknownFlagsAndPaths(t *testing.T) {
	reg, err := parseSetupVPNArgs(nil)
	if err != nil || !reg {
		t.Fatalf("expected empty args -> registerAutostart=true, got reg=%v err=%v", reg, err)
	}
	reg, err = parseSetupVPNArgs([]string{"--no-autostart"})
	if err != nil || reg {
		t.Fatalf("expected --no-autostart -> registerAutostart=false, got reg=%v err=%v", reg, err)
	}
	reg, err = parseSetupVPNArgs([]string{" --NO-AUTOSTART "})
	if err != nil || reg {
		t.Fatalf("expected case-insensitive --NO-AUTOSTART -> registerAutostart=false, got reg=%v err=%v", reg, err)
	}

	rejected := [][]string{
		{`C:\evil\payload.exe`},
		{"--exe=C:\\evil.exe"},
		{"--unknown"},
		{"--no-autostart", `C:\evil\payload.exe`},
		{""},
	}
	for _, args := range rejected {
		if _, err := parseSetupVPNArgs(args); err == nil {
			t.Fatalf("expected parseSetupVPNArgs(%v) to reject arbitrary flags/paths", args)
		}
	}
}

func TestRunSetupVPNWithExitCodes(t *testing.T) {
	const (
		selfExe = `C:\Users\Test\Downloads\GravProxy.exe`
		elevExe = `C:\Program Files\GravProxy\GravProxy.exe`
	)

	t.Run("exit_0_ok_with_autostart", func(t *testing.T) {
		var copiedFrom, autostartExe, startedExe string
		var startedArgs []string
		code := runSetupVPNWith(selfExe, true, setupVPNOps{
			isElevated:     func() bool { return true },
			verifySameUser: func() error { return nil },
			ensureElevatedBinaryCopy: func(src string) (string, error) {
				copiedFrom = src
				return elevExe, nil
			},
			setElevatedTrayAutostart: func(exe string) error {
				autostartExe = exe
				return nil
			},
			startTray: func(exe string, args ...string) error {
				startedExe = exe
				startedArgs = append([]string(nil), args...)
				return nil
			},
		})
		if code != setupVPNExitOK {
			t.Fatalf("expected exit %d, got %d", setupVPNExitOK, code)
		}
		if copiedFrom != selfExe || autostartExe != elevExe || startedExe != elevExe {
			t.Fatalf("unexpected paths: copiedFrom=%q autostartExe=%q startedExe=%q", copiedFrom, autostartExe, startedExe)
		}
		if !reflect.DeepEqual(startedArgs, []string{"--tray", "--replace"}) {
			t.Fatalf("expected [--tray --replace], got %v", startedArgs)
		}
	})

	t.Run("exit_0_ok_without_autostart", func(t *testing.T) {
		autostartCalled := false
		code := runSetupVPNWith(selfExe, false, setupVPNOps{
			isElevated:               func() bool { return true },
			verifySameUser:           func() error { return nil },
			ensureElevatedBinaryCopy: func(string) (string, error) { return elevExe, nil },
			setElevatedTrayAutostart: func(string) error {
				autostartCalled = true
				return errors.New("must not run")
			},
			startTray: func(string, ...string) error { return nil },
		})
		if code != setupVPNExitOK {
			t.Fatalf("expected exit %d, got %d", setupVPNExitOK, code)
		}
		if autostartCalled {
			t.Fatal("expected setElevatedTrayAutostart not to be called when registerAutostart=false")
		}
	})

	t.Run("exit_10_autostart_warn_still_starts_tray", func(t *testing.T) {
		trayStarted := false
		code := runSetupVPNWith(selfExe, true, setupVPNOps{
			isElevated:               func() bool { return true },
			verifySameUser:           func() error { return nil },
			ensureElevatedBinaryCopy: func(string) (string, error) { return elevExe, nil },
			setElevatedTrayAutostart: func(string) error { return errors.New("schtasks denied") },
			startTray: func(string, ...string) error {
				trayStarted = true
				return nil
			},
		})
		if code != setupVPNExitAutostartWarn {
			t.Fatalf("expected exit %d, got %d", setupVPNExitAutostartWarn, code)
		}
		if !trayStarted {
			t.Fatal("expected elevated tray to start despite Task Scheduler failure")
		}
	})

	t.Run("exit_2_not_elevated", func(t *testing.T) {
		copyCalled := false
		code := runSetupVPNWith(selfExe, true, setupVPNOps{
			isElevated:               func() bool { return false },
			verifySameUser:           func() error { return nil },
			ensureElevatedBinaryCopy: func(string) (string, error) { copyCalled = true; return elevExe, nil },
			setElevatedTrayAutostart: func(string) error { return nil },
			startTray:                func(string, ...string) error { return nil },
		})
		if code != setupVPNExitNotElevated || copyCalled {
			t.Fatalf("expected exit %d without copy, got code=%d copyCalled=%v", setupVPNExitNotElevated, code, copyCalled)
		}
	})

	t.Run("exit_3_ots_mismatch", func(t *testing.T) {
		copyCalled := false
		code := runSetupVPNWith(selfExe, true, setupVPNOps{
			isElevated:               func() bool { return true },
			verifySameUser:           func() error { return errors.New("OTS UAC mismatch") },
			ensureElevatedBinaryCopy: func(string) (string, error) { copyCalled = true; return elevExe, nil },
			setElevatedTrayAutostart: func(string) error { return nil },
			startTray:                func(string, ...string) error { return nil },
		})
		if code != setupVPNExitOTSMismatch || copyCalled {
			t.Fatalf("expected exit %d without copy, got code=%d copyCalled=%v", setupVPNExitOTSMismatch, code, copyCalled)
		}
	})

	t.Run("exit_4_copy_failed", func(t *testing.T) {
		trayCalled := false
		code := runSetupVPNWith(selfExe, true, setupVPNOps{
			isElevated:               func() bool { return true },
			verifySameUser:           func() error { return nil },
			ensureElevatedBinaryCopy: func(string) (string, error) { return "", errors.New("copy denied") },
			setElevatedTrayAutostart: func(string) error { return nil },
			startTray:                func(string, ...string) error { trayCalled = true; return nil },
		})
		if code != setupVPNExitCopyFailed || trayCalled {
			t.Fatalf("expected exit %d without starting tray, got code=%d trayCalled=%v", setupVPNExitCopyFailed, code, trayCalled)
		}
	})

	t.Run("exit_5_tray_start_failed", func(t *testing.T) {
		code := runSetupVPNWith(selfExe, true, setupVPNOps{
			isElevated:               func() bool { return true },
			verifySameUser:           func() error { return nil },
			ensureElevatedBinaryCopy: func(string) (string, error) { return elevExe, nil },
			setElevatedTrayAutostart: func(string) error { return errors.New("schtasks failed") },
			startTray:                func(string, ...string) error { return errors.New("spawn failed") },
		})
		if code != setupVPNExitTrayStartFailed {
			t.Fatalf("expected exit %d when tray start fails, got %d", setupVPNExitTrayStartFailed, code)
		}
	})
}

func TestRunElevatedVPNSetupWith(t *testing.T) {
	dir := t.TempDir()
	selfExe := filepath.Join(dir, "Downloads-GravProxy.exe")
	elevBin := filepath.Join(dir, "ProgramFiles-GravProxy.exe")
	if err := os.WriteFile(selfExe, []byte("binary-v2"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(elevBin, []byte("binary-v2"), 0644); err != nil {
		t.Fatal(err)
	}

	t.Run("prefers_matching_program_files_binary", func(t *testing.T) {
		var launchedExe string
		var launchedArgs []string
		up, code, err := runElevatedVPNSetupWith(selfExe, true, 10808, 0, elevatedVPNSetupOps{
			elevatedBinPath:  func() string { return elevBin },
			fileExists:       func(p string) bool { _, err := os.Stat(p); return err == nil },
			isAdminProtected: func(p string) bool { return strings.EqualFold(filepath.Clean(p), filepath.Clean(elevBin)) },
			filesMatch:       filesMatchSHA256,
			launchElevatedWait: func(exe string, _ time.Duration, args ...string) (uint32, error) {
				launchedExe = exe
				launchedArgs = append([]string(nil), args...)
				return setupVPNExitOK, nil
			},
			isLoopbackOpen: func(int, time.Duration) bool { return true },
			readyTimeout:   200 * time.Millisecond,
			pollInterval:   10 * time.Millisecond,
		})
		if err != nil || !up || code != setupVPNExitOK {
			t.Fatalf("expected up=true code=0 err=nil, got up=%v code=%d err=%v", up, code, err)
		}
		if launchedExe != elevBin {
			t.Fatalf("expected matching Program Files binary %q, got %q", elevBin, launchedExe)
		}
		if !reflect.DeepEqual(launchedArgs, []string{"--setup-vpn"}) {
			t.Fatalf("expected [--setup-vpn], got %v", launchedArgs)
		}
	})

	t.Run("falls_back_to_selfExe_when_outdated_or_missing_and_propagates_no_autostart", func(t *testing.T) {
		if err := os.WriteFile(elevBin, []byte("old-binary-v1"), 0644); err != nil {
			t.Fatal(err)
		}
		var launchedExe string
		var launchedArgs []string
		up, code, err := runElevatedVPNSetupWith(selfExe, false, 10808, 0, elevatedVPNSetupOps{
			elevatedBinPath:  func() string { return elevBin },
			fileExists:       func(p string) bool { _, err := os.Stat(p); return err == nil },
			isAdminProtected: func(string) bool { return true },
			filesMatch:       filesMatchSHA256,
			launchElevatedWait: func(exe string, _ time.Duration, args ...string) (uint32, error) {
				launchedExe = exe
				launchedArgs = append([]string(nil), args...)
				return setupVPNExitOK, nil
			},
			isLoopbackOpen: func(int, time.Duration) bool { return true },
			readyTimeout:   200 * time.Millisecond,
			pollInterval:   10 * time.Millisecond,
		})
		if err != nil || !up || code != setupVPNExitOK {
			t.Fatalf("expected up=true code=0 err=nil, got up=%v code=%d err=%v", up, code, err)
		}
		if launchedExe != selfExe {
			t.Fatalf("expected selfExe %q when Program Files copy is outdated, got %q", selfExe, launchedExe)
		}
		if !reflect.DeepEqual(launchedArgs, []string{"--setup-vpn", "--no-autostart"}) {
			t.Fatalf("expected [--setup-vpn --no-autostart], got %v", launchedArgs)
		}

		missingBin := filepath.Join(dir, "missing.exe")
		launchedExe = ""
		up, _, err = runElevatedVPNSetupWith(selfExe, true, 10808, 0, elevatedVPNSetupOps{
			elevatedBinPath:  func() string { return missingBin },
			fileExists:       func(p string) bool { _, err := os.Stat(p); return err == nil },
			isAdminProtected: func(string) bool { return true },
			filesMatch:       func(string, string) bool { return true },
			launchElevatedWait: func(exe string, _ time.Duration, _ ...string) (uint32, error) {
				launchedExe = exe
				return setupVPNExitOK, nil
			},
			isLoopbackOpen: func(int, time.Duration) bool { return true },
			readyTimeout:   200 * time.Millisecond,
			pollInterval:   10 * time.Millisecond,
		})
		if err != nil || !up || launchedExe != selfExe {
			t.Fatalf("expected selfExe when elevBin missing, got up=%v exe=%q err=%v", up, launchedExe, err)
		}
	})

	t.Run("propagates_uac_cancelled_error", func(t *testing.T) {
		up, code, err := runElevatedVPNSetupWith(selfExe, true, 10808, 0, elevatedVPNSetupOps{
			elevatedBinPath:  func() string { return "" },
			isAdminProtected: func(string) bool { return false },
			filesMatch:       func(string, string) bool { return false },
			launchElevatedWait: func(string, time.Duration, ...string) (uint32, error) {
				return 0, fmt.Errorf("%w: %w", patcher.ErrUACCancelled, win.ERROR_CANCELLED)
			},
			isLoopbackOpen: func(int, time.Duration) bool { return false },
		})
		if up || code != 0 || !patcher.IsUACCancelled(err) {
			t.Fatalf("expected ErrUACCancelled propagation, got up=%v code=%d err=%v", up, code, err)
		}
	})

	t.Run("exit_10_autostart_warn_succeeds_when_proxy_opens", func(t *testing.T) {
		up, code, err := runElevatedVPNSetupWith(selfExe, true, 10808, 0, elevatedVPNSetupOps{
			elevatedBinPath:  func() string { return "" },
			isAdminProtected: func(string) bool { return false },
			filesMatch:       func(string, string) bool { return false },
			launchElevatedWait: func(string, time.Duration, ...string) (uint32, error) {
				return setupVPNExitAutostartWarn, nil
			},
			isLoopbackOpen: func(int, time.Duration) bool { return true },
			readyTimeout:   200 * time.Millisecond,
			pollInterval:   10 * time.Millisecond,
		})
		if err != nil || !up || code != setupVPNExitAutostartWarn {
			t.Fatalf("expected up=true code=10 err=nil, got up=%v code=%d err=%v", up, code, err)
		}
	})

	t.Run("fails_on_exit_codes_2_3_4_5", func(t *testing.T) {
		for _, tc := range []struct {
			code uint32
			want string
		}{
			{setupVPNExitNotElevated, "права администратора"},
			{setupVPNExitOTSMismatch, "OTS UAC"},
			{setupVPNExitCopyFailed, "Program Files"},
			{setupVPNExitTrayStartFailed, "службу трея"},
		} {
			up, gotCode, err := runElevatedVPNSetupWith(selfExe, true, 10808, 0, elevatedVPNSetupOps{
				elevatedBinPath:  func() string { return "" },
				isAdminProtected: func(string) bool { return false },
				filesMatch:       func(string, string) bool { return false },
				launchElevatedWait: func(string, time.Duration, ...string) (uint32, error) {
					return tc.code, nil
				},
				isLoopbackOpen: func(int, time.Duration) bool { return true },
			})
			if up || gotCode != tc.code || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("exit code %d: got up=%v code=%d err=%v (want substring %q)", tc.code, up, gotCode, err, tc.want)
			}
		}
	})
}

func TestParseCleanupElevatedArgsRejectsExtraArgs(t *testing.T) {
	if err := parseCleanupElevatedArgs(nil); err != nil {
		t.Fatalf("expected nil args to succeed, got %v", err)
	}
	if err := parseCleanupElevatedArgs([]string{}); err != nil {
		t.Fatalf("expected empty args to succeed, got %v", err)
	}
	rejected := [][]string{
		{"--force"},
		{"--no-autostart"},
		{`C:\evil\dir`},
		{""},
		{"--a", "--b"},
	}
	for _, args := range rejected {
		if err := parseCleanupElevatedArgs(args); err == nil {
			t.Fatalf("expected parseCleanupElevatedArgs(%v) to reject extra arguments", args)
		}
	}
}

func TestRunCleanupElevatedWithExitCodesAndAllSteps(t *testing.T) {
	noSleep := func(time.Duration) {}

	t.Run("exit_0_ok_stops_tray_cleans_task_pac_and_removes_elev_dir", func(t *testing.T) {
		elevDir := filepath.Join(t.TempDir(), "ProgramFilesGravProxy")
		subDir := filepath.Join(elevDir, ".staging")
		if err := os.MkdirAll(subDir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(elevDir, "GravProxy.exe"), []byte("MZ"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(subDir, "tmp.bin"), []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
		selfExe := filepath.Join(t.TempDir(), "GravProxy.exe")

		stopCalled, taskCalled, pacCalled, sleepCalls := false, false, false, 0
		code := runCleanupElevatedWith(selfExe, cleanupElevatedOps{
			isElevated:     func() bool { return true },
			verifySameUser: func() error { return nil },
			stopElevatedTray: func() int {
				stopCalled = true
				return 1
			},
			removeElevatedAutostart: func() error {
				taskCalled = true
				return nil
			},
			cleanupProgramDataPAC: func() (int, error) {
				pacCalled = true
				return 2, nil
			},
			elevatedInstallDir: func() string { return elevDir },
			removeAll:          os.RemoveAll,
			sleep:              func(time.Duration) { sleepCalls++ },
		})
		if code != cleanupElevExitOK {
			t.Fatalf("expected exit %d, got %d", cleanupElevExitOK, code)
		}
		if !stopCalled || !taskCalled || !pacCalled || sleepCalls != 1 {
			t.Fatalf("expected all steps + post-stop wait to run, got stop=%v task=%v pac=%v sleepCalls=%d", stopCalled, taskCalled, pacCalled, sleepCalls)
		}
		if _, err := os.Stat(elevDir); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be deleted, stat err=%v", elevDir, err)
		}
	})

	t.Run("exit_0_self_inside_elev_dir_removes_siblings_and_schedules_self_cleanup", func(t *testing.T) {
		elevDir := filepath.Join(t.TempDir(), "ProgramFilesGravProxy")
		subDir := filepath.Join(elevDir, ".staging")
		if err := os.MkdirAll(subDir, 0755); err != nil {
			t.Fatal(err)
		}
		selfExe := filepath.Join(elevDir, "GravProxy.exe")
		sibling := filepath.Join(elevDir, "old.tmp")
		if err := os.WriteFile(selfExe, []byte("MZ"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sibling, []byte("old"), 0644); err != nil {
			t.Fatal(err)
		}

		var gotTemp, gotExe, gotDir string
		var gotPending bool
		code := runCleanupElevatedWith(selfExe, cleanupElevatedOps{
			isElevated:              func() bool { return true },
			verifySameUser:          func() error { return nil },
			stopElevatedTray:        func() int { return 0 },
			removeElevatedAutostart: func() error { return nil },
			cleanupProgramDataPAC:   func() (int, error) { return 0, nil },
			elevatedInstallDir:      func() string { return elevDir },
			removeAll:               os.RemoveAll,
			scheduleSelfCleanup: func(cleanupTempExe, exe, dir string, pending bool) {
				gotTemp, gotExe, gotDir, gotPending = cleanupTempExe, exe, dir, pending
			},
			sleep: noSleep,
		})
		if code != cleanupElevExitOK {
			t.Fatalf("expected exit %d, got %d", cleanupElevExitOK, code)
		}
		if _, err := os.Stat(sibling); !os.IsNotExist(err) {
			t.Fatalf("expected sibling file %s removed", sibling)
		}
		if _, err := os.Stat(subDir); !os.IsNotExist(err) {
			t.Fatalf("expected sibling dir %s removed", subDir)
		}
		if _, err := os.Stat(selfExe); err != nil {
			t.Fatalf("expected running selfExe %s to remain for deferred cleanup: %v", selfExe, err)
		}
		if gotTemp != "" || gotExe != selfExe || gotDir != elevDir || !gotPending {
			t.Fatalf("unexpected scheduleSelfCleanup args: temp=%q exe=%q dir=%q pending=%v", gotTemp, gotExe, gotDir, gotPending)
		}
	})

	t.Run("exit_2_not_elevated_runs_nothing", func(t *testing.T) {
		ran := false
		code := runCleanupElevatedWith(`C:\Users\Test\GravProxy.exe`, cleanupElevatedOps{
			isElevated:              func() bool { return false },
			verifySameUser:          func() error { ran = true; return nil },
			stopElevatedTray:        func() int { ran = true; return 0 },
			removeElevatedAutostart: func() error { ran = true; return nil },
			cleanupProgramDataPAC:   func() (int, error) { ran = true; return 0, nil },
			elevatedInstallDir:      func() string { ran = true; return "" },
			sleep:                   noSleep,
		})
		if code != cleanupElevExitNotElevated || ran {
			t.Fatalf("expected exit %d without running cleanup, got code=%d ran=%v", cleanupElevExitNotElevated, code, ran)
		}
	})

	t.Run("exit_3_ots_mismatch_runs_nothing", func(t *testing.T) {
		ran := false
		code := runCleanupElevatedWith(`C:\Users\Test\GravProxy.exe`, cleanupElevatedOps{
			isElevated:              func() bool { return true },
			verifySameUser:          func() error { return errors.New("OTS UAC mismatch") },
			stopElevatedTray:        func() int { ran = true; return 0 },
			removeElevatedAutostart: func() error { ran = true; return nil },
			cleanupProgramDataPAC:   func() (int, error) { ran = true; return 0, nil },
			elevatedInstallDir:      func() string { ran = true; return "" },
			sleep:                   noSleep,
		})
		if code != cleanupElevExitOTSMismatch || ran {
			t.Fatalf("expected exit %d without running cleanup, got code=%d ran=%v", cleanupElevExitOTSMismatch, code, ran)
		}
	})

	t.Run("exit_4_task_failure_still_cleans_pac_and_dir", func(t *testing.T) {
		elevDir := filepath.Join(t.TempDir(), "ProgramFilesGravProxy")
		if err := os.MkdirAll(elevDir, 0755); err != nil {
			t.Fatal(err)
		}
		pacCalled := false
		code := runCleanupElevatedWith(filepath.Join(t.TempDir(), "GravProxy.exe"), cleanupElevatedOps{
			isElevated:              func() bool { return true },
			verifySameUser:          func() error { return nil },
			stopElevatedTray:        func() int { return 0 },
			removeElevatedAutostart: func() error { return errors.New("schtasks denied") },
			cleanupProgramDataPAC: func() (int, error) {
				pacCalled = true
				return 1, nil
			},
			elevatedInstallDir: func() string { return elevDir },
			removeAll:          os.RemoveAll,
			sleep:              noSleep,
		})
		if code != cleanupElevExitFailed {
			t.Fatalf("expected exit %d, got %d", cleanupElevExitFailed, code)
		}
		if !pacCalled {
			t.Fatal("expected cleanupProgramDataPAC to run despite autostart removal failure")
		}
		if _, err := os.Stat(elevDir); !os.IsNotExist(err) {
			t.Fatalf("expected elevDir %s to be deleted despite autostart removal failure", elevDir)
		}
	})

	t.Run("exit_4_pac_failure_still_removes_dir", func(t *testing.T) {
		elevDir := filepath.Join(t.TempDir(), "ProgramFilesGravProxy")
		if err := os.MkdirAll(elevDir, 0755); err != nil {
			t.Fatal(err)
		}
		taskCalled := false
		code := runCleanupElevatedWith(filepath.Join(t.TempDir(), "GravProxy.exe"), cleanupElevatedOps{
			isElevated:       func() bool { return true },
			verifySameUser:   func() error { return nil },
			stopElevatedTray: func() int { return 0 },
			removeElevatedAutostart: func() error {
				taskCalled = true
				return nil
			},
			cleanupProgramDataPAC: func() (int, error) { return 0, errors.New("shortcut locked") },
			elevatedInstallDir:    func() string { return elevDir },
			removeAll:             os.RemoveAll,
			sleep:                 noSleep,
		})
		if code != cleanupElevExitFailed {
			t.Fatalf("expected exit %d, got %d", cleanupElevExitFailed, code)
		}
		if !taskCalled {
			t.Fatal("expected autostart removal to run")
		}
		if _, err := os.Stat(elevDir); !os.IsNotExist(err) {
			t.Fatalf("expected elevDir %s to be deleted despite PAC shortcut failure", elevDir)
		}
	})

	t.Run("exit_4_dir_remove_failure_retries_5_times", func(t *testing.T) {
		elevDir := filepath.Join(t.TempDir(), "ProgramFilesGravProxy")
		if err := os.MkdirAll(elevDir, 0755); err != nil {
			t.Fatal(err)
		}
		rmAttempts, sleepCalls := 0, 0
		code := runCleanupElevatedWith(filepath.Join(t.TempDir(), "GravProxy.exe"), cleanupElevatedOps{
			isElevated:              func() bool { return true },
			verifySameUser:          func() error { return nil },
			stopElevatedTray:        func() int { return 0 },
			removeElevatedAutostart: func() error { return nil },
			cleanupProgramDataPAC:   func() (int, error) { return 0, nil },
			elevatedInstallDir:      func() string { return elevDir },
			removeAll: func(string) error {
				rmAttempts++
				return errors.New("file locked")
			},
			sleep: func(time.Duration) { sleepCalls++ },
		})
		if code != cleanupElevExitFailed {
			t.Fatalf("expected exit %d, got %d", cleanupElevExitFailed, code)
		}
		if rmAttempts != 5 || sleepCalls != 4 {
			t.Fatalf("expected 5 removeAll attempts with 4 sleeps, got attempts=%d sleeps=%d", rmAttempts, sleepCalls)
		}
	})
}

func TestRunElevatedUninstallCleanupWith(t *testing.T) {
	elevDir := filepath.Join(t.TempDir(), "ProgramFilesGravProxy")
	if err := os.MkdirAll(elevDir, 0755); err != nil {
		t.Fatal(err)
	}
	elevBin := filepath.Join(elevDir, "GravProxy.exe")
	if err := os.WriteFile(elevBin, []byte("MZ"), 0644); err != nil {
		t.Fatal(err)
	}
	selfOutside := filepath.Join(t.TempDir(), "GravProxy.exe")

	t.Run("prefers_selfExe_outside_program_files_over_elevated_copy", func(t *testing.T) {
		var launchedExe string
		var launchedArgs []string
		code, err := runElevatedUninstallCleanupWith(selfOutside, elevatedUninstallCleanupOps{
			elevatedInstallDir: func() string { return elevDir },
			elevatedBinPath:    func() string { return elevBin },
			fileExists:         func(p string) bool { _, err := os.Stat(p); return err == nil },
			launchElevatedWait: func(exe string, _ time.Duration, args ...string) (uint32, error) {
				launchedExe = exe
				launchedArgs = append([]string(nil), args...)
				return cleanupElevExitOK, nil
			},
		})
		if err != nil || code != cleanupElevExitOK {
			t.Fatalf("expected code=0 err=nil, got code=%d err=%v", code, err)
		}
		if launchedExe != selfOutside {
			t.Fatalf("expected selfExe outside Program Files %q, got %q", selfOutside, launchedExe)
		}
		if !reflect.DeepEqual(launchedArgs, []string{"--cleanup-elevated"}) {
			t.Fatalf("expected [--cleanup-elevated], got %v", launchedArgs)
		}
	})

	t.Run("uses_elevated_binary_when_selfExe_empty_or_inside_elev_dir", func(t *testing.T) {
		for _, selfIn := range []string{"", elevBin, filepath.Join(elevDir, "copy.exe")} {
			var launchedExe string
			code, err := runElevatedUninstallCleanupWith(selfIn, elevatedUninstallCleanupOps{
				elevatedInstallDir: func() string { return elevDir },
				elevatedBinPath:    func() string { return elevBin },
				fileExists:         func(p string) bool { _, err := os.Stat(p); return err == nil },
				launchElevatedWait: func(exe string, _ time.Duration, _ ...string) (uint32, error) {
					launchedExe = exe
					return cleanupElevExitOK, nil
				},
			})
			if err != nil || code != cleanupElevExitOK {
				t.Fatalf("selfIn=%q: expected ok, got code=%d err=%v", selfIn, code, err)
			}
			if launchedExe != elevBin {
				t.Fatalf("selfIn=%q: expected elevated binary %q, got %q", selfIn, elevBin, launchedExe)
			}
		}
	})

	t.Run("propagates_uac_cancelled_and_formats_exit_codes", func(t *testing.T) {
		code, err := runElevatedUninstallCleanupWith(selfOutside, elevatedUninstallCleanupOps{
			elevatedInstallDir: func() string { return elevDir },
			elevatedBinPath:    func() string { return elevBin },
			launchElevatedWait: func(string, time.Duration, ...string) (uint32, error) {
				return 0, fmt.Errorf("%w: %w", patcher.ErrUACCancelled, win.ERROR_CANCELLED)
			},
		})
		if code != 0 || !patcher.IsUACCancelled(err) {
			t.Fatalf("expected ErrUACCancelled propagation, got code=%d err=%v", code, err)
		}

		for _, tc := range []struct {
			code uint32
			want string
		}{
			{cleanupElevExitNotElevated, "права администратора"},
			{cleanupElevExitOTSMismatch, "OTS UAC"},
			{cleanupElevExitFailed, "защищённые системные элементы"},
		} {
			gotCode, err := runElevatedUninstallCleanupWith(selfOutside, elevatedUninstallCleanupOps{
				elevatedInstallDir: func() string { return elevDir },
				elevatedBinPath:    func() string { return elevBin },
				launchElevatedWait: func(string, time.Duration, ...string) (uint32, error) {
					return tc.code, nil
				},
			})
			if gotCode != tc.code || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("exit code %d: got code=%d err=%v (want %q)", tc.code, gotCode, err, tc.want)
			}
		}
	})
}

func TestParseCLIAGLaunchFlagsAndPreservation(t *testing.T) {
	cfg := config.Default()
	cfg.AntigravityLaunchPath = `C:\Tools\Unlock\dist`
	cfg.AntigravityAutoConfirm = false

	cmdKeep, err := parseCLIArgs([]string{"repatch"}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if cmdKeep.installReq.AntigravityLaunchPath != cfg.AntigravityLaunchPath || cmdKeep.installReq.AntigravityAutoConfirm {
		t.Fatalf("expected repatch without flags to keep cfg values, got %+v", cmdKeep.installReq)
	}

	cmdOverride, err := parseCLIArgs([]string{"install", `--ag-launch-path=C:\Other\dist`, "--ag-auto-confirm"}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if cmdOverride.installReq.AntigravityLaunchPath != `C:\Other\dist` || !cmdOverride.installReq.AntigravityLaunchPathSet || !cmdOverride.installReq.AntigravityAutoConfirm || !cmdOverride.installReq.AntigravityAutoConfirmSet {
		t.Fatalf("expected CLI overrides applied, got %+v", cmdOverride.installReq)
	}

	cmdDisableAuto, err := parseCLIArgs([]string{"repatch", "--no-ag-auto-confirm"}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if cmdDisableAuto.installReq.AntigravityAutoConfirm || !cmdDisableAuto.installReq.AntigravityAutoConfirmSet {
		t.Fatalf("expected --no-ag-auto-confirm applied, got %+v", cmdDisableAuto.installReq)
	}
}

func TestBuildAntigravityLaunchCmdWrapperAutoConfirmAndDirect(t *testing.T) {
	tmp := t.TempDir()
	helperSrc := filepath.Join(tmp, "helper.go")
	helperCode := `package main
import (
	"bufio"
	"encoding/json"
	"os"
)
func main() {
	outPath := os.Getenv("GP_TEST_OUT")
	line := ""
	sc := bufio.NewScanner(os.Stdin)
	if sc.Scan() {
		line = sc.Text()
	}
	wd, _ := os.Getwd()
	payload, _ := json.Marshal(map[string]any{
		"stdinLine": line,
		"args":      os.Args[1:],
		"cwd":       wd,
		"gravUrl":   os.Getenv("AGY_GRAVPROXY_URL"),
		"agLsProxy": os.Getenv("AG_LS_PROXY"),
		"httpsProxy": os.Getenv("HTTPS_PROXY"),
		"noProxy":   os.Getenv("NO_PROXY"),
	})
	_ = os.WriteFile(outPath, payload, 0644)
}
`
	if err := os.WriteFile(helperSrc, []byte(helperCode), 0644); err != nil {
		t.Fatal(err)
	}

	distDir := filepath.Join(tmp, "dist")
	if err := os.MkdirAll(distDir, 0755); err != nil {
		t.Fatal(err)
	}
	unlockExe := filepath.Join(distDir, "AntigravityUnlock.exe")
	if out, err := exec.Command("go", "build", "-o", unlockExe, helperSrc).CombinedOutput(); err != nil {
		t.Fatalf("failed building helper exe: %v\n%s", err, string(out))
	}

	outFile := filepath.Join(tmp, "wrapper-out.json")
	t.Setenv("GP_TEST_OUT", outFile)
	cfg := config.Default()
	cfg.AntigravityLaunchPath = distDir
	cfg.AntigravityAutoConfirm = true
	cfg.Components.Antigravity = false

	cmd, cleanup, lt, err := buildAntigravityLaunchCmd(cfg, tmp, "http://127.0.0.1:28080", false, nil, func() []string { return nil }, nil)
	if err != nil {
		t.Fatalf("buildAntigravityLaunchCmd failed: %v", err)
	}
	if !lt.IsWrapper || !strings.EqualFold(lt.ExePath, unlockExe) {
		t.Fatalf("unexpected target: %+v", lt)
	}
	if err := cmd.Start(); err != nil {
		cleanup()
		t.Fatalf("cmd.Start failed: %v", err)
	}
	cleanup()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("cmd.Wait failed: %v", err)
	}

	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("helper output missing: %v", err)
	}
	got := string(raw)
	for _, want := range []string{
		`"stdinLine":"1"`,
		`"gravUrl":"http://127.0.0.1:28080"`,
		`"agLsProxy":"http://127.0.0.1:28080"`,
		`"httpsProxy":"http://127.0.0.1:28080"`,
		`"noProxy":"localhost,127.0.0.1,::1"`,
		`"args":[]`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %s in helper output %s", want, got)
		}
	}

	// Direct Antigravity.exe passes --proxy-server and does not pipe "1"
	agDir := filepath.Join(tmp, "Antigravity")
	_ = os.MkdirAll(agDir, 0755)
	agExe := filepath.Join(agDir, "Antigravity.exe")
	rawBin, err := os.ReadFile(unlockExe)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agExe, rawBin, 0644); err != nil {
		t.Fatal(err)
	}
	outFile2 := filepath.Join(tmp, "direct-out.json")
	t.Setenv("GP_TEST_OUT", outFile2)
	cfgDirect := config.Default()
	cfgDirect.AntigravityLaunchPath = ""
	cfgDirect.Components.Antigravity = false
	cmd2, cleanup2, lt2, err := buildAntigravityLaunchCmd(cfgDirect, tmp, "http://127.0.0.1:29080", false, []string{"--new-window"}, func() []string { return []string{agDir} }, nil)
	if err != nil {
		t.Fatalf("direct buildAntigravityLaunchCmd failed: %v", err)
	}
	if lt2.IsWrapper || !strings.EqualFold(lt2.ExePath, agExe) {
		t.Fatalf("unexpected direct target: %+v", lt2)
	}
	if err := cmd2.Start(); err != nil {
		cleanup2()
		t.Fatal(err)
	}
	cleanup2()
	if err := cmd2.Wait(); err != nil {
		t.Fatal(err)
	}
	raw2, err := os.ReadFile(outFile2)
	if err != nil {
		t.Fatal(err)
	}
	got2 := string(raw2)
	for _, want := range []string{
		`"stdinLine":""`,
		`--proxy-server=http://127.0.0.1:29080`,
		`--new-window`,
	} {
		if !strings.Contains(got2, want) {
			t.Fatalf("expected %s in direct output %s", want, got2)
		}
	}
}
