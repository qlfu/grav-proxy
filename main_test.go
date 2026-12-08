package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	win "golang.org/x/sys/windows"

	"github.com/qlfu/grav-proxy/internal/config"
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
