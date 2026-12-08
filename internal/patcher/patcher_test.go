package patcher

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows"
)

func longPath(p string) string {
	ptr, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return filepath.Clean(p)
	}
	buf := make([]uint16, 1024)
	n, err := windows.GetLongPathName(ptr, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) >= len(buf) {
		return filepath.Clean(p)
	}
	return windows.UTF16ToString(buf[:n])
}

func TestAntigravityPatchAndRestoreInTemp(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	appDir := filepath.Join(tmp, "app")
	binDir := filepath.Join(appDir, "resources", "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	targetExe := filepath.Join(binDir, "language_server.exe")
	orig := []byte("HEADER__ineligible__MID__https_proxy__TAIL")
	if err := os.WriteFile(targetExe, orig, 0644); err != nil {
		t.Fatal(err)
	}

	patched, already, errs := PatchAntigravityBinaries(dataDir, []string{appDir})
	if len(errs) > 0 || patched != 1 || already != 0 {
		t.Fatalf("unexpected patch result: patched=%d already=%d errs=%v", patched, already, errs)
	}
	after, err := os.ReadFile(targetExe)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(orig) || !bytes.Contains(after, []byte("inexigible")) || !bytes.Contains(after, []byte("AG_LS_PROXY")) {
		t.Fatalf("unexpected patched bytes: %q", after)
	}

	// Second run detects already patched
	patched2, already2, errs2 := PatchAntigravityBinaries(dataDir, []string{appDir})
	if len(errs2) > 0 || patched2 != 0 || already2 != 1 {
		t.Fatalf("expected already patched on 2nd run, got p=%d a=%d errs=%v", patched2, already2, errs2)
	}

	restored, rErrs := RestoreAntigravityBinaries(dataDir)
	if len(rErrs) > 0 || restored != 1 {
		t.Fatalf("unexpected restore result: restored=%d errs=%v", restored, rErrs)
	}
	back, _ := os.ReadFile(targetExe)
	if !bytes.Equal(back, orig) {
		t.Fatalf("restored bytes mismatch: got %q want %q", back, orig)
	}
}

func TestWriteAtomicOnLockedRunningExecutable(t *testing.T) {
	tmp := t.TempDir()
	src1 := filepath.Join(tmp, "v1.go")
	src2 := filepath.Join(tmp, "v2.go")
	exeTarget := filepath.Join(tmp, "dummy_running.exe")
	exeV2 := filepath.Join(tmp, "dummy_v2.exe")

	_ = os.WriteFile(src1, []byte("package main\nimport \"time\"\nfunc main(){ time.Sleep(30*time.Second) }\n"), 0644)
	_ = os.WriteFile(src2, []byte("package main\nfunc main(){}\n"), 0644)

	if out, err := exec.Command("go", "build", "-o", exeTarget, src1).CombinedOutput(); err != nil {
		t.Fatalf("failed building dummy v1: %v (%s)", err, string(out))
	}
	if out, err := exec.Command("go", "build", "-o", exeV2, src2).CombinedOutput(); err != nil {
		t.Fatalf("failed building dummy v2: %v (%s)", err, string(out))
	}
	v2Bytes, err := os.ReadFile(exeV2)
	if err != nil {
		t.Fatal(err)
	}

	proc := exec.Command(exeTarget)
	if err := proc.Start(); err != nil {
		t.Fatalf("failed starting dummy exe: %v", err)
	}
	defer func() {
		if proc.Process != nil {
			_ = proc.Process.Kill()
			_, _ = proc.Process.Wait()
		}
	}()
	time.Sleep(250 * time.Millisecond)

	if err := WriteFileAtomicWithRenameFallback(exeTarget, v2Bytes); err != nil {
		t.Fatalf("WriteFileAtomicWithRenameFallback failed on running exe: %v", err)
	}
	diskBytes, err := os.ReadFile(exeTarget)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(diskBytes, v2Bytes) {
		t.Fatal("disk bytes do not match v2 replacement")
	}
}

func TestClaudeDesktopConfigAndRollbackInTemp(t *testing.T) {
	tmp := t.TempDir()
	localApp := filepath.Join(tmp, "Local")
	dataDir := filepath.Join(tmp, "Data")
	_ = os.MkdirAll(localApp, 0755)

	summary, err := ConfigureClaudeDesktop(dataDir, localApp, ClaudeOptions{
		ProxyURL:   "http://127.0.0.1:28080",
		APIKey:     "sk-or-v1-testtoken123456",
		BaseURL:    "https://openrouter.ai/api",
		AuthScheme: "bearer",
	})
	if err != nil || summary == "" {
		t.Fatalf("ConfigureClaudeDesktop failed: %v", err)
	}

	metaBytes, err := os.ReadFile(filepath.Join(localApp, "Claude-3p", "configLibrary", "_meta.json"))
	if err != nil {
		t.Fatal(err)
	}
	var meta map[string]any
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		t.Fatal(err)
	}
	id := strAny(meta["appliedId"])
	if !uuidRe.MatchString(id) {
		t.Fatalf("invalid appliedId: %q", id)
	}
	profBytes, err := os.ReadFile(filepath.Join(localApp, "Claude-3p", "configLibrary", id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var prof map[string]any
	_ = json.Unmarshal(profBytes, &prof)
	if strAny(prof["egressProxyUrl"]) != "http://127.0.0.1:28080" || strAny(prof["inferenceProvider"]) != "gateway" {
		t.Fatalf("unexpected profile contents: %+v", prof)
	}

	removed, err := RemoveClaudeDesktopProxy(localApp)
	if err != nil || removed != 1 {
		t.Fatalf("expected 1 removed profile, got %d err=%v", removed, err)
	}
}

func TestPatchAndRestoreShortcuts(t *testing.T) {
	tmp := longPath(t.TempDir())
	dataDir := filepath.Join(tmp, "data")
	scDir := filepath.Join(tmp, "shortcuts")
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(scDir, 0755); err != nil {
		t.Fatal(err)
	}

	lnkPath := filepath.Join(scDir, "Antigravity.lnk")
	origTarget := filepath.Join(tmp, "OriginalAntigravity.exe")
	selfExe := filepath.Join(dataDir, "GravProxy.exe")
	_ = os.WriteFile(origTarget, []byte("stub"), 0644)
	_ = os.WriteFile(selfExe, []byte("stub"), 0644)

	if err := withWScriptShell(func(wshell *ole.IDispatch) error {
		scVar, err := oleutil.CallMethod(wshell, "CreateShortcut", lnkPath)
		if err != nil {
			return err
		}
		sc := scVar.ToIDispatch()
		defer sc.Release()
		_, _ = oleutil.PutProperty(sc, "TargetPath", origTarget)
		_, _ = oleutil.PutProperty(sc, "Arguments", "--orig-flag")
		_, _ = oleutil.PutProperty(sc, "WorkingDirectory", tmp)
		_, err = oleutil.CallMethod(sc, "Save")
		return err
	}); err != nil {
		t.Fatalf("failed to create test shortcut: %v", err)
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); err == nil {
		defer ole.CoUninitialize()
	}

	patched := PatchShortcutsInRoots(dataDir, selfExe, []string{scDir}, true, false)
	if patched != 1 {
		t.Fatalf("PatchShortcutsInRoots = %d, want 1", patched)
	}

	var curTarget, curArgs string
	if err := withWScriptShell(func(wshell *ole.IDispatch) error {
		scVar, err := oleutil.CallMethod(wshell, "CreateShortcut", lnkPath)
		if err != nil {
			return err
		}
		sc := scVar.ToIDispatch()
		defer sc.Release()
		curTarget = oleStrProp(sc, "TargetPath")
		curArgs = oleStrProp(sc, "Arguments")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(longPath(curTarget), selfExe) || curArgs != "--launch antigravity" {
		t.Fatalf("unexpected patched shortcut: target=%q (want %q) args=%q", curTarget, selfExe, curArgs)
	}

	bakPath := filepath.Join(dataDir, "shortcuts-backup.json")
	if _, err := os.Stat(bakPath); err != nil {
		t.Fatalf("expected shortcuts-backup.json to exist: %v", err)
	}

	restored := RestoreShortcuts(dataDir)
	if restored != 1 {
		t.Fatalf("RestoreShortcuts = %d, want 1", restored)
	}
	if _, err := os.Stat(bakPath); !os.IsNotExist(err) {
		t.Fatalf("expected shortcuts-backup.json to be removed after restore, err=%v", err)
	}

	if err := withWScriptShell(func(wshell *ole.IDispatch) error {
		scVar, err := oleutil.CallMethod(wshell, "CreateShortcut", lnkPath)
		if err != nil {
			return err
		}
		sc := scVar.ToIDispatch()
		defer sc.Release()
		curTarget = oleStrProp(sc, "TargetPath")
		curArgs = oleStrProp(sc, "Arguments")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(longPath(curTarget), origTarget) || curArgs != "--orig-flag" {
		t.Fatalf("unexpected restored shortcut: target=%q (want %q) args=%q", curTarget, origTarget, curArgs)
	}
}

func TestAncestorPIDSetContainsSelf(t *testing.T) {
	anc := ancestorPIDSet()
	self := uint32(os.Getpid())
	if _, ok := anc[self]; !ok {
		t.Fatalf("expected ancestorPIDSet to include self pid %d", self)
	}
	if ppid := uint32(os.Getppid()); ppid != 0 {
		if _, ok := anc[ppid]; !ok {
			t.Fatalf("expected ancestorPIDSet to include parent pid %d", ppid)
		}
	}
	if got := matchTargetApp("language_server_windows_x64.exe", true, false, false); got != "Antigravity" {
		t.Fatalf("expected Antigravity label for language_server, got %q", got)
	}
	if got := matchTargetApp("opencode-cli.exe", false, true, false); got != "OpenCode" {
		t.Fatalf("expected OpenCode label for opencode-cli, got %q", got)
	}
}

func TestGUIPidFileLifecycle(t *testing.T) {
	pidPath := filepath.Join(t.TempDir(), "gravproxy-gui.pid")
	if err := writeGUIPidFileAt(pidPath); err != nil {
		t.Fatalf("writeGUIPidFileAt failed: %v", err)
	}
	raw, err := os.ReadFile(pidPath)
	if err != nil {
		t.Fatalf("expected pid file to exist: %v", err)
	}
	if strings.TrimSpace(string(raw)) == "" {
		t.Fatal("expected non-empty pid file")
	}
	removeGUIPidFileAt(pidPath)
	if _, err := os.Stat(pidPath); !os.IsNotExist(err) {
		t.Fatalf("expected pid file to be removed, err=%v", err)
	}
}

func TestEnumTopLevelWindowsReuse(t *testing.T) {
	cbBefore := enumWindowsCB
	for i := 0; i < 3; i++ {
		seen := 0
		enumTopLevelWindows(func(hwnd uintptr) bool {
			seen++
			return seen < 2
		})
	}
	if enumWindowsCB != cbBefore {
		t.Fatal("enumWindowsCB changed across calls")
	}
	if enumWindowsHandler != nil {
		t.Fatal("enumWindowsHandler must be cleared after enumTopLevelWindows returns")
	}
}

func TestRemoveClaudeDesktopProxyCustomPort(t *testing.T) {
	tmp := t.TempDir()
	localApp := filepath.Join(tmp, "Local")
	dataDir := filepath.Join(tmp, "Data")
	_ = os.MkdirAll(localApp, 0755)

	if _, err := ConfigureClaudeDesktop(dataDir, localApp, ClaudeOptions{
		ProxyURL: "http://127.0.0.1:38080",
	}); err != nil {
		t.Fatalf("ConfigureClaudeDesktop custom port failed: %v", err)
	}

	removed, err := RemoveClaudeDesktopProxy(localApp)
	if err != nil || removed != 1 {
		t.Fatalf("expected 1 removed custom-port profile, got %d err=%v", removed, err)
	}

	// Non-loopback external proxy must not be removed.
	if _, err := ConfigureClaudeDesktop(dataDir, localApp, ClaudeOptions{
		ProxyURL: "https://corp.example.com:8443",
	}); err != nil {
		t.Fatalf("ConfigureClaudeDesktop external proxy failed: %v", err)
	}
	removedExt, err := RemoveClaudeDesktopProxy(localApp)
	if err != nil || removedExt != 0 {
		t.Fatalf("expected 0 removed for external proxy, got %d err=%v", removedExt, err)
	}
}

func TestCorruptBackupManifestAndUnreadableOrigBak(t *testing.T) {
	dataDir := t.TempDir()
	backupsDir := filepath.Join(dataDir, "backups")
	if err := os.MkdirAll(backupsDir, 0755); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(backupsDir, "manifest.json")
	corrupt := []byte("{bad json")
	if err := os.WriteFile(manifestPath, corrupt, 0644); err != nil {
		t.Fatal(err)
	}

	appDir := t.TempDir()
	exePath := filepath.Join(appDir, "language_server.exe")
	_ = os.WriteFile(exePath, []byte("ineligible"), 0644)

	patched, _, errs := PatchAntigravityBinaries(dataDir, []string{appDir})
	if patched != 0 || len(errs) == 0 {
		t.Fatalf("expected manifest error without patching, got patched=%d errs=%v", patched, errs)
	}
	after, _ := os.ReadFile(manifestPath)
	if !bytes.Equal(after, corrupt) {
		t.Fatalf("corrupt manifest.json was overwritten: %q", after)
	}

	// Valid manifest pointing to missing .orig.bak must report an error on restore.
	_ = os.WriteFile(manifestPath, []byte(`[{"OriginalPath":"`+strings.ReplaceAll(exePath, `\`, `\\`)+`","BackupFile":"missing.orig.bak","OriginalSha256":"abc"}]`), 0644)
	restored, rErrs := RestoreAntigravityBinaries(dataDir)
	if restored != 0 || len(rErrs) == 0 {
		t.Fatalf("expected restore error for missing .orig.bak, got restored=%d errs=%v", restored, rErrs)
	}
}

func TestAntigravityCLIAndIDEDiscoveryPatchAndShortcuts(t *testing.T) {
	tmp := t.TempDir()
	localApp := filepath.Join(tmp, "Local")
	emptyPathDir := filepath.Join(tmp, "EmptyPath")
	_ = os.MkdirAll(emptyPathDir, 0755)
	t.Setenv("LOCALAPPDATA", localApp)
	t.Setenv("ProgramFiles", filepath.Join(tmp, "PF"))
	t.Setenv("ProgramFiles(x86)", filepath.Join(tmp, "PF86"))
	t.Setenv("PATH", emptyPathDir)
	t.Setenv("USERPROFILE", filepath.Join(tmp, "UserProfile"))
	t.Setenv("APPDATA", filepath.Join(tmp, "Roaming"))
	t.Setenv("PUBLIC", filepath.Join(tmp, "Public"))
	t.Setenv("ProgramData", filepath.Join(tmp, "ProgramData"))

	ag2Root := filepath.Join(localApp, "Programs", "Antigravity")
	ideRoot := filepath.Join(localApp, "Programs", "Antigravity IDE")
	cliRoot := filepath.Join(localApp, "agy")

	ag2Exe := filepath.Join(ag2Root, "Antigravity.exe")
	ag2LS := filepath.Join(ag2Root, "resources", "bin", "language_server.exe")
	ideExe := filepath.Join(ideRoot, "Antigravity IDE.exe")
	ideLS := filepath.Join(ideRoot, "resources", "app", "extensions", "antigravity", "bin", "language_server_windows_x64.exe")
	cliExe := filepath.Join(cliRoot, "bin", "agy.exe")

	for _, p := range []string{ag2Exe, ag2LS, ideExe, ideLS, cliExe} {
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(ag2Exe, []byte("MZ"), 0644)
	_ = os.WriteFile(ideExe, []byte("MZ"), 0644)
	payload := []byte("PRE_https_proxy_MID_ineligible_POST")
	_ = os.WriteFile(ag2LS, payload, 0644)
	_ = os.WriteFile(ideLS, payload, 0644)
	_ = os.WriteFile(cliExe, payload, 0644)

	roots := FindAntigravityRoots()
	if len(roots) < 3 {
		t.Fatalf("expected >=3 roots (2.0, IDE, CLI), got %v", roots)
	}
	if got := FindMainAntigravityExe(roots); !strings.EqualFold(got, ag2Exe) {
		t.Fatalf("FindMainAntigravityExe=%q want %q", got, ag2Exe)
	}
	if got := FindAntigravityIDEExe(roots); !strings.EqualFold(got, ideExe) {
		t.Fatalf("FindAntigravityIDEExe=%q want %q", got, ideExe)
	}
	if got := FindAntigravityCLI(); !strings.EqualFold(got, cliExe) {
		t.Fatalf("FindAntigravityCLI=%q want %q", got, cliExe)
	}

	dataDir := filepath.Join(tmp, "data")
	patched, already, errs := PatchAntigravityBinaries(dataDir, []string{ag2Root, ideRoot, cliRoot})
	if len(errs) > 0 || patched != 3 || already != 0 {
		t.Fatalf("expected 3 patched binaries (2.0 LS, IDE LS, CLI agy.exe), got p=%d a=%d errs=%v", patched, already, errs)
	}
	for _, p := range []string{ag2LS, ideLS, cliExe} {
		b, _ := os.ReadFile(p)
		if !bytes.Contains(b, []byte("AG_LS_PROXY")) || !bytes.Contains(b, []byte("inexigible")) {
			t.Fatalf("%s was not patched properly: %q", p, b)
		}
	}

	scDir := filepath.Join(tmp, "shortcuts")
	_ = os.MkdirAll(scDir, 0755)
	lnk2 := filepath.Join(scDir, "Antigravity.lnk")
	lnkIDE := filepath.Join(scDir, "Antigravity IDE.lnk")
	if err := withWScriptShell(func(wshell *ole.IDispatch) error {
		for _, pair := range [][2]string{{lnk2, ag2Exe}, {lnkIDE, ideExe}} {
			scVar, err := oleutil.CallMethod(wshell, "CreateShortcut", pair[0])
			if err != nil {
				return err
			}
			sc := scVar.ToIDispatch()
			_, _ = oleutil.PutProperty(sc, "TargetPath", pair[1])
			_, err = oleutil.CallMethod(sc, "Save")
			sc.Release()
			if err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	selfExe := filepath.Join(tmp, "GravProxy.exe")
	if n := PatchShortcutsInRoots(dataDir, selfExe, []string{scDir}, true, false); n != 2 {
		t.Fatalf("expected 2 patched shortcuts, got %d", n)
	}
	_ = withWScriptShell(func(wshell *ole.IDispatch) error {
		for _, want := range [][2]string{{lnk2, "--launch antigravity"}, {lnkIDE, "--launch antigravity-ide"}} {
			scVar, err := oleutil.CallMethod(wshell, "CreateShortcut", want[0])
			if err != nil {
				t.Fatal(err)
			}
			sc := scVar.ToIDispatch()
			gotArgs := oleStrProp(sc, "Arguments")
			sc.Release()
			if gotArgs != want[1] {
				t.Fatalf("%s args=%q want %q", filepath.Base(want[0]), gotArgs, want[1])
			}
		}
		return nil
	})
}

func TestWaitProcessExitTimeoutBoundsAndErrors(t *testing.T) {
	cases := []struct {
		in   time.Duration
		want uint32
	}{
		{-5 * time.Second, 0},
		{-1 * time.Millisecond, 0},
		{0, 0},
		{1 * time.Nanosecond, 1},
		{500 * time.Microsecond, 1},
		{1 * time.Millisecond, 1},
		{1500 * time.Millisecond, 1500},
		{time.Duration(1<<63 - 1), 0xFFFFFFFE},
	}
	for _, tc := range cases {
		if got := waitTimeoutMillis(tc.in); got != tc.want {
			t.Fatalf("waitTimeoutMillis(%v) = %d, want %d", tc.in, got, tc.want)
		}
	}

	selfPID := uint32(os.Getpid())
	start := time.Now()
	if exited := waitProcessExit(selfPID, -1*time.Second); exited {
		t.Fatal("waitProcessExit(selfPID, -1s) returned true, want false")
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("waitProcessExit(selfPID, -1s) blocked instead of returning immediately")
	}
	if exited := waitProcessExit(selfPID, 0); exited {
		t.Fatal("waitProcessExit(selfPID, 0) returned true, want false")
	}
	if exited := waitProcessExit(0x7FFFFFFC, 10*time.Millisecond); !exited {
		t.Fatal("waitProcessExit on non-existent PID returned false, want true")
	}
}

func TestBuildOpenCodeWrapperCmdUnicodeAndSpecialChars(t *testing.T) {
	sameDir := `C:\Users\Иван %1!ops!\AppData\Local\GravProxy`
	sameExe := filepath.Join(sameDir, "GravProxy.exe")
	gotSame := buildOpenCodeWrapperCmd(sameDir, sameExe)
	wantSame := "@echo off\r\nsetlocal DisableDelayedExpansion\r\n\"%~dp0GravProxy.exe\" --launch opencode %*\r\nexit /b %errorlevel%\r\n"
	if gotSame != wantSame {
		t.Fatalf("same-dir wrapper mismatch:\ngot:  %q\nwant: %q", gotSame, wantSame)
	}
	for i := 0; i < len(gotSame); i++ {
		if gotSame[i] >= 0x80 {
			t.Fatalf("same-dir wrapper must be 100%% ASCII, found byte 0x%x", gotSame[i])
		}
	}

	extData := `C:\Users\Иван\AppData\Local\GravProxy`
	extExe := `C:\Users\Иван 100%!test!\Tools\GravProxy.exe`
	gotExt := buildOpenCodeWrapperCmd(extData, extExe)
	wantExt := "@echo off\r\nsetlocal DisableDelayedExpansion\r\nfor /f \"tokens=2 delims=:.\" %%a in ('chcp') do for %%b in (%%a) do set \"_OLDCP=%%b\"\r\nchcp 65001 >nul\r\n\"C:\\Users\\Иван 100%%!test!\\Tools\\GravProxy.exe\" --launch opencode %*\r\nset \"_RC=%errorlevel%\"\r\nif defined _OLDCP chcp %_OLDCP% >nul\r\nexit /b %_RC%\r\n"
	if gotExt != wantExt {
		t.Fatalf("external-dir wrapper mismatch:\ngot:  %q\nwant: %q", gotExt, wantExt)
	}
}

func TestPatchShortcutsSkipsUnrelatedAndPreservesIDEOnRepatch(t *testing.T) {
	tmp := longPath(t.TempDir())
	dataDir := filepath.Join(tmp, "new-data-dir")
	scDir := filepath.Join(tmp, "shortcuts")
	ideDir := filepath.Join(tmp, "Programs", "Antigravity IDE")
	if err := os.MkdirAll(scDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(ideDir, 0755); err != nil {
		t.Fatal(err)
	}

	ideExe := filepath.Join(ideDir, "Antigravity.exe")
	uninsExe := filepath.Join(ideDir, "unins000.exe")
	chromeExe := filepath.Join(tmp, "chrome.exe")
	selfExe := filepath.Join(dataDir, "GravProxy.exe")
	for _, f := range []string{ideExe, uninsExe, chromeExe} {
		_ = os.WriteFile(f, []byte("MZ"), 0644)
	}

	lnkIDE := filepath.Join(scDir, "Antigravity.lnk")
	lnkUnins := filepath.Join(scDir, "Uninstall Antigravity.lnk")
	lnkDocs := filepath.Join(scDir, "Antigravity Docs.lnk")

	if err := withWScriptShell(func(wshell *ole.IDispatch) error {
		for _, item := range []struct{ path, target, args string }{
			{lnkIDE, ideExe, ""},
			{lnkUnins, uninsExe, "/SILENT"},
			{lnkDocs, chromeExe, "https://antigravity.google/docs"},
		} {
			scVar, err := oleutil.CallMethod(wshell, "CreateShortcut", item.path)
			if err != nil {
				return err
			}
			sc := scVar.ToIDispatch()
			_, _ = oleutil.PutProperty(sc, "TargetPath", item.target)
			_, _ = oleutil.PutProperty(sc, "Arguments", item.args)
			_, err = oleutil.CallMethod(sc, "Save")
			sc.Release()
			if err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	n1 := PatchShortcutsInRoots(dataDir, selfExe, []string{scDir}, true, false)
	if n1 != 1 {
		t.Fatalf("first PatchShortcutsInRoots = %d, want 1", n1)
	}

	readLnk := func(p string) (string, string) {
		var tgt, args string
		_ = withWScriptShell(func(wshell *ole.IDispatch) error {
			scVar, err := oleutil.CallMethod(wshell, "CreateShortcut", p)
			if err != nil {
				t.Fatal(err)
			}
			sc := scVar.ToIDispatch()
			tgt = oleStrProp(sc, "TargetPath")
			args = oleStrProp(sc, "Arguments")
			sc.Release()
			return nil
		})
		return tgt, args
	}

	if tgt, args := readLnk(lnkUnins); !strings.EqualFold(longPath(tgt), uninsExe) || args != "/SILENT" {
		t.Fatalf("Uninstall shortcut was hijacked: target=%q args=%q", tgt, args)
	}
	if tgt, args := readLnk(lnkDocs); !strings.EqualFold(longPath(tgt), chromeExe) || args != "https://antigravity.google/docs" {
		t.Fatalf("Docs shortcut was hijacked: target=%q args=%q", tgt, args)
	}
	if _, args := readLnk(lnkIDE); args != "--launch antigravity-ide" {
		t.Fatalf("expected --launch antigravity-ide on initial patch, got %q", args)
	}

	n2 := PatchShortcutsInRoots(dataDir, selfExe, []string{scDir}, true, false)
	if n2 != 1 {
		t.Fatalf("re-patch PatchShortcutsInRoots = %d, want 1", n2)
	}
	if _, args := readLnk(lnkIDE); args != "--launch antigravity-ide" {
		t.Fatalf("re-patch lost --launch antigravity-ide, got %q", args)
	}
}

func TestAntigravityTargetImagePathFiltering(t *testing.T) {
	roots := []string{
		`C:\Users\User\AppData\Local\Programs\Antigravity`,
		`C:\Tools\agy.exe`,
	}
	cli := `C:\Tools\agy.exe`

	if !isAntigravityTargetImagePath(`C:\Users\User\AppData\Local\Programs\Antigravity\resources\bin\language_server_windows_x64.exe`, roots, cli) {
		t.Fatal("expected Antigravity language_server to match")
	}
	if !isAntigravityTargetImagePath(`C:\Tools\agy.exe`, roots, cli) {
		t.Fatal("expected standalone cliPath agy.exe to match")
	}
	for _, reject := range []string{
		"",
		`C:\Users\User\AppData\Local\Programs\Windsurf\resources\app\extensions\windsurf\bin\language_server_windows_x64.exe`,
		`C:\Program Files\Codeium\language_server.exe`,
		`C:\Tools\language_server.exe`,
	} {
		if isAntigravityTargetImagePath(reject, roots, cli) {
			t.Fatalf("expected third-party/unrelated path %q to be rejected", reject)
		}
	}
}

func TestFindAntigravityRootsGenericPathOnlyPatchesCLI(t *testing.T) {
	tmp := t.TempDir()
	toolsDir := filepath.Join(tmp, "tools")
	subDir := filepath.Join(toolsDir, "windsurf", "bin")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LOCALAPPDATA", filepath.Join(tmp, "Local"))
	t.Setenv("ProgramFiles", filepath.Join(tmp, "PF"))
	t.Setenv("ProgramFiles(x86)", filepath.Join(tmp, "PF86"))
	t.Setenv("PATH", toolsDir)

	payload := []byte("PRE_ineligible_https_proxy_POST")
	agyExe := filepath.Join(toolsDir, "agy.exe")
	unrelatedLS := filepath.Join(subDir, "language_server.exe")
	_ = os.WriteFile(agyExe, payload, 0644)
	_ = os.WriteFile(unrelatedLS, payload, 0644)

	roots := FindAntigravityRoots()
	if len(roots) != 1 || !strings.EqualFold(filepath.Clean(roots[0]), filepath.Clean(agyExe)) {
		t.Fatalf("expected roots=[%q], got %v", agyExe, roots)
	}
	targets := CollectAntigravityTargets(roots)
	if len(targets) != 1 || !strings.EqualFold(filepath.Clean(targets[0]), filepath.Clean(agyExe)) {
		t.Fatalf("expected targets=[%q], got %v", agyExe, targets)
	}

	dataDir := filepath.Join(tmp, "data")
	patched, _, errs := PatchAntigravityBinaries(dataDir, roots)
	if len(errs) > 0 || patched != 1 {
		t.Fatalf("expected 1 patched binary, got patched=%d errs=%v", patched, errs)
	}
	lsAfter, _ := os.ReadFile(unrelatedLS)
	if !bytes.Equal(lsAfter, payload) {
		t.Fatalf("unrelated language_server.exe in generic PATH folder was modified: %q", lsAfter)
	}
}

func TestRestoreAntigravityBinariesChecksumNewerUpdateAndManifestCleanup(t *testing.T) {
	t.Run("removes manifest and backup after clean restore", func(t *testing.T) {
		tmp := t.TempDir()
		dataDir := filepath.Join(tmp, "data")
		appDir := filepath.Join(tmp, "app")
		_ = os.MkdirAll(appDir, 0755)
		exe := filepath.Join(appDir, "language_server.exe")
		orig := []byte("V1_ineligible_https_proxy")
		_ = os.WriteFile(exe, orig, 0644)

		p, _, errs := PatchAntigravityBinaries(dataDir, []string{appDir})
		if p != 1 || len(errs) != 0 {
			t.Fatalf("patch failed: p=%d errs=%v", p, errs)
		}
		r, rErrs := RestoreAntigravityBinaries(dataDir)
		if r != 1 || len(rErrs) != 0 {
			t.Fatalf("restore failed: r=%d errs=%v", r, rErrs)
		}
		if _, err := os.Stat(filepath.Join(dataDir, "backups", "manifest.json")); !os.IsNotExist(err) {
			t.Fatalf("expected manifest.json to be removed after restore, err=%v", err)
		}
	})

	t.Run("refuses tampered backup checksum", func(t *testing.T) {
		tmp := t.TempDir()
		dataDir := filepath.Join(tmp, "data")
		appDir := filepath.Join(tmp, "app")
		_ = os.MkdirAll(appDir, 0755)
		exe := filepath.Join(appDir, "language_server.exe")
		orig := []byte("V1_ineligible_https_proxy")
		_ = os.WriteFile(exe, orig, 0644)

		p, _, errs := PatchAntigravityBinaries(dataDir, []string{appDir})
		if p != 1 || len(errs) != 0 {
			t.Fatalf("patch failed: p=%d errs=%v", p, errs)
		}
		manifest, err := loadBackupManifest(filepath.Join(dataDir, "backups", "manifest.json"))
		if err != nil || len(manifest) != 1 {
			t.Fatalf("load manifest failed: %v %v", manifest, err)
		}
		bakPath := filepath.Join(dataDir, "backups", manifest[0].BackupFile)
		_ = os.WriteFile(bakPath, []byte("CORRUPTED_BACKUP"), 0644)

		beforeRestore, _ := os.ReadFile(exe)
		r, rErrs := RestoreAntigravityBinaries(dataDir)
		if r != 0 || len(rErrs) == 0 {
			t.Fatalf("expected checksum error, got r=%d errs=%v", r, rErrs)
		}
		afterRestore, _ := os.ReadFile(exe)
		if !bytes.Equal(afterRestore, beforeRestore) {
			t.Fatal("target binary was overwritten despite backup checksum mismatch")
		}
	})

	t.Run("does not overwrite newer unpatched update", func(t *testing.T) {
		tmp := t.TempDir()
		dataDir := filepath.Join(tmp, "data")
		appDir := filepath.Join(tmp, "app")
		_ = os.MkdirAll(appDir, 0755)
		exe := filepath.Join(appDir, "language_server.exe")
		origV1 := []byte("V1_ineligible_https_proxy")
		_ = os.WriteFile(exe, origV1, 0644)

		p, _, errs := PatchAntigravityBinaries(dataDir, []string{appDir})
		if p != 1 || len(errs) != 0 {
			t.Fatalf("patch failed: p=%d errs=%v", p, errs)
		}
		newerV2 := []byte("V2_NEW_UPDATE_ineligible_https_proxy_EXTRA")
		_ = os.WriteFile(exe, newerV2, 0644)

		r, rErrs := RestoreAntigravityBinaries(dataDir)
		if r != 0 || len(rErrs) != 0 {
			t.Fatalf("expected skipped restore with no error for newer update, got r=%d errs=%v", r, rErrs)
		}
		cur, _ := os.ReadFile(exe)
		if !bytes.Equal(cur, newerV2) {
			t.Fatalf("newer unpatched binary was overwritten: got %q want %q", cur, newerV2)
		}
		if _, err := os.Stat(filepath.Join(dataDir, "backups", "manifest.json")); !os.IsNotExist(err) {
			t.Fatalf("expected stale manifest.json to be cleaned up, err=%v", err)
		}
	})
}

func TestWriteFileAtomicBracketsInPath(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "dir[1]")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "file[a].bin")
	staleOld := target + ".old.123.deadbeef"
	_ = os.WriteFile(staleOld, []byte("old"), 0644)

	if err := WriteFileAtomicWithRenameFallback(target, []byte("fresh")); err != nil {
		t.Fatalf("WriteFileAtomicWithRenameFallback failed on bracketed path: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "fresh" {
		t.Fatalf("read back failed: got=%q err=%v", got, err)
	}
	if _, err := os.Stat(staleOld); !os.IsNotExist(err) {
		t.Fatalf("expected stale .old file to be removed via ReadDir, err=%v", err)
	}
}

func TestRemoveClaudeDesktopProxyPreservesThirdPartyLoopbackAndRestoresBackup(t *testing.T) {
	tmp := t.TempDir()
	localApp := filepath.Join(tmp, "Local")
	dataDir := filepath.Join(tmp, "Data")
	libDir := filepath.Join(localApp, "Claude-3p", "configLibrary")
	if err := os.MkdirAll(libDir, 0755); err != nil {
		t.Fatal(err)
	}

	id := "11111111-2222-4333-8444-555555555555"
	metaPath := filepath.Join(libDir, "_meta.json")
	profPath := filepath.Join(libDir, id+".json")
	_ = writeJSONMapAtomic(metaPath, map[string]any{
		"appliedId": id,
		"entries":   []map[string]any{{"id": id, "name": "UserProfile"}},
	})
	_ = writeJSONMapAtomic(profPath, map[string]any{
		"egressProxyUrl": "http://127.0.0.1:7890",
	})

	removed, err := RemoveClaudeDesktopProxy(localApp)
	if err != nil || removed != 0 {
		t.Fatalf("third-party loopback proxy must not be removed without GravProxy backup: removed=%d err=%v", removed, err)
	}

	if _, err := ConfigureClaudeDesktop(dataDir, localApp, ClaudeOptions{ProxyURL: "http://127.0.0.1:28080"}); err != nil {
		t.Fatalf("ConfigureClaudeDesktop failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, claudeDataBackupFile)); err != nil {
		t.Fatalf("expected claude-backup.json in dataDir: %v", err)
	}

	removed2, err := RemoveClaudeDesktopProxy(localApp)
	if err != nil || removed2 != 1 {
		t.Fatalf("expected 1 restored profile, got %d err=%v", removed2, err)
	}
	profAfter, err := readJSONMap(profPath)
	if err != nil {
		t.Fatal(err)
	}
	if strAny(profAfter["egressProxyUrl"]) != "http://127.0.0.1:7890" {
		t.Fatalf("expected original third-party loopback proxy to be restored, got %q", strAny(profAfter["egressProxyUrl"]))
	}
}

func TestShouldUnsetOpenCodeEnvVar(t *testing.T) {
	if !shouldUnsetOpenCodeEnvVar("HTTP_PROXY", "http://127.0.0.1:28080", "", false) {
		t.Fatal("expected default GravProxy HTTP_PROXY to be unset")
	}
	if !shouldUnsetOpenCodeEnvVar("HTTPS_PROXY", "http://127.0.0.1:38080/", "http://127.0.0.1:38080", false) {
		t.Fatal("expected tracked custom-port GravProxy HTTPS_PROXY to be unset")
	}
	if shouldUnsetOpenCodeEnvVar("HTTP_PROXY", "http://127.0.0.1:7890", "http://127.0.0.1:28080", false) {
		t.Fatal("must not unset user's third-party loopback proxy")
	}
	if shouldUnsetOpenCodeEnvVar("HTTP_PROXY", "http://corp.proxy:8080", "", false) {
		t.Fatal("must not unset user's corporate proxy")
	}
	if !shouldUnsetOpenCodeEnvVar("NO_PROXY", "localhost,127.0.0.1,::1", "http://127.0.0.1:28080", true) {
		t.Fatal("expected GravProxy NO_PROXY to be unset when proxy matched")
	}
	if shouldUnsetOpenCodeEnvVar("NO_PROXY", "localhost,corp.internal", "http://127.0.0.1:28080", true) {
		t.Fatal("must not unset user's custom NO_PROXY")
	}
	if shouldUnsetOpenCodeEnvVar("NO_PROXY", "localhost,127.0.0.1,::1", "http://127.0.0.1:28080", false) {
		t.Fatal("must not unset NO_PROXY when proxy did not match GravProxy")
	}
}

func TestDetectConflictingBypassIgnoresHostsComments(t *testing.T) {
	commentOnly := "# 127.0.0.1 cloudcode-pa.googleapis.com\r\n   # notebook.google.com\r\n127.0.0.1 example.com # cloudcode-pa.googleapis.com\r\n127.0.0.1 mynotebook.google.com\r\n"
	if hostsHasConflictingAIDomains(commentOnly) {
		t.Fatal("expected commented/non-matching hosts lines to be ignored")
	}
	active := "# comment\n127.0.0.1  alias.local  cloudcode-pa.googleapis.com # inline\n"
	if !hostsHasConflictingAIDomains(active) {
		t.Fatal("expected active cloudcode-pa.googleapis.com entry to be detected")
	}
	activeNotebook := "0.0.0.0 notebook.google.com\r\n"
	if !hostsHasConflictingAIDomains(activeNotebook) {
		t.Fatal("expected active notebook.google.com entry to be detected")
	}

	tmp := t.TempDir()
	etcDir := filepath.Join(tmp, "System32", "drivers", "etc")
	_ = os.MkdirAll(etcDir, 0755)
	_ = os.WriteFile(filepath.Join(etcDir, "hosts"), []byte(commentOnly), 0644)
	t.Setenv("SystemRoot", tmp)
	t.Setenv("ProgramData", filepath.Join(tmp, "ProgramData"))
	for _, w := range DetectConflictingBypass() {
		if strings.Contains(w, "hosts") {
			t.Fatalf("commented hosts file triggered warning: %q", w)
		}
	}
}

func TestIsGravProxyGUIExeNameAndHresultFailed(t *testing.T) {
	if !isGravProxyGUIExeName(`C:\Program Files\GravProxy\GravProxy.exe`) {
		t.Fatal("expected GravProxy.exe to match")
	}
	if isGravProxyGUIExeName(`C:\Program Files\GravProxy\gravproxy-helper.exe`) {
		t.Fatal("must not match gravproxy-helper.exe")
	}
	if isGravProxyGUIExeName("") {
		t.Fatal("must not match empty path")
	}

	if hresultFailed(0) {
		t.Fatal("S_OK must not be treated as failure")
	}
	if hresultFailed(1) {
		t.Fatal("S_FALSE must not be treated as failure")
	}
	if unsafe.Sizeof(uintptr(0)) > 4 {
		shift := uint(32)
		if hresultFailed(uintptr(1) << shift) {
			t.Fatal("64-bit upper-half garbage with S_OK low bits must not be treated as failure")
		}
	}
	if !hresultFailed(0x80070057) {
		t.Fatal("E_INVALIDARG must be treated as failure")
	}
	if !hresultFailed(uintptr(^uint32(0) & 0x80004005)) {
		t.Fatal("E_FAIL must be treated as failure")
	}
}

func TestClaudeDesktopBackupIntegrityNoSecretsAndLegacy28080(t *testing.T) {
	t.Run("corrupt backup fails configure and remove without overwrite", func(t *testing.T) {
		tmp := t.TempDir()
		localApp := filepath.Join(tmp, "Local")
		dataDir := filepath.Join(tmp, "Data")
		rootDir := filepath.Join(localApp, "Claude-3p")
		if err := os.MkdirAll(rootDir, 0755); err != nil {
			t.Fatal(err)
		}
		bakPath := filepath.Join(rootDir, claudeRootBackupFile)
		corrupt := []byte(`{"proxyUrl": broken`)
		if err := os.WriteFile(bakPath, corrupt, 0644); err != nil {
			t.Fatal(err)
		}

		if _, has, err := loadClaudeRootBackup(rootDir); err == nil || has {
			t.Fatalf("expected error from loadClaudeRootBackup, got has=%v err=%v", has, err)
		}
		if _, err := ConfigureClaudeDesktop(dataDir, localApp, ClaudeOptions{ProxyURL: "http://127.0.0.1:28080"}); err == nil {
			t.Fatal("expected ConfigureClaudeDesktop to fail on corrupt backup")
		}
		if _, err := RemoveClaudeDesktopProxy(localApp); err == nil {
			t.Fatal("expected RemoveClaudeDesktopProxy to fail on corrupt backup")
		}
		after, err := os.ReadFile(bakPath)
		if err != nil || !bytes.Equal(after, corrupt) {
			t.Fatalf("corrupt claude backup was modified: err=%v content=%q", err, after)
		}
	})

	t.Run("legacy 28080 not saved as origProxyUrl and secrets not duplicated", func(t *testing.T) {
		tmp := t.TempDir()
		localApp := filepath.Join(tmp, "Local")
		dataDir := filepath.Join(tmp, "Data")
		rootDir := filepath.Join(localApp, "Claude-3p")
		libDir := filepath.Join(rootDir, "configLibrary")
		if err := os.MkdirAll(libDir, 0755); err != nil {
			t.Fatal(err)
		}

		id := "22222222-3333-4444-8555-666666666666"
		metaPath := filepath.Join(libDir, "_meta.json")
		profPath := filepath.Join(libDir, id+".json")
		deskPath := filepath.Join(rootDir, "claude_desktop_config.json")
		secretKey := "sk-ant-super-secret-key-999"
		mcpSecret := "mcp-secret-token-777"

		_ = writeJSONMapAtomic(metaPath, map[string]any{
			"appliedId": id,
			"entries":   []map[string]any{{"id": id, "name": "Existing"}},
		})
		_ = writeJSONMapAtomic(profPath, map[string]any{
			"egressProxyUrl":          "http://127.0.0.1:28080",
			"inferenceProvider":       "anthropic",
			"inferenceAnthropicApiKey": secretKey,
		})
		_ = writeJSONMapAtomic(deskPath, map[string]any{
			"mcpServers": map[string]any{"tool": map[string]any{"token": mcpSecret}},
		})

		if _, err := ConfigureClaudeDesktop(dataDir, localApp, ClaudeOptions{ProxyURL: "http://127.0.0.1:38080"}); err != nil {
			t.Fatalf("ConfigureClaudeDesktop failed: %v", err)
		}

		for _, p := range []string{
			filepath.Join(rootDir, claudeRootBackupFile),
			filepath.Join(dataDir, claudeDataBackupFile),
		} {
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("expected backup %s to exist: %v", p, err)
			}
			if bytes.Contains(raw, []byte(secretKey)) || bytes.Contains(raw, []byte(mcpSecret)) {
				t.Fatalf("backup %s leaked plaintext secret: %s", p, string(raw))
			}
		}

		bak, hasBak, err := loadClaudeRootBackup(rootDir)
		if err != nil || !hasBak {
			t.Fatalf("loadClaudeRootBackup failed: hasBak=%v err=%v", hasBak, err)
		}
		if bak.OrigProxyURL != "" {
			t.Fatalf("legacy GravProxy 28080 must not be saved as OrigProxyURL, got %q", bak.OrigProxyURL)
		}

		removed, err := RemoveClaudeDesktopProxy(localApp)
		if err != nil || removed != 1 {
			t.Fatalf("expected 1 removed profile, got %d err=%v", removed, err)
		}
		profAfter, err := readJSONMap(profPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, exists := profAfter["egressProxyUrl"]; exists {
			t.Fatalf("expected egressProxyUrl to be deleted instead of reverting to 28080, got %+v", profAfter)
		}
		if strAny(profAfter["inferenceAnthropicApiKey"]) != secretKey {
			t.Fatalf("user API key should remain intact in profile, got %+v", profAfter)
		}
		if _, err := os.Stat(filepath.Join(rootDir, claudeRootBackupFile)); !os.IsNotExist(err) {
			t.Fatalf("expected root backup to be removed, err=%v", err)
		}
		if _, err := os.Stat(filepath.Join(dataDir, claudeDataBackupFile)); !os.IsNotExist(err) {
			t.Fatalf("expected dataDir claude-backup.json to be removed, err=%v", err)
		}
	})

	t.Run("restores pre-existing meta and cleans up injected profile", func(t *testing.T) {
		tmp := t.TempDir()
		localApp := filepath.Join(tmp, "Local")
		dataDir := filepath.Join(tmp, "Data")
		rootDir := filepath.Join(localApp, "Claude-3p")
		libDir := filepath.Join(rootDir, "configLibrary")
		if err := os.MkdirAll(libDir, 0755); err != nil {
			t.Fatal(err)
		}

		metaPath := filepath.Join(libDir, "_meta.json")
		origMetaJSON := []byte(`{"entries":[{"id":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee","name":"Other"}]}`)
		if err := os.WriteFile(metaPath, origMetaJSON, 0644); err != nil {
			t.Fatal(err)
		}

		if _, err := ConfigureClaudeDesktop(dataDir, localApp, ClaudeOptions{ProxyURL: "http://127.0.0.1:28080"}); err != nil {
			t.Fatalf("ConfigureClaudeDesktop failed: %v", err)
		}
		removed, err := RemoveClaudeDesktopProxy(localApp)
		if err != nil || removed != 1 {
			t.Fatalf("RemoveClaudeDesktopProxy failed: removed=%d err=%v", removed, err)
		}
		restoredMeta, err := os.ReadFile(metaPath)
		if err != nil {
			t.Fatalf("expected original _meta.json to be restored: %v", err)
		}
		var compactGot, compactWant bytes.Buffer
		if err := json.Compact(&compactGot, restoredMeta); err != nil {
			t.Fatalf("restored _meta.json is invalid JSON: %v\n%s", err, restoredMeta)
		}
		if err := json.Compact(&compactWant, origMetaJSON); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(compactGot.Bytes(), compactWant.Bytes()) {
			t.Fatalf("restored _meta.json mismatch:\ngot:  %s\nwant: %s", compactGot.String(), compactWant.String())
		}
		if _, err := os.Stat(filepath.Join(dataDir, claudeDataBackupFile)); !os.IsNotExist(err) {
			t.Fatalf("expected claude-backup.json to be removed, err=%v", err)
		}
	})
}

func TestBuildOpenCodeWrapperCmdASCIIAndCleanPath(t *testing.T) {
	gotASCII := buildOpenCodeWrapperCmd(`C:\Users\User\AppData\Local\GravProxy`, `  C:\Program Files\GravProxy\\GravProxy.exe  `)
	wantASCII := "@echo off\r\nsetlocal DisableDelayedExpansion\r\n\"C:\\Program Files\\GravProxy\\GravProxy.exe\" --launch opencode %*\r\nexit /b %errorlevel%\r\n"
	if gotASCII != wantASCII {
		t.Fatalf("ASCII wrapper mismatch:\ngot:  %q\nwant: %q", gotASCII, wantASCII)
	}
	if strings.Contains(gotASCII, "chcp") {
		t.Fatalf("ASCII wrapper must not emit chcp 65001: %q", gotASCII)
	}

	gotPercent := buildOpenCodeWrapperCmd(`C:\Data`, `C:\Tools\100%!ops!\GravProxy.exe`)
	wantPercent := "@echo off\r\nsetlocal DisableDelayedExpansion\r\n\"C:\\Tools\\100%%!ops!\\GravProxy.exe\" --launch opencode %*\r\nexit /b %errorlevel%\r\n"
	if gotPercent != wantPercent {
		t.Fatalf("ASCII special-char wrapper mismatch:\ngot:  %q\nwant: %q", gotPercent, wantPercent)
	}
}

func TestGravProxyTrayTargetPathsMatchesElevatedAndDataDir(t *testing.T) {
	targets := gravProxyTrayTargetPaths(`C:\Users\Alice\AppData\Local\GravProxy`, `C:\Program Files\GravProxy\GravProxy.exe`)
	if len(targets) != 2 {
		t.Fatalf("expected 2 tray target paths, got %v", targets)
	}
	if !matchesAnyPath(`c:\users\alice\appdata\local\gravproxy\gravproxy.exe`, targets) {
		t.Fatal("expected dataDir GravProxy.exe to match")
	}
	if !matchesAnyPath(`C:\Program Files\GravProxy\GravProxy.exe`, targets) {
		t.Fatal("expected ElevatedBinaryPath GravProxy.exe to match")
	}
	if matchesAnyPath(`C:\Users\Alice\Downloads\GravProxy.exe`, targets) {
		t.Fatal("unrelated Downloads GravProxy.exe must not match")
	}
	if matchesAnyPath("", targets) {
		t.Fatal("empty image path must not match")
	}
}
