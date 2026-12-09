package patcher

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows/registry"
)

func TestUpsertAndStripProxyPacArg(t *testing.T) {
	pacURL := "http://127.0.0.1:28081/proxy.pac?v=2"

	got := upsertProxyPacArg(`--profile-directory="Default"`, pacURL)
	want := `--profile-directory="Default" --proxy-pac-url=http://127.0.0.1:28081/proxy.pac?v=2`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	// Idempotent re-apply with updated port
	got2 := upsertProxyPacArg(got, "http://127.0.0.1:28099/proxy.pac?v=2")
	want2 := `--profile-directory="Default" --proxy-pac-url=http://127.0.0.1:28099/proxy.pac?v=2`
	if got2 != want2 {
		t.Fatalf("idempotent update failed: got %q, want %q", got2, want2)
	}

	// Respects --single-argument boundary
	cmd := `"C:\Program Files\Google\Chrome\Application\chrome.exe" --single-argument %1`
	gotCmd := upsertCommandPacArg(cmd, pacURL)
	wantCmd := `"C:\Program Files\Google\Chrome\Application\chrome.exe" --proxy-pac-url=http://127.0.0.1:28081/proxy.pac?v=2 --single-argument %1`
	if gotCmd != wantCmd {
		t.Fatalf("upsertCommandPacArg: got %q, want %q", gotCmd, wantCmd)
	}

	// Re-applying command does not duplicate
	gotCmd2 := upsertCommandPacArg(gotCmd, pacURL)
	if gotCmd2 != wantCmd {
		t.Fatalf("upsertCommandPacArg not idempotent: got %q, want %q", gotCmd2, wantCmd)
	}
}

func TestSupportedBrowserExeMatching(t *testing.T) {
	cases := map[string]bool{
		`C:\Program Files\Google\Chrome\Application\chrome.exe`:                true,
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`:         true,
		`C:\Users\User\AppData\Local\Google\Gemini\Gemini.exe`:                 true,
		`C:\Users\User\AppData\Local\Google\Gemini\GeminiAppLauncher.exe`:      true,
		`C:\Users\User\AppData\Local\Yandex\YandexBrowser\Application\browser.exe`: true,
		`C:\Windows\System32\notepad.exe`:                                      false,
		`C:\SomeApp\browser.exe`:                                               false,
	}
	for path, want := range cases {
		if got := isSupportedBrowserExe(path); got != want {
			t.Fatalf("isSupportedBrowserExe(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestBrowserPACShortcutRoundTrip(t *testing.T) {
	dataDir := t.TempDir()
	lnkDir := t.TempDir()
	chromeLnk := filepath.Join(lnkDir, "Profile - Chrome.lnk")
	otherLnk := filepath.Join(lnkDir, "Notepad.lnk")

	if err := withWScriptShell(func(wshell *ole.IDispatch) error {
		for _, item := range []struct{ path, target, args string }{
			{chromeLnk, `C:\Program Files\Google\Chrome\Application\chrome.exe`, `--profile-directory="Default"`},
			{otherLnk, `C:\Windows\System32\notepad.exe`, `notes.txt`},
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
		t.Fatalf("failed to create test shortcuts: %v", err)
	}

	pacURL := "http://127.0.0.1:28081/proxy.pac?v=2"
	sum, err := applyBrowserPACFlagsIn(dataDir, pacURL, false, []string{lnkDir})
	if err != nil {
		t.Fatalf("applyBrowserPACFlagsIn failed: %v", err)
	}
	if sum.Shortcuts != 1 || !sum.Active {
		t.Fatalf("expected 1 patched shortcut, got %+v", sum)
	}

	readArgs := func(p string) string {
		var out string
		_ = withWScriptShell(func(wshell *ole.IDispatch) error {
			scVar, err := oleutil.CallMethod(wshell, "CreateShortcut", p)
			if err != nil {
				return err
			}
			sc := scVar.ToIDispatch()
			out = oleStrProp(sc, "Arguments")
			sc.Release()
			return nil
		})
		return out
	}

	gotChrome := readArgs(chromeLnk)
	wantChrome := `--profile-directory="Default" --proxy-pac-url=http://127.0.0.1:28081/proxy.pac?v=2`
	if gotChrome != wantChrome {
		t.Fatalf("patched chrome args = %q, want %q", gotChrome, wantChrome)
	}
	if gotOther := readArgs(otherLnk); gotOther != "notes.txt" {
		t.Fatalf("notepad shortcut must stay untouched, got %q", gotOther)
	}

	st := QueryBrowserPACState(dataDir)
	if !st.Active || st.Shortcuts != 1 {
		t.Fatalf("QueryBrowserPACState unexpected: %+v", st)
	}

	restSum, err := RestoreBrowserPACFlags(dataDir)
	if err != nil {
		t.Fatalf("RestoreBrowserPACFlags failed: %v", err)
	}
	if restSum.Shortcuts != 1 {
		t.Fatalf("expected 1 restored shortcut, got %+v", restSum)
	}
	if after := readArgs(chromeLnk); after != `--profile-directory="Default"` {
		t.Fatalf("restored chrome args = %q, want original", after)
	}
	if stAfter := QueryBrowserPACState(dataDir); stAfter.Active {
		t.Fatalf("expected inactive after restore, got %+v", stAfter)
	}
}

func TestBrowserPACCorruptJSONPreservation(t *testing.T) {
	dataDir := t.TempDir()
	lnkDir := t.TempDir()
	bakPath := filepath.Join(dataDir, browserPACBackupFile)
	corrupt := []byte(`{"pacUrl": "broken`)
	if err := os.WriteFile(bakPath, corrupt, 0644); err != nil {
		t.Fatal(err)
	}

	if _, err := loadBrowserPACBackup(dataDir); err == nil {
		t.Fatal("expected loadBrowserPACBackup to fail on corrupt JSON")
	}

	if _, err := applyBrowserPACFlagsIn(dataDir, "http://127.0.0.1:28081/proxy.pac?v=2", false, []string{lnkDir}); err == nil {
		t.Fatal("expected applyBrowserPACFlagsIn to fail on corrupt backup JSON")
	}
	afterApply, err := os.ReadFile(bakPath)
	if err != nil || !bytes.Equal(afterApply, corrupt) {
		t.Fatalf("corrupt backup was overwritten during apply: err=%v content=%q", err, afterApply)
	}

	if _, err := RestoreBrowserPACFlags(dataDir); err == nil {
		t.Fatal("expected RestoreBrowserPACFlags to fail on corrupt backup JSON")
	}
	afterRestore, err := os.ReadFile(bakPath)
	if err != nil || !bytes.Equal(afterRestore, corrupt) {
		t.Fatalf("corrupt backup was removed or modified during restore: err=%v content=%q", err, afterRestore)
	}
}

func TestUpsertCommandPacArgTokenizerEdgeCases(t *testing.T) {
	pacURL := "http://127.0.0.1:28081/proxy.pac?v=2"
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "double_dash_before_percent1",
			in:   `"C:\Program Files\Google\Chrome\Application\chrome.exe" -- "%1"`,
			want: `"C:\Program Files\Google\Chrome\Application\chrome.exe" --proxy-pac-url=http://127.0.0.1:28081/proxy.pac?v=2 -- "%1"`,
		},
		{
			name: "compound_token_with_double_dash_and_separator",
			in:   `"C:\Program Files\Google\Chrome\Application\chrome.exe" -profile="my--profile" -- "%1"`,
			want: `"C:\Program Files\Google\Chrome\Application\chrome.exe" -profile="my--profile" --proxy-pac-url=http://127.0.0.1:28081/proxy.pac?v=2 -- "%1"`,
		},
		{
			name: "compound_token_with_double_dash_no_separator",
			in:   `"C:\Program Files\Google\Chrome\Application\chrome.exe" -profile="my--profile" "%1"`,
			want: `"C:\Program Files\Google\Chrome\Application\chrome.exe" -profile="my--profile" --proxy-pac-url=http://127.0.0.1:28081/proxy.pac?v=2 "%1"`,
		},
		{
			name: "quoted_double_spaces_and_single_argument",
			in:   `"C:\Program Files\Google\Chrome\Application\chrome.exe" --profile-directory="Profile  1" --single-argument %1`,
			want: `"C:\Program Files\Google\Chrome\Application\chrome.exe" --profile-directory="Profile  1" --proxy-pac-url=http://127.0.0.1:28081/proxy.pac?v=2 --single-argument %1`,
		},
		{
			name: "marker_inside_quoted_value_ignored",
			in:   `"C:\Program Files\Google\Chrome\Application\chrome.exe" --profile="a --single-argument b" -- "%1"`,
			want: `"C:\Program Files\Google\Chrome\Application\chrome.exe" --profile="a --single-argument b" --proxy-pac-url=http://127.0.0.1:28081/proxy.pac?v=2 -- "%1"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := upsertCommandPacArg(tc.in, pacURL)
			if got != tc.want {
				t.Fatalf("upsertCommandPacArg:\ngot:  %q\nwant: %q", got, tc.want)
			}
			got2 := upsertCommandPacArg(got, pacURL)
			if got2 != tc.want {
				t.Fatalf("upsertCommandPacArg not idempotent:\ngot:  %q\nwant: %q", got2, tc.want)
			}
		})
	}
}

func TestStripProxyPacArgPreservesQuotedSpacesAndThirdPartyPAC(t *testing.T) {
	in := `--profile-directory="My  Profile" --proxy-pac-url=http://127.0.0.1:28081/proxy.pac?v=2 --proxy-pac-url=http://127.0.0.1:9999/other.pac --user-data-dir="C:\My  Dir"`
	got := stripProxyPacArg(in)
	want := `--profile-directory="My  Profile" --proxy-pac-url=http://127.0.0.1:9999/other.pac --user-data-dir="C:\My  Dir"`
	if got != want {
		t.Fatalf("stripProxyPacArg:\ngot:  %q\nwant: %q", got, want)
	}

	inQuoted := `--profile-directory="Work  Space" --proxy-pac-url="http://127.0.0.1:28081/proxy.pac"`
	gotQuoted := stripProxyPacArg(inQuoted)
	wantQuoted := `--profile-directory="Work  Space"`
	if gotQuoted != wantQuoted {
		t.Fatalf("stripProxyPacArg quoted:\ngot:  %q\nwant: %q", gotQuoted, wantQuoted)
	}
}

func TestBrowserPACNeedsReapplyChecksAllSources(t *testing.T) {
	dataDir := t.TempDir()
	lnkDir := t.TempDir()
	chromeLnk := filepath.Join(lnkDir, "Chrome.lnk")
	pacURL := "http://127.0.0.1:28081/proxy.pac?v=2"

	if err := withWScriptShell(func(wshell *ole.IDispatch) error {
		scVar, err := oleutil.CallMethod(wshell, "CreateShortcut", chromeLnk)
		if err != nil {
			return err
		}
		sc := scVar.ToIDispatch()
		_, _ = oleutil.PutProperty(sc, "TargetPath", `C:\Program Files\Google\Chrome\Application\chrome.exe`)
		_, _ = oleutil.PutProperty(sc, "Arguments", `--profile-directory="Default"`)
		_, err = oleutil.CallMethod(sc, "Save")
		sc.Release()
		return err
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := applyBrowserPACFlagsIn(dataDir, pacURL, false, []string{lnkDir}); err != nil {
		t.Fatal(err)
	}
	if BrowserPACNeedsReapply(dataDir, pacURL) {
		t.Fatal("expected BrowserPACNeedsReapply=false immediately after apply")
	}
	if !BrowserPACNeedsReapply(dataDir, "http://127.0.0.1:29999/proxy.pac?v=2") {
		t.Fatal("expected BrowserPACNeedsReapply=true when PACURL changes")
	}

	if err := withWScriptShell(func(wshell *ole.IDispatch) error {
		scVar, err := oleutil.CallMethod(wshell, "CreateShortcut", chromeLnk)
		if err != nil {
			return err
		}
		sc := scVar.ToIDispatch()
		_, _ = oleutil.PutProperty(sc, "Arguments", `--profile-directory="Default"`)
		_, err = oleutil.CallMethod(sc, "Save")
		sc.Release()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !BrowserPACNeedsReapply(dataDir, pacURL) {
		t.Fatal("expected BrowserPACNeedsReapply=true when shortcut loses PAC flag")
	}

	reg := newMemRegStore()
	progID := "TestPACChromeHTML"
	if err := writeHKCUProgIDCommandWith(reg, progID, `"C:\Chrome\chrome.exe" --proxy-pac-url=`+pacURL+` -- "%1"`, registry.SZ); err != nil {
		t.Fatal(err)
	}
	handlerDataDir := t.TempDir()
	if err := saveBrowserPACBackup(handlerDataDir, browserPACBackup{
		PACURL: pacURL,
		Handlers: []BrowserPACHandlerBackup{
			{ProgID: progID, HadHKCU: false},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if browserPACNeedsReapplyWith(handlerDataDir, pacURL, withWScriptShell, reg) {
		t.Fatal("expected browserPACNeedsReapplyWith=false when handler has expected PAC flag")
	}
	if err := writeHKCUProgIDCommandWith(reg, progID, `"C:\Chrome\chrome.exe" -- "%1"`, registry.SZ); err != nil {
		t.Fatal(err)
	}
	if !browserPACNeedsReapplyWith(handlerDataDir, pacURL, withWScriptShell, reg) {
		t.Fatal("expected browserPACNeedsReapplyWith=true when handler loses PAC flag")
	}
}

func TestDeleteHKCUProgIDPreservesNonEmptyParentAndExpandSZ(t *testing.T) {
	reg := newMemRegStore()
	progID := "TestPACPreserveHTML"
	progRoot := `Software\Classes\` + progID

	k, _, err := reg.CreateKey(registry.CURRENT_USER, progRoot, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.SetStringValue("CustomUserValue", "keep-me"); err != nil {
		_ = k.Close()
		t.Fatal(err)
	}
	_ = k.Close()

	expandCmd := `"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe" -- "%1"`
	if err := writeHKCUProgIDCommandWith(reg, progID, expandCmd, registry.EXPAND_SZ); err != nil {
		t.Fatal(err)
	}
	gotCmd, gotType, hadHKCU := readProgIDCommandWith(reg, progID)
	if !hadHKCU || gotCmd != expandCmd || gotType != registry.EXPAND_SZ {
		t.Fatalf("readProgIDCommandWith mismatch: cmd=%q type=%d hadHKCU=%v", gotCmd, gotType, hadHKCU)
	}

	if err := deleteHKCUProgIDCommandWith(reg, progID); err != nil {
		t.Fatalf("deleteHKCUProgIDCommandWith failed: %v", err)
	}

	rk, err := reg.OpenKey(registry.CURRENT_USER, progRoot, registry.QUERY_VALUE)
	if err != nil {
		t.Fatalf("parent ProgID key with user value was deleted: %v", err)
	}
	val, _, vErr := rk.GetStringValue("CustomUserValue")
	_ = rk.Close()
	if vErr != nil || val != "keep-me" {
		t.Fatalf("expected CustomUserValue=keep-me to survive, got %q err=%v", val, vErr)
	}
	if cmdK, cErr := reg.OpenKey(registry.CURRENT_USER, progRoot+`\shell\open\command`, registry.QUERY_VALUE); cErr == nil {
		_ = cmdK.Close()
		t.Fatal("expected empty shell\\open\\command key to be removed")
	}
}

func TestBuildHandlerAndRunBackupStripsPreExistingGravProxyPAC(t *testing.T) {
	baseCmd := `"C:\Program Files\Google\Chrome\Application\chrome.exe" --single-argument %1`
	patchedCmd := `"C:\Program Files\Google\Chrome\Application\chrome.exe" --proxy-pac-url=http://127.0.0.1:28081/proxy.pac?v=2 --single-argument %1`

	sameAsHKLM := buildHandlerBackup("ChromeHTML", patchedCmd, registry.SZ, true, baseCmd)
	if sameAsHKLM.HadHKCU || sameAsHKLM.OrigCmd != "" {
		t.Fatalf("expected HadHKCU=false OrigCmd=\"\" when stripped HKCU matches HKLM, got %+v", sameAsHKLM)
	}

	customHKCU := `"C:\Program Files\Google\Chrome\Application\chrome.exe" --proxy-pac-url=http://127.0.0.1:28081/proxy.pac --profile-directory="Work" --single-argument %1`
	diffFromHKLM := buildHandlerBackup("ChromeHTML", customHKCU, registry.EXPAND_SZ, true, baseCmd)
	wantOrig := `"C:\Program Files\Google\Chrome\Application\chrome.exe" --profile-directory="Work" --single-argument %1`
	if !diffFromHKLM.HadHKCU || diffFromHKLM.OrigCmd != wantOrig || diffFromHKLM.ValType != registry.EXPAND_SZ {
		t.Fatalf("expected HadHKCU=true with stripped OrigCmd, got %+v", diffFromHKLM)
	}

	unpatchedHKCU := buildHandlerBackup("ChromeHTML", baseCmd, registry.SZ, true, baseCmd)
	if !unpatchedHKCU.HadHKCU || unpatchedHKCU.OrigCmd != baseCmd {
		t.Fatalf("expected pre-existing unpatched HKCU override to keep HadHKCU=true, got %+v", unpatchedHKCU)
	}

	hklmOnly := buildHandlerBackup("ChromeHTML", baseCmd, registry.SZ, false, baseCmd)
	if hklmOnly.HadHKCU || hklmOnly.OrigCmd != "" {
		t.Fatalf("expected HKLM-only backup to have HadHKCU=false OrigCmd=\"\", got %+v", hklmOnly)
	}

	runBak := buildRunBackup("Gemini", `"C:\Users\User\AppData\Local\Google\Gemini\Gemini.exe" --proxy-pac-url=http://127.0.0.1:28081/proxy.pac?v=2 --autostart`, registry.EXPAND_SZ)
	wantRun := `"C:\Users\User\AppData\Local\Google\Gemini\Gemini.exe" --autostart`
	if runBak.OrigCmd != wantRun || runBak.ValType != registry.EXPAND_SZ {
		t.Fatalf("expected Run backup OrigCmd=%q type=%d, got %+v", wantRun, registry.EXPAND_SZ, runBak)
	}
}

func TestApplyBrowserPACSecondWScriptFailureRollsBackNewEntries(t *testing.T) {
	dataDir := t.TempDir()
	lnkDir := t.TempDir()
	oldLnk := filepath.Join(lnkDir, "OldChrome.lnk")
	newLnk := filepath.Join(lnkDir, "NewChrome.lnk")

	if err := withWScriptShell(func(wshell *ole.IDispatch) error {
		for _, p := range []string{oldLnk, newLnk} {
			scVar, err := oleutil.CallMethod(wshell, "CreateShortcut", p)
			if err != nil {
				return err
			}
			sc := scVar.ToIDispatch()
			_, _ = oleutil.PutProperty(sc, "TargetPath", `C:\Program Files\Google\Chrome\Application\chrome.exe`)
			_, _ = oleutil.PutProperty(sc, "Arguments", `--profile-directory="Default"`)
			_, err = oleutil.CallMethod(sc, "Save")
			sc.Release()
			if err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("create test shortcuts: %v", err)
	}

	if err := saveBrowserPACBackup(dataDir, browserPACBackup{
		PACURL: "http://127.0.0.1:28081/proxy.pac?v=2",
		Shortcuts: []BrowserPACShortcutBackup{
			{ShortcutPath: oldLnk, Arguments: `--profile-directory="Default"`},
		},
	}); err != nil {
		t.Fatalf("seed backup: %v", err)
	}

	calls := 0
	simErr := errors.New("simulated WScript.Shell failure")
	wscriptFailSecond := func(fn func(*ole.IDispatch) error) error {
		calls++
		if calls == 1 {
			return withWScriptShell(fn)
		}
		return simErr
	}

	sum, err := applyBrowserPACFlagsWith(dataDir, "http://127.0.0.1:28099/proxy.pac?v=2", false, []string{lnkDir}, wscriptFailSecond)
	if err == nil || !errors.Is(err, simErr) {
		t.Fatalf("expected wrapped simulated error, got sum=%+v err=%v", sum, err)
	}
	if sum.Shortcuts != 0 {
		t.Fatalf("expected 0 patched shortcuts on COM failure, got %+v", sum)
	}

	bak, loadErr := loadBrowserPACBackup(dataDir)
	if loadErr != nil {
		t.Fatalf("load rolled-back backup: %v", loadErr)
	}
	if len(bak.Shortcuts) != 1 || filepath.Clean(bak.Shortcuts[0].ShortcutPath) != filepath.Clean(oldLnk) {
		t.Fatalf("expected only pre-existing shortcut %q in rolled-back backup, got %+v", oldLnk, bak.Shortcuts)
	}
}

func TestStripProxyPacArgUsesIsOurPACURL(t *testing.T) {
	in := `--proxy-pac-url=http://127.0.0.1:1080/proxy.pac --proxy-pac-url=http://127.0.0.1:28081/proxy.pac --proxy-pac-url=http://127.0.0.1:29000/proxy.pac?v=2 --proxy-pac-url=http://127.0.0.1:29001/proxy.pac?gravproxy=1`
	got := stripProxyPacArg(in)
	want := `--proxy-pac-url=http://127.0.0.1:1080/proxy.pac`
	if got != want {
		t.Fatalf("stripProxyPacArg must preserve unrelated loopback /proxy.pac:\ngot:  %q\nwant: %q", got, want)
	}
}

func TestIsAnyChromiumBrowserRunningVendorPathCheck(t *testing.T) {
	makeEnum := func(procs []struct {
		pid  uint32
		name string
	}) func(func(uint32, uint32, string) bool) bool {
		return func(fn func(uint32, uint32, string) bool) bool {
			for _, p := range procs {
				if !fn(p.pid, 0, p.name) {
					break
				}
			}
			return true
		}
	}

	if isAnyChromiumBrowserRunningWith(
		makeEnum([]struct {
			pid  uint32
			name string
		}{{10, "browser.exe"}, {11, "launcher.exe"}}),
		func(pid uint32) string {
			if pid == 10 {
				return `C:\SomeApp\browser.exe`
			}
			return `C:\Games\GameLauncher\launcher.exe`
		},
	) {
		t.Fatal("unrelated browser.exe / launcher.exe must not be detected as Chromium browsers")
	}

	if isAnyChromiumBrowserRunningWith(
		makeEnum([]struct {
			pid  uint32
			name string
		}{{10, "browser.exe"}}),
		func(uint32) string { return "" },
	) {
		t.Fatal("browser.exe with unreadable image path must not trigger false positive")
	}

	if !isAnyChromiumBrowserRunningWith(
		makeEnum([]struct {
			pid  uint32
			name string
		}{{20, "browser.exe"}}),
		func(uint32) string { return `C:\Users\U\AppData\Local\Yandex\YandexBrowser\Application\browser.exe` },
	) {
		t.Fatal("expected Yandex browser.exe to match")
	}

	if !isAnyChromiumBrowserRunningWith(
		makeEnum([]struct {
			pid  uint32
			name string
		}{{21, "launcher.exe"}}),
		func(uint32) string { return `C:\Users\U\AppData\Local\Programs\Opera\launcher.exe` },
	) {
		t.Fatal("expected Opera launcher.exe to match")
	}

	if !isAnyChromiumBrowserRunningWith(
		makeEnum([]struct {
			pid  uint32
			name string
		}{{22, "chrome.exe"}}),
		func(uint32) string { return "" },
	) {
		t.Fatal("expected chrome.exe to match directly")
	}
}

func TestApplyBrowserPACPropagatesScanAndRegistryErrors(t *testing.T) {
	t.Run("first COM scan pass error propagated", func(t *testing.T) {
		dataDir := t.TempDir()
		lnkDir := t.TempDir()
		dummyLnk := filepath.Join(lnkDir, "Chrome.lnk")
		if err := os.WriteFile(dummyLnk, []byte("lnk"), 0644); err != nil {
			t.Fatal(err)
		}
		scanErr := errors.New("COM scan init failed")
		_, err := applyBrowserPACFlagsWithReg(
			dataDir,
			"http://127.0.0.1:28081/proxy.pac?v=2",
			false,
			[]string{lnkDir},
			func(func(*ole.IDispatch) error) error { return scanErr },
			newMemRegStore(),
		)
		if !errors.Is(err, scanErr) {
			t.Fatalf("expected first COM pass error to propagate, got %v", err)
		}
	})

	t.Run("handler and run registry write errors propagated", func(t *testing.T) {
		reg := newMemRegStore()
		if err := writeHKCUProgIDCommandWith(reg, "ChromeHTML", `"C:\Program Files\Google\Chrome\Application\chrome.exe" -- "%1"`, registry.SZ); err != nil {
			t.Fatal(err)
		}
		rk, _, err := reg.CreateKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE)
		if err != nil {
			t.Fatal(err)
		}
		_ = rk.SetStringValue("Gemini", `"C:\Users\U\AppData\Local\Google\Gemini\Gemini.exe" --autostart`)
		_ = rk.Close()

		writeErr := errors.New("simulated reg write denied")
		reg.setStringErr = func(path, name string) error {
			return writeErr
		}

		sum, err := applyBrowserPACFlagsWithReg(
			t.TempDir(),
			"http://127.0.0.1:28081/proxy.pac?v=2",
			true,
			[]string{t.TempDir()},
			func(fn func(*ole.IDispatch) error) error { return nil },
			reg,
		)
		if !errors.Is(err, writeErr) {
			t.Fatalf("expected registry write error to propagate, got sum=%+v err=%v", sum, err)
		}
		if sum.Handlers != 0 || sum.RunEntries != 0 {
			t.Fatalf("expected 0 patched handlers/runs on write error, got %+v", sum)
		}
	})
}

func createTestLnk(t *testing.T, path, target, args string) {
	t.Helper()
	if err := withWScriptShell(func(wshell *ole.IDispatch) error {
		scVar, err := oleutil.CallMethod(wshell, "CreateShortcut", path)
		if err != nil {
			return err
		}
		sc := scVar.ToIDispatch()
		_, _ = oleutil.PutProperty(sc, "TargetPath", target)
		_, _ = oleutil.PutProperty(sc, "Arguments", args)
		_, err = oleutil.CallMethod(sc, "Save")
		sc.Release()
		return err
	}); err != nil {
		t.Fatalf("create shortcut %q: %v", path, err)
	}
}

func readTestLnkArgs(t *testing.T, path string) string {
	t.Helper()
	var out string
	if err := withWScriptShell(func(wshell *ole.IDispatch) error {
		scVar, err := oleutil.CallMethod(wshell, "CreateShortcut", path)
		if err != nil {
			return err
		}
		sc := scVar.ToIDispatch()
		out = oleStrProp(sc, "Arguments")
		sc.Release()
		return nil
	}); err != nil {
		t.Fatalf("read shortcut %q: %v", path, err)
	}
	return out
}

func TestRestoreBrowserPACNonWritableShortcuts(t *testing.T) {
	const pacURL = "http://127.0.0.1:28081/proxy.pac?v=2"

	t.Run("non-writable shortcut without GravProxy PAC flag marked restored", func(t *testing.T) {
		dataDir := t.TempDir()
		lnkDir := t.TempDir()
		thirdPartyLnk := filepath.Join(lnkDir, "Chrome.lnk")
		sameArgsLnk := filepath.Join(lnkDir, "Edge.lnk")

		createTestLnk(t, thirdPartyLnk, `C:\Program Files\Google\Chrome\Application\chrome.exe`, `--profile-directory="Default" --proxy-pac-url=http://127.0.0.1:1080/proxy.pac`)
		createTestLnk(t, sameArgsLnk, `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`, `--profile-directory="Work"`)

		for _, p := range []string{thirdPartyLnk, sameArgsLnk} {
			if err := os.Chmod(p, 0444); err != nil {
				t.Fatalf("chmod read-only %q: %v", p, err)
			}
			p := p
			t.Cleanup(func() { _ = os.Chmod(p, 0644) })
			if isFileWritable(p) {
				t.Fatalf("expected %q to be non-writable", p)
			}
		}

		if err := saveBrowserPACBackup(dataDir, browserPACBackup{
			PACURL: pacURL,
			Shortcuts: []BrowserPACShortcutBackup{
				{ShortcutPath: thirdPartyLnk, Arguments: `--profile-directory="Default"`},
				{ShortcutPath: sameArgsLnk, Arguments: `--profile-directory="Work"`},
			},
		}); err != nil {
			t.Fatal(err)
		}

		if HasNonWritablePatchedBrowserShortcuts(dataDir) {
			t.Fatal("expected HasNonWritablePatchedBrowserShortcuts=false when GravProxy PAC flag is already absent")
		}

		sum, err := restoreBrowserPACFlagsWith(dataDir, withWScriptShell, newMemRegStore())
		if err != nil {
			t.Fatalf("expected nil error for already-clean non-writable shortcuts, got %v", err)
		}
		if sum.Shortcuts != 0 {
			t.Fatalf("expected 0 modified shortcuts, got %+v", sum)
		}
		if _, statErr := os.Stat(filepath.Join(dataDir, browserPACBackupFile)); !os.IsNotExist(statErr) {
			t.Fatalf("expected backup file removed after all shortcuts verified clean, statErr=%v", statErr)
		}
	})

	t.Run("non-writable shortcut still carrying GravProxy PAC flag fails", func(t *testing.T) {
		dataDir := t.TempDir()
		lnkDir := t.TempDir()
		patchedLnk := filepath.Join(lnkDir, "Chrome.lnk")

		createTestLnk(t, patchedLnk, `C:\Program Files\Google\Chrome\Application\chrome.exe`, `--profile-directory="Default" --proxy-pac-url=`+pacURL)
		if err := os.Chmod(patchedLnk, 0444); err != nil {
			t.Fatalf("chmod read-only: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(patchedLnk, 0644) })
		if isFileWritable(patchedLnk) {
			t.Fatalf("expected %q to be non-writable", patchedLnk)
		}

		if err := saveBrowserPACBackup(dataDir, browserPACBackup{
			PACURL: pacURL,
			Shortcuts: []BrowserPACShortcutBackup{
				{ShortcutPath: patchedLnk, Arguments: `--profile-directory="Default"`},
			},
		}); err != nil {
			t.Fatal(err)
		}

		if !HasNonWritablePatchedBrowserShortcuts(dataDir) {
			t.Fatal("expected HasNonWritablePatchedBrowserShortcuts=true when non-writable shortcut still has GravProxy PAC flag")
		}

		_, err := restoreBrowserPACFlagsWith(dataDir, withWScriptShell, newMemRegStore())
		if err == nil || !strings.Contains(err.Error(), "shortcut not writable") {
			t.Fatalf("expected shortcut not writable error, got %v", err)
		}
		bak, loadErr := loadBrowserPACBackup(dataDir)
		if loadErr != nil || len(bak.Shortcuts) != 1 {
			t.Fatalf("expected shortcut retained in backup after failure, got bak=%+v err=%v", bak, loadErr)
		}
	})

	t.Run("inspection failure fails safe in HasNonWritablePatchedBrowserShortcuts", func(t *testing.T) {
		dataDir := t.TempDir()
		lnkDir := t.TempDir()
		cleanLnk := filepath.Join(lnkDir, "Chrome.lnk")
		createTestLnk(t, cleanLnk, `C:\Program Files\Google\Chrome\Application\chrome.exe`, `--profile-directory="Default"`)
		if err := os.Chmod(cleanLnk, 0444); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cleanLnk, 0644) })

		if err := saveBrowserPACBackup(dataDir, browserPACBackup{
			PACURL: pacURL,
			Shortcuts: []BrowserPACShortcutBackup{
				{ShortcutPath: cleanLnk, Arguments: `--profile-directory="Default"`},
			},
		}); err != nil {
			t.Fatal(err)
		}

		got := hasNonWritablePatchedBrowserShortcutsWith(dataDir, func(func(*ole.IDispatch) error) error {
			return errors.New("simulated COM init failure")
		})
		if !got {
			t.Fatal("expected hasNonWritablePatchedBrowserShortcutsWith=true when WScript inspection fails")
		}
	})
}

func TestCleanupShortcutDirsPACFlagsWith(t *testing.T) {
	root := t.TempDir()
	subDir := filepath.Join(root, "Sub")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatal(err)
	}

	chromeLnk := filepath.Join(root, "Google Chrome.lnk")
	edgeMixedLnk := filepath.Join(subDir, "Microsoft Edge.lnk")
	thirdPartyLnk := filepath.Join(root, "ThirdParty.lnk")
	notepadLnk := filepath.Join(root, "Notepad.lnk")

	createTestLnk(t, chromeLnk, `C:\Program Files\Google\Chrome\Application\chrome.exe`, `--profile-directory="Default" --proxy-pac-url=http://127.0.0.1:28081/proxy.pac?v=2`)
	createTestLnk(t, edgeMixedLnk, `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`, `--proxy-pac-url=http://127.0.0.1:29000/proxy.pac?gravproxy=1 --proxy-pac-url=http://127.0.0.1:1080/proxy.pac`)
	createTestLnk(t, thirdPartyLnk, `C:\Program Files\Google\Chrome\Application\chrome.exe`, `--proxy-pac-url=http://127.0.0.1:1080/proxy.pac`)
	createTestLnk(t, notepadLnk, `C:\Windows\System32\notepad.exe`, `notes.txt`)

	outsideDir := t.TempDir()
	outsideLnk := filepath.Join(outsideDir, "OutsideChrome.lnk")
	outsideArgs := `--proxy-pac-url=http://127.0.0.1:28081/proxy.pac?v=2`
	createTestLnk(t, outsideLnk, `C:\Program Files\Google\Chrome\Application\chrome.exe`, outsideArgs)
	junctionDir := filepath.Join(root, "Linked")
	junctionCreated := false
	if _, err := exec.Command("cmd.exe", "/c", "mklink", "/J", junctionDir, outsideDir).CombinedOutput(); err == nil {
		junctionCreated = true
	}

	cleaned, err := cleanupShortcutDirsPACFlagsWith([]string{root}, withWScriptShell)
	if err != nil {
		t.Fatalf("cleanupShortcutDirsPACFlagsWith failed: %v", err)
	}
	if cleaned != 2 {
		t.Fatalf("cleaned = %d, want 2", cleaned)
	}

	if got := readTestLnkArgs(t, chromeLnk); got != `--profile-directory="Default"` {
		t.Fatalf("chromeLnk args = %q, want %q", got, `--profile-directory="Default"`)
	}
	if got := readTestLnkArgs(t, edgeMixedLnk); got != `--proxy-pac-url=http://127.0.0.1:1080/proxy.pac` {
		t.Fatalf("edgeMixedLnk args = %q, want third-party PAC preserved", got)
	}
	if got := readTestLnkArgs(t, thirdPartyLnk); got != `--proxy-pac-url=http://127.0.0.1:1080/proxy.pac` {
		t.Fatalf("thirdPartyLnk args = %q, must stay untouched", got)
	}
	if got := readTestLnkArgs(t, notepadLnk); got != `notes.txt` {
		t.Fatalf("notepadLnk args = %q, must stay untouched", got)
	}
	if junctionCreated {
		if got := readTestLnkArgs(t, outsideLnk); got != outsideArgs {
			t.Fatalf("shortcut behind junction was modified: got %q, want %q", got, outsideArgs)
		}
	}

	cleanedAgain, err := cleanupShortcutDirsPACFlagsWith([]string{root}, withWScriptShell)
	if err != nil || cleanedAgain != 0 {
		t.Fatalf("second cleanup pass = (%d, %v), want (0, nil)", cleanedAgain, err)
	}
}
