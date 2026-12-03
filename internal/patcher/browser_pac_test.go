package patcher

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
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
