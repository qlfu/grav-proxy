package patcher

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveAntigravityLaunchTarget(t *testing.T) {
	t.Run("directory_with_AntigravityUnlock_exe", func(t *testing.T) {
		distDir := filepath.Join(t.TempDir(), "AntigravityUnlock-src", "dist")
		if err := os.MkdirAll(distDir, 0755); err != nil {
			t.Fatal(err)
		}
		unlockExe := filepath.Join(distDir, "AntigravityUnlock.exe")
		if err := os.WriteFile(unlockExe, []byte("MZ"), 0644); err != nil {
			t.Fatal(err)
		}

		got, err := ResolveAntigravityLaunchTarget(` "`+distDir+`\" `, false, nil)
		if err != nil {
			t.Fatalf("ResolveAntigravityLaunchTarget failed: %v", err)
		}
		if !strings.EqualFold(got.ExePath, unlockExe) {
			t.Fatalf("ExePath = %q, want %q", got.ExePath, unlockExe)
		}
		if !strings.EqualFold(got.WorkDir, distDir) {
			t.Fatalf("WorkDir = %q, want %q", got.WorkDir, distDir)
		}
		if !got.IsWrapper || !got.FromCustom {
			t.Fatalf("expected IsWrapper=true FromCustom=true, got %+v", got)
		}
	})

	t.Run("directory_with_direct_Antigravity_exe", func(t *testing.T) {
		appDir := filepath.Join(t.TempDir(), "PortableAG")
		if err := os.MkdirAll(appDir, 0755); err != nil {
			t.Fatal(err)
		}
		agExe := filepath.Join(appDir, "Antigravity.exe")
		ideExe := filepath.Join(appDir, "Antigravity IDE.exe")
		_ = os.WriteFile(agExe, []byte("MZ"), 0644)
		_ = os.WriteFile(ideExe, []byte("MZ"), 0644)

		gotMain, err := ResolveAntigravityLaunchTarget(appDir, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.EqualFold(gotMain.ExePath, agExe) || gotMain.IsWrapper {
			t.Fatalf("unexpected main resolution: %+v", gotMain)
		}

		gotIDE, err := ResolveAntigravityLaunchTarget(appDir, true, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.EqualFold(gotIDE.ExePath, ideExe) || gotIDE.IsWrapper {
			t.Fatalf("unexpected IDE resolution: %+v", gotIDE)
		}
	})

	t.Run("direct_file_and_single_exe_fallback_and_errors", func(t *testing.T) {
		dir := t.TempDir()
		customExe := filepath.Join(dir, "custom-launcher.exe")
		_ = os.WriteFile(customExe, []byte("MZ"), 0644)
		_ = os.WriteFile(filepath.Join(dir, "unins000.exe"), []byte("MZ"), 0644)

		gotDir, err := ResolveAntigravityLaunchTarget(dir, false, nil)
		if err != nil {
			t.Fatalf("single exe fallback failed: %v", err)
		}
		if !strings.EqualFold(gotDir.ExePath, customExe) || !gotDir.IsWrapper {
			t.Fatalf("unexpected fallback result: %+v", gotDir)
		}

		gotFile, err := ResolveAntigravityLaunchTarget(customExe, false, nil)
		if err != nil {
			t.Fatalf("direct file failed: %v", err)
		}
		if !strings.EqualFold(gotFile.ExePath, customExe) || !gotFile.IsWrapper {
			t.Fatalf("unexpected direct file result: %+v", gotFile)
		}

		if _, err := ResolveAntigravityLaunchTarget(filepath.Join(dir, "missing"), false, nil); err == nil {
			t.Fatal("expected error for missing path")
		}
		emptyDir := filepath.Join(dir, "empty")
		_ = os.MkdirAll(emptyDir, 0755)
		if _, err := ResolveAntigravityLaunchTarget(emptyDir, false, nil); err == nil {
			t.Fatal("expected error for empty directory")
		}
	})

	t.Run("empty_config_uses_standard_roots_and_recognizes_ag_launch_shortcut", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "Antigravity")
		_ = os.MkdirAll(root, 0755)
		agExe := filepath.Join(root, "Antigravity.exe")
		_ = os.WriteFile(agExe, []byte("MZ"), 0644)

		got, err := ResolveAntigravityLaunchTarget("", false, []string{root})
		if err != nil {
			t.Fatalf("default root resolution failed: %v", err)
		}
		if !strings.EqualFold(got.ExePath, agExe) || got.IsWrapper || got.FromCustom {
			t.Fatalf("unexpected default resolution: %+v", got)
		}
		if !isAntigravityAppTarget(`C:\Users\User\AppData\Local\ag-proxy\ag_launch.exe`) {
			t.Fatal("expected legacy ag_launch.exe shortcut target to be recognized")
		}
	})
}
