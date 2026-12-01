package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPACModeDefaultsAndLegacyCompat(t *testing.T) {
	if def := Default(); def.PACMode != "browser" {
		t.Fatalf("expected Default().PACMode=browser, got %q", def.PACMode)
	}

	dir := t.TempDir()
	// Legacy config.json without pacMode field stays "system" until user switches
	legacyJSON := `{"mode":"vless","proxyPort":28080,"pacPort":28081,"components":{"browserPac":true}}`
	if err := os.WriteFile(filepath.Join(dir, ConfigFileName), []byte(legacyJSON), 0644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PACMode != "system" {
		t.Fatalf("expected legacy config without pacMode to load as system, got %q", cfg.PACMode)
	}

	// Explicit browser mode persists cleanly
	cfg.PACMode = "browser"
	if err := SaveToDir(dir, cfg); err != nil {
		t.Fatal(err)
	}
	cfg2, err := LoadFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.PACMode != "browser" {
		t.Fatalf("expected saved browser pacMode, got %q", cfg2.PACMode)
	}
}
