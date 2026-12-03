package config

import (
	"os"
	"path/filepath"
	"sync"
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

func TestSaveToDirConcurrentAtomicReplace(t *testing.T) {
	dir := t.TempDir()
	const workers = 6
	const iters = 15

	var wg sync.WaitGroup
	errs := make(chan error, workers*iters*2)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				cfg := Default()
				cfg.ProxyPort = 28080 + (id % 5)
				cfg.PACPort = 28081 + (i % 5)
				if err := SaveToDir(dir, cfg); err != nil {
					errs <- err
					return
				}
				if _, err := LoadFromDir(dir); err != nil {
					errs <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent SaveToDir/LoadFromDir failed: %v", err)
	}

	leftovers, err := filepath.Glob(filepath.Join(dir, ConfigFileName+".tmp.*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("expected no leftover temp files, found %v", leftovers)
	}
	finalCfg, err := LoadFromDir(dir)
	if err != nil {
		t.Fatalf("final LoadFromDir failed: %v", err)
	}
	if finalCfg.ProxyPort < 28080 || finalCfg.ProxyPort > 28084 {
		t.Fatalf("unexpected final ProxyPort: %d", finalCfg.ProxyPort)
	}
}
