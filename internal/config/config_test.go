package config

import (
	"encoding/hex"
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
	if finalCfg.PACPort == finalCfg.ProxyPort {
		t.Fatalf("expected final PACPort != ProxyPort, both %d", finalCfg.ProxyPort)
	}
}

func TestEnsureControlTokenConcurrent(t *testing.T) {
	runConcurrent := func(t *testing.T, fn func(string) (string, error)) {
		t.Helper()
		dir := t.TempDir()
		const workers = 16
		start := make(chan struct{})
		tokens := make(chan string, workers)
		errs := make(chan error, workers)

		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				tok, err := fn(dir)
				if err != nil {
					errs <- err
					return
				}
				tokens <- tok
			}()
		}
		close(start)
		wg.Wait()
		close(tokens)
		close(errs)

		for err := range errs {
			t.Fatalf("concurrent token creation failed: %v", err)
		}

		var first string
		count := 0
		for tok := range tokens {
			count++
			if len(tok) != 64 {
				t.Fatalf("expected 64-char hex token, got len=%d (%q)", len(tok), tok)
			}
			if _, err := hex.DecodeString(tok); err != nil {
				t.Fatalf("token is not valid hex: %v", err)
			}
			if first == "" {
				first = tok
			} else if tok != first {
				t.Fatalf("split-brain tokens observed: %q != %q", tok, first)
			}
		}
		if count != workers {
			t.Fatalf("expected %d tokens, got %d", workers, count)
		}
		if onDisk := ReadControlToken(dir); onDisk != first {
			t.Fatalf("disk token mismatch: got %q, want %q", onDisk, first)
		}
		leftovers, err := filepath.Glob(filepath.Join(dir, TokenFileName+".tmp.*"))
		if err != nil {
			t.Fatal(err)
		}
		if len(leftovers) != 0 {
			t.Fatalf("expected no leftover token temp files, found %v", leftovers)
		}
	}

	t.Run("serialized", func(t *testing.T) {
		runConcurrent(t, EnsureControlToken)
	})
	t.Run("cross_process_race", func(t *testing.T) {
		runConcurrent(t, ensureControlTokenUnlocked)
	})
	t.Run("preserves_existing_valid_token", func(t *testing.T) {
		dir := t.TempDir()
		want := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		if err := os.WriteFile(filepath.Join(dir, TokenFileName), []byte(want), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := EnsureControlToken(dir)
		if err != nil {
			t.Fatalf("EnsureControlToken failed: %v", err)
		}
		if got != want {
			t.Fatalf("expected existing token %q, got %q", want, got)
		}
	})
	t.Run("recovers_short_corrupt_token", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, TokenFileName), []byte("short"), 0600); err != nil {
			t.Fatal(err)
		}
		tok, err := EnsureControlToken(dir)
		if err != nil {
			t.Fatalf("EnsureControlToken failed on corrupt file: %v", err)
		}
		if len(tok) != 64 {
			t.Fatalf("expected 64-char replacement token, got len=%d", len(tok))
		}
		if onDisk := ReadControlToken(dir); onDisk != tok {
			t.Fatalf("disk token mismatch: got %q, want %q", onDisk, tok)
		}
		leftovers, err := filepath.Glob(filepath.Join(dir, TokenFileName+".tmp.*"))
		if err != nil {
			t.Fatal(err)
		}
		if len(leftovers) != 0 {
			t.Fatalf("expected no leftover token temp files, found %v", leftovers)
		}
	})
}

func TestNormalizePortCollision(t *testing.T) {
	cases := []struct {
		name      string
		proxyPort int
		pacPort   int
		wantProxy int
		wantPAC   int
	}{
		{name: "same_default_proxy", proxyPort: 28080, pacPort: 28080, wantProxy: 28080, wantPAC: 28081},
		{name: "same_default_pac", proxyPort: 28081, pacPort: 28081, wantProxy: 28081, wantPAC: 28082},
		{name: "same_max_port", proxyPort: 65535, pacPort: 65535, wantProxy: 65535, wantPAC: 65534},
		{name: "same_min_port", proxyPort: 1, pacPort: 1, wantProxy: 1, wantPAC: 2},
		{name: "zero_pac_collides_with_proxy", proxyPort: DefaultPACPt, pacPort: 0, wantProxy: DefaultPACPt, wantPAC: DefaultPACPt + 1},
		{name: "zero_proxy_collides_with_pac", proxyPort: 0, pacPort: DefaultProxyPt, wantProxy: DefaultProxyPt, wantPAC: DefaultProxyPt + 1},
		{name: "distinct_ports_preserved", proxyPort: 18080, pacPort: 18090, wantProxy: 18080, wantPAC: 18090},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := Default()
			cfg.ProxyPort = tc.proxyPort
			cfg.PACPort = tc.pacPort
			if err := SaveToDir(dir, cfg); err != nil {
				t.Fatalf("SaveToDir failed: %v", err)
			}
			loaded, err := LoadFromDir(dir)
			if err != nil {
				t.Fatalf("LoadFromDir failed: %v", err)
			}
			if loaded.ProxyPort != tc.wantProxy || loaded.PACPort != tc.wantPAC {
				t.Fatalf("got ProxyPort=%d PACPort=%d, want %d %d", loaded.ProxyPort, loaded.PACPort, tc.wantProxy, tc.wantPAC)
			}
			if loaded.ProxyPort == loaded.PACPort {
				t.Fatalf("expected distinct ports, both %d", loaded.ProxyPort)
			}
		})
	}

	t.Run("raw_json_load_collision", func(t *testing.T) {
		dir := t.TempDir()
		raw := `{"mode":"vless","proxyPort":28080,"pacPort":28080}`
		if err := os.WriteFile(filepath.Join(dir, ConfigFileName), []byte(raw), 0644); err != nil {
			t.Fatal(err)
		}
		loaded, err := LoadFromDir(dir)
		if err != nil {
			t.Fatalf("LoadFromDir failed: %v", err)
		}
		if loaded.ProxyPort != 28080 || loaded.PACPort != 28081 {
			t.Fatalf("got ProxyPort=%d PACPort=%d, want 28080 28081", loaded.ProxyPort, loaded.PACPort)
		}
	})
}

func TestSaveToDirCleansTempOnFailure(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, ConfigFileName)
	if err := os.Mkdir(dst, 0755); err != nil {
		t.Fatal(err)
	}
	if err := SaveToDir(dir, Default()); err == nil {
		t.Fatal("expected SaveToDir to fail when config.json is a directory")
	}
	leftovers, err := filepath.Glob(filepath.Join(dir, ConfigFileName+".tmp.*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("expected temp file cleanup on SaveToDir failure, found %v", leftovers)
	}
}

func TestControlTokenValidationAndConcurrentCorruptRecovery(t *testing.T) {
	invalidCases := []struct {
		name string
		raw  string
	}{
		{"too_short", "short"},
		{"crlf_injection", "0123456789abcdef0123456789abcdef\r\nX-Evil: 1"},
		{"embedded_newline", "0123456789abcdef\n0123456789abcdef"},
		{"embedded_space", "0123456789abcdef 0123456789abcdef"},
		{"non_hex_chars", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"},
		{"odd_length", "0123456789abcdef0123456789abcdef0"},
		{"control_char", "0123456789abcdef0123456789abcdef\x00abcdef0123456789"},
	}
	for _, tc := range invalidCases {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tokPath := filepath.Join(dir, TokenFileName)
			if err := os.WriteFile(tokPath, []byte(tc.raw), 0600); err != nil {
				t.Fatal(err)
			}
			if _, ok := readValidControlToken(tokPath); ok {
				t.Fatalf("readValidControlToken unexpectedly accepted %q", tc.raw)
			}
			if got := ReadControlToken(dir); got != "" {
				t.Fatalf("ReadControlToken expected empty for invalid token %q, got %q", tc.raw, got)
			}
		})
	}

	for _, seed := range []struct {
		name string
		raw  string
	}{
		{"short_corrupt", "short"},
		{"crlf_corrupt", "0123456789abcdef\r\n0123456789abcdef0123456789abcdef"},
	} {
		t.Run("concurrent_recovery_"+seed.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, TokenFileName), []byte(seed.raw), 0600); err != nil {
				t.Fatal(err)
			}

			const workers = 16
			start := make(chan struct{})
			tokens := make(chan string, workers)
			errs := make(chan error, workers)
			var wg sync.WaitGroup
			for i := 0; i < workers; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					tok, err := ensureControlTokenUnlocked(dir)
					if err != nil {
						errs <- err
						return
					}
					tokens <- tok
				}()
			}
			close(start)
			wg.Wait()
			close(tokens)
			close(errs)

			for err := range errs {
				t.Fatalf("concurrent corrupt recovery failed: %v", err)
			}
			var first string
			for tok := range tokens {
				if len(tok) != 64 {
					t.Fatalf("expected 64-char hex token, got len=%d (%q)", len(tok), tok)
				}
				if _, err := hex.DecodeString(tok); err != nil {
					t.Fatalf("recovered token is not valid hex: %v", err)
				}
				if first == "" {
					first = tok
				} else if tok != first {
					t.Fatalf("split-brain on concurrent corrupt recovery: %q != %q", tok, first)
				}
			}
			if onDisk := ReadControlToken(dir); onDisk != first {
				t.Fatalf("disk token mismatch after recovery: got %q, want %q", onDisk, first)
			}
		})
	}
}

func TestAntigravityLaunchConfigDefaultsNormalizeAndPersist(t *testing.T) {
	def := Default()
	if !def.AntigravityAutoConfirm || def.AntigravityLaunchPath != "" {
		t.Fatalf("unexpected defaults: path=%q autoConfirm=%v", def.AntigravityLaunchPath, def.AntigravityAutoConfirm)
	}

	dir := t.TempDir()
	legacyJSON := `{"mode":"vless","proxyPort":28080,"pacPort":28081}`
	if err := os.WriteFile(filepath.Join(dir, ConfigFileName), []byte(legacyJSON), 0644); err != nil {
		t.Fatal(err)
	}
	loadedLegacy, err := LoadFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !loadedLegacy.AntigravityAutoConfirm {
		t.Fatal("expected omitted antigravityAutoConfirm in legacy config to default to true")
	}

	cfg := Default()
	cfg.AntigravityLaunchPath = `  "C:\Users\Test\AntigravityUnlock-src\dist\"  `
	cfg.AntigravityAutoConfirm = false
	if err := SaveToDir(dir, cfg); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.AntigravityLaunchPath != `C:\Users\Test\AntigravityUnlock-src\dist` {
		t.Fatalf("unexpected normalized launch path: %q", reloaded.AntigravityLaunchPath)
	}
	if reloaded.AntigravityAutoConfirm {
		t.Fatal("expected explicit antigravityAutoConfirm=false to persist")
	}
}

func TestOpenCodeConfigDefaultsNormalizeAndPersist(t *testing.T) {
	def := Default()
	if def.OpenCodeProxyPort != DefaultOpenCodeProxyPt {
		t.Fatalf("expected Default().OpenCodeProxyPort=%d, got %d", DefaultOpenCodeProxyPt, def.OpenCodeProxyPort)
	}

	dir := t.TempDir()
	legacyJSON := `{"mode":"vless","proxyPort":28082,"pacPort":28083}`
	if err := os.WriteFile(filepath.Join(dir, ConfigFileName), []byte(legacyJSON), 0644); err != nil {
		t.Fatal(err)
	}
	loadedLegacy, err := LoadFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if loadedLegacy.OpenCodeProxyPort == loadedLegacy.ProxyPort || loadedLegacy.OpenCodeProxyPort == loadedLegacy.PACPort || loadedLegacy.OpenCodeProxyPort <= 0 {
		t.Fatalf("expected OpenCodeProxyPort collision to resolve away from %d/%d, got %d", loadedLegacy.ProxyPort, loadedLegacy.PACPort, loadedLegacy.OpenCodeProxyPort)
	}

	cfg := Default()
	cfg.OpenCodeProxyPort = 29090
	cfg.OpenCodeEndpointURL = "  vless://test-node  "
	cfg.OpenCodePinnedNode = true
	if err := SaveToDir(dir, cfg); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.OpenCodeProxyPort != 29090 || reloaded.OpenCodeEndpointURL != "vless://test-node" || !reloaded.OpenCodePinnedNode {
		t.Fatalf("unexpected persisted OpenCode config: %+v", reloaded)
	}
}
