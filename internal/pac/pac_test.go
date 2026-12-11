package pac

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

func TestGeneratePACScriptIsolation(t *testing.T) {
	script := GeneratePACScript("127.0.0.1", 28080, nil, true)
	for _, host := range []string{
		"cloudcode-pa.googleapis.com",
		"daily-cloudcode-pa.sandbox.googleapis.com",
		"gemini.google.com",
		"notebooklm.google.com",
		"claude.ai",
		"api.anthropic.com",
		"v0.app",
		"opencode.ai",
		"muse.ai",
		"meta.ai",
		"api.meta.ai",
		"meta.com",
		"llama.com",
		"api.llama.com",
		"github.com",
		"api.github.com",
		"githubusercontent.com",
		"objects.githubusercontent.com",
		"release-assets.githubusercontent.com",
		"raw.githubusercontent.com",
		"codeload.github.com",
		"github.githubassets.com",
		"remotedesktop.google.com",
		"remotedesktop-pa.googleapis.com",
		"remotedesktop-pa.clients6.google.com",
		"instantmessaging-pa.googleapis.com",
		"instantmessaging-pa.clients6.google.com",
		"remotingcloud-pa.googleapis.com",
		"talkgadget.google.com",
		"antigravity.google",
		"accounts.google.com",
		"oauth2.googleapis.com",
	} {
		if !strings.Contains(script, host) {
			t.Fatalf("PAC script missing AI host %s", host)
		}
	}
	inactive := GeneratePACScript("127.0.0.1", 28080, nil, false)
	if strings.Contains(inactive, "28080") {
		t.Fatal("inactive PAC must return only DIRECT")
	}
}

func TestControlAuthAndRoutes(t *testing.T) {
	s := NewServer(0, "127.0.0.1", 28080, "secret-token-123456", func() bool { return true }, ControlHooks{
		Status: func() map[string]any { return map[string]any{"active": true} },
		Logs: func(since uint64) map[string]any {
			return map[string]any{"seq": since + 1, "lines": []map[string]any{{"seq": since + 1, "msg": "ok"}}}
		},
	})
	h := s.Handler()

	// /proxy.pac is open on loopback
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/proxy.pac", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "PROXY 127.0.0.1:28080") {
		t.Fatalf("unexpected /proxy.pac response: %d", w.Code)
	}

	// /_ctl/status requires valid token
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, httptest.NewRequest(http.MethodGet, "/_ctl/status", nil))
	if w2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", w2.Code)
	}

	// /_ctl/logs requires valid token
	wLogsUnauth := httptest.NewRecorder()
	h.ServeHTTP(wLogsUnauth, httptest.NewRequest(http.MethodGet, "/_ctl/logs?since=0", nil))
	if wLogsUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /_ctl/logs without token, got %d", wLogsUnauth.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "/_ctl/status", nil)
	req.Header.Set("X-GravProxy-Token", "secret-token-123456")
	w3 := httptest.NewRecorder()
	h.ServeHTTP(w3, req)
	if w3.Code != http.StatusOK || !strings.Contains(w3.Body.String(), `"active":true`) {
		t.Fatalf("unexpected authorized /_ctl/status response: %d %s", w3.Code, w3.Body.String())
	}

	reqLogs := httptest.NewRequest(http.MethodGet, "/_ctl/logs?since=5", nil)
	reqLogs.Header.Set("X-GravProxy-Token", "secret-token-123456")
	wLogs := httptest.NewRecorder()
	h.ServeHTTP(wLogs, reqLogs)
	if wLogs.Code != http.StatusOK || !strings.Contains(wLogs.Body.String(), `"seq":6`) {
		t.Fatalf("unexpected authorized /_ctl/logs response: %d %s", wLogs.Code, wLogs.Body.String())
	}
}

func TestWinINetStructSizes(t *testing.T) {
	ptrSize := unsafe.Sizeof(uintptr(0))
	var wantOptSize, wantOptValOff, wantListSize, wantConnOff, wantCountOff, wantErrOff, wantOptsOff uintptr
	if ptrSize == 8 {
		wantOptSize, wantOptValOff = 16, 8
		wantListSize, wantConnOff, wantCountOff, wantErrOff, wantOptsOff = 32, 8, 16, 20, 24
	} else {
		wantOptSize, wantOptValOff = 12, 4
		wantListSize, wantConnOff, wantCountOff, wantErrOff, wantOptsOff = 20, 4, 8, 12, 16
	}
	if got := unsafe.Sizeof(internetPerConnOption{}); got != wantOptSize {
		t.Fatalf("unexpected internetPerConnOption size: got %d want %d", got, wantOptSize)
	}
	if got := unsafe.Offsetof(internetPerConnOption{}.value); got != wantOptValOff {
		t.Fatalf("unexpected internetPerConnOption.value offset: got %d want %d", got, wantOptValOff)
	}
	if got := unsafe.Sizeof(internetPerConnOptionList{}); got != wantListSize {
		t.Fatalf("unexpected internetPerConnOptionList size: got %d want %d", got, wantListSize)
	}
	if got := unsafe.Offsetof(internetPerConnOptionList{}.pszConnection); got != wantConnOff {
		t.Fatalf("unexpected pszConnection offset: got %d want %d", got, wantConnOff)
	}
	if got := unsafe.Offsetof(internetPerConnOptionList{}.dwOptionCount); got != wantCountOff {
		t.Fatalf("unexpected dwOptionCount offset: got %d want %d", got, wantCountOff)
	}
	if got := unsafe.Offsetof(internetPerConnOptionList{}.dwOptionError); got != wantErrOff {
		t.Fatalf("unexpected dwOptionError offset: got %d want %d", got, wantErrOff)
	}
	if got := unsafe.Offsetof(internetPerConnOptionList{}.pOptions); got != wantOptsOff {
		t.Fatalf("unexpected pOptions offset: got %d want %d", got, wantOptsOff)
	}
}

func TestClassifySystemPACState(t *testing.T) {
	ourURL := "http://127.0.0.1:28081/proxy.pac?v=2"
	cases := []struct {
		name      string
		flags     uint32
		winURL    string
		regURL    string
		proxyEn   uint32
		wantOurs  bool
		wantExt   bool
	}{
		{
			name:     "our PAC intact",
			flags:    proxyTypeDirect | proxyTypeAutoProxyURL,
			winURL:   ourURL,
			regURL:   ourURL,
			proxyEn:  0,
			wantOurs: true,
			wantExt:  false,
		},
		{
			name:     "wiped by VPN disconnect",
			flags:    proxyTypeDirect,
			winURL:   "",
			regURL:   "",
			proxyEn:  0,
			wantOurs: false,
			wantExt:  false,
		},
		{
			name:     "partial wipe wininet cleared",
			flags:    proxyTypeDirect,
			winURL:   "",
			regURL:   ourURL,
			proxyEn:  0,
			wantOurs: false,
			wantExt:  false,
		},
		{
			name:     "partial wipe registry cleared",
			flags:    proxyTypeDirect | proxyTypeAutoProxyURL,
			winURL:   ourURL,
			regURL:   "",
			proxyEn:  0,
			wantOurs: false,
			wantExt:  false,
		},
		{
			name:     "external VPN via ProxyEnable",
			flags:    proxyTypeDirect | proxyTypeAutoProxyURL,
			winURL:   ourURL,
			regURL:   ourURL,
			proxyEn:  1,
			wantOurs: false,
			wantExt:  true,
		},
		{
			name:     "external VPN via WinINet proxy flag",
			flags:    proxyTypeDirect | proxyTypeProxy,
			winURL:   "",
			regURL:   "",
			proxyEn:  0,
			wantOurs: false,
			wantExt:  true,
		},
		{
			name:     "third party PAC in registry",
			flags:    proxyTypeDirect | proxyTypeAutoProxyURL,
			winURL:   ourURL,
			regURL:   "http://127.0.0.1:10809/pac",
			proxyEn:  0,
			wantOurs: false,
			wantExt:  true,
		},
		{
			name:     "third party PAC in wininet",
			flags:    proxyTypeDirect | proxyTypeAutoProxyURL,
			winURL:   "http://127.0.0.1:10809/pac",
			regURL:   "",
			proxyEn:  0,
			wantOurs: false,
			wantExt:  true,
		},
		{
			name:     "third party loopback /proxy.pac on another port",
			flags:    proxyTypeDirect | proxyTypeAutoProxyURL,
			winURL:   "http://127.0.0.1:1080/proxy.pac",
			regURL:   "http://127.0.0.1:1080/proxy.pac",
			proxyEn:  0,
			wantOurs: false,
			wantExt:  true,
		},
		{
			name:     "disabled stale third party AutoConfigURL when AUTO_PROXY_URL flag off",
			flags:    proxyTypeDirect | proxyTypeAutoDetect,
			winURL:   "",
			regURL:   "http://127.0.0.1:10809/pac",
			proxyEn:  0,
			wantOurs: false,
			wantExt:  false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := classifySystemPACState(tc.flags, tc.winURL, tc.regURL, tc.proxyEn, 28081)
			if st.OurPACActive != tc.wantOurs || st.ExternalProxyActive != tc.wantExt {
				t.Fatalf("got (ours=%v, ext=%v), want (ours=%v, ext=%v)", st.OurPACActive, st.ExternalProxyActive, tc.wantOurs, tc.wantExt)
			}
		})
	}
	t.Run("our PAC on old port 28081 is not active for port 29000", func(t *testing.T) {
		st := classifySystemPACState(proxyTypeDirect|proxyTypeAutoProxyURL, ourURL, ourURL, 0, 29000)
		if st.OurPACActive || st.ExternalProxyActive {
			t.Fatalf("got (ours=%v, ext=%v), want (ours=false, ext=false)", st.OurPACActive, st.ExternalProxyActive)
		}
	})
}

func TestCachedPACScriptAndSetCustomDomains(t *testing.T) {
	active := true
	s := NewServer(0, "127.0.0.1", 28080, "tok", func() bool { return active }, ControlHooks{})
	h := s.Handler()

	fetchPAC := func() string {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/proxy.pac", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("GET /proxy.pac status = %d", w.Code)
		}
		return w.Body.String()
	}

	initial := fetchPAC()
	if strings.Contains(initial, "custom-ai.example") {
		t.Fatal("unexpected custom domain before SetCustomDomains")
	}

	s.SetCustomDomains([]string{"custom-ai.example"})
	updated := fetchPAC()
	if !strings.Contains(updated, "custom-ai.example") {
		t.Fatalf("expected cached PAC script to include custom domain after SetCustomDomains")
	}

	active = false
	inactive := fetchPAC()
	if strings.Contains(inactive, "custom-ai.example") || strings.Contains(inactive, "28080") {
		t.Fatalf("expected inactive cached PAC script to return DIRECT only, got %q", inactive)
	}

	s.SetCustomDomains([]string{"second-ai.example"})
	active = true
	updated2 := fetchPAC()
	if strings.Contains(updated2, "custom-ai.example") || !strings.Contains(updated2, "second-ai.example") {
		t.Fatalf("expected cache invalidation on SetCustomDomains, got %q", updated2)
	}
}

func TestYouTubePACOptInDomains(t *testing.T) {
	if got := CustomDomainsForConfig(false); len(got) != 0 {
		t.Fatalf("expected no custom domains when YouTube PAC disabled, got %v", got)
	}
	base := GeneratePACScript("127.0.0.1", 28080, CustomDomainsForConfig(false), true)
	for _, host := range []string{"youtube.com", "googlevideo.com", "ytimg.com", "drive.google.com", "c.drive.google.com"} {
		if strings.Contains(base, host) {
			t.Fatalf("default PAC script must not include YouTube host %s", host)
		}
	}

	ytDomains := CustomDomainsForConfig(true)
	if len(ytDomains) != len(YouTubeDomains) {
		t.Fatalf("expected %d YouTube domains, got %d", len(YouTubeDomains), len(ytDomains))
	}
	withYT := GeneratePACScript("127.0.0.1", 28080, ytDomains, true)
	for _, host := range YouTubeDomains {
		if !strings.Contains(withYT, `"`+host+`":1`) || !strings.Contains(withYT, `".`+host+`"`) {
			t.Fatalf("YouTube PAC script missing exact/suffix entry for %s", host)
		}
	}
}

func TestControlSwitchEndpoint(t *testing.T) {
	var gotURL string
	var gotPinned bool
	s := NewServer(0, "127.0.0.1", 28080, "tok-switch", func() bool { return true }, ControlHooks{
		Switch: func(endpointURL string, pinned bool) (string, error) {
			gotURL = endpointURL
			gotPinned = pinned
			return "pl-waw-1:443 (tls/xhttp)", nil
		},
	})
	h := s.Handler()

	wUnauth := httptest.NewRecorder()
	h.ServeHTTP(wUnauth, httptest.NewRequest(http.MethodPost, "/_ctl/switch", strings.NewReader(`{"endpointUrl":"vless://u@pl:443","pinned":true}`)))
	if wUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", wUnauth.Code)
	}

	req := httptest.NewRequest(http.MethodPost, "/_ctl/switch", strings.NewReader(`{"endpointUrl":"vless://u@pl:443","pinned":true}`))
	req.Header.Set("X-GravProxy-Token", "tok-switch")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !gotPinned || gotURL != "vless://u@pl:443" || !strings.Contains(w.Body.String(), "pl-waw-1") {
		t.Fatalf("unexpected /_ctl/switch result: code=%d pinned=%v url=%q body=%s", w.Code, gotPinned, gotURL, w.Body.String())
	}
}

func TestPACServerSlowCtlTimeoutOverridesWriteTimeout(t *testing.T) {
	const (
		tok        = "tok-timeout"
		baseWrite  = 80 * time.Millisecond
		slowDelay  = 200 * time.Millisecond
		ctlTimeout = 2 * time.Second
	)
	var slowPAC atomic.Bool
	s := NewServer(0, "127.0.0.1", 28080, tok, func() bool {
		if slowPAC.Load() {
			time.Sleep(slowDelay)
		}
		return true
	}, ControlHooks{
		Reload: func() error {
			time.Sleep(slowDelay)
			return nil
		},
		Recheck: func() error {
			time.Sleep(slowDelay)
			return nil
		},
		Switch: func(endpointURL string, pinned bool) (string, error) {
			time.Sleep(slowDelay)
			return "pl-waw-1:443", nil
		},
		Toggle: func() (bool, error) {
			time.Sleep(slowDelay)
			return true, nil
		},
	})
	s.writeTimeout = baseWrite
	s.slowCtlTimeout = ctlTimeout
	if err := s.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer s.Stop()

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", s.Port())
	client := &http.Client{Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()

	postCtl := func(path, body string) (map[string]any, error) {
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req, err := http.NewRequest(http.MethodPost, baseURL+path, r)
		if err != nil {
			return nil, fmt.Errorf("NewRequest %s: %w", path, err)
		}
		req.Header.Set("X-GravProxy-Token", tok)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("POST %s failed (base WriteTimeout likely not overridden): %w", path, err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("read %s body: %w", path, err)
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("POST %s status=%d body=%s", path, resp.StatusCode, string(raw))
		}
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, fmt.Errorf("POST %s invalid JSON %q: %w", path, string(raw), err)
		}
		if ok, _ := out["ok"].(bool); !ok {
			return nil, fmt.Errorf("POST %s ok!=true: %v", path, out)
		}
		return out, nil
	}

	type ctlCase struct {
		path string
		body string
		key  string
		want any
	}
	cases := []ctlCase{
		{path: "/_ctl/recheck"},
		{path: "/_ctl/switch", body: `{"endpointUrl":"vless://u@pl:443","pinned":true}`, key: "endpoint", want: "pl-waw-1:443"},
		{path: "/_ctl/reload"},
		{path: "/_ctl/toggle", key: "active", want: true},
	}
	errs := make(chan error, len(cases))
	var wg sync.WaitGroup
	for _, tc := range cases {
		wg.Add(1)
		go func(tc ctlCase) {
			defer wg.Done()
			out, err := postCtl(tc.path, tc.body)
			if err != nil {
				errs <- err
				return
			}
			if tc.key != "" && out[tc.key] != tc.want {
				errs <- fmt.Errorf("POST %s %s=%v want %v", tc.path, tc.key, out[tc.key], tc.want)
			}
		}(tc)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	resp, err := client.Get(baseURL + "/proxy.pac")
	if err != nil {
		t.Fatalf("fast GET /proxy.pac failed: %v", err)
	}
	pacBody, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(string(pacBody), "PROXY 127.0.0.1:28080") {
		t.Fatalf("unexpected fast /proxy.pac: status=%d err=%v", resp.StatusCode, err)
	}

	slowPAC.Store(true)
	resp2, err := client.Get(baseURL + "/proxy.pac")
	if err == nil {
		body2, readErr := io.ReadAll(resp2.Body)
		resp2.Body.Close()
		if readErr == nil && resp2.StatusCode == http.StatusOK && strings.Contains(string(body2), "FindProxyForURL") {
			t.Fatalf("expected slow /proxy.pac to hit base WriteTimeout, but got HTTP 200")
		}
	}
}

func TestCtlContextHooksAndCancellation(t *testing.T) {
	const tok = "tok-ctx"
	recheckCanceled := make(chan struct{}, 1)
	switchCanceled := make(chan struct{}, 1)

	s := NewServer(0, "127.0.0.1", 28080, tok, func() bool { return true }, ControlHooks{
		Reload:  func() error { t.Error("fallback Reload should not run when ReloadCtx is set"); return nil },
		Recheck: func() error { t.Error("fallback Recheck should not run when RecheckCtx is set"); return nil },
		Toggle:  func() (bool, error) { t.Error("fallback Toggle should not run when ToggleCtx is set"); return false, nil },
		Switch: func(string, bool) (string, error) {
			t.Error("fallback Switch should not run when SwitchCtx is set")
			return "", nil
		},
		ReloadCtx: func(ctx context.Context) error {
			if ctx == nil {
				return fmt.Errorf("nil context")
			}
			return nil
		},
		ToggleCtx: func(ctx context.Context) (bool, error) {
			if ctx == nil {
				return false, fmt.Errorf("nil context")
			}
			return true, nil
		},
		RecheckCtx: func(ctx context.Context) error {
			select {
			case <-ctx.Done():
				recheckCanceled <- struct{}{}
				return ctx.Err()
			case <-time.After(time.Second):
				return nil
			}
		},
		SwitchCtx: func(ctx context.Context, endpointURL string, pinned bool) (string, error) {
			if endpointURL != "vless://u@pl:443" || !pinned {
				return "", fmt.Errorf("unexpected args: %q %v", endpointURL, pinned)
			}
			select {
			case <-ctx.Done():
				switchCanceled <- struct{}{}
				return ctx.Err().Error(), ctx.Err()
			case <-time.After(time.Second):
				return "done", nil
			}
		},
	})
	s.writeTimeout = 100 * time.Millisecond
	s.slowCtlTimeout = 2 * time.Second
	if err := s.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer s.Stop()

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", s.Port())
	client := &http.Client{Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()

	for _, path := range []string{"/_ctl/reload", "/_ctl/toggle"} {
		req, _ := http.NewRequest(http.MethodPost, baseURL+path, nil)
		req.Header.Set("X-GravProxy-Token", tok)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST %s status=%d", path, resp.StatusCode)
		}
	}

	cancelReq := func(path, body string, sig <-chan struct{}) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+path, r)
		req.Header.Set("X-GravProxy-Token", tok)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if resp != nil {
			resp.Body.Close()
		}
		if err == nil {
			t.Fatalf("expected client timeout on %s", path)
		}
		select {
		case <-sig:
		case <-time.After(time.Second):
			t.Fatalf("server handler context was not canceled on client disconnect for %s", path)
		}
	}

	cancelReq("/_ctl/recheck", "", recheckCanceled)
	cancelReq("/_ctl/switch", `{"endpointUrl":"vless://u@pl:443","pinned":true}`, switchCanceled)
}

func TestGeneratePACScriptValidationAndSafety(t *testing.T) {
	for _, badHost := range []string{
		"",
		`127.0.0.1:80"; alert(1); //`,
		"127.0.0.1\nreturn \"PROXY evil:80\";",
		"::1%eth0",
		"[127.0.0.1]",
		".",
		"..",
		"-bad.host",
		"bad-.host",
	} {
		script := GeneratePACScript(badHost, 28080, nil, true)
		if script != inactivePACScript {
			t.Fatalf("expected DIRECT-only fallback for unsafe proxyHost %q, got %q", badHost, script)
		}
		if strings.Contains(script, "alert") || strings.Contains(script, "PROXY ") {
			t.Fatalf("unsafe proxyHost %q leaked into PAC script: %q", badHost, script)
		}
	}

	for _, badPort := range []int{-1, 0, 65536, 99999} {
		script := GeneratePACScript("127.0.0.1", badPort, nil, true)
		if script != inactivePACScript {
			t.Fatalf("expected DIRECT-only fallback for invalid port %d, got %q", badPort, script)
		}
	}

	for _, tc := range []struct {
		host string
		want string
	}{
		{"::1", `"PROXY [::1]:28080; DIRECT"`},
		{"[::1]", `"PROXY [::1]:28080; DIRECT"`},
		{"2001:db8::1", `"PROXY [2001:db8::1]:28080; DIRECT"`},
		{"localhost", `"PROXY localhost:28080; DIRECT"`},
		{"proxy.internal.local", `"PROXY proxy.internal.local:28080; DIRECT"`},
	} {
		script := GeneratePACScript(tc.host, 28080, nil, true)
		if !strings.Contains(script, tc.want) {
			t.Fatalf("GeneratePACScript(%q) missing %s:\n%s", tc.host, tc.want, script)
		}
	}

	script := GeneratePACScript("127.0.0.1", 28080, []string{".", "..", "-bad.com", "bad-.com", "a..b.com", "trailing.com.", `evil";alert(1)`, "good.example"}, true)
	if !strings.Contains(script, `host = host.toLowerCase().replace(/\.+$/, "");`) {
		t.Fatalf("PAC script must strip trailing dots from FQDN hosts:\n%s", script)
	}
	if !strings.Contains(script, `"good.example":1`) {
		t.Fatalf("valid custom domain missing from PAC script")
	}
	for _, rejected := range []string{`".":1`, `"..":1`, `"-bad.com"`, `"bad-.com"`, `"a..b.com"`, `"trailing.com."`, `alert(1)`} {
		if strings.Contains(script, rejected) {
			t.Fatalf("rejected domain artifact %s appeared in PAC script", rejected)
		}
	}

	if !MatchDomain("claude.ai..", "claude.ai") {
		t.Fatal("MatchDomain should strip trailing dots")
	}

	for _, bad := range []string{"", ".", "..", "...", ".a", "a.", "a..b", "-a.com", "a-.com", "a.-b.com", "a.b-.com", "a_b.com", "a b.com"} {
		if domainValidRe.MatchString(bad) {
			t.Fatalf("domainValidRe unexpectedly accepted %q", bad)
		}
	}
	for _, good := range []string{"a", "localhost", "claude.ai", "ytimg.l.google.com", "v0-test.example.com"} {
		if !domainValidRe.MatchString(good) {
			t.Fatalf("domainValidRe unexpectedly rejected %q", good)
		}
	}
}

func TestIsOurPACURLAndPortMatching(t *testing.T) {
	cases := []struct {
		raw      string
		port     int
		wantPort bool
		wantAny  bool
	}{
		{"http://127.0.0.1:28081/proxy.pac?v=2", 28081, true, true},
		{"http://127.0.0.1:28081/proxy.pac?v=2", 29000, false, true},
		{"http://127.0.0.1:29000/proxy.pac?v=2", 29000, true, true},
		{"http://127.0.0.1:29000/proxy.pac?v=2", 28081, false, true},
		{"http://127.0.0.1:29000/proxy.pac?gravproxy=1", 28081, false, true},
		{"http://localhost:29000/proxy.pac", 29000, true, true},
		{"HTTP://LOCALHOST:28081/Proxy.PAC?v=9", 28081, true, true},
		{"http://localhost:29000/proxy.pac", 28081, false, false},
		{"http://127.0.0.1:1080/proxy.pac", 28081, false, false},
		{"http://127.0.0.1:1080/proxy.pac", 0, false, false},
		{"http://localhost:1080/proxy.pac", 28081, false, false},
		{"http://127.0.0.1:1080/proxy.pac?v=1", 28081, false, false},
		{"http://127.0.0.1:28081/proxy.pac", 28081, true, true},
		{"http://127.0.0.1:28081/pac", 28081, false, false},
		{"http://127.0.0.1:28081/proxy.pac/extra", 28081, false, false},
		{"https://127.0.0.1:28081/proxy.pac", 28081, false, false},
		{"http://127.0.0.1:28081@evil.com/proxy.pac", 28081, false, false},
		{"http://127.0.0.1:028081/proxy.pac", 28081, false, false},
		{"http://127.0.0.1:28081/proxy.pac", 0, false, true},
		{"http://127.0.0.1:10809/pac", 28081, false, false},
		{"", 28081, false, false},
	}
	for _, tc := range cases {
		if got := IsOurPACURLForPort(tc.raw, tc.port); got != tc.wantPort {
			t.Errorf("IsOurPACURLForPort(%q, %d) = %v, want %v", tc.raw, tc.port, got, tc.wantPort)
		}
		if got := IsOurPACURL(tc.raw, tc.port); got != tc.wantAny {
			t.Errorf("IsOurPACURL(%q, %d) = %v, want %v", tc.raw, tc.port, got, tc.wantAny)
		}
	}
}

func TestControlMethodsAndSwitchBadJSON(t *testing.T) {
	var called atomic.Int32
	s := NewServer(0, "127.0.0.1", 28080, "tok-ctl", func() bool { return true }, ControlHooks{
		Toggle:  func() (bool, error) { called.Add(1); return true, nil },
		Reload:  func() error { called.Add(1); return nil },
		Recheck: func() error { called.Add(1); return nil },
		Switch: func(endpointURL string, pinned bool) (string, error) {
			called.Add(1)
			return "auto", nil
		},
		Stop: func() { called.Add(1) },
	})
	h := s.Handler()

	for _, path := range []string{"/_ctl/toggle", "/_ctl/reload", "/_ctl/recheck", "/_ctl/switch", "/_ctl/stop"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-GravProxy-Token", "tok-ctl")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("GET %s status = %d, want 405", path, w.Code)
		}
		if got := w.Header().Get("Allow"); got != http.MethodPost {
			t.Fatalf("GET %s Allow header = %q, want POST", path, got)
		}
	}

	for _, badBody := range []string{"{bad json", "not-json", `{"pinned":"yes"}`} {
		req := httptest.NewRequest(http.MethodPost, "/_ctl/switch", strings.NewReader(badBody))
		req.Header.Set("X-GravProxy-Token", "tok-ctl")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("POST /_ctl/switch body %q status = %d, want 400", badBody, w.Code)
		}
	}
	if called.Load() != 0 {
		t.Fatalf("hooks must not be invoked on 405/400 requests, got %d calls", called.Load())
	}

	reqEmpty := httptest.NewRequest(http.MethodPost, "/_ctl/switch", strings.NewReader(""))
	reqEmpty.Header.Set("X-GravProxy-Token", "tok-ctl")
	wEmpty := httptest.NewRecorder()
	h.ServeHTTP(wEmpty, reqEmpty)
	if wEmpty.Code != http.StatusOK || called.Load() != 1 {
		t.Fatalf("POST /_ctl/switch empty body status=%d calls=%d", wEmpty.Code, called.Load())
	}
}

func TestServerDuplicateStartSetProxyPortAndHeaders(t *testing.T) {
	inFlightEntered := make(chan struct{}, 1)
	inFlightRelease := make(chan struct{})
	s := NewServer(0, "127.0.0.1", 28080, "tok-srv", func() bool { return true }, ControlHooks{
		Reload: func() error {
			inFlightEntered <- struct{}{}
			<-inFlightRelease
			return nil
		},
	})
	if err := s.Start(); err != nil {
		t.Fatalf("first Start failed: %v", err)
	}
	port1 := s.Port()
	if port1 <= 0 {
		t.Fatalf("expected ephemeral port > 0, got %d", port1)
	}
	if err := s.Start(); !errors.Is(err, ErrAlreadyStarted) {
		t.Fatalf("duplicate Start err = %v, want ErrAlreadyStarted", err)
	}
	if s.Port() != port1 {
		t.Fatalf("duplicate Start changed port from %d to %d", port1, s.Port())
	}

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port1)
	client := &http.Client{Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()

	resp, err := client.Get(baseURL + "/proxy.pac")
	if err != nil {
		t.Fatalf("GET /proxy.pac failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.Header.Get("Pragma") != "no-cache" {
		t.Fatalf("Pragma header = %q, want no-cache", resp.Header.Get("Pragma"))
	}
	if resp.Header.Get("Expires") != "0" {
		t.Fatalf("Expires header = %q, want 0", resp.Header.Get("Expires"))
	}
	if !strings.Contains(resp.Header.Get("Cache-Control"), "no-store") {
		t.Fatalf("Cache-Control header = %q", resp.Header.Get("Cache-Control"))
	}
	if !strings.Contains(string(body), "PROXY 127.0.0.1:28080; DIRECT") {
		t.Fatalf("initial /proxy.pac missing port 28080")
	}

	s.SetProxyPort(29080)
	s.SetProxyPort(0)
	s.SetProxyPort(70000)

	resp2, err := client.Get(baseURL + "/proxy.pac")
	if err != nil {
		t.Fatalf("GET /proxy.pac after SetProxyPort failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if !strings.Contains(string(body2), "PROXY 127.0.0.1:29080; DIRECT") || strings.Contains(string(body2), "28080") {
		t.Fatalf("updated /proxy.pac did not reflect SetProxyPort(29080): %s", string(body2))
	}

	reqDone := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/_ctl/reload", nil)
		req.Header.Set("X-GravProxy-Token", "tok-srv")
		r, err := client.Do(req)
		if err != nil {
			reqDone <- -1
			return
		}
		_, _ = io.ReadAll(r.Body)
		r.Body.Close()
		reqDone <- r.StatusCode
	}()

	<-inFlightEntered
	stopDone := make(chan struct{})
	go func() {
		s.Stop()
		close(stopDone)
	}()
	time.Sleep(40 * time.Millisecond)
	close(inFlightRelease)

	if code := <-reqDone; code != http.StatusOK {
		t.Fatalf("in-flight request during graceful Stop got status %d, want 200", code)
	}
	<-stopDone

	if err := s.Start(); err != nil {
		t.Fatalf("restart after Stop failed: %v", err)
	}
	s.Stop()
}

func TestEnableAndRestoreSystemPACIsolated(t *testing.T) {
	t.Run("enable writes atomic backup with flags before mutating registry or wininet", func(t *testing.T) {
		dir := t.TempDir()
		bakPath := filepath.Join(dir, pacBackupFile)
		var regVal string
		var appliedFlags uint32
		var appliedURL string

		ops := systemPACOps{
			queryWinINet: func() (uint32, string, error) {
				return proxyTypeDirect | proxyTypeAutoDetect, "", nil
			},
			getRegAutoConfigURL: func() (string, error) {
				return "", registry.ErrNotExist
			},
			setRegAutoConfigURL: func(val string) error {
				if _, err := os.Stat(bakPath); err != nil {
					t.Fatalf("backup must exist before setRegAutoConfigURL: %v", err)
				}
				regVal = val
				return nil
			},
			applyWinINet: func(flags uint32, pacURL string) error {
				if _, err := os.Stat(bakPath); err != nil {
					t.Fatalf("backup must exist before applyWinINet: %v", err)
				}
				appliedFlags = flags
				appliedURL = pacURL
				return nil
			},
			delRegAutoConfigURL: func() error { return nil },
		}

		pacURL := DefaultPACURL(29000)
		if err := enableSystemPACWith(pacURL, dir, 29000, ops); err != nil {
			t.Fatalf("enableSystemPACWith failed: %v", err)
		}
		if regVal != pacURL || appliedURL != pacURL {
			t.Fatalf("unexpected applied URL: reg=%q win=%q", regVal, appliedURL)
		}
		wantFlags := uint32(proxyTypeDirect | proxyTypeAutoDetect | proxyTypeAutoProxyURL)
		if appliedFlags != wantFlags {
			t.Fatalf("appliedFlags = 0x%x, want 0x%x", appliedFlags, wantFlags)
		}

		raw, err := os.ReadFile(bakPath)
		if err != nil {
			t.Fatalf("read backup: %v", err)
		}
		var bak pacBackup
		if err := json.Unmarshal(raw, &bak); err != nil {
			t.Fatalf("unmarshal backup: %v", err)
		}
		if bak.HadAutoConfigURL || !bak.HasWinINetFlags || bak.WinINetFlags != proxyTypeDirect|proxyTypeAutoDetect {
			t.Fatalf("unexpected backup content: %+v", bak)
		}

		var deleted bool
		var restoredFlags uint32
		var restoredURL string
		restoreOps := systemPACOps{
			queryWinINet: func() (uint32, string, error) {
				return proxyTypeDirect | proxyTypeAutoProxyURL, pacURL, nil
			},
			getRegAutoConfigURL: func() (string, error) {
				return pacURL, nil
			},
			delRegAutoConfigURL: func() error {
				deleted = true
				return nil
			},
			applyWinINet: func(flags uint32, url string) error {
				restoredFlags = flags
				restoredURL = url
				return nil
			},
			setRegAutoConfigURL: func(string) error { return nil },
		}
		if err := restoreSystemPACWith(dir, 29000, restoreOps); err != nil {
			t.Fatalf("restoreSystemPACWith failed: %v", err)
		}
		if !deleted || restoredURL != "" || restoredFlags != proxyTypeDirect|proxyTypeAutoDetect {
			t.Fatalf("unexpected restore state: deleted=%v url=%q flags=0x%x", deleted, restoredURL, restoredFlags)
		}
		if _, err := os.Stat(bakPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected backup file removed after restore, stat err=%v", err)
		}
	})

	t.Run("enable fails without mutating when queryWinINet fails", func(t *testing.T) {
		dir := t.TempDir()
		mutated := false
		ops := systemPACOps{
			queryWinINet: func() (uint32, string, error) {
				return 0, "", errors.New("wininet unavailable")
			},
			getRegAutoConfigURL: func() (string, error) { return "", registry.ErrNotExist },
			setRegAutoConfigURL: func(string) error { mutated = true; return nil },
			applyWinINet:        func(uint32, string) error { mutated = true; return nil },
			delRegAutoConfigURL: func() error { mutated = true; return nil },
		}
		if err := enableSystemPACWith(DefaultPACURL(28081), dir, 28081, ops); err == nil {
			t.Fatal("expected error when queryWinINet fails")
		}
		if mutated {
			t.Fatal("registry/WinINet must not be mutated when queryWinINet fails")
		}
	})

	t.Run("enable fails when backup write fails and rolls back on applyWinINet error", func(t *testing.T) {
		blocker := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(blocker, []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
		mutated := false
		ops := systemPACOps{
			queryWinINet:        func() (uint32, string, error) { return proxyTypeDirect | proxyTypeAutoDetect, "", nil },
			getRegAutoConfigURL: func() (string, error) { return "", registry.ErrNotExist },
			setRegAutoConfigURL: func(string) error { mutated = true; return nil },
			applyWinINet:        func(uint32, string) error { mutated = true; return nil },
			delRegAutoConfigURL: func() error { return nil },
		}
		if err := enableSystemPACWith(DefaultPACURL(28081), blocker, 28081, ops); err == nil {
			t.Fatal("expected error when backup cannot be written")
		}
		if mutated {
			t.Fatal("must not mutate registry/WinINet when backup write fails")
		}

		dir := t.TempDir()
		var rolledBack bool
		opsFailApply := systemPACOps{
			queryWinINet:        func() (uint32, string, error) { return proxyTypeDirect | proxyTypeAutoDetect, "", nil },
			getRegAutoConfigURL: func() (string, error) { return "", registry.ErrNotExist },
			setRegAutoConfigURL: func(string) error { return nil },
			applyWinINet:        func(uint32, string) error { return errors.New("set failed") },
			delRegAutoConfigURL: func() error { rolledBack = true; return nil },
		}
		if err := enableSystemPACWith(DefaultPACURL(28081), dir, 28081, opsFailApply); err == nil {
			t.Fatal("expected error when applyWinINet fails")
		}
		if !rolledBack {
			t.Fatal("expected registry rollback when applyWinINet fails")
		}
		if _, err := os.Stat(filepath.Join(dir, pacBackupFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected newly created pac-backup.json to be removed on applyWinINet rollback, stat err=%v", err)
		}

		dir2 := t.TempDir()
		opsFailReg := systemPACOps{
			queryWinINet:        func() (uint32, string, error) { return proxyTypeDirect | proxyTypeAutoDetect, "", nil },
			getRegAutoConfigURL: func() (string, error) { return "", registry.ErrNotExist },
			setRegAutoConfigURL: func(string) error { return errors.New("reg denied") },
			applyWinINet:        func(uint32, string) error { return nil },
			delRegAutoConfigURL: func() error { return nil },
		}
		if err := enableSystemPACWith(DefaultPACURL(28081), dir2, 28081, opsFailReg); err == nil {
			t.Fatal("expected error when setRegAutoConfigURL fails")
		}
		if _, err := os.Stat(filepath.Join(dir2, pacBackupFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected newly created pac-backup.json to be removed on setRegAutoConfigURL failure, stat err=%v", err)
		}
	})

	t.Run("enable overwrites corrupt pac-backup.json and preserves pre-existing valid backup on rollback", func(t *testing.T) {
		dir := t.TempDir()
		bakPath := filepath.Join(dir, pacBackupFile)
		if err := os.WriteFile(bakPath, []byte("{corrupt"), 0644); err != nil {
			t.Fatal(err)
		}
		ops := systemPACOps{
			queryWinINet:        func() (uint32, string, error) { return proxyTypeDirect | proxyTypeAutoProxyURL, "http://corp.example/proxy.pac", nil },
			getRegAutoConfigURL: func() (string, error) { return "http://corp.example/proxy.pac", nil },
			setRegAutoConfigURL: func(string) error { return nil },
			applyWinINet:        func(uint32, string) error { return nil },
			delRegAutoConfigURL: func() error { return nil },
		}
		if err := enableSystemPACWith(DefaultPACURL(28081), dir, 28081, ops); err != nil {
			t.Fatalf("enableSystemPACWith should overwrite corrupt backup: %v", err)
		}
		raw, err := os.ReadFile(bakPath)
		if err != nil {
			t.Fatal(err)
		}
		var bak pacBackup
		if err := json.Unmarshal(raw, &bak); err != nil {
			t.Fatalf("expected valid overwritten backup JSON, got err=%v raw=%q", err, raw)
		}
		if !bak.HadAutoConfigURL || bak.AutoConfigURL != "http://corp.example/proxy.pac" {
			t.Fatalf("unexpected overwritten backup: %+v", bak)
		}

		// Pre-existing valid backup must NOT be removed if a subsequent apply fails.
		opsFail := ops
		opsFail.applyWinINet = func(uint32, string) error { return errors.New("apply failed") }
		if err := enableSystemPACWith(DefaultPACURL(29000), dir, 29000, opsFail); err == nil {
			t.Fatal("expected error on applyWinINet failure")
		}
		if _, err := os.Stat(bakPath); err != nil {
			t.Fatalf("pre-existing valid pac-backup.json must be preserved on rollback: %v", err)
		}
	})

	t.Run("restore returns error on corrupt backup without deleting", func(t *testing.T) {
		dir := t.TempDir()
		bakPath := filepath.Join(dir, pacBackupFile)
		if err := os.WriteFile(bakPath, []byte("{corrupt"), 0644); err != nil {
			t.Fatal(err)
		}
		mutated := false
		ops := systemPACOps{
			queryWinINet:        func() (uint32, string, error) { return proxyTypeDirect | proxyTypeAutoProxyURL, DefaultPACURL(28081), nil },
			getRegAutoConfigURL: func() (string, error) { return DefaultPACURL(28081), nil },
			setRegAutoConfigURL: func(string) error { mutated = true; return nil },
			delRegAutoConfigURL: func() error { mutated = true; return nil },
			applyWinINet:        func(uint32, string) error { mutated = true; return nil },
		}
		if err := restoreSystemPACWith(dir, 28081, ops); err == nil {
			t.Fatal("expected error on corrupt pac-backup.json")
		}
		if mutated {
			t.Fatal("corrupt backup must not fall into delete branch")
		}
		if _, err := os.Stat(bakPath); err != nil {
			t.Fatalf("corrupt backup file must remain for inspection: %v", err)
		}
	})

	t.Run("restore does not clear WinINet when registry holds third-party PAC", func(t *testing.T) {
		for _, withBackup := range []bool{true, false} {
			dir := t.TempDir()
			if withBackup {
				raw, _ := json.Marshal(pacBackup{HadAutoConfigURL: false, HasWinINetFlags: true, WinINetFlags: proxyTypeDirect | proxyTypeAutoDetect})
				if err := os.WriteFile(filepath.Join(dir, pacBackupFile), raw, 0644); err != nil {
					t.Fatal(err)
				}
			}
			var delCalled, applyCalled bool
			ops := systemPACOps{
				queryWinINet: func() (uint32, string, error) {
					return proxyTypeDirect | proxyTypeAutoProxyURL, DefaultPACURL(28081), nil
				},
				getRegAutoConfigURL: func() (string, error) {
					return "http://127.0.0.1:10809/pac", nil
				},
				delRegAutoConfigURL: func() error { delCalled = true; return nil },
				applyWinINet:        func(uint32, string) error { applyCalled = true; return nil },
				setRegAutoConfigURL: func(string) error { return nil },
			}
			if err := restoreSystemPACWith(dir, 28081, ops); err != nil {
				t.Fatalf("withBackup=%v: unexpected error: %v", withBackup, err)
			}
			if delCalled || applyCalled {
				t.Fatalf("withBackup=%v: must not delete registry or call applyWinINet when curReg is third-party (del=%v apply=%v)", withBackup, delCalled, applyCalled)
			}
		}
	})

	t.Run("restore preserves AUTO_DETECT on legacy backup when queryWinINet fails", func(t *testing.T) {
		dir := t.TempDir()
		raw, _ := json.Marshal(pacBackup{HadAutoConfigURL: false})
		if err := os.WriteFile(filepath.Join(dir, pacBackupFile), raw, 0644); err != nil {
			t.Fatal(err)
		}
		var restoredFlags uint32
		ops := systemPACOps{
			queryWinINet:        func() (uint32, string, error) { return 0, "", errors.New("query failed") },
			getRegAutoConfigURL: func() (string, error) { return DefaultPACURL(28081), nil },
			delRegAutoConfigURL: func() error { return nil },
			applyWinINet: func(flags uint32, url string) error {
				restoredFlags = flags
				return nil
			},
			setRegAutoConfigURL: func(string) error { return nil },
		}
		if err := restoreSystemPACWith(dir, 28081, ops); err != nil {
			t.Fatalf("restoreSystemPACWith failed: %v", err)
		}
		if restoredFlags&proxyTypeAutoDetect == 0 || restoredFlags&proxyTypeAutoProxyURL != 0 {
			t.Fatalf("expected AUTO_DETECT preserved and AUTO_PROXY_URL cleared, got flags=0x%x", restoredFlags)
		}
	})

	t.Run("enable backs up third-party loopback /proxy.pac and restore respects active third-party settings", func(t *testing.T) {
		thirdPartyPAC := "http://127.0.0.1:1080/proxy.pac"
		dir := t.TempDir()
		ops := systemPACOps{
			queryWinINet:        func() (uint32, string, error) { return proxyTypeDirect | proxyTypeAutoProxyURL, thirdPartyPAC, nil },
			getRegAutoConfigURL: func() (string, error) { return thirdPartyPAC, nil },
			setRegAutoConfigURL: func(string) error { return nil },
			applyWinINet:        func(uint32, string) error { return nil },
			delRegAutoConfigURL: func() error { return nil },
		}
		if err := enableSystemPACWith(DefaultPACURL(28081), dir, 28081, ops); err != nil {
			t.Fatalf("enableSystemPACWith failed: %v", err)
		}
		raw, err := os.ReadFile(filepath.Join(dir, pacBackupFile))
		if err != nil {
			t.Fatalf("expected backup for third-party loopback PAC: %v", err)
		}
		var bak pacBackup
		if err := json.Unmarshal(raw, &bak); err != nil {
			t.Fatal(err)
		}
		if !bak.HadAutoConfigURL || bak.AutoConfigURL != thirdPartyPAC {
			t.Fatalf("expected backup to preserve %q, got %+v", thirdPartyPAC, bak)
		}

		for _, tc := range []struct {
			name     string
			winFlags uint32
			winURL   string
			regURL   string
		}{
			{"active third-party reg PAC", proxyTypeDirect | proxyTypeAutoProxyURL, DefaultPACURL(28081), "http://127.0.0.1:10809/pac"},
			{"active third-party wininet PAC", proxyTypeDirect | proxyTypeAutoProxyURL, thirdPartyPAC, DefaultPACURL(28081)},
		} {
			t.Run("backup-has-url skips clobber and keeps backup on "+tc.name, func(t *testing.T) {
				bDir := t.TempDir()
				bakPath := filepath.Join(bDir, pacBackupFile)
				bRaw, _ := json.Marshal(pacBackup{
					HadAutoConfigURL: true,
					AutoConfigURL:    "http://corp.example/wpad.dat",
					HasWinINetFlags:  true,
					WinINetFlags:     proxyTypeDirect | proxyTypeAutoProxyURL,
				})
				if err := os.WriteFile(bakPath, bRaw, 0644); err != nil {
					t.Fatal(err)
				}
				var mutated bool
				rOps := systemPACOps{
					queryWinINet:        func() (uint32, string, error) { return tc.winFlags, tc.winURL, nil },
					getRegAutoConfigURL: func() (string, error) { return tc.regURL, nil },
					setRegAutoConfigURL: func(string) error { mutated = true; return nil },
					delRegAutoConfigURL: func() error { mutated = true; return nil },
					applyWinINet:        func(uint32, string) error { mutated = true; return nil },
				}
				if err := restoreSystemPACWith(bDir, 28081, rOps); err != nil {
					t.Fatalf("restoreSystemPACWith failed: %v", err)
				}
				if mutated {
					t.Fatalf("backup-has-url must not clobber %s", tc.name)
				}
				if _, err := os.Stat(bakPath); err != nil {
					t.Fatalf("pac-backup.json must be preserved when restore skipped (%s): %v", tc.name, err)
				}
			})
		}

		t.Run("backup-has-url restores corp PAC and preserves PROXY_TYPE_PROXY", func(t *testing.T) {
			bDir := t.TempDir()
			bakPath := filepath.Join(bDir, pacBackupFile)
			corpPAC := "http://corp.example/wpad.dat"
			bRaw, _ := json.Marshal(pacBackup{
				HadAutoConfigURL: true,
				AutoConfigURL:    corpPAC,
				HasWinINetFlags:  true,
				WinINetFlags:     proxyTypeDirect | proxyTypeAutoProxyURL,
			})
			if err := os.WriteFile(bakPath, bRaw, 0644); err != nil {
				t.Fatal(err)
			}
			var gotRegURL, gotWinURL string
			var gotFlags uint32
			rOps := systemPACOps{
				queryWinINet: func() (uint32, string, error) {
					return proxyTypeDirect | proxyTypeProxy | proxyTypeAutoProxyURL, DefaultPACURL(28081), nil
				},
				getRegAutoConfigURL: func() (string, error) { return DefaultPACURL(28081), nil },
				setRegAutoConfigURL: func(val string) error { gotRegURL = val; return nil },
				delRegAutoConfigURL: func() error { return nil },
				applyWinINet: func(flags uint32, url string) error {
					gotFlags = flags
					gotWinURL = url
					return nil
				},
			}
			if err := restoreSystemPACWith(bDir, 28081, rOps); err != nil {
				t.Fatalf("restoreSystemPACWith failed: %v", err)
			}
			if gotRegURL != corpPAC || gotWinURL != corpPAC {
				t.Fatalf("expected corp PAC %q restored, got reg=%q win=%q", corpPAC, gotRegURL, gotWinURL)
			}
			if gotFlags&proxyTypeProxy == 0 || gotFlags&proxyTypeAutoProxyURL == 0 {
				t.Fatalf("expected PROXY_TYPE_PROXY and AUTO_PROXY_URL preserved, got flags=0x%x", gotFlags)
			}
			if _, err := os.Stat(bakPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected pac-backup.json removed after successful restore, stat err=%v", err)
			}
		})
	})

	t.Run("restore clear branch skips applyWinINet on winHasThirdParty and preserves live PROXY_TYPE_PROXY", func(t *testing.T) {
		for _, withBackup := range []bool{true, false} {
			dir := t.TempDir()
			if withBackup {
				raw, _ := json.Marshal(pacBackup{
					HadAutoConfigURL: false,
					HasWinINetFlags:  true,
					WinINetFlags:     proxyTypeDirect | proxyTypeAutoDetect,
				})
				if err := os.WriteFile(filepath.Join(dir, pacBackupFile), raw, 0644); err != nil {
					t.Fatal(err)
				}
			}
			var delCalled, applyCalled bool
			opsWinThirdParty := systemPACOps{
				queryWinINet:        func() (uint32, string, error) { return proxyTypeDirect | proxyTypeAutoProxyURL, "http://127.0.0.1:1080/proxy.pac", nil },
				getRegAutoConfigURL: func() (string, error) { return DefaultPACURL(28081), nil },
				delRegAutoConfigURL: func() error { delCalled = true; return nil },
				applyWinINet:        func(uint32, string) error { applyCalled = true; return nil },
				setRegAutoConfigURL: func(string) error { return nil },
			}
			if err := restoreSystemPACWith(dir, 28081, opsWinThirdParty); err != nil {
				t.Fatalf("withBackup=%v: unexpected error: %v", withBackup, err)
			}
			if !delCalled || applyCalled {
				t.Fatalf("withBackup=%v: expected stale reg deleted and WinINet preserved when winHasThirdParty (del=%v apply=%v)", withBackup, delCalled, applyCalled)
			}

			dir2 := t.TempDir()
			if withBackup {
				raw, _ := json.Marshal(pacBackup{
					HadAutoConfigURL: false,
					HasWinINetFlags:  true,
					WinINetFlags:     proxyTypeDirect | proxyTypeAutoDetect,
				})
				if err := os.WriteFile(filepath.Join(dir2, pacBackupFile), raw, 0644); err != nil {
					t.Fatal(err)
				}
			}
			var gotFlags uint32
			var gotURL string
			opsLiveProxy := systemPACOps{
				queryWinINet: func() (uint32, string, error) {
					return proxyTypeDirect | proxyTypeProxy | proxyTypeAutoProxyURL, DefaultPACURL(28081), nil
				},
				getRegAutoConfigURL: func() (string, error) { return DefaultPACURL(28081), nil },
				delRegAutoConfigURL: func() error { return nil },
				applyWinINet: func(flags uint32, url string) error {
					gotFlags = flags
					gotURL = url
					return nil
				},
				setRegAutoConfigURL: func(string) error { return nil },
			}
			if err := restoreSystemPACWith(dir2, 28081, opsLiveProxy); err != nil {
				t.Fatalf("withBackup=%v: unexpected error: %v", withBackup, err)
			}
			if gotURL != "" || gotFlags&proxyTypeProxy == 0 || gotFlags&proxyTypeAutoProxyURL != 0 {
				t.Fatalf("withBackup=%v: expected PROXY_TYPE_PROXY preserved and AUTO_PROXY_URL cleared, got flags=0x%x url=%q", withBackup, gotFlags, gotURL)
			}
		}
	})
}

func TestQueryWinINetPACUsesFlagsUIFirst(t *testing.T) {
	var seen []uint32
	flags, autoURL, err := queryWinINetPACWith(func(opt uint32) (uint32, string, error) {
		seen = append(seen, opt)
		return proxyTypeDirect | proxyTypeAutoDetect, "", nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(seen) != 1 || seen[0] != internetPerConnFlagsUI {
		t.Fatalf("expected single query with INTERNET_PER_CONN_FLAGS_UI (10), got %v", seen)
	}
	if flags != proxyTypeDirect|proxyTypeAutoDetect || autoURL != "" {
		t.Fatalf("unexpected result: flags=0x%x autoURL=%q", flags, autoURL)
	}

	seen = nil
	flags, autoURL, err = queryWinINetPACWith(func(opt uint32) (uint32, string, error) {
		seen = append(seen, opt)
		if opt == internetPerConnFlagsUI {
			return 0, "", errors.New("unsupported")
		}
		return proxyTypeDirect | proxyTypeAutoProxyURL, DefaultPACURL(28081), nil
	})
	if err != nil {
		t.Fatalf("expected fallback to succeed, got %v", err)
	}
	if len(seen) != 2 || seen[0] != internetPerConnFlagsUI || seen[1] != internetPerConnFlags {
		t.Fatalf("expected fallback order [10, 1], got %v", seen)
	}
	if flags != proxyTypeDirect|proxyTypeAutoProxyURL || autoURL != DefaultPACURL(28081) {
		t.Fatalf("unexpected fallback result: flags=0x%x autoURL=%q", flags, autoURL)
	}
}

func TestCtlBodyDrainCancelsContextOnDisconnect(t *testing.T) {
	const tok = "tok-drain"
	canceled := make(chan string, 3)

	waitCancel := func(name string, ctx context.Context) error {
		select {
		case <-ctx.Done():
			canceled <- name
			return ctx.Err()
		case <-time.After(time.Second):
			return nil
		}
	}

	s := NewServer(0, "127.0.0.1", 28080, tok, func() bool { return true }, ControlHooks{
		ToggleCtx: func(ctx context.Context) (bool, error) {
			return false, waitCancel("toggle", ctx)
		},
		ReloadCtx: func(ctx context.Context) error {
			return waitCancel("reload", ctx)
		},
		RecheckCtx: func(ctx context.Context) error {
			return waitCancel("recheck", ctx)
		},
	})
	s.writeTimeout = 100 * time.Millisecond
	s.slowCtlTimeout = 2 * time.Second
	if err := s.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer s.Stop()

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", s.Port())
	client := &http.Client{Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()

	for _, ep := range []struct {
		path string
		name string
	}{
		{"/_ctl/toggle", "toggle"},
		{"/_ctl/reload", "reload"},
		{"/_ctl/recheck", "recheck"},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+ep.path, strings.NewReader(`{"ignored":true}`))
		req.Header.Set("X-GravProxy-Token", tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		cancel()
		if resp != nil {
			resp.Body.Close()
		}
		if err == nil {
			t.Fatalf("expected timeout on %s", ep.path)
		}
		select {
		case got := <-canceled:
			if got != ep.name {
				t.Fatalf("expected %s cancel, got %s", ep.name, got)
			}
		case <-time.After(time.Second):
			t.Fatalf("handler context not canceled after non-empty body disconnect on %s", ep.path)
		}
	}
}

func TestCtlStopInvokesHookAtMostOnce(t *testing.T) {
	const tok = "tok-stop-once"
	var stopCalls atomic.Int32
	s := NewServer(0, "127.0.0.1", 28080, tok, func() bool { return true }, ControlHooks{
		Stop: func() {
			stopCalls.Add(1)
		},
	})
	if err := s.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer s.Stop()

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", s.Port())
	client := &http.Client{Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodPost, baseURL+"/_ctl/stop", nil)
			req.Header.Set("X-GravProxy-Token", tok)
			resp, err := client.Do(req)
			if err == nil && resp != nil {
				_, _ = io.ReadAll(resp.Body)
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	time.Sleep(300 * time.Millisecond)

	if got := stopCalls.Load(); got != 1 {
		t.Fatalf("expected hooks.Stop() to be called exactly once, got %d", got)
	}
}

func TestCtlOpenCodeResetHook(t *testing.T) {
	const tok = "tok-oc-reset"
	var calls atomic.Int32
	s := NewServer(0, "127.0.0.1", 28080, tok, func() bool { return true }, ControlHooks{
		ResetOpenCodeCtx: func(_ context.Context) (map[string]any, error) {
			calls.Add(1)
			return map[string]any{
				"endpoint":  "10.0.0.3:443 (reality/tcp)",
				"exitIp":    "203.0.113.99",
				"restarted": true,
			}, nil
		},
	})
	h := s.Handler()

	reqGet := httptest.NewRequest(http.MethodGet, "/_ctl/opencode-reset", nil)
	reqGet.Header.Set("X-GravProxy-Token", tok)
	wGet := httptest.NewRecorder()
	h.ServeHTTP(wGet, reqGet)
	if wGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /_ctl/opencode-reset = %d, want 405", wGet.Code)
	}

	reqPost := httptest.NewRequest(http.MethodPost, "/_ctl/opencode-reset", nil)
	reqPost.Header.Set("X-GravProxy-Token", tok)
	wPost := httptest.NewRecorder()
	h.ServeHTTP(wPost, reqPost)
	if wPost.Code != http.StatusOK || calls.Load() != 1 {
		t.Fatalf("POST /_ctl/opencode-reset = %d calls=%d body=%s", wPost.Code, calls.Load(), wPost.Body.String())
	}
	if !strings.Contains(wPost.Body.String(), `"restarted":true`) || !strings.Contains(wPost.Body.String(), `"ok":true`) {
		t.Fatalf("unexpected /_ctl/opencode-reset response body: %s", wPost.Body.String())
	}
}
