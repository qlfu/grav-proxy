package pac

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unsafe"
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
	if got := unsafe.Sizeof(internetPerConnOption{}); got != 16 {
		t.Fatalf("unexpected internetPerConnOption size: got %d want 16", got)
	}
	if got := unsafe.Sizeof(internetPerConnOptionList{}); got != 32 {
		t.Fatalf("unexpected internetPerConnOptionList size: got %d want 32", got)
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
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := classifySystemPACState(tc.flags, tc.winURL, tc.regURL, tc.proxyEn, 28081)
			if st.OurPACActive != tc.wantOurs || st.ExternalProxyActive != tc.wantExt {
				t.Fatalf("got (ours=%v, ext=%v), want (ours=%v, ext=%v)", st.OurPACActive, st.ExternalProxyActive, tc.wantOurs, tc.wantExt)
			}
		})
	}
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
	for _, host := range []string{"youtube.com", "googlevideo.com", "ytimg.com"} {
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
