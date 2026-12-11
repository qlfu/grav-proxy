package pac

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var DefaultDomains = []string{
	"v0.app",
	"v0.dev",
	"v0.chat",
	"v0.build",
	"v0sdk.com",
	"vusercontent.net",
	"vercel.com",
	"vercel.app",
	"vercel.live",
	"vercel.run",
	"vercel.sh",
	"vercel.dev",
	"vercel-storage.com",
	"vercel-scripts.com",
	"playground-vercel.tools",
	"playground-vercel.apps",
	"pusher.com",
	"ethyca.com",
	"challenges.cloudflare.com",
	"hcaptcha.com",
	"clerk.accounts.dev",
	"auth0.com",
	"workos.com",
	"v0chat-agent-data-prod.s3.us-east-1.amazonaws.com",
	"v0chat-agent-data-prod-amazon.s3.us-east-1.amazonaws.com",
	"v0chat-agent-data-prod-noinvite-vtest314.s3.us-east-1.amazonaws.com",
	"cloudcode-pa.googleapis.com",
	"daily-cloudcode-pa.sandbox.googleapis.com",
	"autopush-cloudcode-pa.sandbox.googleapis.com",
	"openrouter.ai",
	"opencode.ai",
	"models.dev",
	"muse.ai",
	"meta.ai",
	"api.meta.ai",
	"meta.com",
	"llama.com",
	"api.llama.com",
	"fbsbx.com",
	"api.openai.com",
	"api.anthropic.com",
	"anthropic.com",
	"claude.ai",
	"claude.com",
	"claude.app",
	"claudeusercontent.com",
	"claudemcpcontent.com",
	"gemini.google.com",
	"gemini.google",
	"gemini.app.google",
	"gemini.gstatic.com",
	"geminiweb-pa.googleapis.com",
	"geminiweb-pa.clients6.google.com",
	"robinfrontend-pa.googleapis.com",
	"robinfrontend-pa.clients6.google.com",
	"proactivebackend-pa.googleapis.com",
	"geller-pa.googleapis.com",
	"signaler-pa.googleapis.com",
	"signaler-pa.clients6.google.com",
	"waa-pa.clients6.google.com",
	"ogads-pa.clients6.google.com",
	"push.clients6.google.com",
	"generativelanguage.googleapis.com",
	"alkalicore-pa.clients6.google.com",
	"alkalimakersuite-pa.clients6.google.com",
	"webchannel-alkalimakersuite-pa.clients6.google.com",
	"aistudio.google.com",
	"ai.google.dev",
	"ai.google",
	"usercontent.goog",
	"notebooklm.google.com",
	"notebooklm.google",
	"notebook.google.com",
	"notebook.google",
	"notebooklm-pa.googleapis.com",
	"notebooklm-pa.clients6.google.com",
	"notebooklm.googleapis.com",
	"labstailwind.pa.googleapis.com",
	"labs.google",
	"labs.google.com",
	"aisandbox-pa.googleapis.com",
	"contribution.usercontent.google.com",
	"github.com",
	"api.github.com",
	"codeload.github.com",
	"uploads.github.com",
	"githubusercontent.com",
	"objects.githubusercontent.com",
	"release-assets.githubusercontent.com",
	"raw.githubusercontent.com",
	"githubassets.com",
	"github.githubassets.com",
	"remotedesktop.google.com",
	"remotedesktop-pa.googleapis.com",
	"remotedesktop-pa.clients6.google.com",
	"instantmessaging-pa.googleapis.com",
	"instantmessaging-pa.clients6.google.com",
	"remoting-pa.googleapis.com",
	"remotingcloud.googleapis.com",
	"remotingcloud-pa.googleapis.com",
	"talkgadget.google.com",
	"hostedtalkgadget.google.com",
	"talk.google.com",
	"webrtc.goog",
	"antigravity.google",
	"accounts.google.com",
	"oauth2.googleapis.com",
	"openidconnect.googleapis.com",
	"identitytoolkit.googleapis.com",
	"securetoken.googleapis.com",
	"myaccount.google.com",
	"gds.google.com",
	"consent.google.com",
	"apis.google.com",
	"ssl.gstatic.com",
}

var YouTubeDomains = []string{
	"youtube.com",
	"youtu.be",
	"yt.be",
	"googlevideo.com",
	"ytimg.com",
	"ggpht.com",
	"youtubei.googleapis.com",
	"youtube.googleapis.com",
	"jnn-pa.googleapis.com",
	"youtube-nocookie.com",
	"youtubekids.com",
	"withyoutube.com",
	"play.google.com",
	"gvt1.com",
	"gvt2.com",
	"ytimg.l.google.com",
	"youtube-ui.l.google.com",
	"wide-youtube.l.google.com",
	"drive.google.com",
	"c.drive.google.com",
	"drive.usercontent.google.com",
	"docs.googleusercontent.com",
}

func CustomDomainsForConfig(includeYouTube bool) []string {
	if !includeYouTube {
		return nil
	}
	out := make([]string, len(YouTubeDomains))
	copy(out, YouTubeDomains)
	return out
}

var domainValidRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)

const inactivePACScript = "function FindProxyForURL(url, host) {\n  return \"DIRECT\";\n}\n"

func MatchDomain(host, domain string) bool {
	h := strings.ToLower(strings.TrimRight(strings.TrimSpace(host), "."))
	d := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(domain), "."))
	if h == "" || d == "" {
		return false
	}
	return h == d || strings.HasSuffix(h, "."+d)
}

func sanitizeProxyHost(raw string) (string, bool) {
	h := strings.TrimSpace(raw)
	if h == "" {
		return "", false
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		addr, err := netip.ParseAddr(h[1 : len(h)-1])
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return "", false
		}
		return "[" + addr.String() + "]", true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		if addr.Zone() != "" {
			return "", false
		}
		if addr.Is6() {
			return "[" + addr.String() + "]", true
		}
		return addr.String(), true
	}
	low := strings.ToLower(h)
	if len(low) <= 253 && domainValidRe.MatchString(low) {
		return low, true
	}
	return "", false
}

func GeneratePACScript(proxyHost string, proxyPort int, customDomains []string, active bool) string {
	if !active || proxyPort < 1 || proxyPort > 65535 {
		return inactivePACScript
	}
	safeHost, ok := sanitizeProxyHost(proxyHost)
	if !ok {
		return inactivePACScript
	}
	seen := make(map[string]struct{}, len(DefaultDomains)+len(customDomains))
	var exact []string
	var wildcard []string
	addDomain := func(d string) {
		d = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "."))
		if d == "" || len(d) > 253 || !domainValidRe.MatchString(d) {
			return
		}
		if _, ok := seen[d]; ok {
			return
		}
		seen[d] = struct{}{}
		exact = append(exact, fmt.Sprintf("%q:1", d))
		wildcard = append(wildcard, fmt.Sprintf("%q", "."+d))
	}
	for _, d := range DefaultDomains {
		addDomain(d)
	}
	for _, d := range customDomains {
		addDomain(d)
	}

	proxyDirective := fmt.Sprintf("PROXY %s:%d; DIRECT", safeHost, proxyPort)
	return fmt.Sprintf(`var GRAV_DOMAINS = {%s};
var GRAV_SUFFIXES = [%s];
function FindProxyForURL(url, host) {
  if (!host) return "DIRECT";
  host = host.toLowerCase().replace(/\.+$/, "");
  if (!host || isPlainHostName(host) || host === "localhost" || host === "127.0.0.1" || host === "::1") return "DIRECT";
  if (GRAV_DOMAINS[host] === 1) return %q;
  for (var i = 0; i < GRAV_SUFFIXES.length; i++) {
    var s = GRAV_SUFFIXES[i];
    if (host.length > s.length && host.indexOf(s, host.length - s.length) !== -1) {
      return %q;
    }
  }
  return "DIRECT";
}
`, strings.Join(exact, ","), strings.Join(wildcard, ","), proxyDirective, proxyDirective)
}

const (
	defaultReadHeaderTimeout = 5 * time.Second
	defaultReadTimeout       = 10 * time.Second
	defaultWriteTimeout      = 15 * time.Second
	defaultIdleTimeout       = 30 * time.Second
	defaultSlowCtlTimeout    = 65 * time.Second
	defaultShutdownTimeout   = 2 * time.Second
	maxSwitchBodyBytes       = 64 * 1024
)

var ErrAlreadyStarted = errors.New("pac server already started")

type ControlHooks struct {
	Status           func() map[string]any
	Logs             func(since uint64) map[string]any
	Toggle           func() (bool, error)
	ToggleCtx        func(ctx context.Context) (bool, error)
	Reload           func() error
	ReloadCtx        func(ctx context.Context) error
	Recheck          func() error
	RecheckCtx       func(ctx context.Context) error
	ResetOpenCodeCtx func(ctx context.Context) (map[string]any, error)
	Switch           func(endpointURL string, pinned bool) (string, error)
	SwitchCtx        func(ctx context.Context, endpointURL string, pinned bool) (string, error)
	Stop             func()
}

type Server struct {
	mu                sync.RWMutex
	port              int
	proxyHost         string
	proxyPort         int
	activeFn          func() bool
	token             string
	hooks             ControlHooks
	ln                net.Listener
	srv               *http.Server
	boundPort         int
	pacCustomDom      []string
	cachedActivePAC   []byte
	cachedInactivePAC []byte
	writeTimeout      time.Duration
	slowCtlTimeout    time.Duration
	stopTriggered     atomic.Bool
}

func NewServer(port int, proxyHost string, proxyPort int, token string, activeFn func() bool, hooks ControlHooks) *Server {
	if port < 0 || port > 65535 {
		port = 28081
	}
	if proxyHost == "" {
		proxyHost = "127.0.0.1"
	}
	if proxyPort <= 0 || proxyPort > 65535 {
		proxyPort = 28080
	}
	s := &Server{
		port:           port,
		proxyHost:      proxyHost,
		proxyPort:      proxyPort,
		token:          token,
		activeFn:       activeFn,
		hooks:          hooks,
		writeTimeout:   defaultWriteTimeout,
		slowCtlTimeout: defaultSlowCtlTimeout,
	}
	s.rebuildPACCacheLocked()
	return s
}

func (s *Server) baseWriteTimeout() time.Duration {
	if s.writeTimeout > 0 {
		return s.writeTimeout
	}
	return defaultWriteTimeout
}

func (s *Server) ctlWriteTimeout() time.Duration {
	if s.slowCtlTimeout > 0 {
		return s.slowCtlTimeout
	}
	return defaultSlowCtlTimeout
}

func (s *Server) rebuildPACCacheLocked() {
	s.cachedActivePAC = []byte(GeneratePACScript(s.proxyHost, s.proxyPort, s.pacCustomDom, true))
	s.cachedInactivePAC = []byte(GeneratePACScript(s.proxyHost, s.proxyPort, s.pacCustomDom, false))
}

func (s *Server) SetCustomDomains(domains []string) {
	s.mu.Lock()
	s.pacCustomDom = append([]string(nil), domains...)
	s.rebuildPACCacheLocked()
	s.mu.Unlock()
}

func (s *Server) SetProxyPort(port int) {
	if port < 1 || port > 65535 {
		return
	}
	s.mu.Lock()
	if s.proxyPort != port {
		s.proxyPort = port
		s.rebuildPACCacheLocked()
	}
	s.mu.Unlock()
}

func (s *Server) Port() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ln != nil {
		if addr, ok := s.ln.Addr().(*net.TCPAddr); ok {
			return addr.Port
		}
	}
	if s.port > 0 {
		return s.port
	}
	return s.boundPort
}

func (s *Server) Start() error {
	s.mu.Lock()
	if s.srv != nil || s.ln != nil {
		s.mu.Unlock()
		return ErrAlreadyStarted
	}
	port := s.port
	writeTimeout := s.baseWriteTimeout()
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		s.mu.Unlock()
		return err
	}
	mux := s.Handler()
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: defaultReadHeaderTimeout,
		ReadTimeout:       defaultReadTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       defaultIdleTimeout,
	}
	s.ln = ln
	s.srv = srv
	s.stopTriggered.Store(false)
	if addr, ok := ln.Addr().(*net.TCPAddr); ok && addr.Port > 0 {
		s.boundPort = addr.Port
	}
	s.mu.Unlock()

	go func() {
		_ = srv.Serve(ln)
	}()
	return nil
}

func (s *Server) Stop() {
	s.mu.Lock()
	srv := s.srv
	ln := s.ln
	s.srv = nil
	s.ln = nil
	s.mu.Unlock()
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), defaultShutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			_ = srv.Close()
		}
	}
	if ln != nil {
		_ = ln.Close()
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/proxy.pac", func(w http.ResponseWriter, r *http.Request) {
		active := true
		if s.activeFn != nil {
			active = s.activeFn()
		}
		s.mu.RLock()
		payload := s.cachedInactivePAC
		if active {
			payload = s.cachedActivePAC
		}
		s.mu.RUnlock()
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Expires", "0")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})

	requirePost := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return false
		}
		return true
	}

	requireAuth := func(w http.ResponseWriter, r *http.Request) bool {
		if s.token == "" {
			http.Error(w, "control token not configured", http.StatusForbidden)
			return false
		}
		got := strings.TrimSpace(r.Header.Get("X-GravProxy-Token"))
		if len(got) != len(s.token) || subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return false
		}
		return true
	}

	extendCtlDeadline := func(w http.ResponseWriter) {
		// Override Server.WriteTimeout for slow control hooks while keeping /proxy.pac tight.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(s.ctlWriteTimeout()))
	}

	drainBody := func(r *http.Request) {
		if r.Body != nil {
			// Drain to EOF so net/http starts backgroundRead and propagates client disconnect to r.Context().
			_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, maxSwitchBodyBytes))
		}
	}

	mux.HandleFunc("/_ctl/status", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r) {
			return
		}
		data := map[string]any{"ok": true}
		if s.hooks.Status != nil {
			data = s.hooks.Status()
		}
		writeJSON(w, http.StatusOK, data)
	})
	mux.HandleFunc("/_ctl/logs", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r) {
			return
		}
		var since uint64
		if raw := strings.TrimSpace(r.URL.Query().Get("since")); raw != "" {
			if n, err := strconv.ParseUint(raw, 10, 64); err == nil {
				since = n
			}
		}
		data := map[string]any{"seq": uint64(0), "lines": []any{}}
		if s.hooks.Logs != nil {
			data = s.hooks.Logs(since)
		}
		writeJSON(w, http.StatusOK, data)
	})
	mux.HandleFunc("/_ctl/toggle", func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) || !requireAuth(w, r) {
			return
		}
		drainBody(r)
		if s.hooks.ToggleCtx == nil && s.hooks.Toggle == nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
		extendCtlDeadline(w)
		var (
			active bool
			err    error
		)
		if s.hooks.ToggleCtx != nil {
			active, err = s.hooks.ToggleCtx(r.Context())
		} else {
			active, err = s.hooks.Toggle()
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "active": active})
	})
	mux.HandleFunc("/_ctl/reload", func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) || !requireAuth(w, r) {
			return
		}
		drainBody(r)
		extendCtlDeadline(w)
		var err error
		if s.hooks.ReloadCtx != nil {
			err = s.hooks.ReloadCtx(r.Context())
		} else if s.hooks.Reload != nil {
			err = s.hooks.Reload()
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("/_ctl/recheck", func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) || !requireAuth(w, r) {
			return
		}
		drainBody(r)
		extendCtlDeadline(w)
		var err error
		if s.hooks.RecheckCtx != nil {
			err = s.hooks.RecheckCtx(r.Context())
		} else if s.hooks.Recheck != nil {
			err = s.hooks.Recheck()
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("/_ctl/switch", func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) || !requireAuth(w, r) {
			return
		}
		if s.hooks.SwitchCtx == nil && s.hooks.Switch == nil {
			writeJSON(w, http.StatusNotImplemented, map[string]any{"ok": false, "error": "switch unsupported"})
			return
		}
		extendCtlDeadline(w)
		var body struct {
			EndpointURL string `json:"endpointUrl"`
			Pinned      bool   `json:"pinned"`
		}
		if r.Body != nil {
			// Drain to EOF so net/http starts backgroundRead and propagates client disconnect to r.Context().
			raw, readErr := io.ReadAll(io.LimitReader(r.Body, maxSwitchBodyBytes+1))
			if readErr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid request body"})
				return
			}
			if len(raw) > maxSwitchBodyBytes {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"ok": false, "error": "request body too large"})
				return
			}
			if len(bytes.TrimSpace(raw)) > 0 {
				if err := json.Unmarshal(raw, &body); err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON body"})
					return
				}
			}
		}
		var (
			epSummary string
			err       error
		)
		if s.hooks.SwitchCtx != nil {
			epSummary, err = s.hooks.SwitchCtx(r.Context(), body.EndpointURL, body.Pinned)
		} else {
			epSummary, err = s.hooks.Switch(body.EndpointURL, body.Pinned)
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "endpoint": epSummary})
	})
	mux.HandleFunc("/_ctl/opencode-reset", func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) || !requireAuth(w, r) {
			return
		}
		if s.hooks.ResetOpenCodeCtx == nil {
			writeJSON(w, http.StatusNotImplemented, map[string]any{"ok": false, "error": "opencode reset unsupported"})
			return
		}
		drainBody(r)
		extendCtlDeadline(w)
		res, err := s.hooks.ResetOpenCodeCtx(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		out := make(map[string]any, len(res)+1)
		for k, v := range res {
			out[k] = v
		}
		out["ok"] = true
		writeJSON(w, http.StatusOK, out)
	})
	mux.HandleFunc("/_ctl/stop", func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) || !requireAuth(w, r) {
			return
		}
		drainBody(r)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		if s.hooks.Stop != nil && s.stopTriggered.CompareAndSwap(false, true) {
			go func() {
				time.Sleep(150 * time.Millisecond)
				s.hooks.Stop()
			}()
		}
	})
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

var (
	modWininet              = windows.NewLazySystemDLL("wininet.dll")
	modKernel32             = windows.NewLazySystemDLL("kernel32.dll")
	procInternetSetOption   = modWininet.NewProc("InternetSetOptionW")
	procInternetQueryOption = modWininet.NewProc("InternetQueryOptionW")
	procGlobalFree          = modKernel32.NewProc("GlobalFree")
)

const (
	internetOptionRefresh             = 37
	internetOptionSettingsChanged     = 39
	internetOptionPerConnectionOption = 75
	internetPerConnFlags              = 1
	internetPerConnAutoConfigURL      = 4
	internetPerConnFlagsUI            = 10
	proxyTypeDirect                   = 0x00000001
	proxyTypeProxy                    = 0x00000002
	proxyTypeAutoProxyURL             = 0x00000004
	proxyTypeAutoDetect               = 0x00000008
	defaultWinINetFlags               = proxyTypeDirect | proxyTypeAutoDetect
	inetSettingsRegPath               = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	pacBackupFile                     = "pac-backup.json"
)

// value is 8 bytes on both 32-bit and 64-bit because WinINet's union includes FILETIME; uint64 matches natural alignment (4 on 386, 8 on amd64/arm64).
type internetPerConnOption struct {
	dwOption uint32
	value    uint64
}

type internetPerConnOptionList struct {
	dwSize        uint32
	pszConnection uintptr
	dwOptionCount uint32
	dwOptionError uint32
	pOptions      uintptr
}

type pacBackup struct {
	HadAutoConfigURL bool   `json:"hadAutoConfigUrl"`
	AutoConfigURL    string `json:"autoConfigUrl"`
	HasWinINetFlags  bool   `json:"hasWininetFlags,omitempty"`
	WinINetFlags     uint32 `json:"wininetFlags,omitempty"`
}

func normalizePACPort(pacPort int) int {
	if pacPort < 1 || pacPort > 65535 {
		return 28081
	}
	return pacPort
}

func DefaultPACURL(pacPort int) string {
	return fmt.Sprintf("http://127.0.0.1:%d/proxy.pac?v=2", normalizePACPort(pacPort))
}

func parseOurPACURL(raw string) (int, bool, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false, false
	}
	u, err := url.Parse(s)
	if err != nil || u.Opaque != "" || u.User != nil {
		return 0, false, false
	}
	if !strings.EqualFold(u.Scheme, "http") {
		return 0, false, false
	}
	host := strings.ToLower(u.Hostname())
	if host != "127.0.0.1" && host != "localhost" {
		return 0, false, false
	}
	portStr := u.Port()
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portStr {
		return 0, false, false
	}
	if !strings.EqualFold(u.Path, "/proxy.pac") {
		return 0, false, false
	}
	hasMarker := false
	for k, vals := range u.Query() {
		for _, v := range vals {
			if (strings.EqualFold(k, "v") && v == "2") || (strings.EqualFold(k, "gravproxy") && v == "1") {
				hasMarker = true
				break
			}
		}
		if hasMarker {
			break
		}
	}
	return port, hasMarker, true
}

func IsOurPACURLForPort(raw string, pacPort int) bool {
	if pacPort < 1 || pacPort > 65535 {
		return false
	}
	port, _, ok := parseOurPACURL(raw)
	return ok && port == pacPort
}

func IsOurPACURL(u string, pacPort int) bool {
	port, hasMarker, ok := parseOurPACURL(u)
	if !ok {
		return false
	}
	return port == normalizePACPort(pacPort) || hasMarker
}

type SystemPACState struct {
	WinINetFlags        uint32
	WinINetAutoURL      string
	RegAutoURL          string
	RegProxyEnable      uint32
	OurPACActive        bool
	ExternalProxyActive bool
}

func classifySystemPACState(flags uint32, winINetAutoURL, regAutoURL string, regProxyEnable uint32, pacPort int) SystemPACState {
	pacPort = normalizePACPort(pacPort)
	autoProxyEnabled := flags&proxyTypeAutoProxyURL != 0
	hasExtProxy := (flags&proxyTypeProxy != 0) || regProxyEnable != 0
	winHasOtherPAC := autoProxyEnabled && strings.TrimSpace(winINetAutoURL) != "" && !IsOurPACURL(winINetAutoURL, pacPort)
	regHasOtherPAC := autoProxyEnabled && strings.TrimSpace(regAutoURL) != "" && !IsOurPACURL(regAutoURL, pacPort)
	ext := hasExtProxy || winHasOtherPAC || regHasOtherPAC
	ours := !ext && autoProxyEnabled && IsOurPACURLForPort(winINetAutoURL, pacPort) && IsOurPACURLForPort(regAutoURL, pacPort)
	return SystemPACState{
		WinINetFlags:        flags,
		WinINetAutoURL:      winINetAutoURL,
		RegAutoURL:          regAutoURL,
		RegProxyEnable:      regProxyEnable,
		OurPACActive:        ours,
		ExternalProxyActive: ext,
	}
}

func QuerySystemPACState(pacPort int) SystemPACState {
	flags, winAutoURL, winErr := queryWinINetPAC()
	var regAutoURL string
	var regProxyEnable uint32
	if k, err := registry.OpenKey(registry.CURRENT_USER, inetSettingsRegPath, registry.QUERY_VALUE); err == nil {
		defer k.Close()
		if v, _, err := k.GetStringValue("AutoConfigURL"); err == nil {
			regAutoURL = v
		}
		if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil {
			regProxyEnable = uint32(v)
		}
	}
	st := classifySystemPACState(flags, winAutoURL, regAutoURL, regProxyEnable, pacPort)
	if winErr != nil && strings.TrimSpace(regAutoURL) != "" && !IsOurPACURL(regAutoURL, pacPort) {
		st.ExternalProxyActive = true
	}
	return st
}

func EnsureSystemPAC(pacURL, dataDir string, pacPort int) (bool, error) {
	st := QuerySystemPACState(pacPort)
	if st.ExternalProxyActive || st.OurPACActive {
		return false, nil
	}
	if err := EnableSystemPAC(pacURL, dataDir, pacPort); err != nil {
		return false, err
	}
	return true, nil
}

func queryWinINetPAC() (flags uint32, autoURL string, err error) {
	return queryWinINetPACWith(queryWinINetPACOption)
}

func queryWinINetPACWith(queryFn func(flagsOption uint32) (uint32, string, error)) (uint32, string, error) {
	flags, autoURL, err := queryFn(internetPerConnFlagsUI)
	if err == nil {
		return flags, autoURL, nil
	}
	return queryFn(internetPerConnFlags)
}

func queryWinINetPACOption(flagsOption uint32) (flags uint32, autoURL string, err error) {
	var pin runtime.Pinner
	defer pin.Unpin()

	opts := [2]internetPerConnOption{
		{dwOption: flagsOption},
		{dwOption: internetPerConnAutoConfigURL},
	}
	pin.Pin(&opts[0])
	list := internetPerConnOptionList{
		dwSize:        uint32(unsafe.Sizeof(internetPerConnOptionList{})),
		dwOptionCount: 2,
		pOptions:      uintptr(unsafe.Pointer(&opts[0])),
	}
	pin.Pin(&list)
	bufLen := list.dwSize
	pin.Pin(&bufLen)
	r, _, callErr := procInternetQueryOption.Call(0, internetOptionPerConnectionOption, uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&bufLen)))
	runtime.KeepAlive(opts)
	runtime.KeepAlive(list)
	runtime.KeepAlive(bufLen)
	if r == 0 {
		if uintptr(opts[1].value) != 0 {
			_, _, _ = procGlobalFree.Call(uintptr(opts[1].value))
		}
		if callErr != nil && callErr != windows.ERROR_SUCCESS {
			return 0, "", fmt.Errorf("InternetQueryOptionW: %w", callErr)
		}
		return 0, "", errors.New("InternetQueryOptionW failed")
	}
	flags = uint32(opts[0].value)
	if uintptr(opts[1].value) != 0 {
		ptr := *(*unsafe.Pointer)(unsafe.Pointer(&opts[1].value))
		autoURL = windows.UTF16PtrToString((*uint16)(ptr))
		_, _, _ = procGlobalFree.Call(uintptr(opts[1].value))
	}
	if flags&proxyTypeAutoProxyURL == 0 {
		autoURL = ""
	}
	return flags, autoURL, nil
}

func applyWinINetPAC(flags uint32, pacURL string) error {
	var pin runtime.Pinner
	defer pin.Unpin()

	var urlPtr uintptr
	if pacURL != "" {
		u16, err := windows.UTF16PtrFromString(pacURL)
		if err != nil {
			return fmt.Errorf("encode PAC URL: %w", err)
		}
		pin.Pin(u16)
		urlPtr = uintptr(unsafe.Pointer(u16))
	}
	opts := [2]internetPerConnOption{
		{dwOption: internetPerConnFlags, value: uint64(flags)},
		{dwOption: internetPerConnAutoConfigURL, value: uint64(urlPtr)},
	}
	pin.Pin(&opts[0])
	list := internetPerConnOptionList{
		dwSize:        uint32(unsafe.Sizeof(internetPerConnOptionList{})),
		dwOptionCount: 2,
		pOptions:      uintptr(unsafe.Pointer(&opts[0])),
	}
	pin.Pin(&list)
	r, _, callErr := procInternetSetOption.Call(0, internetOptionPerConnectionOption, uintptr(unsafe.Pointer(&list)), uintptr(list.dwSize))
	runtime.KeepAlive(opts)
	runtime.KeepAlive(list)
	if r == 0 {
		if callErr != nil && callErr != windows.ERROR_SUCCESS {
			return fmt.Errorf("InternetSetOptionW: %w", callErr)
		}
		return errors.New("InternetSetOptionW failed")
	}
	notifyWinINetRefresh()
	return nil
}

type systemPACOps struct {
	queryWinINet        func() (uint32, string, error)
	applyWinINet        func(flags uint32, pacURL string) error
	getRegAutoConfigURL func() (string, error)
	setRegAutoConfigURL func(val string) error
	delRegAutoConfigURL func() error
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".pac-backup-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmpPath, perm)
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func EnableSystemPAC(pacURL, dataDir string, pacPort int) error {
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return err
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, inetSettingsRegPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	return enableSystemPACWith(pacURL, dataDir, pacPort, systemPACOps{
		queryWinINet: queryWinINetPAC,
		applyWinINet: applyWinINetPAC,
		getRegAutoConfigURL: func() (string, error) {
			v, _, err := k.GetStringValue("AutoConfigURL")
			return v, err
		},
		setRegAutoConfigURL: func(val string) error {
			return k.SetStringValue("AutoConfigURL", val)
		},
		delRegAutoConfigURL: func() error {
			return k.DeleteValue("AutoConfigURL")
		},
	})
}

func enableSystemPACWith(pacURL, dataDir string, pacPort int, ops systemPACOps) error {
	pacPort = normalizePACPort(pacPort)
	flags, curWinINet, err := ops.queryWinINet()
	if err != nil {
		return fmt.Errorf("query WinINet PAC settings: %w", err)
	}
	curReg, getErr := ops.getRegAutoConfigURL()
	if getErr != nil && !errors.Is(getErr, registry.ErrNotExist) {
		return fmt.Errorf("read registry AutoConfigURL: %w", getErr)
	}
	if errors.Is(getErr, registry.ErrNotExist) {
		curReg = ""
	}

	bakPath := filepath.Join(dataDir, pacBackupFile)
	needBackup := false
	rawBak, readErr := os.ReadFile(bakPath)
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			needBackup = true
		} else {
			return fmt.Errorf("read PAC backup: %w", readErr)
		}
	} else {
		trimmed := bytes.TrimSpace(bytes.TrimPrefix(rawBak, []byte{0xEF, 0xBB, 0xBF}))
		var existing pacBackup
		if len(trimmed) == 0 || json.Unmarshal(trimmed, &existing) != nil {
			needBackup = true
		}
	}

	createdBackup := false
	if needBackup {
		cur := curWinINet
		had := curWinINet != ""
		if cur == "" && curReg != "" {
			cur = curReg
			had = true
		}
		if !IsOurPACURL(cur, pacPort) {
			bak := pacBackup{
				HadAutoConfigURL: had && cur != "",
				AutoConfigURL:    cur,
				HasWinINetFlags:  true,
				WinINetFlags:     flags,
			}
			raw, mErr := json.MarshalIndent(bak, "", "  ")
			if mErr != nil {
				return fmt.Errorf("marshal PAC backup: %w", mErr)
			}
			if wErr := writeFileAtomic(bakPath, raw, 0644); wErr != nil {
				return fmt.Errorf("write PAC backup: %w", wErr)
			}
			createdBackup = true
		}
	}

	if err := ops.setRegAutoConfigURL(pacURL); err != nil {
		if createdBackup {
			_ = os.Remove(bakPath)
		}
		return fmt.Errorf("set registry AutoConfigURL: %w", err)
	}
	if err := ops.applyWinINet(flags|proxyTypeDirect|proxyTypeAutoProxyURL, pacURL); err != nil {
		if curReg == "" {
			_ = ops.delRegAutoConfigURL()
		} else {
			_ = ops.setRegAutoConfigURL(curReg)
		}
		if createdBackup {
			_ = os.Remove(bakPath)
		}
		return fmt.Errorf("apply WinINet PAC: %w", err)
	}
	return nil
}

func RestoreSystemPAC(dataDir string, pacPort int) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, inetSettingsRegPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	defer k.Close()

	return restoreSystemPACWith(dataDir, pacPort, systemPACOps{
		queryWinINet: queryWinINetPAC,
		applyWinINet: applyWinINetPAC,
		getRegAutoConfigURL: func() (string, error) {
			v, _, err := k.GetStringValue("AutoConfigURL")
			return v, err
		},
		setRegAutoConfigURL: func(val string) error {
			return k.SetStringValue("AutoConfigURL", val)
		},
		delRegAutoConfigURL: func() error {
			return k.DeleteValue("AutoConfigURL")
		},
	})
}

func restoreSystemPACWith(dataDir string, pacPort int, ops systemPACOps) error {
	pacPort = normalizePACPort(pacPort)
	curWinFlags, curWinINet, qErr := ops.queryWinINet()
	winOK := qErr == nil
	flags := curWinFlags
	if !winOK {
		flags = defaultWinINetFlags
		curWinINet = ""
	}
	curReg, regErr := ops.getRegAutoConfigURL()
	if regErr != nil && !errors.Is(regErr, registry.ErrNotExist) {
		return fmt.Errorf("read registry AutoConfigURL: %w", regErr)
	}
	if errors.Is(regErr, registry.ErrNotExist) {
		curReg = ""
	}
	regHasThirdParty := strings.TrimSpace(curReg) != "" && !IsOurPACURL(curReg, pacPort)
	winHasThirdParty := strings.TrimSpace(curWinINet) != "" && !IsOurPACURL(curWinINet, pacPort)
	hasActiveThirdPartyProxy := winOK && curWinFlags&proxyTypeProxy != 0

	bakPath := filepath.Join(dataDir, pacBackupFile)
	raw, rErr := os.ReadFile(bakPath)
	if rErr == nil {
		var bak pacBackup
		if uErr := json.Unmarshal(raw, &bak); uErr != nil {
			return fmt.Errorf("parse PAC backup %s: %w", bakPath, uErr)
		}
		var restoreErr error
		restored := false
		hasCorpBackup := bak.HadAutoConfigURL && strings.TrimSpace(bak.AutoConfigURL) != "" && !IsOurPACURL(bak.AutoConfigURL, pacPort)
		if hasCorpBackup {
			if !regHasThirdParty && !winHasThirdParty {
				if sErr := ops.setRegAutoConfigURL(bak.AutoConfigURL); sErr != nil {
					restoreErr = sErr
				}
				restoreFlags := flags | proxyTypeDirect | proxyTypeAutoProxyURL
				if bak.HasWinINetFlags {
					restoreFlags = bak.WinINetFlags
				}
				if hasActiveThirdPartyProxy {
					restoreFlags |= proxyTypeProxy
				}
				if aErr := ops.applyWinINet(restoreFlags, bak.AutoConfigURL); aErr != nil && restoreErr == nil {
					restoreErr = aErr
				}
				restored = true
			}
		} else if !regHasThirdParty && (IsOurPACURL(curReg, pacPort) || IsOurPACURL(curWinINet, pacPort)) {
			if IsOurPACURL(curReg, pacPort) {
				if dErr := ops.delRegAutoConfigURL(); dErr != nil && !errors.Is(dErr, registry.ErrNotExist) {
					restoreErr = dErr
				}
			}
			if !winHasThirdParty {
				restoreFlags := (flags &^ proxyTypeAutoProxyURL) | proxyTypeDirect
				if bak.HasWinINetFlags {
					restoreFlags = bak.WinINetFlags &^ proxyTypeAutoProxyURL
					if restoreFlags == 0 {
						restoreFlags = proxyTypeDirect
					}
				}
				if hasActiveThirdPartyProxy {
					restoreFlags |= proxyTypeProxy
				}
				if aErr := ops.applyWinINet(restoreFlags, ""); aErr != nil && restoreErr == nil {
					restoreErr = aErr
				}
			}
			restored = true
		} else if !regHasThirdParty && !winHasThirdParty {
			restored = true
		}
		if restoreErr != nil {
			return restoreErr
		}
		if restored {
			_ = os.Remove(bakPath)
		}
		return nil
	}
	if !errors.Is(rErr, os.ErrNotExist) {
		return fmt.Errorf("read PAC backup %s: %w", bakPath, rErr)
	}

	if !regHasThirdParty && (IsOurPACURL(curReg, pacPort) || IsOurPACURL(curWinINet, pacPort)) {
		var restoreErr error
		if IsOurPACURL(curReg, pacPort) {
			if dErr := ops.delRegAutoConfigURL(); dErr != nil && !errors.Is(dErr, registry.ErrNotExist) {
				restoreErr = dErr
			}
		}
		if !winHasThirdParty {
			restoreFlags := (flags &^ proxyTypeAutoProxyURL) | proxyTypeDirect
			if hasActiveThirdPartyProxy {
				restoreFlags |= proxyTypeProxy
			}
			if aErr := ops.applyWinINet(restoreFlags, ""); aErr != nil && restoreErr == nil {
				restoreErr = aErr
			}
		}
		if restoreErr != nil {
			return restoreErr
		}
	}
	return nil
}

func notifyWinINetRefresh() {
	_, _, _ = procInternetSetOption.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOption.Call(0, internetOptionRefresh, 0, 0)
}
