package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func makeTestPE(totalSize int, fill byte) []byte {
	if totalSize < 0x100 {
		totalSize = 0x100
	}
	buf := bytes.Repeat([]byte{fill}, totalSize)
	buf[0] = 'M'
	buf[1] = 'Z'
	binary.LittleEndian.PutUint32(buf[0x3c:0x40], 0x80)
	copy(buf[0x80:0x84], []byte{'P', 'E', 0, 0})
	binary.LittleEndian.PutUint16(buf[0x84:0x86], 0x8664)
	return buf
}

func allowHostsValidator(allowedURLs ...string) func(string) error {
	allowed := make(map[string]struct{}, len(allowedURLs))
	for _, raw := range allowedURLs {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			allowed[strings.ToLower(u.Host)] = struct{}{}
		}
	}
	return func(rawURL string) error {
		if rawURL == "" || strings.TrimSpace(rawURL) != rawURL {
			return fmt.Errorf("invalid URL")
		}
		u, err := url.Parse(rawURL)
		if err != nil {
			return err
		}
		if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
			return fmt.Errorf("disallowed URL scheme %q", u.Scheme)
		}
		if u.User != nil || u.Opaque != "" {
			return fmt.Errorf("disallowed URL format")
		}
		if _, ok := allowed[strings.ToLower(u.Host)]; !ok {
			return fmt.Errorf("disallowed host %q", u.Host)
		}
		return validateCleanPath(u)
	}
}

func checkLatestWithURLs(ctx context.Context, repo, currentVersion, apiURL, webURL, localProxyURL string) (*ReleaseInfo, error) {
	v := allowHostsValidator(apiURL, webURL)
	return checkLatestWithOptions(ctx, repo, currentVersion, apiURL, webURL, localProxyURL, checkOptions{
		validateAPIURL:      v,
		validateWebURL:      v,
		validateDownloadURL: v,
	})
}

func setMaxUpdateBytesLimit(t *testing.T, limit int64) {
	t.Helper()
	orig := maxUpdateBytesLimit
	maxUpdateBytesLimit = limit
	t.Cleanup(func() {
		maxUpdateBytesLimit = orig
	})
}

func TestCompareSemVer(t *testing.T) {
	if CompareSemVer("1.7.1", "v2.0.0") <= 0 {
		t.Fatal("expected v2.0.0 > 1.7.1")
	}
	if CompareSemVer("2.0.0", "v2.0.0") != 0 {
		t.Fatal("expected 2.0.0 == v2.0.0")
	}
	if CompareSemVer("2.1.0", "v2.0.9") >= 0 {
		t.Fatal("expected 2.1.0 > v2.0.9")
	}
}

func TestDownloadAndVerifyChunkedAndSHA(t *testing.T) {
	payload := makeTestPE(90002, 0x90)
	sum := sha256.Sum256(payload)
	hexSHA := hex.EncodeToString(sum[:])

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v2.0.1",
				"html_url": srv.URL + "/rel",
				"body":     "release",
				"assets": []map[string]any{
					{
						"name":                 "GravProxy.exe",
						"browser_download_url": srv.URL + "/bin/GravProxy.exe",
						"digest":               "sha256:" + hexSHA,
					},
				},
			})
			return
		}
		if r.URL.Path == "/bin/GravProxy.exe" {
			w.Header().Set("Content-Length", "90002")
			_, _ = w.Write(payload)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	info, err := checkLatestWithURLs(context.Background(), "qlfu/grav-proxy", "2.0.0", srv.URL+"/api", srv.URL+"/web", "")
	if err != nil || !info.IsNewer || !strings.EqualFold(info.ExpectedSHA256, hexSHA) {
		t.Fatalf("unexpected CheckLatest result: %+v err=%v", info, err)
	}

	opts := downloadOptions{
		tempDir:       t.TempDir(),
		skipCleanup:   true,
		validateURLFn: allowHostsValidator(srv.URL),
	}
	var calls int32
	outPath, err := downloadAndVerifyWithOptions(context.Background(), info, "", 1024, func(p DownloadProgress) {
		atomic.AddInt32(&calls, 1)
	}, opts)
	if err != nil {
		t.Fatalf("downloadAndVerifyWithOptions failed: %v", err)
	}
	defer os.Remove(outPath)
	if atomic.LoadInt32(&calls) == 0 {
		t.Fatal("expected progress callback to fire at least once")
	}

	info.ExpectedSHA256 = strings.Repeat("0", 64)
	if _, err := downloadAndVerifyWithOptions(context.Background(), info, "", 1024, nil, opts); err == nil {
		t.Fatal("expected SHA-256 mismatch error")
	}
}

func TestUpdaterPrefersLocalProxyAndFallsBackToDirect(t *testing.T) {
	payload := makeTestPE(16386, 0x41)
	sum := sha256.Sum256(payload)
	hexSHA := hex.EncodeToString(sum[:])

	var origin *httptest.Server
	origin = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v2.0.8",
				"html_url": origin.URL + "/rel",
				"assets": []map[string]any{
					{
						"name":                 "GravProxy.exe",
						"browser_download_url": origin.URL + "/bin/GravProxy.exe",
						"digest":               "sha256:" + hexSHA,
					},
				},
			})
		case "/bin/GravProxy.exe":
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer origin.Close()

	var proxyHits int32
	var proxyFail int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&proxyHits, 1)
		if atomic.LoadInt32(&proxyFail) != 0 {
			http.Error(w, "upstream down", http.StatusBadGateway)
			return
		}
		resp, err := http.Get(r.URL.String())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer proxySrv.Close()

	info, err := checkLatestWithURLs(context.Background(), "qlfu/grav-proxy", "2.0.7", origin.URL+"/api", origin.URL+"/web", proxySrv.URL)
	if err != nil || !info.IsNewer {
		t.Fatalf("expected proxy CheckLatest success, got info=%+v err=%v", info, err)
	}
	if atomic.LoadInt32(&proxyHits) != 1 {
		t.Fatalf("expected CheckLatest to try proxy first (hits=1), got %d", proxyHits)
	}

	opts := downloadOptions{
		tempDir:       t.TempDir(),
		skipCleanup:   true,
		validateURLFn: allowHostsValidator(origin.URL),
	}
	lastRoute := ""
	outPath, err := downloadAndVerifyWithOptions(context.Background(), info, proxySrv.URL, 1024, func(p DownloadProgress) {
		lastRoute = p.Route
	}, opts)
	if err != nil {
		t.Fatalf("expected proxy downloadAndVerifyWithOptions success: %v", err)
	}
	_ = os.Remove(outPath)
	if lastRoute != "proxy" || atomic.LoadInt32(&proxyHits) != 2 {
		t.Fatalf("expected download via proxy first (route=proxy, hits=2), got route=%q hits=%d", lastRoute, proxyHits)
	}

	atomic.StoreInt32(&proxyFail, 1)
	info2, err := checkLatestWithURLs(context.Background(), "qlfu/grav-proxy", "2.0.7", origin.URL+"/api", origin.URL+"/web", proxySrv.URL)
	if err != nil || !info2.IsNewer {
		t.Fatalf("expected direct fallback on CheckLatest when proxy returns 502, got info=%+v err=%v", info2, err)
	}
	lastRoute = ""
	outPath2, err := downloadAndVerifyWithOptions(context.Background(), info2, proxySrv.URL, 1024, func(p DownloadProgress) {
		lastRoute = p.Route
	}, opts)
	if err != nil {
		t.Fatalf("expected direct fallback on downloadAndVerifyWithOptions when proxy returns 502: %v", err)
	}
	_ = os.Remove(outPath2)
	if lastRoute != "direct" {
		t.Fatalf("expected direct fallback route, got %q", lastRoute)
	}
}

func TestStreamingSHA256BoundaryAndStatErrorNoPanic(t *testing.T) {
	payload := makeTestPE(4098, 0xCC)
	sum := sha256.Sum256(payload)
	hexSHA := hex.EncodeToString(sum[:])

	badPayload := append([]byte{'N', 'O'}, bytes.Repeat([]byte{0xCC}, 4096)...)
	badSum := sha256.Sum256(badPayload)
	badHexSHA := hex.EncodeToString(badSum[:])

	var badMagic atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data := payload
		if badMagic.Load() {
			data = badPayload
		}
		_, _ = w.Write(data[:1])
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		_, _ = w.Write(data[1:])
	}))
	defer srv.Close()

	opts := downloadOptions{
		tempDir:       t.TempDir(),
		skipCleanup:   true,
		validateURLFn: allowHostsValidator(srv.URL),
	}
	info := &ReleaseInfo{
		Version:        "2.0.9-test",
		DownloadURL:    srv.URL + "/GravProxy.exe",
		ExpectedSHA256: hexSHA,
	}
	outPath, err := downloadAndVerifyWithOptions(context.Background(), info, "", 1024, nil, opts)
	if err != nil {
		t.Fatalf("downloadAndVerifyWithOptions streaming SHA-256 failed: %v", err)
	}
	_ = os.Remove(outPath)

	badMagic.Store(true)
	infoBadMagic := &ReleaseInfo{
		Version:        "2.0.9-badmagic",
		DownloadURL:    srv.URL + "/GravProxy.exe",
		ExpectedSHA256: badHexSHA,
	}
	if _, err := downloadAndVerifyWithOptions(context.Background(), infoBadMagic, "", 1024, nil, opts); err == nil {
		t.Fatal("expected non-MZ payload error")
	}
	badMagic.Store(false)

	missingPart := filepath.Join(t.TempDir(), "nonexistent.exe.part")
	finalPath := filepath.Join(t.TempDir(), "final.exe")
	if _, err := finalizeDownloadedPart(missingPart, finalPath, info, 1024, hexSHA, [2]byte{'M', 'Z'}, 2); err == nil {
		t.Fatal("expected os.Stat error when part file is missing")
	}
}

func TestValidateDownloadURL(t *testing.T) {
	valid := []string{
		"https://github.com/qlfu/grav-proxy/releases/download/v2.3.1/GravProxy.exe",
		"https://github.com/QLFU/Grav-Proxy/releases/download/v2.3.1/GravProxy.exe.sha256",
		"https://github.com/qlfu/grav-proxy/releases/download/v2.3.1/SHA256SUMS.txt",
		"https://github.com:443/qlfu/grav-proxy/releases/download/v2.3.1/GravProxy.exe",
		"https://objects.githubusercontent.com/github-production-release-asset-123/456/789?X-Amz-Signature=abc%2Fdef",
		"https://release-assets.githubusercontent.com/github-production-release-asset-123/456/789?sig=abc",
	}
	for _, u := range valid {
		if err := ValidateDownloadURL(u); err != nil {
			t.Errorf("expected valid URL %q, got error: %v", u, err)
		}
	}

	invalid := []string{
		"",
		"   ",
		" https://github.com/qlfu/grav-proxy/releases/download/v2.3.1/GravProxy.exe ",
		"http://github.com/qlfu/grav-proxy/releases/download/v2.3.1/GravProxy.exe",
		"http://attacker.example/evil.exe",
		"https://attacker.example/qlfu/grav-proxy/releases/download/v2.3.1/GravProxy.exe",
		"https://github.com.attacker.example/qlfu/grav-proxy/releases/download/v2.3.1/GravProxy.exe",
		"https://raw.githubusercontent.com/qlfu/grav-proxy/main/GravProxy.exe",
		"https://github.com/other/repo/releases/download/v1.0.0/GravProxy.exe",
		"https://github.com/qlfu/grav-proxy-evil/releases/download/v1.0.0/GravProxy.exe",
		"https://github.com/qlfu/grav-proxy/releases/latest",
		"https://github.com/qlfu/grav-proxy/releases/download/",
		"https://github.com/qlfu/grav-proxy/releases/download/v2.3.1",
		"https://github.com/qlfu/grav-proxy/releases/download/../../evil/repo/releases/download/v1/evil.exe",
		"https://github.com/qlfu/grav-proxy/releases/download/v1/%2e%2e/%2e%2e/evil/repo/x.exe",
		"https://github.com/qlfu/grav-proxy/releases/download/v1/..%2f..%2fevil.exe",
		"https://user:pass@github.com/qlfu/grav-proxy/releases/download/v2.3.1/GravProxy.exe",
		"https://github.com@attacker.example/qlfu/grav-proxy/releases/download/v2.3.1/GravProxy.exe",
		"https://github.com:8443/qlfu/grav-proxy/releases/download/v2.3.1/GravProxy.exe",
		"https://objects.githubusercontent.com:8443/a/b",
		"https://github.com:/qlfu/grav-proxy/releases/download/v2.3.1/GravProxy.exe",
		"https://objects.githubusercontent.com/",
		"https://objects.githubusercontent.com/a/../b",
		"file:///C:/Windows/System32/cmd.exe",
		"https://github.com/qlfu/grav-proxy/releases/download/v2.3.1/GravProxy.exe\r\nX-Injected: 1",
	}
	for _, u := range invalid {
		if err := ValidateDownloadURL(u); err == nil {
			t.Errorf("expected invalid URL %q to be rejected", u)
		}
	}
}

func TestDownloadAndVerifyRejectsUntrustedURLAndBadSHA(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	validSHA := strings.Repeat("a", 64)
	validGitHubURL := "https://github.com/qlfu/grav-proxy/releases/download/v2.3.1/GravProxy.exe"

	badCases := []struct {
		name string
		info *ReleaseInfo
	}{
		{name: "nil info", info: nil},
		{name: "http local server", info: &ReleaseInfo{DownloadURL: srv.URL + "/evil.exe", ExpectedSHA256: validSHA}},
		{name: "http github", info: &ReleaseInfo{DownloadURL: "http://github.com/qlfu/grav-proxy/releases/download/v2.3.1/GravProxy.exe", ExpectedSHA256: validSHA}},
		{name: "wrong repo", info: &ReleaseInfo{DownloadURL: "https://github.com/attacker/repo/releases/download/v1/GravProxy.exe", ExpectedSHA256: validSHA}},
		{name: "userinfo", info: &ReleaseInfo{DownloadURL: "https://user@github.com/qlfu/grav-proxy/releases/download/v2.3.1/GravProxy.exe", ExpectedSHA256: validSHA}},
		{name: "empty sha", info: &ReleaseInfo{DownloadURL: validGitHubURL, ExpectedSHA256: ""}},
		{name: "short sha", info: &ReleaseInfo{DownloadURL: validGitHubURL, ExpectedSHA256: "deadbeef"}},
		{name: "non-hex sha", info: &ReleaseInfo{DownloadURL: validGitHubURL, ExpectedSHA256: strings.Repeat("z", 64)}},
		{name: "prefixed sha", info: &ReleaseInfo{DownloadURL: validGitHubURL, ExpectedSHA256: "sha256:" + validSHA}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DownloadAndVerify(context.Background(), tc.info, "", 1024, nil); err == nil {
				t.Fatalf("expected DownloadAndVerify to reject %s", tc.name)
			}
		})
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP requests for rejected inputs, got %d", hits.Load())
	}

	dir := t.TempDir()
	partPath := filepath.Join(dir, "sample.exe.part")
	finalPath := filepath.Join(dir, "sample.exe")
	if err := os.WriteFile(partPath, makeTestPE(2050, 0x90), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := finalizeDownloadedPart(partPath, finalPath, &ReleaseInfo{ExpectedSHA256: ""}, 1024, validSHA, [2]byte{'M', 'Z'}, 2); err == nil {
		t.Fatal("expected finalizeDownloadedPart to reject empty SHA-256")
	}
	if _, err := os.Stat(partPath); !os.IsNotExist(err) {
		t.Fatal("expected part file to be removed when SHA-256 is missing")
	}
}

func TestRedirectPolicyAndDownloadRedirects(t *testing.T) {
	check := newSafeCheckRedirect(ValidateDownloadURL)
	makeReq := func(raw string) *http.Request {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		return &http.Request{URL: u}
	}

	githubReq := makeReq("https://github.com/qlfu/grav-proxy/releases/download/v2.3.1/GravProxy.exe")
	if err := check(makeReq("https://objects.githubusercontent.com/github-production-release-asset-1/2/3?sig=1"), []*http.Request{githubReq}); err != nil {
		t.Fatalf("expected redirect to objects.githubusercontent.com to pass: %v", err)
	}
	if err := check(makeReq("https://release-assets.githubusercontent.com/github-production-release-asset-1/2/3?sig=1"), []*http.Request{githubReq}); err != nil {
		t.Fatalf("expected redirect to release-assets.githubusercontent.com to pass: %v", err)
	}
	if err := check(makeReq("https://evil.example/evil.exe"), []*http.Request{githubReq}); err == nil {
		t.Fatal("expected redirect to untrusted host to be rejected")
	}
	if err := check(makeReq("https://github.com/attacker/repo/releases/download/v1/evil.exe"), []*http.Request{githubReq}); err == nil {
		t.Fatal("expected redirect to foreign GitHub repo to be rejected")
	}
	if err := check(makeReq("http://objects.githubusercontent.com/github-production-release-asset-1/2/3"), []*http.Request{githubReq}); err == nil {
		t.Fatal("expected https -> http downgrade redirect to be rejected")
	}
	tooMany := make([]*http.Request, maxRedirects)
	for i := range tooMany {
		tooMany[i] = githubReq
	}
	if err := check(makeReq("https://objects.githubusercontent.com/a/b"), tooMany); err == nil {
		t.Fatal("expected redirect limit to reject 10th redirect")
	}

	payload := makeTestPE(4098, 0x42)
	sum := sha256.Sum256(payload)
	hexSHA := hex.EncodeToString(sum[:])

	var evilHits atomic.Int32
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits.Add(1)
		_, _ = w.Write(payload)
	}))
	defer evilSrv.Close()

	trustedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/to-evil":
			http.Redirect(w, r, evilSrv.URL+"/evil.exe", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer trustedSrv.Close()

	opts := downloadOptions{
		tempDir:       t.TempDir(),
		skipCleanup:   true,
		validateURLFn: allowHostsValidator(trustedSrv.URL),
	}
	if _, err := downloadAndVerifyWithOptions(context.Background(), &ReleaseInfo{
		Version:        "2.3.2",
		DownloadURL:    trustedSrv.URL + "/to-evil",
		ExpectedSHA256: hexSHA,
	}, "", 1024, nil, opts); err == nil {
		t.Fatal("expected download redirect to untrusted host to fail")
	}
	if evilHits.Load() != 0 {
		t.Fatalf("expected evil server not to be contacted, got %d hits", evilHits.Load())
	}

	if _, err := downloadAndVerifyWithOptions(context.Background(), &ReleaseInfo{
		Version:        "2.3.2",
		DownloadURL:    trustedSrv.URL + "/loop",
		ExpectedSHA256: hexSHA,
	}, "", 1024, nil, opts); err == nil || !strings.Contains(err.Error(), "too many redirects") {
		t.Fatalf("expected too many redirects error, got: %v", err)
	}

	var downgradeHits atomic.Int32
	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downgradeHits.Add(1)
		_, _ = w.Write(payload)
	}))
	defer httpTarget.Close()

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpTarget.URL+"/GravProxy.exe", http.StatusFound)
	}))
	defer tlsSrv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(tlsSrv.Certificate())
	downgradeOpts := downloadOptions{
		tempDir:       t.TempDir(),
		skipCleanup:   true,
		validateURLFn: allowHostsValidator(tlsSrv.URL, httpTarget.URL),
		rootCAs:       pool,
	}
	if _, err := downloadAndVerifyWithOptions(context.Background(), &ReleaseInfo{
		Version:        "2.3.2",
		DownloadURL:    tlsSrv.URL + "/GravProxy.exe",
		ExpectedSHA256: hexSHA,
	}, "", 1024, nil, downgradeOpts); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("expected https -> http downgrade error, got: %v", err)
	}
	if downgradeHits.Load() != 0 {
		t.Fatalf("expected http downgrade target not to be contacted, got %d hits", downgradeHits.Load())
	}

	var apiEvilHits atomic.Int32
	apiEvil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiEvilHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer apiEvil.Close()

	apiRedirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api" {
			http.Redirect(w, r, apiEvil.URL+"/spoof", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	}))
	defer apiRedirectSrv.Close()

	if info, err := checkLatestWithURLs(context.Background(), "qlfu/grav-proxy", "2.3.1",
		apiRedirectSrv.URL+"/api", apiRedirectSrv.URL+"/web", ""); err == nil || info != nil {
		t.Fatalf("expected API redirect to untrusted host to fail, got info=%+v err=%v", info, err)
	}
	if apiEvilHits.Load() != 0 {
		t.Fatalf("expected untrusted API redirect target not to be contacted, got %d hits", apiEvilHits.Load())
	}
}

func TestCheckLatestWebFallbackChecksums(t *testing.T) {
	wantSHA := "8a0253712d29f45e1fb0374eb7e5d194ada83bff4d6f2434ea69f10130f522e7"
	otherSHA := strings.Repeat("b", 64)

	t.Run("403 fallback parses bare GravProxy.exe.sha256", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/repos/qlfu/grav-proxy/releases/latest":
				w.WriteHeader(http.StatusForbidden)
			case "/qlfu/grav-proxy/releases/latest":
				w.Header().Set("Location", "/qlfu/grav-proxy/releases/tag/v2.4.0")
				w.WriteHeader(http.StatusFound)
			case "/qlfu/grav-proxy/releases/download/v2.4.0/GravProxy.exe.sha256":
				_, _ = w.Write([]byte(strings.ToUpper(wantSHA) + "\r\n"))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		info, err := checkLatestWithURLs(context.Background(), "qlfu/grav-proxy", "2.3.1",
			srv.URL+"/repos/qlfu/grav-proxy/releases/latest",
			srv.URL+"/qlfu/grav-proxy/releases/latest", "")
		if err != nil {
			t.Fatalf("expected web fallback with .sha256 to succeed: %v", err)
		}
		if info.Tag != "v2.4.0" || !info.IsNewer || info.ExpectedSHA256 != wantSHA {
			t.Fatalf("unexpected info: %+v", info)
		}
	})

	t.Run("403 fallback parses SHA256SUMS.txt", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/repos/qlfu/grav-proxy/releases/latest":
				w.WriteHeader(http.StatusForbidden)
			case "/qlfu/grav-proxy/releases/latest":
				w.Header().Set("Location", "/qlfu/grav-proxy/releases/tag/v2.4.1")
				w.WriteHeader(http.StatusFound)
			case "/qlfu/grav-proxy/releases/download/v2.4.1/SHA256SUMS.txt":
				_, _ = w.Write([]byte(otherSHA + "  OtherTool.zip\n" + strings.ToUpper(wantSHA) + " *GravProxy.exe\n"))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		info, err := checkLatestWithURLs(context.Background(), "qlfu/grav-proxy", "2.3.1",
			srv.URL+"/repos/qlfu/grav-proxy/releases/latest",
			srv.URL+"/qlfu/grav-proxy/releases/latest", "")
		if err != nil {
			t.Fatalf("expected web fallback with SHA256SUMS.txt to succeed: %v", err)
		}
		if info.ExpectedSHA256 != wantSHA {
			t.Fatalf("expected %s, got %s", wantSHA, info.ExpectedSHA256)
		}
	})

	t.Run("403 fallback fails closed when checksum assets missing", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/repos/qlfu/grav-proxy/releases/latest":
				w.WriteHeader(http.StatusForbidden)
			case "/qlfu/grav-proxy/releases/latest":
				w.Header().Set("Location", "/qlfu/grav-proxy/releases/tag/v2.4.2")
				w.WriteHeader(http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		if info, err := checkLatestWithURLs(context.Background(), "qlfu/grav-proxy", "2.3.1",
			srv.URL+"/repos/qlfu/grav-proxy/releases/latest",
			srv.URL+"/qlfu/grav-proxy/releases/latest", ""); err == nil || info != nil {
			t.Fatalf("expected fail-closed error when checksum assets are missing, got info=%+v err=%v", info, err)
		}
	})

	t.Run("403 fallback fails closed on mismatched or HTML checksum response", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/repos/qlfu/grav-proxy/releases/latest":
				w.WriteHeader(http.StatusForbidden)
			case "/qlfu/grav-proxy/releases/latest":
				w.Header().Set("Location", "/qlfu/grav-proxy/releases/tag/v2.4.3")
				w.WriteHeader(http.StatusFound)
			case "/qlfu/grav-proxy/releases/download/v2.4.3/GravProxy.exe.sha256":
				_, _ = w.Write([]byte("<html><meta name='nonce' content='" + wantSHA + "'></html>"))
			case "/qlfu/grav-proxy/releases/download/v2.4.3/SHA256SUMS.txt":
				_, _ = w.Write([]byte(otherSHA + "  SomeOther.exe\n"))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		if info, err := checkLatestWithURLs(context.Background(), "qlfu/grav-proxy", "2.3.1",
			srv.URL+"/repos/qlfu/grav-proxy/releases/latest",
			srv.URL+"/qlfu/grav-proxy/releases/latest", ""); err == nil || info != nil {
			t.Fatalf("expected fail-closed error on unverified checksum content, got info=%+v err=%v", info, err)
		}
	})

	t.Run("403 fallback blocks redirect to untrusted host on checksum asset", func(t *testing.T) {
		var evilHits atomic.Int32
		evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			evilHits.Add(1)
			_, _ = w.Write([]byte(wantSHA))
		}))
		defer evilSrv.Close()

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/repos/qlfu/grav-proxy/releases/latest":
				w.WriteHeader(http.StatusForbidden)
			case "/qlfu/grav-proxy/releases/latest":
				w.Header().Set("Location", "/qlfu/grav-proxy/releases/tag/v2.4.4")
				w.WriteHeader(http.StatusFound)
			case "/qlfu/grav-proxy/releases/download/v2.4.4/GravProxy.exe.sha256":
				http.Redirect(w, r, evilSrv.URL+"/fake.sha256", http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		if info, err := checkLatestWithURLs(context.Background(), "qlfu/grav-proxy", "2.3.1",
			srv.URL+"/repos/qlfu/grav-proxy/releases/latest",
			srv.URL+"/qlfu/grav-proxy/releases/latest", ""); err == nil || info != nil {
			t.Fatalf("expected blocked redirect error, got info=%+v err=%v", info, err)
		}
		if evilHits.Load() != 0 {
			t.Fatalf("expected evil checksum server not to be contacted, got %d hits", evilHits.Load())
		}
	})

	t.Run("API 200 without digest or checksum fails closed", func(t *testing.T) {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"tag_name": "v2.4.5",
					"html_url": srv.URL + "/rel",
					"body":     "no checksum here",
					"assets": []map[string]any{
						{
							"name":                 "GravProxy.exe",
							"browser_download_url": srv.URL + "/bin/GravProxy.exe",
						},
					},
				})
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()

		if info, err := checkLatestWithURLs(context.Background(), "qlfu/grav-proxy", "2.3.1", srv.URL+"/api", srv.URL+"/web", ""); err == nil || info != nil {
			t.Fatalf("expected fail-closed error when API release lacks SHA-256, got info=%+v err=%v", info, err)
		}
	})

	t.Run("API 200 without digest fetches GravProxy.exe.sha256 asset", func(t *testing.T) {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"tag_name": "v2.4.6",
					"html_url": srv.URL + "/rel",
					"assets": []map[string]any{
						{
							"name":                 "GravProxy.exe",
							"browser_download_url": srv.URL + "/bin/GravProxy.exe",
						},
						{
							"name":                 "GravProxy.exe.sha256",
							"browser_download_url": srv.URL + "/bin/GravProxy.exe.sha256",
						},
					},
				})
			case "/bin/GravProxy.exe.sha256":
				_, _ = w.Write([]byte("\xef\xbb\xbf" + wantSHA + "  ./build/bin/GravProxy.exe\n"))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		info, err := checkLatestWithURLs(context.Background(), "qlfu/grav-proxy", "2.3.1", srv.URL+"/api", srv.URL+"/web", "")
		if err != nil {
			t.Fatalf("expected API checksum asset fallback to succeed: %v", err)
		}
		if info.ExpectedSHA256 != wantSHA {
			t.Fatalf("expected %s, got %s", wantSHA, info.ExpectedSHA256)
		}
	})

	t.Run("web fallback blocks https -> http location downgrade", func(t *testing.T) {
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		}))
		defer httpSrv.Close()

		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api":
				w.WriteHeader(http.StatusForbidden)
			case "/web":
				w.Header().Set("Location", httpSrv.URL+"/qlfu/grav-proxy/releases/tag/v2.4.7")
				w.WriteHeader(http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		}))
		defer tlsSrv.Close()

		pool := x509.NewCertPool()
		pool.AddCert(tlsSrv.Certificate())
		v := allowHostsValidator(tlsSrv.URL, httpSrv.URL)
		if info, err := checkLatestWithOptions(context.Background(), "qlfu/grav-proxy", "2.3.1",
			tlsSrv.URL+"/api", tlsSrv.URL+"/web", "", checkOptions{
				validateAPIURL:      v,
				validateWebURL:      v,
				validateDownloadURL: v,
				rootCAs:             pool,
			}); err == nil || info != nil || !strings.Contains(err.Error(), "downgrade") {
			t.Fatalf("expected https -> http downgrade error on web fallback, got info=%+v err=%v", info, err)
		}
	})
}

func TestSHA256ValidationAndParseChecksumAsset(t *testing.T) {
	validUpper := "8A0253712D29F45E1FB0374EB7E5D194ADA83BFF4D6F2434EA69F10130F522E7"
	validLower := strings.ToLower(validUpper)

	if got, err := validateSHA256(" " + validUpper + "\n"); err != nil || got != validLower {
		t.Fatalf("expected valid normalized SHA-256, got %q err=%v", got, err)
	}
	for _, bad := range []string{"", "   ", "abc", strings.Repeat("a", 63), strings.Repeat("a", 65), strings.Repeat("g", 64), "sha256:" + validLower} {
		if _, err := validateSHA256(bad); err == nil {
			t.Errorf("expected validateSHA256(%q) to fail", bad)
		}
	}

	if got, ok := parseChecksumAsset([]byte("\xef\xbb\xbf"+validUpper+"\r\n"), "GravProxy.exe", true); !ok || got != validLower {
		t.Fatalf("expected bare hash with BOM to parse, got %q ok=%v", got, ok)
	}
	if _, ok := parseChecksumAsset([]byte(validUpper+"\n"), "GravProxy.exe", false); ok {
		t.Fatal("expected bare hash without filename to be rejected for SHA256SUMS.txt")
	}
	if got, ok := parseChecksumAsset([]byte("# comment\n"+validUpper+"  build\\bin\\GravProxy.exe\n"), "GravProxy.exe", false); !ok || got != validLower {
		t.Fatalf("expected Windows path entry to parse, got %q ok=%v", got, ok)
	}
	if _, ok := parseChecksumAsset([]byte(validUpper+"  GravProxy.exe.sig\n"), "GravProxy.exe", true); ok {
		t.Fatal("expected non-matching filename to be rejected")
	}
}

func setSlowSwitchTimers(t *testing.T, delay, interval time.Duration) {
	t.Helper()
	origDelay := slowCheckDelay
	origInterval := slowCheckInterval
	slowCheckDelay = delay
	slowCheckInterval = interval
	t.Cleanup(func() {
		slowCheckDelay = origDelay
		slowCheckInterval = origInterval
	})
}

func TestDownloadChunkedFastDirectNeverProbesSlowSwitch(t *testing.T) {
	setSlowSwitchTimers(t, 40*time.Millisecond, 20*time.Millisecond)

	const (
		chunks    = 10
		chunkSize = 32 * 1024
	)
	payload := append([]byte{'M', 'Z'}, bytes.Repeat([]byte{0x7A}, chunks*chunkSize-2)...)
	sum := sha256.Sum256(payload)
	expectedSHA := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		flusher, _ := w.(http.Flusher)
		for i := 0; i < chunks; i++ {
			off := i * chunkSize
			_, _ = w.Write(payload[off : off+chunkSize])
			if flusher != nil {
				flusher.Flush()
			}
			if i+1 < chunks {
				time.Sleep(15 * time.Millisecond)
			}
		}
	}))
	defer srv.Close()

	var probeCalls atomic.Int32
	dest := filepath.Join(t.TempDir(), "fast.exe.part")
	dlStart := time.Now()
	actualSHA, hdr, hdrLen, err := downloadChunked(
		context.Background(),
		srv.URL+"/GravProxy.exe",
		dest,
		"",
		true,
		func() bool {
			probeCalls.Add(1)
			return true
		},
		nil,
		allowHostsValidator(srv.URL),
		nil,
	)
	if err != nil {
		t.Fatalf("expected fast direct download to succeed, got err=%v", err)
	}
	if time.Since(dlStart) < slowCheckDelay {
		t.Fatalf("download finished in %v before slowCheckDelay (%v)", time.Since(dlStart), slowCheckDelay)
	}
	if got := probeCalls.Load(); got != 0 {
		t.Fatalf("expected canSlowSwitch to be called 0 times for fast download, got %d", got)
	}
	if actualSHA != expectedSHA || hdrLen != 2 || hdr[0] != 'M' || hdr[1] != 'Z' {
		t.Fatalf("unexpected digest/header: sha=%s hdr=%v len=%d", actualSHA, hdr, hdrLen)
	}
}

func TestDownloadChunkedSlowDirectRateLimitsSlowSwitchProbes(t *testing.T) {
	setSlowSwitchTimers(t, 40*time.Millisecond, 350*time.Millisecond)

	const (
		wave1Chunks = 50
		wave2Chunks = 20
	)
	head := append([]byte{'M', 'Z'}, bytes.Repeat([]byte{0x55}, 62)...)
	tiny := []byte{0x11, 0x22, 0x33, 0x44}

	var expected bytes.Buffer
	expected.Write(head)
	for i := 0; i < wave1Chunks+wave2Chunks; i++ {
		expected.Write(tiny)
	}
	sum := sha256.Sum256(expected.Bytes())
	expectedSHA := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher, _ := w.(http.Flusher)
		_, _ = w.Write(head)
		if flusher != nil {
			flusher.Flush()
		}
		time.Sleep(55 * time.Millisecond)
		for i := 0; i < wave1Chunks; i++ {
			_, _ = w.Write(tiny)
			if flusher != nil {
				flusher.Flush()
			}
			time.Sleep(2 * time.Millisecond)
		}
		time.Sleep(370 * time.Millisecond)
		for i := 0; i < wave2Chunks; i++ {
			_, _ = w.Write(tiny)
			if flusher != nil {
				flusher.Flush()
			}
			time.Sleep(2 * time.Millisecond)
		}
	}))
	defer srv.Close()

	var probeCalls atomic.Int32
	dest := filepath.Join(t.TempDir(), "slow-closed-proxy.exe.part")
	dlStart := time.Now()
	actualSHA, _, _, err := downloadChunked(
		context.Background(),
		srv.URL+"/GravProxy.exe",
		dest,
		"",
		true,
		func() bool {
			probeCalls.Add(1)
			return false
		},
		nil,
		allowHostsValidator(srv.URL),
		nil,
	)
	if err != nil {
		t.Fatalf("expected slow direct download with closed proxy to finish, got err=%v", err)
	}
	if actualSHA != expectedSHA {
		t.Fatalf("SHA mismatch: got %s want %s", actualSHA, expectedSHA)
	}
	calls := probeCalls.Load()
	maxAllowed := int32(time.Since(dlStart)/slowCheckInterval) + 2
	if calls < 1 || calls > maxAllowed || calls >= wave1Chunks/2 {
		t.Fatalf("expected rate-limited slow-switch probes in [1,%d] across %d chunks, got %d", maxAllowed, wave1Chunks+wave2Chunks+1, calls)
	}
}

func TestDownloadChunkedProbeDelayDoesNotDistortSpeed(t *testing.T) {
	setSlowSwitchTimers(t, 40*time.Millisecond, 50*time.Millisecond)

	head := append([]byte{'M', 'Z'}, bytes.Repeat([]byte{0x12}, 62)...)
	burst := bytes.Repeat([]byte{0x34}, 16*1024)
	tail := bytes.Repeat([]byte{0x56}, 64)
	totalLen := len(head) + len(tail) + len(burst) + len(tail) + len(tail)
	probeDone := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(totalLen))
		flusher, _ := w.(http.Flusher)
		_, _ = w.Write(head)
		if flusher != nil {
			flusher.Flush()
		}
		time.Sleep(55 * time.Millisecond)
		_, _ = w.Write(tail)
		if flusher != nil {
			flusher.Flush()
		}
		select {
		case <-probeDone:
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write(burst)
		if flusher != nil {
			flusher.Flush()
		}
		time.Sleep(70 * time.Millisecond)
		_, _ = w.Write(tail)
		if flusher != nil {
			flusher.Flush()
		}
		time.Sleep(10 * time.Millisecond)
		_, _ = w.Write(tail)
		if flusher != nil {
			flusher.Flush()
		}
	}))
	defer srv.Close()

	var probeCalls atomic.Int32
	var lastSpeed atomic.Int64
	dest := filepath.Join(t.TempDir(), "probe-delay.exe.part")
	_, _, _, err := downloadChunked(
		context.Background(),
		srv.URL+"/GravProxy.exe",
		dest,
		"",
		true,
		func() bool {
			if probeCalls.Add(1) == 1 {
				time.Sleep(400 * time.Millisecond)
				close(probeDone)
				return false
			}
			return true
		},
		func(p DownloadProgress) {
			lastSpeed.Store(int64(p.SpeedKBps))
		},
		allowHostsValidator(srv.URL),
		nil,
	)
	if err != nil {
		t.Fatalf("probe delay should not falsely trigger slow-switch abort, got err=%v", err)
	}
	if got := probeCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 probe call after speed recovered above threshold, got %d", got)
	}
	if spd := lastSpeed.Load(); spd < 40 {
		t.Fatalf("expected reported speed >= 40 KB/s excluding probe stall, got %d KB/s", spd)
	}
}

func TestDownloadChunkedSlowSwitchTriggersErrSlowDirect(t *testing.T) {
	setSlowSwitchTimers(t, 40*time.Millisecond, 50*time.Millisecond)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(1024*1024))
		flusher, _ := w.(http.Flusher)
		chunk := append([]byte{'M', 'Z'}, bytes.Repeat([]byte{0x33}, 62)...)
		_, _ = w.Write(chunk)
		if flusher != nil {
			flusher.Flush()
		}
		for i := 0; i < 40; i++ {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(55 * time.Millisecond):
			}
			_, _ = w.Write(chunk)
			if flusher != nil {
				flusher.Flush()
			}
		}
	}))
	defer srv.Close()

	var probeCalls atomic.Int32
	dest := filepath.Join(t.TempDir(), "slow-abort.exe.part")
	dlStart := time.Now()
	_, _, _, err := downloadChunked(
		context.Background(),
		srv.URL+"/GravProxy.exe",
		dest,
		"",
		true,
		func() bool {
			probeCalls.Add(1)
			return true
		},
		nil,
		allowHostsValidator(srv.URL),
		nil,
	)
	if !errors.Is(err, errSlowDirect) {
		t.Fatalf("expected errSlowDirect, got %v", err)
	}
	if got := probeCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 probe before abort, got %d", got)
	}
	if elapsed := time.Since(dlStart); elapsed > time.Second {
		t.Fatalf("expected prompt slow-switch abort, took %v", elapsed)
	}
}

func TestDownloadAndVerifySwitchesFromSlowDirectToProxy(t *testing.T) {
	setSlowSwitchTimers(t, 40*time.Millisecond, 50*time.Millisecond)

	payload := makeTestPE(4098, 0x42)
	sum := sha256.Sum256(payload)
	hexSHA := hex.EncodeToString(sum[:])

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve ephemeral proxy port: %v", err)
	}
	proxyAddr := ln.Addr().String()
	_ = ln.Close()

	var (
		proxyMu    sync.Mutex
		proxyOnce  sync.Once
		proxySrv   *httptest.Server
		proxyErr   error
		proxyHits  atomic.Int32
		directHits atomic.Int32
	)
	defer func() {
		proxyMu.Lock()
		srv := proxySrv
		proxyMu.Unlock()
		if srv != nil {
			srv.Close()
		}
	}()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Test-Proxy") == "1" {
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			_, _ = w.Write(payload)
			return
		}
		directHits.Add(1)
		proxyOnce.Do(func() {
			pLn, lErr := net.Listen("tcp", proxyAddr)
			if lErr != nil {
				proxyMu.Lock()
				proxyErr = lErr
				proxyMu.Unlock()
				return
			}
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(pw http.ResponseWriter, pr *http.Request) {
				proxyHits.Add(1)
				req, rErr := http.NewRequestWithContext(pr.Context(), http.MethodGet, pr.URL.String(), nil)
				if rErr != nil {
					http.Error(pw, rErr.Error(), http.StatusBadGateway)
					return
				}
				req.Header.Set("X-Test-Proxy", "1")
				resp, dErr := http.DefaultClient.Do(req)
				if dErr != nil {
					http.Error(pw, dErr.Error(), http.StatusBadGateway)
					return
				}
				defer resp.Body.Close()
				pw.Header().Set("Content-Length", resp.Header.Get("Content-Length"))
				pw.WriteHeader(resp.StatusCode)
				_, _ = io.Copy(pw, resp.Body)
			}))
			srv.Listener = pLn
			srv.Start()
			proxyMu.Lock()
			proxySrv = srv
			proxyMu.Unlock()
		})

		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		flusher, _ := w.(http.Flusher)
		_, _ = w.Write(payload[:64])
		if flusher != nil {
			flusher.Flush()
		}
		for off := 64; off < len(payload); off += 64 {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(55 * time.Millisecond):
			}
			end := off + 64
			if end > len(payload) {
				end = len(payload)
			}
			_, _ = w.Write(payload[off:end])
			if flusher != nil {
				flusher.Flush()
			}
		}
	}))
	defer origin.Close()

	info := &ReleaseInfo{
		Version:        "2.0.10-slowswitch",
		DownloadURL:    origin.URL + "/GravProxy.exe",
		ExpectedSHA256: hexSHA,
	}
	opts := downloadOptions{
		tempDir:       t.TempDir(),
		skipCleanup:   true,
		validateURLFn: allowHostsValidator(origin.URL),
	}

	var sawDirect bool
	var lastRoute string
	outPath, err := downloadAndVerifyWithOptions(context.Background(), info, "http://"+proxyAddr, 1024, func(p DownloadProgress) {
		if p.Route == "direct" {
			sawDirect = true
		}
		lastRoute = p.Route
	}, opts)
	proxyMu.Lock()
	pErr := proxyErr
	proxyMu.Unlock()
	if pErr != nil {
		t.Fatalf("failed to start deferred proxy server: %v", pErr)
	}
	if err != nil {
		t.Fatalf("expected downloadAndVerifyWithOptions to switch to proxy and succeed, got err=%v", err)
	}
	defer os.Remove(outPath)

	if directHits.Load() != 1 {
		t.Fatalf("expected 1 direct attempt before switch, got %d", directHits.Load())
	}
	if proxyHits.Load() != 1 {
		t.Fatalf("expected 1 proxy download after switch, got %d", proxyHits.Load())
	}
	if !sawDirect || lastRoute != "proxy" {
		t.Fatalf("expected transition direct -> proxy, got sawDirect=%v lastRoute=%q", sawDirect, lastRoute)
	}
}

func TestDownloadChunkedRefusesExistingPartFileOExcl(t *testing.T) {
	payload := append([]byte{'M', 'Z'}, bytes.Repeat([]byte{0xAB}, 2048)...)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	existing := filepath.Join(t.TempDir(), "preplanted.exe.part")
	if err := os.WriteFile(existing, []byte("planted"), 0600); err != nil {
		t.Fatal(err)
	}
	_, _, _, err := downloadChunked(context.Background(), srv.URL+"/GravProxy.exe", existing, "", false, nil, nil, allowHostsValidator(srv.URL), nil)
	if err == nil {
		t.Fatal("expected O_EXCL failure when part file already exists")
	}
}

func TestFinalizeDetectsDiskTOCTOUSwap(t *testing.T) {
	dir := t.TempDir()
	orig := makeTestPE(2050, 0x11)
	tampered := makeTestPE(2050, 0x99)
	origSum := sha256.Sum256(orig)
	origHex := hex.EncodeToString(origSum[:])

	partPath := filepath.Join(dir, "swap.exe.part")
	finalPath := filepath.Join(dir, "swap.exe")
	if err := os.WriteFile(partPath, tampered, 0600); err != nil {
		t.Fatal(err)
	}
	info := &ReleaseInfo{ExpectedSHA256: origHex}
	if _, err := finalizeDownloadedPart(partPath, finalPath, info, 1024, origHex, [2]byte{'M', 'Z'}, 2); err == nil {
		t.Fatal("expected finalizeDownloadedPart to detect disk tamper mismatch")
	}
	if _, err := os.Stat(finalPath); !os.IsNotExist(err) {
		t.Fatal("expected finalPath not to exist after tamper detection")
	}
}

func TestCompareSemVerPreRelease(t *testing.T) {
	ordered := []string{
		"2.3.1-alpha",
		"2.3.1-alpha.1",
		"2.3.1-alpha.2",
		"2.3.1-alpha.10",
		"2.3.1-alpha.beta",
		"2.3.1-beta.1",
		"2.3.1-rc.1",
		"2.3.1",
	}
	for i := 0; i < len(ordered); i++ {
		if got := CompareSemVer(ordered[i], ordered[i]); got != 0 {
			t.Errorf("CompareSemVer(%q, %q) = %d, want 0", ordered[i], ordered[i], got)
		}
		for j := i + 1; j < len(ordered); j++ {
			if got := CompareSemVer(ordered[i], ordered[j]); got <= 0 {
				t.Errorf("CompareSemVer(%q, %q) = %d, want > 0 (%s < %s)", ordered[i], ordered[j], got, ordered[i], ordered[j])
			}
			if got := CompareSemVer(ordered[j], ordered[i]); got >= 0 {
				t.Errorf("CompareSemVer(%q, %q) = %d, want < 0 (%s > %s)", ordered[j], ordered[i], got, ordered[j], ordered[i])
			}
		}
	}

	equalPairs := [][2]string{
		{"2.3.1+build.1", "2.3.1"},
		{"v2.3.1+build-1", "V2.3.1"},
		{"2.3.1-rc.1+build.1", "v2.3.1-rc.1+build.2"},
		{"2.3.1-alpha.01", "2.3.1-alpha.1"},
	}
	for _, pair := range equalPairs {
		if got := CompareSemVer(pair[0], pair[1]); got != 0 {
			t.Errorf("CompareSemVer(%q, %q) = %d, want 0", pair[0], pair[1], got)
		}
	}

	if got := CompareSemVer("v2.3.1-rc.1", "v2.3.1"); got <= 0 {
		t.Errorf("CompareSemVer(v2.3.1-rc.1, v2.3.1) = %d, want > 0", got)
	}
	if got := CompareSemVer("2.3.1-1", "2.3.1-alpha"); got <= 0 {
		t.Errorf("CompareSemVer(2.3.1-1, 2.3.1-alpha) = %d, want > 0", got)
	}
	for _, invalid := range []string{"2.3.1-", "2.3.1-rc..1", "2.3.1-.1", "not-a-ver"} {
		if got := CompareSemVer(invalid, "2.3.1"); got != 0 {
			t.Errorf("CompareSemVer(%q, 2.3.1) = %d, want 0 for invalid version", invalid, got)
		}
	}
}

func TestCheckLatestAPI200MissingAssetFailsWithoutWebFallback(t *testing.T) {
	apiSHA := strings.Repeat("a", 64)
	webSHA := strings.Repeat("b", 64)

	t.Run("API 200 valid release missing GravProxy.exe fails without hitting web fallback", func(t *testing.T) {
		var webHits atomic.Int32
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/repos/qlfu/grav-proxy/releases/latest":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"tag_name": "v2.5.0",
					"html_url": srv.URL + "/qlfu/grav-proxy/releases/tag/v2.5.0",
					"body":     "SHA-256: " + apiSHA,
					"assets": []map[string]any{
						{
							"name":                 "SourceArchive.zip",
							"browser_download_url": srv.URL + "/qlfu/grav-proxy/releases/download/v2.5.0/SourceArchive.zip",
						},
					},
				})
			case "/qlfu/grav-proxy/releases/latest":
				webHits.Add(1)
				w.Header().Set("Location", "/qlfu/grav-proxy/releases/tag/v2.5.0")
				w.WriteHeader(http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		info, err := checkLatestWithURLs(context.Background(), "qlfu/grav-proxy", "2.4.0",
			srv.URL+"/repos/qlfu/grav-proxy/releases/latest",
			srv.URL+"/qlfu/grav-proxy/releases/latest", "")
		if err == nil || info != nil {
			t.Fatalf("expected error when API 200 release lacks GravProxy.exe, got info=%+v err=%v", info, err)
		}
		if hits := webHits.Load(); hits != 0 {
			t.Fatalf("expected web fallback not to be contacted, got %d hits", hits)
		}
	})

	t.Run("web fallback resets partial API fields before resolving", func(t *testing.T) {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/repos/qlfu/grav-proxy/releases/latest":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"tag_name": "",
					"html_url": srv.URL + "/stale-url",
					"body":     "Stale API notes SHA-256: " + apiSHA,
				})
			case "/qlfu/grav-proxy/releases/latest":
				w.Header().Set("Location", "/qlfu/grav-proxy/releases/tag/v2.6.0")
				w.WriteHeader(http.StatusFound)
			case "/qlfu/grav-proxy/releases/download/v2.6.0/GravProxy.exe.sha256":
				_, _ = w.Write([]byte(webSHA + "\n"))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		info, err := checkLatestWithURLs(context.Background(), "qlfu/grav-proxy", "2.4.0",
			srv.URL+"/repos/qlfu/grav-proxy/releases/latest",
			srv.URL+"/qlfu/grav-proxy/releases/latest", "")
		if err != nil {
			t.Fatalf("expected web fallback to succeed, got err=%v", err)
		}
		if info.Tag != "v2.6.0" || info.Version != "2.6.0" {
			t.Fatalf("unexpected tag/version: %+v", info)
		}
		if info.ExpectedSHA256 != webSHA {
			t.Fatalf("expected web SHA %s, got %s", webSHA, info.ExpectedSHA256)
		}
		if info.Notes != "" {
			t.Fatalf("expected stale API notes to be cleared on web fallback, got %q", info.Notes)
		}
		if !strings.HasSuffix(info.HTMLURL, "/qlfu/grav-proxy/releases/tag/v2.6.0") {
			t.Fatalf("expected web HTMLURL, got %q", info.HTMLURL)
		}
	})
}

func TestCleanupStaleUpdateFilesRemovesOldExeAndPartWithBrackets(t *testing.T) {
	bracketDir := filepath.Join(t.TempDir(), "updates-[test]")
	if err := os.MkdirAll(bracketDir, 0755); err != nil {
		t.Fatal(err)
	}

	staleTime := time.Now().Add(-20 * time.Minute)
	writeFile := func(name string, modTime *time.Time) string {
		p := filepath.Join(bracketDir, name)
		if err := os.WriteFile(p, []byte("MZtest"), 0600); err != nil {
			t.Fatal(err)
		}
		if modTime != nil {
			if err := os.Chtimes(p, *modTime, *modTime); err != nil {
				t.Fatal(err)
			}
		}
		return p
	}

	stalePart := writeFile("GravProxy-update-2.3.0-aaa.exe.part", &staleTime)
	staleExe := writeFile("GravProxy-update-2.3.0-bbb.exe", &staleTime)
	freshPart := writeFile("GravProxy-update-2.3.1-ccc.exe.part", nil)
	freshExe := writeFile("GravProxy-update-2.3.1-ddd.exe", nil)
	unrelatedOld := writeFile("other-tool.exe", &staleTime)
	staleDir := filepath.Join(bracketDir, "GravProxy-update-2.3.0-dir.exe")
	if err := os.Mkdir(staleDir, 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(staleDir, staleTime, staleTime)

	cleanupStalePartFilesIn(bracketDir)

	for _, removed := range []string{stalePart, staleExe} {
		if _, err := os.Stat(removed); !os.IsNotExist(err) {
			t.Errorf("expected stale file %s to be removed, stat err=%v", removed, err)
		}
	}
	for _, kept := range []string{freshPart, freshExe, unrelatedOld, staleDir} {
		if _, err := os.Stat(kept); err != nil {
			t.Errorf("expected %s to be preserved, stat err=%v", kept, err)
		}
	}

	staleSelf := writeFile("GravProxy-update-2.3.0-self.exe", &staleTime)
	staleOther := writeFile("GravProxy-update-2.3.0-other.exe", &staleTime)
	cleanupStalePartFilesInWithSelf(bracketDir, strings.ToUpper(staleSelf))

	if _, err := os.Stat(staleSelf); err != nil {
		t.Errorf("expected self executable %s to be preserved, stat err=%v", staleSelf, err)
	}
	if _, err := os.Stat(staleOther); !os.IsNotExist(err) {
		t.Errorf("expected stale non-self exe %s to be removed, stat err=%v", staleOther, err)
	}
}

func TestApplyUpdateAndRestartRollsBackOnStartFailure(t *testing.T) {
	dir := t.TempDir()
	selfExe := filepath.Join(dir, "GravProxy.exe")
	dlExe := filepath.Join(dir, "GravProxy-update-2.5.0.exe")

	origPayload := makeTestPE(512, 0x11)
	newPayload := makeTestPE(512, 0x22)
	newSum := sha256.Sum256(newPayload)
	newHex := hex.EncodeToString(newSum[:])

	if err := os.WriteFile(selfExe, origPayload, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dlExe, newPayload, 0600); err != nil {
		t.Fatal(err)
	}

	startErr := errors.New("simulated launch failure")
	var startedPath string
	err := applyUpdateAndRestart(dlExe, newHex, selfExe, false, func(exePath string, args ...string) error {
		startedPath = exePath
		got, rErr := os.ReadFile(exePath)
		if rErr != nil {
			return rErr
		}
		if !bytes.Equal(got, newPayload) {
			t.Errorf("expected new payload at %s before start failure", exePath)
		}
		return startErr
	}, nil)
	if !errors.Is(err, startErr) {
		t.Fatalf("expected startErr, got %v", err)
	}
	if startedPath != selfExe {
		t.Fatalf("expected startFn to run %s, got %s", selfExe, startedPath)
	}

	restored, err := os.ReadFile(selfExe)
	if err != nil {
		t.Fatalf("expected %s to exist after rollback: %v", selfExe, err)
	}
	if !bytes.Equal(restored, origPayload) {
		t.Fatal("expected original executable bytes to be restored after start failure")
	}

	oldPath := selfExe + ".old." + strconv.Itoa(os.Getpid())
	if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
		t.Fatalf("expected backup %s to be moved back on rollback, stat err=%v", oldPath, err)
	}
}

func TestCheckLatestPrefersStructuredChecksumAssetOverReleaseNotes(t *testing.T) {
	notesSHA := strings.Repeat("1", 64)
	assetSHA := strings.Repeat("2", 64)

	t.Run("prefers GravProxy.exe.sha256 over shaNoteRe in body", func(t *testing.T) {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"tag_name": "v2.7.0",
					"html_url": srv.URL + "/rel",
					"body":     "Mentioned unrelated SHA-256: " + notesSHA,
					"assets": []map[string]any{
						{
							"name":                 "GravProxy.exe",
							"browser_download_url": srv.URL + "/bin/GravProxy.exe",
						},
						{
							"name":                 "GravProxy.exe.sha256",
							"browser_download_url": srv.URL + "/bin/GravProxy.exe.sha256",
						},
					},
				})
			case "/bin/GravProxy.exe.sha256":
				_, _ = w.Write([]byte(assetSHA + "  GravProxy.exe\n"))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		info, err := checkLatestWithURLs(context.Background(), "qlfu/grav-proxy", "2.6.0", srv.URL+"/api", srv.URL+"/web", "")
		if err != nil {
			t.Fatalf("expected CheckLatest to succeed: %v", err)
		}
		if info.ExpectedSHA256 != assetSHA {
			t.Fatalf("expected structured checksum asset %s to win over notes hash %s, got %s", assetSHA, notesSHA, info.ExpectedSHA256)
		}
	})

	t.Run("falls back to shaNoteRe when checksum asset is absent", func(t *testing.T) {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"tag_name": "v2.7.1",
					"html_url": srv.URL + "/rel",
					"body":     "GravProxy.exe SHA-256: " + notesSHA,
					"assets": []map[string]any{
						{
							"name":                 "GravProxy.exe",
							"browser_download_url": srv.URL + "/bin/GravProxy.exe",
						},
					},
				})
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()

		info, err := checkLatestWithURLs(context.Background(), "qlfu/grav-proxy", "2.6.0", srv.URL+"/api", srv.URL+"/web", "")
		if err != nil {
			t.Fatalf("expected notes fallback to succeed: %v", err)
		}
		if info.ExpectedSHA256 != notesSHA {
			t.Fatalf("expected fallback notes hash %s, got %s", notesSHA, info.ExpectedSHA256)
		}
	})
}

func TestResetFileDACLToInheritClearsProtectedDACLWithoutNullDACL(t *testing.T) {
	f := filepath.Join(t.TempDir(), "GravProxy.exe")
	if err := os.WriteFile(f, []byte("MZ"), 0600); err != nil {
		t.Fatal(err)
	}

	sdRestrict, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;AU)")
	if err != nil {
		t.Fatal(err)
	}
	daclRestrict, _, err := sdRestrict.DACL()
	if err != nil || daclRestrict == nil {
		t.Fatalf("extract restrictive DACL: err=%v dacl=%v", err, daclRestrict)
	}
	if err := windows.SetNamedSecurityInfo(
		f,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		daclRestrict,
		nil,
	); err != nil {
		t.Fatalf("set protected DACL: %v", err)
	}

	if err := resetFileDACLToInherit(f); err != nil {
		t.Fatalf("resetFileDACLToInherit failed: %v", err)
	}

	sdAfter, err := windows.GetNamedSecurityInfo(f, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo failed: %v", err)
	}
	ctrl, _, err := sdAfter.Control()
	if err != nil {
		t.Fatalf("Control failed: %v", err)
	}
	if ctrl&windows.SE_DACL_PROTECTED != 0 {
		t.Fatalf("expected SE_DACL_PROTECTED to be cleared, SDDL=%s", sdAfter.String())
	}
	sddl := sdAfter.String()
	if strings.Contains(sddl, "NO_ACCESS_CONTROL") {
		t.Fatalf("resetFileDACLToInherit must never produce a NULL DACL, SDDL=%s", sddl)
	}
	if !strings.Contains(sddl, ";ID;") {
		t.Fatalf("expected inherited parent ACEs after reset, SDDL=%s", sddl)
	}
}

func TestApplyUpdateRefusesDirectLaunchFromStagingDir(t *testing.T) {
	stagingDir := filepath.Join(t.TempDir(), ".staging")
	if err := os.MkdirAll(stagingDir, 0700); err != nil {
		t.Fatal(err)
	}
	payload := makeTestPE(512, 0x33)
	sum := sha256.Sum256(payload)
	hexSHA := hex.EncodeToString(sum[:])

	dlExe := filepath.Join(stagingDir, "GravProxy-update-2.8.0.exe")
	if err := os.WriteFile(dlExe, payload, 0600); err != nil {
		t.Fatal(err)
	}

	missingSelf := filepath.Join(t.TempDir(), "nonexistent-self.exe")
	var startCalled atomic.Bool
	err := applyUpdateAndRestart(dlExe, hexSHA, missingSelf, false, func(exePath string, args ...string) error {
		startCalled.Store(true)
		return nil
	}, nil)
	if err == nil {
		t.Fatal("expected error when MoveFileEx fails for .staging update file")
	}
	if startCalled.Load() {
		t.Fatal("must not directly launch update binary out of .staging directory")
	}
}

func TestResetFileDACLToInheritRejectsReparseAndDirectory(t *testing.T) {
	t.Run("real junction rejected", func(t *testing.T) {
		tmp := t.TempDir()
		target := filepath.Join(tmp, "target")
		if err := os.MkdirAll(target, 0755); err != nil {
			t.Fatal(err)
		}
		junction := filepath.Join(tmp, "junc")
		if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", junction, target).CombinedOutput(); err != nil {
			t.Skipf("mklink /J unavailable: %v (%s)", err, string(out))
		}
		if err := resetFileDACLToInherit(junction); err == nil {
			t.Fatal("expected resetFileDACLToInherit to reject junction")
		}
	})

	t.Run("reparse attribute blocks SetSecurityInfo", func(t *testing.T) {
		setCalled := false
		closed := false
		ops := daclResetOps{
			openHandle:   func(string) (windows.Handle, error) { return 42, nil },
			closeHandle:  func(windows.Handle) error { closed = true; return nil },
			getFileAttrs: func(windows.Handle) (uint32, error) { return windows.FILE_ATTRIBUTE_REPARSE_POINT, nil },
			setSecurityInfo: func(windows.Handle, *windows.ACL) error {
				setCalled = true
				return nil
			},
		}
		err := resetFileDACLToInheritWith(`C:\Users\Test\GravProxy.exe`, ops)
		if err == nil || setCalled || !closed {
			t.Fatalf("expected reparse rejection without SetSecurityInfo: err=%v setCalled=%v closed=%v", err, setCalled, closed)
		}
	})

	t.Run("directory attribute blocks SetSecurityInfo", func(t *testing.T) {
		setCalled := false
		ops := daclResetOps{
			openHandle:   func(string) (windows.Handle, error) { return 43, nil },
			closeHandle:  func(windows.Handle) error { return nil },
			getFileAttrs: func(windows.Handle) (uint32, error) { return windows.FILE_ATTRIBUTE_DIRECTORY, nil },
			setSecurityInfo: func(windows.Handle, *windows.ACL) error {
				setCalled = true
				return nil
			},
		}
		err := resetFileDACLToInheritWith(`C:\Users\Test\Dir`, ops)
		if err == nil || setCalled {
			t.Fatalf("expected directory rejection without SetSecurityInfo: err=%v setCalled=%v", err, setCalled)
		}
	})
}

func TestApplyUpdateElevatedNonProtectedDirNeverStartsElevatedSelf(t *testing.T) {
	newPayload := makeTestPE(512, 0x44)
	newSum := sha256.Sum256(newPayload)
	newHex := hex.EncodeToString(newSum[:])
	origPayload := makeTestPE(512, 0x11)

	setupFiles := func(t *testing.T) (string, string, string) {
		t.Helper()
		root := t.TempDir()
		userDir := filepath.Join(root, "user")
		stagingDir := filepath.Join(root, "pf", ".staging")
		if err := os.MkdirAll(userDir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(stagingDir, 0755); err != nil {
			t.Fatal(err)
		}
		selfExe := filepath.Join(userDir, "GravProxy.exe")
		dlExe := filepath.Join(stagingDir, "GravProxy-update-3.0.0.exe")
		if err := os.WriteFile(selfExe, origPayload, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dlExe, newPayload, 0600); err != nil {
			t.Fatal(err)
		}
		return root, selfExe, dlExe
	}

	t.Run("launches selfExe via deElevatedStartFn and never elevated startFn", func(t *testing.T) {
		_, selfExe, dlExe := setupFiles(t)
		var elevCalled, deElevCalled bool
		var deElevPath string
		var deElevArgs []string
		ops := applyUpdateOps{
			isAdminProtected:   func(p string) bool { return strings.EqualFold(p, dlExe) },
			setAdminFileDACL:   func(string, bool) error { return nil },
			resetDACL:          func(string) error { return nil },
			elevatedBinaryPath: func() string { return "" },
			moveFileEx:         defaultMoveFileEx,
			startFn: func(string, ...string) error {
				elevCalled = true
				return nil
			},
			deElevatedStartFn: func(exe string, args ...string) error {
				deElevCalled = true
				deElevPath = exe
				deElevArgs = append([]string(nil), args...)
				return nil
			},
		}
		if err := applyUpdateAndRestartWith(dlExe, newHex, selfExe, true, ops, "--replace"); err != nil {
			t.Fatalf("expected de-elevated restart to succeed, got %v", err)
		}
		if elevCalled {
			t.Fatal("elevated startFn must NEVER be called for non-admin-protected selfExe")
		}
		if !deElevCalled || deElevPath != selfExe || len(deElevArgs) != 1 || deElevArgs[0] != "--replace" {
			t.Fatalf("unexpected de-elevated launch: called=%v path=%q args=%v", deElevCalled, deElevPath, deElevArgs)
		}
	})

	t.Run("rolls back when deElevatedStartFn fails", func(t *testing.T) {
		_, selfExe, dlExe := setupFiles(t)
		deElevErr := errors.New("de-elevation failed")
		var elevCalled bool
		ops := applyUpdateOps{
			isAdminProtected:   func(p string) bool { return strings.EqualFold(p, dlExe) },
			setAdminFileDACL:   func(string, bool) error { return nil },
			resetDACL:          func(string) error { return nil },
			elevatedBinaryPath: func() string { return "" },
			moveFileEx:         defaultMoveFileEx,
			startFn: func(string, ...string) error {
				elevCalled = true
				return nil
			},
			deElevatedStartFn: func(string, ...string) error { return deElevErr },
		}
		err := applyUpdateAndRestartWith(dlExe, newHex, selfExe, true, ops, "--replace")
		if !errors.Is(err, deElevErr) {
			t.Fatalf("expected deElevErr, got %v", err)
		}
		if elevCalled {
			t.Fatal("elevated startFn must NEVER be called when de-elevation fails")
		}
		restored, rErr := os.ReadFile(selfExe)
		if rErr != nil || !bytes.Equal(restored, origPayload) {
			t.Fatalf("expected original selfExe restored after rollback, err=%v", rErr)
		}
	})

	t.Run("rolls back when deElevatedStartFn is nil", func(t *testing.T) {
		_, selfExe, dlExe := setupFiles(t)
		var elevCalled bool
		ops := applyUpdateOps{
			isAdminProtected:   func(p string) bool { return strings.EqualFold(p, dlExe) },
			setAdminFileDACL:   func(string, bool) error { return nil },
			resetDACL:          func(string) error { return nil },
			elevatedBinaryPath: func() string { return "" },
			moveFileEx:         defaultMoveFileEx,
			startFn: func(string, ...string) error {
				elevCalled = true
				return nil
			},
			deElevatedStartFn: nil,
		}
		if err := applyUpdateAndRestartWith(dlExe, newHex, selfExe, true, ops); err == nil {
			t.Fatal("expected error when deElevatedStartFn is nil")
		}
		if elevCalled {
			t.Fatal("elevated startFn must NEVER be called when deElevatedStartFn is nil")
		}
		restored, rErr := os.ReadFile(selfExe)
		if rErr != nil || !bytes.Equal(restored, origPayload) {
			t.Fatalf("expected original selfExe restored after nil deElevatedStartFn rollback, err=%v", rErr)
		}
	})

	t.Run("tray mode launches verified admin-protected elevBin with startFn", func(t *testing.T) {
		root, selfExe, dlExe := setupFiles(t)
		elevBin := filepath.Join(root, "pf", "GravProxy.exe")
		if err := os.WriteFile(elevBin, newPayload, 0600); err != nil {
			t.Fatal(err)
		}
		var startedExe string
		var deElevCalled bool
		ops := applyUpdateOps{
			isAdminProtected: func(p string) bool {
				return strings.EqualFold(p, dlExe) || strings.EqualFold(p, elevBin)
			},
			setAdminFileDACL:   func(string, bool) error { return nil },
			resetDACL:          func(string) error { return nil },
			elevatedBinaryPath: func() string { return elevBin },
			moveFileEx:         defaultMoveFileEx,
			startFn: func(exe string, args ...string) error {
				startedExe = exe
				return nil
			},
			deElevatedStartFn: func(string, ...string) error {
				deElevCalled = true
				return nil
			},
		}
		if err := applyUpdateAndRestartWith(dlExe, newHex, selfExe, true, ops, "--tray", "--replace"); err != nil {
			t.Fatalf("expected verified elevated tray launch to succeed: %v", err)
		}
		if startedExe != elevBin || deElevCalled {
			t.Fatalf("expected startFn(%q), got startedExe=%q deElevCalled=%v", elevBin, startedExe, deElevCalled)
		}
	})

	t.Run("tray mode falls back to deElevatedStartFn when elevBin hash mismatches", func(t *testing.T) {
		root, selfExe, dlExe := setupFiles(t)
		elevBin := filepath.Join(root, "pf", "GravProxy.exe")
		if err := os.WriteFile(elevBin, origPayload, 0600); err != nil {
			t.Fatal(err)
		}
		var elevCalled bool
		var deElevExe string
		ops := applyUpdateOps{
			isAdminProtected: func(p string) bool {
				return strings.EqualFold(p, dlExe) || strings.EqualFold(p, elevBin)
			},
			setAdminFileDACL:   func(string, bool) error { return nil },
			resetDACL:          func(string) error { return nil },
			elevatedBinaryPath: func() string { return elevBin },
			moveFileEx:         defaultMoveFileEx,
			startFn: func(string, ...string) error {
				elevCalled = true
				return nil
			},
			deElevatedStartFn: func(exe string, args ...string) error {
				deElevExe = exe
				return nil
			},
		}
		if err := applyUpdateAndRestartWith(dlExe, newHex, selfExe, true, ops, "--tray"); err != nil {
			t.Fatalf("expected de-elevated fallback to succeed: %v", err)
		}
		if elevCalled || deElevExe != selfExe {
			t.Fatalf("expected de-elevated launch of %q without elevated startFn, got elevCalled=%v deElevExe=%q", selfExe, elevCalled, deElevExe)
		}
	})
}

func TestCleanupStalePartFilesWithElevationBoundaries(t *testing.T) {
	root := t.TempDir()
	userTemp := filepath.Join(root, "user-temp")
	elevInstall := filepath.Join(root, "ProgramFilesGravProxy")
	stagingDir := filepath.Join(elevInstall, ".staging")
	if err := os.MkdirAll(userTemp, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stagingDir, 0755); err != nil {
		t.Fatal(err)
	}

	staleTime := time.Now().Add(-30 * time.Minute)
	writeStale := func(dir, name string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("MZ"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, staleTime, staleTime); err != nil {
			t.Fatal(err)
		}
		return p
	}

	userStale := writeStale(userTemp, "GravProxy-update-1.0.0-user.exe.part")
	stagingStale := writeStale(stagingDir, "GravProxy-update-1.0.0-stage.exe.part")

	// Elevated with unverified staging dir must clean neither directory.
	cleanupStalePartFilesWith(true, userTemp, elevInstall, "", func(string) bool { return false })
	if _, err := os.Stat(userStale); err != nil {
		t.Fatalf("elevated cleanup must never touch user temp file: %v", err)
	}
	if _, err := os.Stat(stagingStale); err != nil {
		t.Fatalf("elevated cleanup must not clean unprotected staging dir: %v", err)
	}

	// Elevated with admin-protected staging dir cleans ONLY staging, never user temp.
	cleanupStalePartFilesWith(true, userTemp, elevInstall, "", func(p string) bool {
		return strings.EqualFold(filepath.Clean(p), filepath.Clean(stagingDir))
	})
	if _, err := os.Stat(userStale); err != nil {
		t.Fatalf("elevated cleanup must skip user %%TEMP%% file: %v", err)
	}
	if _, err := os.Stat(stagingStale); !os.IsNotExist(err) {
		t.Fatalf("expected stale file in admin-protected .staging to be removed, err=%v", err)
	}

	// Non-elevated cleans ONLY user temp, never staging.
	stagingStale2 := writeStale(stagingDir, "GravProxy-update-1.0.0-stage2.exe.part")
	cleanupStalePartFilesWith(false, userTemp, elevInstall, "", func(string) bool { return true })
	if _, err := os.Stat(userStale); !os.IsNotExist(err) {
		t.Fatalf("expected non-elevated cleanup to remove user temp stale file, err=%v", err)
	}
	if _, err := os.Stat(stagingStale2); err != nil {
		t.Fatalf("non-elevated cleanup must not touch elevated staging dir: %v", err)
	}
}

func TestApplyUpdateRejectsEmptySHA256AndFakeMZPayload(t *testing.T) {
	dir := t.TempDir()
	selfExe := filepath.Join(dir, "GravProxy.exe")
	orig := makeTestPE(512, 0x10)
	validPE := makeTestPE(512, 0x20)
	fakeMZ := append([]byte{'M', 'Z'}, bytes.Repeat([]byte{0x90}, 510)...)
	fakeSum := sha256.Sum256(fakeMZ)
	fakeHex := hex.EncodeToString(fakeSum[:])

	if err := os.WriteFile(selfExe, orig, 0600); err != nil {
		t.Fatal(err)
	}
	validPath := filepath.Join(dir, "valid.exe")
	if err := os.WriteFile(validPath, validPE, 0600); err != nil {
		t.Fatal(err)
	}
	fakePath := filepath.Join(dir, "fake.exe")
	if err := os.WriteFile(fakePath, fakeMZ, 0600); err != nil {
		t.Fatal(err)
	}

	var startCalled bool
	startFn := func(string, ...string) error {
		startCalled = true
		return nil
	}
	if err := applyUpdateAndRestart(validPath, "", selfExe, false, startFn, nil); err == nil {
		t.Fatal("expected applyUpdateAndRestart to reject empty expectedSHA256")
	}
	if err := applyUpdateAndRestart(validPath, "   ", selfExe, false, startFn, nil); err == nil {
		t.Fatal("expected applyUpdateAndRestart to reject whitespace expectedSHA256")
	}
	if err := applyUpdateAndRestart(fakePath, fakeHex, selfExe, false, startFn, nil); err == nil {
		t.Fatal("expected applyUpdateAndRestart to reject non-PE MZ-only payload")
	}
	if startCalled {
		t.Fatal("startFn must not be called for rejected update")
	}
}

func TestReadVerifiedUpdateBytes(t *testing.T) {
	dir := t.TempDir()
	peBytes := makeTestPE(1024, 0x5A)
	peSum := sha256.Sum256(peBytes)
	peHex := hex.EncodeToString(peSum[:])

	pePath := filepath.Join(dir, "valid.exe")
	if err := os.WriteFile(pePath, peBytes, 0600); err != nil {
		t.Fatal(err)
	}

	got, err := ReadVerifiedUpdateBytes(pePath, strings.ToUpper(peHex))
	if err != nil {
		t.Fatalf("expected ReadVerifiedUpdateBytes to accept valid PE: %v", err)
	}
	if !bytes.Equal(got, peBytes) {
		t.Fatal("returned bytes do not match on-disk PE bytes")
	}

	if _, err := ReadVerifiedUpdateBytes(pePath, ""); err == nil {
		t.Fatal("expected empty SHA-256 to be rejected")
	}
	if _, err := ReadVerifiedUpdateBytes(pePath, strings.Repeat("0", 64)); err == nil {
		t.Fatal("expected mismatched SHA-256 to be rejected")
	}

	fakeMZ := append([]byte{'M', 'Z'}, bytes.Repeat([]byte{0xAA}, 510)...)
	fakeSum := sha256.Sum256(fakeMZ)
	fakePath := filepath.Join(dir, "not-a-pe.exe")
	if err := os.WriteFile(fakePath, fakeMZ, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadVerifiedUpdateBytes(fakePath, hex.EncodeToString(fakeSum[:])); err == nil {
		t.Fatal("expected non-PE MZ-only file to be rejected")
	}

	if _, err := readVerifiedUpdateBytesWithLimit(pePath, peHex, 512); err == nil {
		t.Fatal("expected oversized file to be rejected")
	}

	if _, err := ReadVerifiedUpdateBytes(dir, peHex); err == nil {
		t.Fatal("expected directory path to be rejected")
	}

	juncTarget := filepath.Join(dir, "target")
	if err := os.MkdirAll(juncTarget, 0755); err != nil {
		t.Fatal(err)
	}
	juncPath := filepath.Join(dir, "junc")
	if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", juncPath, juncTarget).CombinedOutput(); err == nil {
		if _, rErr := ReadVerifiedUpdateBytes(juncPath, peHex); rErr == nil {
			t.Fatalf("expected junction to be rejected (mklink output: %s)", string(out))
		}
	}

	if selfExe, err := os.Executable(); err == nil && selfExe != "" {
		rawSelf, rErr := os.ReadFile(selfExe)
		if rErr != nil {
			t.Fatalf("read test executable: %v", rErr)
		}
		selfSum := sha256.Sum256(rawSelf)
		verifiedSelf, vErr := ReadVerifiedUpdateBytes(selfExe, hex.EncodeToString(selfSum[:]))
		if vErr != nil {
			t.Fatalf("expected ReadVerifiedUpdateBytes to accept real running PE %s: %v", selfExe, vErr)
		}
		if len(verifiedSelf) != len(rawSelf) {
			t.Fatalf("expected %d bytes, got %d", len(rawSelf), len(verifiedSelf))
		}
	}
}

func TestDownloadTransportTimeoutsAndContextCancelNoRetry(t *testing.T) {
	tr := newDownloadTransport(12*time.Second, "", nil)
	if tr.DialContext == nil {
		t.Fatal("expected non-nil DialContext")
	}
	if tr.TLSHandshakeTimeout != 12*time.Second {
		t.Fatalf("expected TLSHandshakeTimeout=12s, got %v", tr.TLSHandshakeTimeout)
	}
	if tr.ResponseHeaderTimeout != 12*time.Second {
		t.Fatalf("expected ResponseHeaderTimeout=12s, got %v", tr.ResponseHeaderTimeout)
	}
	if !tr.ForceAttemptHTTP2 {
		t.Fatal("expected ForceAttemptHTTP2=true")
	}

	var originHits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done()
	}))
	defer origin.Close()

	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done()
	}))
	defer proxySrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()

	opts := downloadOptions{
		tempDir:       t.TempDir(),
		skipCleanup:   true,
		validateURLFn: allowHostsValidator(origin.URL),
	}
	_, err := downloadAndVerifyWithOptions(ctx, &ReleaseInfo{
		Version:        "3.0.0",
		DownloadURL:    origin.URL + "/GravProxy.exe",
		ExpectedSHA256: strings.Repeat("a", 64),
	}, proxySrv.URL, 1024, nil, opts)
	if err == nil {
		t.Fatal("expected context deadline error")
	}
	if proxyHits.Load() != 1 {
		t.Fatalf("expected 1 proxy attempt before cancel, got %d", proxyHits.Load())
	}
	if originHits.Load() != 0 {
		t.Fatalf("expected 0 direct fallback retries after context cancellation, got %d", originHits.Load())
	}
}

func TestFetchBodyReadErrorTriggersDirectFallback(t *testing.T) {
	wantSHA := strings.Repeat("c", 64)
	var directHits atomic.Int32
	var origin *httptest.Server
	origin = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directHits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v3.1.0",
			"html_url": origin.URL + "/rel",
			"assets": []map[string]any{
				{
					"name":                 "GravProxy.exe",
					"browser_download_url": origin.URL + "/bin/GravProxy.exe",
					"digest":               "sha256:" + wantSHA,
				},
			},
		})
	}))
	defer origin.Close()

	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		// Claim a 500-byte body then abruptly close after a partial JSON fragment to trigger io.ErrUnexpectedEOF.
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 500\r\n\r\n{\"tag_name\":\"v3.1.0\"")
		_ = buf.Flush()
		_ = conn.Close()
	}))
	defer proxySrv.Close()

	info, err := checkLatestWithURLs(context.Background(), "qlfu/grav-proxy", "3.0.0", origin.URL+"/api", origin.URL+"/web", proxySrv.URL)
	if err != nil {
		t.Fatalf("expected direct fallback after proxy body read error, got err=%v", err)
	}
	if info.Tag != "v3.1.0" || info.ExpectedSHA256 != wantSHA {
		t.Fatalf("unexpected release info: %+v", info)
	}
	if proxyHits.Load() != 1 || directHits.Load() != 1 {
		t.Fatalf("expected 1 proxy attempt + 1 direct fallback, got proxy=%d direct=%d", proxyHits.Load(), directHits.Load())
	}
}

func TestApplyUpdateAdminProtectedForbidsTempFallbackAndReportsRollbackError(t *testing.T) {
	payload := makeTestPE(512, 0x77)
	sum := sha256.Sum256(payload)
	hexSHA := hex.EncodeToString(sum[:])

	t.Run("non-elevated protected selfExe forbids temp fallback", func(t *testing.T) {
		dir := t.TempDir()
		dlExe := filepath.Join(dir, "GravProxy-update-3.2.0.exe")
		if err := os.WriteFile(dlExe, payload, 0600); err != nil {
			t.Fatal(err)
		}
		pfDir := `C:\Program Files\GravProxy`
		pfExe := filepath.Join(pfDir, "GravProxy.exe")
		var startCalled bool
		ops := applyUpdateOps{
			isAdminProtected: func(p string) bool {
				return strings.EqualFold(p, pfDir) || strings.EqualFold(p, pfExe)
			},
			moveFileEx: func(string, string, uint32) error {
				return windows.ERROR_ACCESS_DENIED
			},
			startFn: func(string, ...string) error {
				startCalled = true
				return nil
			},
		}
		err := applyUpdateAndRestartWith(dlExe, hexSHA, pfExe, false, ops)
		if err == nil {
			t.Fatal("expected error when non-elevated update cannot move protected selfExe")
		}
		if startCalled {
			t.Fatal("must NOT fall back to launching TEMP binary for admin-protected selfExe")
		}
	})

	t.Run("rollback MoveFileEx error is included in returned error", func(t *testing.T) {
		dir := t.TempDir()
		dlExe := filepath.Join(dir, "GravProxy-update-3.2.0.exe")
		selfExe := filepath.Join(dir, "GravProxy.exe")
		if err := os.WriteFile(dlExe, payload, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(selfExe, payload, 0600); err != nil {
			t.Fatal(err)
		}

		moveErr := errors.New("move new failed")
		rbErr := errors.New("rollback move failed")
		startErr := errors.New("start failed")

		var calls int
		opsMoveFail := applyUpdateOps{
			isAdminProtected: func(string) bool { return false },
			moveFileEx: func(src, dst string, flags uint32) error {
				calls++
				switch calls {
				case 1:
					return nil
				case 2:
					return moveErr
				default:
					return rbErr
				}
			},
			startFn: func(string, ...string) error { return nil },
		}
		err := applyUpdateAndRestartWith(dlExe, hexSHA, selfExe, false, opsMoveFail)
		if !errors.Is(err, moveErr) || !errors.Is(err, rbErr) {
			t.Fatalf("expected both moveErr and rbErr in error, got %v", err)
		}

		calls = 0
		opsStartFail := applyUpdateOps{
			isAdminProtected: func(string) bool { return false },
			moveFileEx: func(src, dst string, flags uint32) error {
				calls++
				if calls == 3 {
					return rbErr
				}
				return nil
			},
			startFn: func(string, ...string) error { return startErr },
		}
		err = applyUpdateAndRestartWith(dlExe, hexSHA, selfExe, false, opsStartFail)
		if !errors.Is(err, startErr) || !errors.Is(err, rbErr) {
			t.Fatalf("expected both startErr and rbErr in error, got %v", err)
		}

		aclErr := errors.New("acl reset failed")
		calls = 0
		opsACLFail := applyUpdateOps{
			isAdminProtected: func(p string) bool { return strings.EqualFold(p, dlExe) },
			resetDACL:        func(string) error { return aclErr },
			moveFileEx: func(src, dst string, flags uint32) error {
				calls++
				if calls == 3 {
					return rbErr
				}
				return nil
			},
			startFn: func(string, ...string) error { return nil },
		}
		err = applyUpdateAndRestartWith(dlExe, hexSHA, selfExe, true, opsACLFail)
		if !errors.Is(err, aclErr) || !errors.Is(err, rbErr) {
			t.Fatalf("expected both aclErr and rbErr in error, got %v", err)
		}
	})
}

func TestTagPathReShaNoteReAndNoNotesFallbackWhenAssetFailed(t *testing.T) {
	t.Run("tagPathRe supports hyphenated prerelease without truncation", func(t *testing.T) {
		valid := map[string]string{
			"/qlfu/grav-proxy/releases/tag/v2.3.1-rc-1":          "v2.3.1-rc-1",
			"/qlfu/grav-proxy/releases/tag/v2.3.1-rc-1/":         "v2.3.1-rc-1",
			"/qlfu/grav-proxy/releases/tag/v2.3.1-alpha-1.rc-2":  "v2.3.1-alpha-1.rc-2",
			"/qlfu/grav-proxy/releases/tag/v2.3.1":               "v2.3.1",
		}
		for p, want := range valid {
			m := tagPathRe.FindStringSubmatch(p)
			if len(m) <= 1 || m[1] != want {
				t.Errorf("tagPathRe(%q) = %v, want %q", p, m, want)
			}
		}
		for _, bad := range []string{
			"/qlfu/grav-proxy/releases/tag/v2.3.1-rc-1/extra",
			"/qlfu/grav-proxy/releases/tag/v2.3.1-",
			"/qlfu/grav-proxy/releases/tag/v2.3.1-.1",
			"/qlfu/grav-proxy/releases/tag/v2.3.1-rc..1",
		} {
			if m := tagPathRe.FindStringSubmatch(bad); m != nil {
				t.Errorf("expected tagPathRe(%q) to reject, got %v", bad, m)
			}
		}

		wantSHA := strings.Repeat("f", 64)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/repos/qlfu/grav-proxy/releases/latest":
				w.WriteHeader(http.StatusForbidden)
			case "/qlfu/grav-proxy/releases/latest":
				w.Header().Set("Location", "/qlfu/grav-proxy/releases/tag/v2.3.1-rc-1")
				w.WriteHeader(http.StatusFound)
			case "/qlfu/grav-proxy/releases/download/v2.3.1-rc-1/GravProxy.exe.sha256":
				_, _ = w.Write([]byte(wantSHA + "\n"))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		info, err := checkLatestWithURLs(context.Background(), "qlfu/grav-proxy", "2.3.0",
			srv.URL+"/repos/qlfu/grav-proxy/releases/latest",
			srv.URL+"/qlfu/grav-proxy/releases/latest", "")
		if err != nil {
			t.Fatalf("expected web fallback with hyphenated prerelease tag to succeed: %v", err)
		}
		if info.Tag != "v2.3.1-rc-1" || info.Version != "2.3.1-rc-1" {
			t.Fatalf("expected tag/version v2.3.1-rc-1 / 2.3.1-rc-1, got %+v", info)
		}
	})

	t.Run("shaNoteRe ignores SHA-512 and matches exact SHA-256", func(t *testing.T) {
		sha512 := strings.Repeat("a", 128)
		sha256Good := strings.Repeat("b", 64)
		if m := shaNoteRe.FindStringSubmatch("SHA-256: " + sha512); m != nil {
			t.Fatalf("shaNoteRe must not truncate SHA-512 into SHA-256, got %v", m)
		}
		if m := shaNoteRe.FindStringSubmatch("SHA-256: " + strings.Repeat("c", 65)); m != nil {
			t.Fatalf("shaNoteRe must not match 65-hex string, got %v", m)
		}
		m := shaNoteRe.FindStringSubmatch("GravProxy.exe SHA-256: `" + sha256Good + "`")
		if len(m) <= 1 || m[1] != sha256Good {
			t.Fatalf("expected exact 64-hex match %q, got %v", sha256Good, m)
		}
	})

	t.Run("release notes fallback not used when structured checksum asset failed", func(t *testing.T) {
		notesSHA := strings.Repeat("d", 64)
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"tag_name": "v3.3.0",
					"html_url": srv.URL + "/rel",
					"body":     "SHA-256: " + notesSHA,
					"assets": []map[string]any{
						{
							"name":                 "GravProxy.exe",
							"browser_download_url": srv.URL + "/bin/GravProxy.exe",
						},
						{
							"name":                 "GravProxy.exe.sha256",
							"browser_download_url": srv.URL + "/bin/GravProxy.exe.sha256",
						},
					},
				})
			case "/bin/GravProxy.exe.sha256":
				http.Error(w, "upstream failure", http.StatusInternalServerError)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		info, err := checkLatestWithURLs(context.Background(), "qlfu/grav-proxy", "3.0.0", srv.URL+"/api", srv.URL+"/web", "")
		if err == nil || info != nil {
			t.Fatalf("expected fail-closed when checksum asset failed (must not fall back to notes), got info=%+v err=%v", info, err)
		}
	})
}

func TestLowFixesMaxBytesFinalProgressInitialCDNAndNonASCII(t *testing.T) {
	t.Run("maxUpdateBytes rejects oversized Content-Length and chunked stream", func(t *testing.T) {
		setMaxUpdateBytesLimit(t, 4096)

		var chunked atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			data := makeTestPE(8192, 0x55)
			if !chunked.Load() {
				w.Header().Set("Content-Length", strconv.Itoa(len(data)))
				_, _ = w.Write(data)
				return
			}
			flusher, _ := w.(http.Flusher)
			for off := 0; off < len(data); off += 1024 {
				_, _ = w.Write(data[off : off+1024])
				if flusher != nil {
					flusher.Flush()
				}
			}
		}))
		defer srv.Close()

		dest1 := filepath.Join(t.TempDir(), "cl.exe.part")
		if _, _, _, err := downloadChunked(context.Background(), srv.URL+"/GravProxy.exe", dest1, "", false, nil, nil, allowHostsValidator(srv.URL), nil); err == nil {
			t.Fatal("expected Content-Length > maxUpdateBytes to be rejected")
		}
		if _, err := os.Stat(dest1); !os.IsNotExist(err) {
			t.Fatalf("expected no part file created when Content-Length exceeds limit, stat err=%v", err)
		}

		chunked.Store(true)
		dest2 := filepath.Join(t.TempDir(), "stream.exe.part")
		if _, _, _, err := downloadChunked(context.Background(), srv.URL+"/GravProxy.exe", dest2, "", false, nil, nil, allowHostsValidator(srv.URL), nil); err == nil {
			t.Fatal("expected chunked stream > maxUpdateBytes to be rejected")
		}
	})

	t.Run("final 100 percent progress callback emitted on (0, io.EOF)", func(t *testing.T) {
		payload := makeTestPE(2048, 0x66)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			flusher, _ := w.(http.Flusher)
			// First write triggers initial progress callback; second write follows quickly (<200ms throttle)
			// so only the trailing (0, io.EOF) read can emit the final 100% progress.
			_, _ = w.Write(payload[:1024])
			if flusher != nil {
				flusher.Flush()
			}
			time.Sleep(20 * time.Millisecond)
			_, _ = w.Write(payload[1024:])
			if flusher != nil {
				flusher.Flush()
			}
			time.Sleep(20 * time.Millisecond)
		}))
		defer srv.Close()

		var last DownloadProgress
		var count int
		dest := filepath.Join(t.TempDir(), "eof.exe.part")
		_, _, _, err := downloadChunked(context.Background(), srv.URL+"/GravProxy.exe", dest, "", false, nil, func(p DownloadProgress) {
			count++
			last = p
		}, allowHostsValidator(srv.URL), nil)
		if err != nil {
			t.Fatalf("downloadChunked failed: %v", err)
		}
		if count == 0 || last.Percent != 100 || last.DownloadedBytes != int64(len(payload)) {
			t.Fatalf("expected final 100%% progress for %d bytes, got count=%d last=%+v", len(payload), count, last)
		}
	})

	t.Run("initial CDN URL rejected while redirect to CDN allowed", func(t *testing.T) {
		validSHA := strings.Repeat("e", 64)
		cdnURLs := []string{
			"https://objects.githubusercontent.com/github-production-release-asset-123/456/789?sig=1",
			"https://release-assets.githubusercontent.com/github-production-release-asset-123/456/789?sig=1",
		}
		for _, u := range cdnURLs {
			if _, err := DownloadAndVerify(context.Background(), &ReleaseInfo{
				DownloadURL:    u,
				ExpectedSHA256: validSHA,
			}, "", 1024, nil); err == nil {
				t.Errorf("expected DownloadAndVerify to reject initial CDN URL %q", u)
			}
		}
		if err := validateInitialDownloadURLForRepo("https://github.com/qlfu/grav-proxy/releases/download/v2.3.1/GravProxy.exe", "qlfu/grav-proxy"); err != nil {
			t.Errorf("expected github.com release download URL to be allowed initially: %v", err)
		}
		if err := validateInitialDownloadURLForRepo("https://api.github.com/repos/qlfu/grav-proxy/releases/assets/12345", "qlfu/grav-proxy"); err != nil {
			t.Errorf("expected api.github.com release asset URL to be allowed initially: %v", err)
		}

		payload := makeTestPE(2048, 0x33)
		sum := sha256.Sum256(payload)
		hexSHA := hex.EncodeToString(sum[:])

		cdnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(payload)
		}))
		defer cdnSrv.Close()

		originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, cdnSrv.URL+"/asset.exe", http.StatusFound)
		}))
		defer originSrv.Close()

		opts := downloadOptions{
			tempDir:           t.TempDir(),
			skipCleanup:       true,
			validateInitialFn: allowHostsValidator(originSrv.URL),
			validateURLFn:     allowHostsValidator(originSrv.URL, cdnSrv.URL),
		}
		// Direct initial call to CDN host must fail.
		if _, err := downloadAndVerifyWithOptions(context.Background(), &ReleaseInfo{
			Version:        "3.4.0",
			DownloadURL:    cdnSrv.URL + "/asset.exe",
			ExpectedSHA256: hexSHA,
		}, "", 1024, nil, opts); err == nil {
			t.Fatal("expected initial download from CDN-only host to be rejected")
		}
		// Initial call to origin redirecting to CDN host must succeed.
		outPath, err := downloadAndVerifyWithOptions(context.Background(), &ReleaseInfo{
			Version:        "3.4.0",
			DownloadURL:    originSrv.URL + "/releases/download/v3.4.0/GravProxy.exe",
			ExpectedSHA256: hexSHA,
		}, "", 1024, nil, opts)
		if err != nil {
			t.Fatalf("expected origin -> CDN redirect download to succeed, got %v", err)
		}
		_ = os.Remove(outPath)
	})

	t.Run("parseStrictHTTPSURL rejects non-ASCII runes", func(t *testing.T) {
		nonASCII := []string{
			"https://github.com/qlfu/grav-proxy/releases/download/v2.3.1/Gr\u017favProxy.exe",
			"https://githu\u212ab.com/qlfu/grav-proxy/releases/download/v2.3.1/GravProxy.exe",
			"https://github.com/qlfu/grav-proxy/releases/download/v2.3.1/\u0413\u0440\u0430\u0432.exe",
		}
		for _, u := range nonASCII {
			if _, _, err := parseStrictHTTPSURL(u); err == nil {
				t.Errorf("expected parseStrictHTTPSURL(%q) to reject non-ASCII rune", u)
			}
		}
	})
}
