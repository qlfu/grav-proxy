package updater

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"github.com/qlfu/grav-proxy/internal/config"
	"github.com/qlfu/grav-proxy/internal/patcher"
)

type ReleaseInfo struct {
	Tag            string `json:"tag"`
	Version        string `json:"version"`
	DownloadURL    string `json:"downloadUrl"`
	HTMLURL        string `json:"htmlUrl"`
	ExpectedSHA256 string `json:"expectedSha256"`
	Notes          string `json:"notes"`
	IsNewer        bool   `json:"isNewer"`
}

type DownloadProgress struct {
	DownloadedBytes int64  `json:"downloadedBytes"`
	TotalBytes      int64  `json:"totalBytes"`
	Percent         int    `json:"percent"`
	SpeedKBps       int    `json:"speedKbps"`
	Route           string `json:"route"`
}

const (
	maxRedirects   = 10
	maxUpdateBytes = 256 << 20
)

var (
	maxUpdateBytesLimit int64 = maxUpdateBytes
	shaNoteRe                 = regexp.MustCompile(`(?i)SHA-256[^\r\n]{0,80}?(?:^|[^0-9a-fA-F])([0-9a-fA-F]{64})(?:$|[^0-9a-fA-F])`)
	tagPathRe                 = regexp.MustCompile(`(?i)/releases/tag/(v?\d+\.\d+\.\d+(?:\.\d+)?(?:-[0-9a-z][0-9a-z-]*(?:\.[0-9a-z][0-9a-z-]*)*)?)/?$`)
	repoRe                    = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
)

func ValidateDownloadURL(rawURL string) error {
	return validateDownloadURLForRepo(rawURL, config.GitHubRepo)
}

func validateRepo(repo string) error {
	if !repoRe.MatchString(repo) {
		return fmt.Errorf("invalid GitHub repo %q", repo)
	}
	for _, part := range strings.Split(repo, "/") {
		if part == "." || part == ".." {
			return fmt.Errorf("invalid GitHub repo %q", repo)
		}
	}
	return nil
}

func parseStrictHTTPSURL(rawURL string) (*url.URL, string, error) {
	if rawURL == "" || strings.TrimSpace(rawURL) != rawURL {
		return nil, "", fmt.Errorf("invalid download URL")
	}
	for _, r := range rawURL {
		if r < 0x20 || r >= 0x7f {
			return nil, "", fmt.Errorf("disallowed non-ASCII or control character in URL")
		}
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, "", fmt.Errorf("invalid URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, "", fmt.Errorf("disallowed URL scheme %q (https required)", u.Scheme)
	}
	if u.Opaque != "" {
		return nil, "", fmt.Errorf("opaque URL not allowed")
	}
	if u.User != nil {
		return nil, "", fmt.Errorf("userinfo not allowed in URL")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil, "", fmt.Errorf("missing URL host")
	}
	port := u.Port()
	if port != "" && port != "443" {
		return nil, "", fmt.Errorf("non-default port %q not allowed", port)
	}
	if port == "" && strings.Contains(u.Host, ":") {
		return nil, "", fmt.Errorf("malformed host in URL")
	}
	return u, host, nil
}

func validateCleanPath(u *url.URL) error {
	if u.Path == "" || u.Path == "/" {
		return fmt.Errorf("empty URL path")
	}
	if strings.Contains(u.Path, "\\") || strings.Contains(u.RawPath, "\\") {
		return fmt.Errorf("disallowed backslash in URL path")
	}
	lowRaw := strings.ToLower(u.RawPath)
	if strings.Contains(lowRaw, "%2f") || strings.Contains(lowRaw, "%5c") {
		return fmt.Errorf("disallowed encoded path separator")
	}
	if path.Clean(u.Path) != u.Path {
		return fmt.Errorf("non-canonical URL path")
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("path traversal segment in URL")
		}
	}
	return nil
}

func validateGitHubReleaseDownloadPath(u *url.URL, repo string) error {
	if err := validateCleanPath(u); err != nil {
		return err
	}
	wantPrefix := "/" + strings.ToLower(repo) + "/releases/download/"
	if !strings.HasPrefix(strings.ToLower(u.Path), wantPrefix) {
		return fmt.Errorf("disallowed GitHub release path %q", u.Path)
	}
	rest := u.Path[len(wantPrefix):]
	parts := strings.Split(rest, "/")
	if len(parts) < 2 {
		return fmt.Errorf("incomplete GitHub release asset path %q", u.Path)
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return fmt.Errorf("invalid GitHub release asset path %q", u.Path)
		}
	}
	return nil
}

func validateGitHubReleaseAssetURL(rawURL, repo string) error {
	if err := validateRepo(repo); err != nil {
		return err
	}
	u, host, err := parseStrictHTTPSURL(rawURL)
	if err != nil {
		return err
	}
	if host != "github.com" {
		return fmt.Errorf("disallowed release host %q", host)
	}
	return validateGitHubReleaseDownloadPath(u, repo)
}

func validateInitialDownloadURLForRepo(rawURL, repo string) error {
	if err := validateRepo(repo); err != nil {
		return err
	}
	u, host, err := parseStrictHTTPSURL(rawURL)
	if err != nil {
		return err
	}
	switch host {
	case "github.com":
		return validateGitHubReleaseDownloadPath(u, repo)
	case "api.github.com":
		if err := validateCleanPath(u); err != nil {
			return err
		}
		wantPrefix := "/repos/" + strings.ToLower(repo) + "/releases/assets/"
		if !strings.HasPrefix(strings.ToLower(u.Path), wantPrefix) || len(u.Path) <= len(wantPrefix) {
			return fmt.Errorf("disallowed GitHub API release asset path %q", u.Path)
		}
		return nil
	default:
		return fmt.Errorf("disallowed initial download host %q", host)
	}
}

func validateDownloadURLForRepo(rawURL, repo string) error {
	if err := validateRepo(repo); err != nil {
		return err
	}
	u, host, err := parseStrictHTTPSURL(rawURL)
	if err != nil {
		return err
	}
	switch host {
	case "github.com":
		return validateGitHubReleaseDownloadPath(u, repo)
	case "objects.githubusercontent.com", "release-assets.githubusercontent.com":
		return validateCleanPath(u)
	default:
		return fmt.Errorf("disallowed download host %q", host)
	}
}

func validateGitHubAPIURL(rawURL, repo string) error {
	if err := validateRepo(repo); err != nil {
		return err
	}
	u, host, err := parseStrictHTTPSURL(rawURL)
	if err != nil {
		return err
	}
	if host != "api.github.com" {
		return fmt.Errorf("disallowed API host %q", host)
	}
	if err := validateCleanPath(u); err != nil {
		return err
	}
	wantPrefix := "/repos/" + strings.ToLower(repo) + "/"
	if !strings.HasPrefix(strings.ToLower(u.Path), wantPrefix) {
		return fmt.Errorf("disallowed GitHub API path %q", u.Path)
	}
	return nil
}

func validateGitHubWebReleaseURL(rawURL, repo string) error {
	if err := validateRepo(repo); err != nil {
		return err
	}
	u, host, err := parseStrictHTTPSURL(rawURL)
	if err != nil {
		return err
	}
	if host != "github.com" {
		return fmt.Errorf("disallowed release host %q", host)
	}
	if err := validateCleanPath(u); err != nil {
		return err
	}
	wantPrefix := "/" + strings.ToLower(repo) + "/releases/"
	if !strings.HasPrefix(strings.ToLower(u.Path), wantPrefix) {
		return fmt.Errorf("disallowed GitHub web release path %q", u.Path)
	}
	return nil
}

func validateSHA256(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) != 64 {
		return "", fmt.Errorf("invalid or missing expected SHA-256")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", fmt.Errorf("invalid expected SHA-256")
		}
	}
	return s, nil
}

func newSafeCheckRedirect(validateURL func(string) error) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return fmt.Errorf("too many redirects (%d)", len(via))
		}
		if len(via) > 0 {
			prev := via[len(via)-1].URL
			if strings.EqualFold(prev.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("blocked insecure redirect downgrade from %s to %s", prev.Scheme, req.URL.Scheme)
			}
		}
		if validateURL != nil {
			if err := validateURL(req.URL.String()); err != nil {
				return fmt.Errorf("blocked redirect to disallowed URL: %w", err)
			}
		}
		return nil
	}
}

func parseChecksumAsset(body []byte, targetAsset string, allowBareHash bool) (string, bool) {
	text := strings.TrimPrefix(string(body), "\xef\xbb\xbf")
	var nonEmpty []string
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		nonEmpty = append(nonEmpty, line)
	}
	if len(nonEmpty) == 0 {
		return "", false
	}
	if allowBareHash && len(nonEmpty) == 1 {
		if h, err := validateSHA256(nonEmpty[0]); err == nil {
			return h, true
		}
	}
	for _, line := range nonEmpty {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		h, err := validateSHA256(fields[0])
		if err != nil {
			continue
		}
		name := strings.TrimSpace(strings.TrimPrefix(strings.Join(fields[1:], " "), "*"))
		name = strings.ReplaceAll(name, "\\", "/")
		if strings.EqualFold(path.Base(name), targetAsset) {
			return h, true
		}
	}
	return "", false
}

type parsedSemVer struct {
	core [4]int
	pre  []string
}

func CompareSemVer(current, remote string) int {
	cVer, cOK := parseSemVer(current)
	rVer, rOK := parseSemVer(remote)
	if !cOK || !rOK {
		return 0
	}
	return compareParsedSemVer(rVer, cVer)
}

func compareParsedSemVer(a, b parsedSemVer) int {
	for i := 0; i < len(a.core); i++ {
		if a.core[i] > b.core[i] {
			return 1
		}
		if a.core[i] < b.core[i] {
			return -1
		}
	}
	aHasPre := len(a.pre) > 0
	bHasPre := len(b.pre) > 0
	if !aHasPre && !bHasPre {
		return 0
	}
	if !aHasPre && bHasPre {
		return 1
	}
	if aHasPre && !bHasPre {
		return -1
	}
	limit := len(a.pre)
	if len(b.pre) < limit {
		limit = len(b.pre)
	}
	for i := 0; i < limit; i++ {
		ai, bi := a.pre[i], b.pre[i]
		aNum, bNum := isAllDigits(ai), isAllDigits(bi)
		switch {
		case aNum && bNum:
			if cmp := compareNumericStrings(ai, bi); cmp != 0 {
				return cmp
			}
		case aNum && !bNum:
			return -1
		case !aNum && bNum:
			return 1
		default:
			if ai < bi {
				return -1
			}
			if ai > bi {
				return 1
			}
		}
	}
	if len(a.pre) < len(b.pre) {
		return -1
	}
	if len(a.pre) > len(b.pre) {
		return 1
	}
	return 0
}

func parseSemVer(raw string) (parsedSemVer, bool) {
	var out parsedSemVer
	s := strings.TrimSpace(raw)
	s = strings.TrimLeft(s, "vV")
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		preRaw := s[idx+1:]
		s = s[:idx]
		if preRaw == "" {
			return out, false
		}
		pre := strings.Split(preRaw, ".")
		for _, id := range pre {
			if id == "" {
				return out, false
			}
		}
		out.pre = pre
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 4 {
		return out, false
	}
	for i, p := range parts {
		if !isAllDigits(p) {
			return out, false
		}
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 {
			return out, false
		}
		out.core[i] = v
	}
	return out, true
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func compareNumericStrings(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

type checkOptions struct {
	validateAPIURL      func(string) error
	validateWebURL      func(string) error
	validateDownloadURL func(string) error
	rootCAs             *x509.CertPool
}

type downloadOptions struct {
	tempDir           string
	skipCleanup       bool
	validateInitialFn func(string) error
	validateURLFn     func(string) error
	rootCAs           *x509.CertPool
}

func CheckLatest(ctx context.Context, repo, currentVersion, localProxyURL string) (*ReleaseInfo, error) {
	if err := validateRepo(repo); err != nil {
		return nil, err
	}
	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)
	webURL := fmt.Sprintf("https://github.com/%s/releases/latest", repo)
	opts := checkOptions{
		validateAPIURL:      func(u string) error { return validateGitHubAPIURL(u, repo) },
		validateWebURL:      func(u string) error { return validateGitHubWebReleaseURL(u, repo) },
		validateDownloadURL: func(u string) error { return validateDownloadURLForRepo(u, repo) },
	}
	info, err := checkLatestWithOptions(ctx, repo, currentVersion, apiURL, webURL, localProxyURL, opts)
	if err != nil {
		return nil, err
	}
	if err := validateGitHubReleaseAssetURL(info.DownloadURL, repo); err != nil {
		return nil, fmt.Errorf("unexpected release asset URL: %w", err)
	}
	if _, err := validateSHA256(info.ExpectedSHA256); err != nil {
		return nil, err
	}
	return info, nil
}

func checkLatestWithOptions(ctx context.Context, repo, currentVersion, apiURL, webURL, localProxyURL string, opts checkOptions) (*ReleaseInfo, error) {
	info := &ReleaseInfo{}
	var lastErr string

	fetch := func(targetURL string, followRedirect, useProxy, acceptJSON bool, validateFn func(string) error, maxBody int64) (int, string, []byte, error) {
		if validateFn != nil {
			if err := validateFn(targetURL); err != nil {
				return 0, "", nil, err
			}
		}
		tr := &http.Transport{}
		if opts.rootCAs != nil {
			tr.TLSClientConfig = &tls.Config{RootCAs: opts.rootCAs}
		}
		defer tr.CloseIdleConnections()
		if useProxy && localProxyURL != "" {
			if pu, err := url.Parse(localProxyURL); err == nil {
				tr.Proxy = http.ProxyURL(pu)
			}
		}
		client := &http.Client{Transport: tr, Timeout: 8 * time.Second}
		if !followRedirect {
			client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			}
		} else {
			client.CheckRedirect = newSafeCheckRedirect(validateFn)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			return 0, "", nil, err
		}
		req.Header.Set("User-Agent", "GravProxy/"+currentVersion)
		if acceptJSON {
			req.Header.Set("Accept", "application/vnd.github+json")
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", nil, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
		if err != nil {
			return resp.StatusCode, resp.Header.Get("Location"), nil, err
		}
		return resp.StatusCode, resp.Header.Get("Location"), body, nil
	}

	proxyUp := isProxyOpen(localProxyURL)
	fetchOK := func(targetURL string, acceptJSON bool, validateFn func(string) error, maxBody int64) (int, []byte, error) {
		if validateFn != nil {
			if err := validateFn(targetURL); err != nil {
				return 0, nil, err
			}
		}
		if proxyUp {
			code, _, body, err := fetch(targetURL, true, true, acceptJSON, validateFn, maxBody)
			if err == nil && code == http.StatusOK {
				return code, body, nil
			}
			if ctx.Err() != nil {
				return code, nil, err
			}
		}
		code, _, body, err := fetch(targetURL, true, false, acceptJSON, validateFn, maxBody)
		return code, body, err
	}

	type checksumCandidate struct {
		url           string
		allowBareHash bool
	}

	fetchChecksum := func(candidates []checksumCandidate) (string, string) {
		var cErr string
		for _, cand := range candidates {
			if ctx.Err() != nil {
				if cErr == "" {
					cErr = ctx.Err().Error()
				}
				break
			}
			cCode, cBody, err := fetchOK(cand.url, false, opts.validateDownloadURL, 64*1024)
			if err != nil {
				if cErr == "" {
					cErr = err.Error()
				}
				continue
			}
			if cCode != http.StatusOK {
				continue
			}
			if h, ok := parseChecksumAsset(cBody, "GravProxy.exe", cand.allowBareHash); ok {
				return h, ""
			}
		}
		return "", cErr
	}

	code, body, err := fetchOK(apiURL, true, opts.validateAPIURL, 2*1024*1024)
	if err != nil {
		lastErr = err.Error()
	}

	var apiChecksumAssets []checksumCandidate
	if err == nil && code == http.StatusOK && len(body) > 0 {
		var parsed struct {
			TagName string `json:"tag_name"`
			HTMLURL string `json:"html_url"`
			Body    string `json:"body"`
			Assets  []struct {
				Name               string `json:"name"`
				BrowserDownloadURL string `json:"browser_download_url"`
				Digest             string `json:"digest"`
			} `json:"assets"`
		}
		if json.Unmarshal(body, &parsed) == nil {
			info.Tag = strings.TrimSpace(parsed.TagName)
			info.HTMLURL = strings.TrimSpace(parsed.HTMLURL)
			info.Notes = strings.TrimSpace(parsed.Body)
			var shaSumCand, bareShaCand *checksumCandidate
			for _, a := range parsed.Assets {
				name := strings.TrimSpace(a.Name)
				dlURL := strings.TrimSpace(a.BrowserDownloadURL)
				switch {
				case strings.EqualFold(name, "GravProxy.exe"):
					info.DownloadURL = dlURL
					if strings.HasPrefix(strings.ToLower(a.Digest), "sha256:") {
						if h, hErr := validateSHA256(a.Digest[7:]); hErr == nil {
							info.ExpectedSHA256 = h
						}
					}
				case strings.EqualFold(name, "GravProxy.exe.sha256") && dlURL != "":
					bareShaCand = &checksumCandidate{url: dlURL, allowBareHash: true}
				case strings.EqualFold(name, "SHA256SUMS.txt") && dlURL != "":
					shaSumCand = &checksumCandidate{url: dlURL, allowBareHash: false}
				}
			}
			if info.Tag != "" && info.DownloadURL == "" {
				return nil, fmt.Errorf("релиз %s не содержит файл GravProxy.exe", info.Tag)
			}
			if bareShaCand != nil {
				apiChecksumAssets = append(apiChecksumAssets, *bareShaCand)
			}
			if shaSumCand != nil {
				apiChecksumAssets = append(apiChecksumAssets, *shaSumCand)
			}
		}
	}

	var checksumErr string
	if info.Tag != "" && info.DownloadURL != "" && info.ExpectedSHA256 == "" {
		if len(apiChecksumAssets) > 0 {
			info.ExpectedSHA256, checksumErr = fetchChecksum(apiChecksumAssets)
		} else if info.Notes != "" {
			if m := shaNoteRe.FindStringSubmatch(info.Notes); len(m) > 1 {
				if h, hErr := validateSHA256(m[1]); hErr == nil {
					info.ExpectedSHA256 = h
				}
			}
		}
	}

	if info.Tag == "" || info.DownloadURL == "" {
		*info = ReleaseInfo{}
		checksumErr = ""
		resolveWebTag := func(rawLoc string) (string, error) {
			rawLoc = strings.TrimSpace(rawLoc)
			if rawLoc == "" {
				return "", fmt.Errorf("missing redirect location")
			}
			baseURL, bErr := url.Parse(webURL)
			if bErr != nil {
				return "", bErr
			}
			locURL, lErr := url.Parse(rawLoc)
			if lErr != nil {
				return "", lErr
			}
			resolved := baseURL.ResolveReference(locURL)
			if strings.EqualFold(baseURL.Scheme, "https") && !strings.EqualFold(resolved.Scheme, "https") {
				return "", fmt.Errorf("blocked insecure redirect downgrade from %s to %s", baseURL.Scheme, resolved.Scheme)
			}
			if opts.validateWebURL != nil {
				if vErr := opts.validateWebURL(resolved.String()); vErr != nil {
					return "", fmt.Errorf("blocked redirect to disallowed URL: %w", vErr)
				}
			}
			m := tagPathRe.FindStringSubmatch(resolved.Path)
			if len(m) <= 1 || strings.Contains(m[1], "..") {
				return "", fmt.Errorf("release tag not found in redirect location")
			}
			return m[1], nil
		}

		var tag string
		var wErr error
		if proxyUp {
			_, loc, _, fErr := fetch(webURL, false, true, false, opts.validateWebURL, 64*1024)
			if fErr == nil {
				tag, wErr = resolveWebTag(loc)
			} else {
				wErr = fErr
			}
			if (wErr != nil || tag == "") && ctx.Err() == nil {
				_, loc, _, fErr = fetch(webURL, false, false, false, opts.validateWebURL, 64*1024)
				if fErr == nil {
					tag, wErr = resolveWebTag(loc)
				} else {
					wErr = fErr
				}
			}
		} else {
			_, loc, _, fErr := fetch(webURL, false, false, false, opts.validateWebURL, 64*1024)
			if fErr == nil {
				tag, wErr = resolveWebTag(loc)
			} else {
				wErr = fErr
			}
		}
		if wErr != nil && lastErr == "" {
			lastErr = wErr.Error()
		}
		if tag != "" {
			webBase := "https://github.com"
			if wu, pErr := url.Parse(webURL); pErr == nil && wu.Scheme != "" && wu.Host != "" {
				webBase = wu.Scheme + "://" + wu.Host
			}
			info.Tag = tag
			info.HTMLURL = fmt.Sprintf("%s/%s/releases/tag/%s", webBase, repo, info.Tag)
			info.DownloadURL = fmt.Sprintf("%s/%s/releases/download/%s/GravProxy.exe", webBase, repo, info.Tag)
			// Web fallback has no API digest; fetch a verified checksum asset or fail closed below.
			info.ExpectedSHA256, checksumErr = fetchChecksum([]checksumCandidate{
				{url: fmt.Sprintf("%s/%s/releases/download/%s/GravProxy.exe.sha256", webBase, repo, info.Tag), allowBareHash: true},
				{url: fmt.Sprintf("%s/%s/releases/download/%s/SHA256SUMS.txt", webBase, repo, info.Tag), allowBareHash: false},
			})
		}
	}

	if info.Tag == "" || info.DownloadURL == "" {
		if lastErr == "" {
			lastErr = "не удалось получить информацию о релизе GitHub"
		}
		return nil, fmt.Errorf("%s", lastErr)
	}
	if opts.validateDownloadURL != nil {
		if err := opts.validateDownloadURL(info.DownloadURL); err != nil {
			return nil, fmt.Errorf("unexpected release asset URL: %w", err)
		}
	}
	expectedSHA, shaErr := validateSHA256(info.ExpectedSHA256)
	if shaErr != nil {
		if checksumErr != "" {
			return nil, fmt.Errorf("не удалось получить проверенный SHA-256 для релиза %s: %s", info.Tag, checksumErr)
		}
		return nil, fmt.Errorf("не удалось получить проверенный SHA-256 для релиза %s", info.Tag)
	}
	info.ExpectedSHA256 = expectedSHA
	info.Version = strings.TrimLeft(info.Tag, "vV")
	if info.HTMLURL == "" {
		info.HTMLURL = fmt.Sprintf("https://github.com/%s/releases/tag/%s", repo, info.Tag)
	}
	info.IsNewer = CompareSemVer(currentVersion, info.Tag) > 0
	return info, nil
}

func randomUpdateSuffix() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate update filename: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func openRegularFileNoReparse(filePath string, maxBytes int64) (*os.File, int64, error) {
	clean := filepath.Clean(strings.TrimSpace(filePath))
	if clean == "" || clean == "." {
		return nil, 0, fmt.Errorf("empty file path")
	}
	p16, err := windows.UTF16PtrFromString(clean)
	if err != nil {
		return nil, 0, err
	}
	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_SEQUENTIAL_SCAN,
		0,
	)
	if err != nil {
		return nil, 0, fmt.Errorf("не удалось открыть скачанный файл: %w", err)
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		_ = windows.CloseHandle(h)
		return nil, 0, fmt.Errorf("не удалось проверить скачанный файл: %w", err)
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return nil, 0, fmt.Errorf("скачанный файл является точкой повторной обработки (reparse point)")
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = windows.CloseHandle(h)
		return nil, 0, fmt.Errorf("скачанный файл не является обычным файлом")
	}
	size := int64(fi.FileSizeHigh)<<32 | int64(fi.FileSizeLow)
	if maxBytes > 0 && size > maxBytes {
		_ = windows.CloseHandle(h)
		return nil, size, fmt.Errorf("размер файла обновления (%d байт) превышает лимит (%d байт)", size, maxBytes)
	}
	return os.NewFile(uintptr(h), clean), size, nil
}

func validatePEHeader(r io.ReaderAt, size int64) error {
	const (
		dosHeaderSize = 0x40
		lfanewOffset  = 0x3c
		peSigAndCOFF  = 4 + 20
	)
	if size < dosHeaderSize+peSigAndCOFF {
		return fmt.Errorf("скачанный файл не является PE/EXE")
	}
	var dos [dosHeaderSize]byte
	if _, err := r.ReadAt(dos[:], 0); err != nil {
		return fmt.Errorf("скачанный файл не является PE/EXE")
	}
	if dos[0] != 'M' || dos[1] != 'Z' {
		return fmt.Errorf("скачанный файл не является PE/EXE")
	}
	peOff := int64(binary.LittleEndian.Uint32(dos[lfanewOffset:dosHeaderSize]))
	if peOff < dosHeaderSize || peOff > size-peSigAndCOFF {
		return fmt.Errorf("скачанный файл не является PE/EXE")
	}
	var sig [4]byte
	if _, err := r.ReadAt(sig[:], peOff); err != nil {
		return fmt.Errorf("скачанный файл не является PE/EXE")
	}
	if sig[0] != 'P' || sig[1] != 'E' || sig[2] != 0 || sig[3] != 0 {
		return fmt.Errorf("скачанный файл не является PE/EXE")
	}
	return nil
}

func verifyDiskPEAndSHA256(filePath string, minSizeBytes int64) (string, int64, error) {
	maxBytes := maxUpdateBytesLimit
	f, _, err := openRegularFileNoReparse(filePath, maxBytes)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()

	hasher := sha256.New()
	var total int64
	buf := make([]byte, 64*1024)
	lr := io.LimitReader(f, maxBytes+1)
	for {
		n, rErr := lr.Read(buf)
		if n > 0 {
			_, _ = hasher.Write(buf[:n])
			total += int64(n)
			if total > maxBytes {
				return "", total, fmt.Errorf("размер файла обновления превышает лимит (%d байт)", maxBytes)
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			return "", total, fmt.Errorf("ошибка чтения скачанного файла: %w", rErr)
		}
	}
	if minSizeBytes > 0 && total < minSizeBytes {
		return "", total, fmt.Errorf("скачанный файл повреждён или слишком мал (%d байт)", total)
	}
	if err := validatePEHeader(f, total); err != nil {
		return "", total, err
	}
	return hex.EncodeToString(hasher.Sum(nil)), total, nil
}

func ReadVerifiedUpdateBytes(filePath, expectedSHA256 string) ([]byte, error) {
	return readVerifiedUpdateBytesWithLimit(filePath, expectedSHA256, maxUpdateBytesLimit)
}

func readVerifiedUpdateBytesWithLimit(filePath, expectedSHA256 string, maxBytes int64) ([]byte, error) {
	wantSHA, err := validateSHA256(expectedSHA256)
	if err != nil {
		return nil, err
	}
	f, _, err := openRegularFileNoReparse(filePath, maxBytes)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("ошибка чтения скачанного файла: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("размер файла обновления превышает лимит (%d байт)", maxBytes)
	}
	if err := validatePEHeader(bytes.NewReader(data), int64(len(data))); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	gotSHA := hex.EncodeToString(sum[:])
	if !strings.EqualFold(gotSHA, wantSHA) {
		return nil, fmt.Errorf("несовпадение SHA-256 (%s)", gotSHA)
	}
	return data, nil
}

func CleanupStalePartFiles() {
	selfExe, _ := os.Executable()
	cleanupStalePartFilesWith(
		patcher.IsProcessElevated(),
		os.TempDir(),
		patcher.ElevatedInstallDir(),
		selfExe,
		patcher.IsAdminProtectedPath,
	)
}

func cleanupStalePartFilesWith(elevated bool, userTempDir, elevInstallDir, selfExe string, isAdminProtected func(string) bool) {
	if !elevated {
		if strings.TrimSpace(userTempDir) != "" {
			cleanupStalePartFilesInWithSelf(userTempDir, selfExe)
		}
		return
	}
	if strings.TrimSpace(elevInstallDir) == "" || isAdminProtected == nil {
		return
	}
	stagingDir := filepath.Join(elevInstallDir, ".staging")
	if isAdminProtected(stagingDir) {
		cleanupStalePartFilesInWithSelf(stagingDir, selfExe)
	}
}

func cleanupStalePartFilesIn(dir string) {
	selfExe, _ := os.Executable()
	cleanupStalePartFilesInWithSelf(dir, selfExe)
}

func cleanupStalePartFilesInWithSelf(dir, selfExe string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	selfAbs, selfResolved := normalizePathVariants(selfExe)
	cutoff := time.Now().Add(-10 * time.Minute)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !isUpdateTempArtifact(name) {
			continue
		}
		fullPath := filepath.Join(dir, name)
		if selfAbs != "" && pathsMatchNormalized(fullPath, selfAbs, selfResolved) {
			continue
		}
		st, err := entry.Info()
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		if st.ModTime().Before(cutoff) {
			_ = os.Remove(fullPath)
		}
	}
}

func isUpdateTempArtifact(name string) bool {
	lower := strings.ToLower(name)
	if !strings.HasPrefix(lower, "gravproxy-update-") {
		return false
	}
	return strings.HasSuffix(lower, ".exe.part") || strings.HasSuffix(lower, ".exe")
}

func normalizePathVariants(p string) (string, string) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", ""
	}
	abs := p
	if a, err := filepath.Abs(p); err == nil {
		abs = a
	}
	abs = filepath.Clean(abs)
	resolved := ""
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		resolved = filepath.Clean(r)
	}
	return abs, resolved
}

func pathsMatchNormalized(candidate, targetAbs, targetResolved string) bool {
	candAbs, candResolved := normalizePathVariants(candidate)
	if candAbs != "" && targetAbs != "" && strings.EqualFold(candAbs, targetAbs) {
		return true
	}
	if candResolved != "" && targetResolved != "" && strings.EqualFold(candResolved, targetResolved) {
		return true
	}
	return false
}

func DownloadAndVerify(ctx context.Context, info *ReleaseInfo, localProxyURL string, minSizeBytes int64, progressFn func(DownloadProgress)) (string, error) {
	return downloadAndVerifyWithOptions(ctx, info, localProxyURL, minSizeBytes, progressFn, downloadOptions{})
}

func downloadAndVerifyWithOptions(ctx context.Context, info *ReleaseInfo, localProxyURL string, minSizeBytes int64, progressFn func(DownloadProgress), opts downloadOptions) (string, error) {
	if info == nil || strings.TrimSpace(info.DownloadURL) == "" {
		return "", fmt.Errorf("empty download URL")
	}
	redirectValidateFn := opts.validateURLFn
	initialValidateFn := opts.validateInitialFn
	if redirectValidateFn == nil {
		redirectValidateFn = ValidateDownloadURL
		if initialValidateFn == nil {
			initialValidateFn = func(u string) error {
				return validateInitialDownloadURLForRepo(u, config.GitHubRepo)
			}
		}
	} else if initialValidateFn == nil {
		initialValidateFn = redirectValidateFn
	}
	if err := initialValidateFn(info.DownloadURL); err != nil {
		return "", err
	}
	expectedSHA, err := validateSHA256(info.ExpectedSHA256)
	if err != nil {
		return "", err
	}
	if minSizeBytes <= 0 {
		minSizeBytes = 1048576
	}
	tempDir := opts.tempDir
	if tempDir == "" {
		if patcher.IsProcessElevated() {
			preferredBase := ""
			if selfExe, exeErr := os.Executable(); exeErr == nil && selfExe != "" {
				preferredBase = filepath.Dir(selfExe)
			}
			stagingDir, sErr := patcher.EnsureAdminStagingDir(preferredBase)
			if sErr != nil {
				return "", fmt.Errorf("не удалось подготовить защищённый каталог обновления: %w", sErr)
			}
			tempDir = stagingDir
		} else {
			tempDir = os.TempDir()
		}
	}
	if !opts.skipCleanup {
		cleanupStalePartFilesIn(tempDir)
	}

	verifiedInfo := *info
	verifiedInfo.ExpectedSHA256 = expectedSHA

	safeVer := regexp.MustCompile(`[^0-9A-Za-z._-]`).ReplaceAllString(verifiedInfo.Version, "")
	if safeVer == "" {
		safeVer = "latest"
	}
	newPartPath := func() (string, error) {
		sfx, sErr := randomUpdateSuffix()
		if sErr != nil {
			return "", sErr
		}
		return filepath.Join(tempDir, fmt.Sprintf("GravProxy-update-%s-%s.exe.part", safeVer, sfx)), nil
	}
	finalSuffix, err := randomUpdateSuffix()
	if err != nil {
		return "", err
	}
	finalPath := filepath.Join(tempDir, fmt.Sprintf("GravProxy-update-%s-%s.exe", safeVer, finalSuffix))

	partPath, err := newPartPath()
	if err != nil {
		return "", err
	}

	proxyOpen := isProxyOpen(localProxyURL)
	var actualSHA string
	var hdr [2]byte
	var hdrLen int
	if proxyOpen {
		actualSHA, hdr, hdrLen, err = downloadChunkedWithValidators(ctx, verifiedInfo.DownloadURL, partPath, localProxyURL, false, nil, progressFn, initialValidateFn, redirectValidateFn, opts.rootCAs)
		if err != nil {
			_ = os.Remove(partPath)
			if ctx.Err() == nil {
				partPath, err = newPartPath()
				if err == nil {
					actualSHA, hdr, hdrLen, err = downloadChunkedWithValidators(ctx, verifiedInfo.DownloadURL, partPath, "", false, nil, progressFn, initialValidateFn, redirectValidateFn, opts.rootCAs)
				}
			}
		}
	} else {
		canSwitch := strings.TrimSpace(localProxyURL) != ""
		var switchFn func() bool
		if canSwitch {
			switchFn = func() bool { return isProxyOpen(localProxyURL) }
		}
		actualSHA, hdr, hdrLen, err = downloadChunkedWithValidators(ctx, verifiedInfo.DownloadURL, partPath, "", canSwitch, switchFn, progressFn, initialValidateFn, redirectValidateFn, opts.rootCAs)
		if err != nil {
			_ = os.Remove(partPath)
			if ctx.Err() == nil && isProxyOpen(localProxyURL) {
				partPath, err = newPartPath()
				if err == nil {
					actualSHA, hdr, hdrLen, err = downloadChunkedWithValidators(ctx, verifiedInfo.DownloadURL, partPath, localProxyURL, false, nil, progressFn, initialValidateFn, redirectValidateFn, opts.rootCAs)
				}
			}
		}
	}
	if err != nil {
		_ = os.Remove(partPath)
		return "", err
	}

	return finalizeDownloadedPart(partPath, finalPath, &verifiedInfo, minSizeBytes, actualSHA, hdr, hdrLen)
}

func finalizeDownloadedPart(partPath, finalPath string, info *ReleaseInfo, minSizeBytes int64, actualSHA string, hdr [2]byte, hdrLen int) (string, error) {
	if info == nil {
		_ = os.Remove(partPath)
		return "", fmt.Errorf("missing release info")
	}
	expectedSHA, err := validateSHA256(info.ExpectedSHA256)
	if err != nil {
		_ = os.Remove(partPath)
		return "", err
	}
	if hdrLen < 2 || hdr[0] != 'M' || hdr[1] != 'Z' {
		_ = os.Remove(partPath)
		return "", fmt.Errorf("скачанный файл не является PE/EXE")
	}
	if !strings.EqualFold(actualSHA, expectedSHA) {
		_ = os.Remove(partPath)
		return "", fmt.Errorf("несовпадение SHA-256 (%s)", actualSHA)
	}

	diskSHA, _, err := verifyDiskPEAndSHA256(partPath, minSizeBytes)
	if err != nil {
		_ = os.Remove(partPath)
		return "", err
	}
	if !strings.EqualFold(diskSHA, expectedSHA) {
		_ = os.Remove(partPath)
		return "", fmt.Errorf("несовпадение SHA-256 на диске (%s)", diskSHA)
	}

	if err := os.Rename(partPath, finalPath); err != nil {
		_ = os.Remove(partPath)
		return "", err
	}
	return finalPath, nil
}

var (
	errSlowDirect     = errors.New("слишком низкая скорость напрямую")
	slowCheckDelay    = 5 * time.Second
	slowCheckInterval = 5 * time.Second
	slowSwitchMinKBPS = 40.0
)

func newDownloadTransport(timeout time.Duration, proxyURL string, rootCAs *x509.CertPool) *http.Transport {
	tr := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ForceAttemptHTTP2:     true,
	}
	if rootCAs != nil {
		tr.TLSClientConfig = &tls.Config{RootCAs: rootCAs}
	}
	if proxyURL != "" {
		if pu, err := url.Parse(proxyURL); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	return tr
}

func downloadChunked(ctx context.Context, rawURL, destPath, proxyURL string, allowSlowSwitch bool, canSlowSwitch func() bool, progressFn func(DownloadProgress), validateURLFn func(string) error, rootCAs *x509.CertPool) (string, [2]byte, int, error) {
	initialFn := validateURLFn
	redirectFn := validateURLFn
	if redirectFn == nil {
		redirectFn = ValidateDownloadURL
		initialFn = func(u string) error {
			return validateInitialDownloadURLForRepo(u, config.GitHubRepo)
		}
	}
	return downloadChunkedWithValidators(ctx, rawURL, destPath, proxyURL, allowSlowSwitch, canSlowSwitch, progressFn, initialFn, redirectFn, rootCAs)
}

func downloadChunkedWithValidators(ctx context.Context, rawURL, destPath, proxyURL string, allowSlowSwitch bool, canSlowSwitch func() bool, progressFn func(DownloadProgress), initialValidateFn, redirectValidateFn func(string) error, rootCAs *x509.CertPool) (string, [2]byte, int, error) {
	var hdr [2]byte
	var hdrLen int
	if initialValidateFn == nil {
		initialValidateFn = func(u string) error {
			return validateInitialDownloadURLForRepo(u, config.GitHubRepo)
		}
	}
	if redirectValidateFn == nil {
		redirectValidateFn = ValidateDownloadURL
	}
	if err := initialValidateFn(rawURL); err != nil {
		return "", hdr, 0, err
	}
	routeName := "direct"
	timeout := 12 * time.Second
	if proxyURL != "" {
		routeName = "proxy"
		timeout = 15 * time.Second
	}
	tr := newDownloadTransport(timeout, proxyURL, rootCAs)
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport:     tr,
		CheckRedirect: newSafeCheckRedirect(redirectValidateFn),
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", hdr, 0, err
	}
	req.Header.Set("User-Agent", "GravProxy-Updater")

	resp, err := client.Do(req)
	if err != nil {
		return "", hdr, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", hdr, 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	maxBytes := maxUpdateBytesLimit
	if resp.ContentLength > maxBytes {
		return "", hdr, 0, fmt.Errorf("размер обновления (%d байт) превышает лимит (%d байт)", resp.ContentLength, maxBytes)
	}

	out, err := os.OpenFile(destPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return "", hdr, 0, err
	}
	defer out.Close()

	hasher := sha256.New()
	mw := io.MultiWriter(out, hasher)

	total := resp.ContentLength
	if total < 0 {
		total = 0
	}
	buf := make([]byte, 64*1024)
	start := time.Now()
	var lastEmit time.Time
	var lastSlowCheck time.Time
	var probeDuration time.Duration
	var readTotal int64
	var emittedFinal bool

	emitProgress := func(now time.Time, final bool) {
		if progressFn == nil {
			return
		}
		lastEmit = now
		elapsed := now.Sub(start) - probeDuration
		sec := elapsed.Seconds()
		if sec < 0.1 {
			sec = 0.1
		}
		pct := 0
		if total > 0 {
			pct = int((readTotal * 100) / total)
			if pct > 100 {
				pct = 100
			}
		} else if final && readTotal > 0 {
			pct = 100
		}
		progressFn(DownloadProgress{
			DownloadedBytes: readTotal,
			TotalBytes:      total,
			Percent:         pct,
			SpeedKBps:       int((float64(readTotal) / 1024.0) / sec),
			Route:           routeName,
		})
	}

	for {
		n, rErr := resp.Body.Read(buf)
		if n > 0 {
			if readTotal+int64(n) > maxBytes {
				return "", hdr, hdrLen, fmt.Errorf("размер обновления превышает лимит (%d байт)", maxBytes)
			}
			for i := 0; i < n && hdrLen < 2; i++ {
				hdr[hdrLen] = buf[i]
				hdrLen++
			}
			if _, wErr := mw.Write(buf[:n]); wErr != nil {
				return "", hdr, hdrLen, wErr
			}
			readTotal += int64(n)
			now := time.Now()
			// Exclude failed canSlowSwitch probe stalls so throughput reflects actual download speed.
			elapsed := now.Sub(start) - probeDuration
			if allowSlowSwitch && ctx.Err() == nil && elapsed >= slowCheckDelay && elapsed > 0 && (total == 0 || readTotal < total) && rErr != io.EOF {
				kbps := (float64(readTotal) / 1024.0) / elapsed.Seconds()
				if kbps < slowSwitchMinKBPS && (lastSlowCheck.IsZero() || now.Sub(lastSlowCheck) >= slowCheckInterval) {
					if canSlowSwitch == nil || canSlowSwitch() {
						return "", hdr, hdrLen, fmt.Errorf("%w (%d КБ/с)", errSlowDirect, int(kbps))
					}
					probeEnd := time.Now()
					probeDuration += probeEnd.Sub(now)
					lastSlowCheck = probeEnd
				}
			}
			if progressFn != nil && (lastEmit.IsZero() || time.Since(lastEmit) >= 200*time.Millisecond || rErr == io.EOF) {
				emitProgress(time.Now(), rErr == io.EOF)
				if rErr == io.EOF {
					emittedFinal = true
				}
			}
		}
		if rErr == io.EOF {
			if progressFn != nil && !emittedFinal {
				emitProgress(time.Now(), true)
			}
			break
		}
		if rErr != nil {
			return "", hdr, hdrLen, rErr
		}
	}
	if err := out.Sync(); err != nil {
		return "", hdr, hdrLen, err
	}
	return hex.EncodeToString(hasher.Sum(nil)), hdr, hdrLen, nil
}

func ApplyUpdateAndRestartVerified(downloadedExePath, expectedSHA256 string, forwardArgs ...string) error {
	return applyUpdateAndRestart(
		downloadedExePath,
		expectedSHA256,
		"",
		patcher.IsProcessElevated(),
		func(exePath string, args ...string) error {
			return exec.Command(exePath, args...).Start()
		},
		func(exePath string, args ...string) error {
			return patcher.StartProcessDeElevated(false, exePath, args...)
		},
		forwardArgs...,
	)
}

type daclResetOps struct {
	openHandle      func(path string) (windows.Handle, error)
	closeHandle     func(h windows.Handle) error
	getFileAttrs    func(h windows.Handle) (uint32, error)
	setSecurityInfo func(h windows.Handle, dacl *windows.ACL) error
}

func defaultDACLResetOps() daclResetOps {
	return daclResetOps{
		openHandle: func(path string) (windows.Handle, error) {
			p16, err := windows.UTF16PtrFromString(path)
			if err != nil {
				return 0, err
			}
			// READ_CONTROL + FILE_READ_ATTRIBUTES are needed alongside WRITE_DAC for GetFileInformationByHandle and UNPROTECTED_DACL inheritance propagation.
			return windows.CreateFile(
				p16,
				windows.WRITE_DAC|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
				windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
				nil,
				windows.OPEN_EXISTING,
				windows.FILE_FLAG_OPEN_REPARSE_POINT,
				0,
			)
		},
		closeHandle: windows.CloseHandle,
		getFileAttrs: func(h windows.Handle) (uint32, error) {
			var fi windows.ByHandleFileInformation
			if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
				return 0, err
			}
			return fi.FileAttributes, nil
		},
		setSecurityInfo: func(h windows.Handle, dacl *windows.ACL) error {
			return windows.SetSecurityInfo(
				h,
				windows.SE_FILE_OBJECT,
				windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION,
				nil,
				nil,
				dacl,
				nil,
			)
		},
	}
}

func resetFileDACLToInherit(path string) error {
	return resetFileDACLToInheritWith(path, defaultDACLResetOps())
}

func resetFileDACLToInheritWith(path string, ops daclResetOps) error {
	clean := filepath.Clean(strings.TrimSpace(path))
	if clean == "" || clean == "." {
		return fmt.Errorf("empty path for DACL reset")
	}
	h, err := ops.openHandle(clean)
	if err != nil {
		return err
	}
	defer ops.closeHandle(h)

	attrs, err := ops.getFileAttrs(h)
	if err != nil {
		return err
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("refusing to reset DACL on reparse point: %s", clean)
	}
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return fmt.Errorf("refusing to reset DACL on directory: %s", clean)
	}

	// Empty explicit DACL (not nil, which would create a world-writable NULL DACL) re-enables parent inheritance.
	sd, err := windows.SecurityDescriptorFromString("D:")
	if err != nil {
		return fmt.Errorf("create empty DACL: %w", err)
	}
	emptyDACL, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("extract empty DACL: %w", err)
	}
	if emptyDACL == nil {
		return fmt.Errorf("extract empty DACL: nil DACL")
	}
	err = ops.setSecurityInfo(h, emptyDACL)
	runtime.KeepAlive(sd)
	return err
}

func isStagingDirPath(filePath string) bool {
	return strings.EqualFold(filepath.Base(filepath.Dir(filePath)), ".staging")
}

func hasArgFold(args []string, target string) bool {
	for _, a := range args {
		if strings.EqualFold(strings.TrimSpace(a), target) {
			return true
		}
	}
	return false
}

type applyUpdateOps struct {
	isAdminProtected   func(string) bool
	setAdminFileDACL   func(string, bool) error
	resetDACL          func(string) error
	elevatedBinaryPath func() string
	moveFileEx         func(src, dst string, flags uint32) error
	startFn            func(string, ...string) error
	deElevatedStartFn  func(string, ...string) error
}

func defaultMoveFileEx(src, dst string, flags uint32) error {
	srcPtr, err := windows.UTF16PtrFromString(src)
	if err != nil {
		return err
	}
	dstPtr, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(srcPtr, dstPtr, flags)
}

func defaultApplyUpdateOps(startFn, deElevatedStartFn func(string, ...string) error) applyUpdateOps {
	return applyUpdateOps{
		isAdminProtected:   patcher.IsAdminProtectedPath,
		setAdminFileDACL:   patcher.SetAdminOnlyFileDACL,
		resetDACL:          resetFileDACLToInherit,
		elevatedBinaryPath: patcher.ElevatedBinaryPath,
		moveFileEx:         defaultMoveFileEx,
		startFn:            startFn,
		deElevatedStartFn:  deElevatedStartFn,
	}
}

func applyUpdateAndRestart(downloadedExePath, expectedSHA256, selfExe string, elevated bool, startFn func(string, ...string) error, deElevatedStartFn func(string, ...string) error, forwardArgs ...string) error {
	return applyUpdateAndRestartWith(downloadedExePath, expectedSHA256, selfExe, elevated, defaultApplyUpdateOps(startFn, deElevatedStartFn), forwardArgs...)
}

func applyUpdateAndRestartWith(downloadedExePath, expectedSHA256, selfExe string, elevated bool, ops applyUpdateOps, forwardArgs ...string) error {
	dlPath := filepath.Clean(strings.TrimSpace(downloadedExePath))
	if dlPath == "" || dlPath == "." {
		return fmt.Errorf("empty update executable path")
	}
	wantSHA, shaErr := validateSHA256(expectedSHA256)
	if shaErr != nil {
		return shaErr
	}
	if elevated && !ops.isAdminProtected(dlPath) {
		return fmt.Errorf("refusing to apply elevated update from non-admin-protected path: %s", dlPath)
	}
	diskSHA, _, err := verifyDiskPEAndSHA256(dlPath, 0)
	if err != nil {
		return err
	}
	if !strings.EqualFold(diskSHA, wantSHA) {
		return fmt.Errorf("несовпадение SHA-256 перед запуском обновления (%s)", diskSHA)
	}

	if selfExe == "" {
		var exeErr error
		selfExe, exeErr = os.Executable()
		if exeErr != nil {
			return exeErr
		}
	}
	oldPath := fmt.Sprintf("%s.old.%d", selfExe, os.Getpid())
	_ = os.Remove(oldPath)

	selfProtectedDir := ops.isAdminProtected(filepath.Dir(selfExe))
	selfProtected := selfProtectedDir || ops.isAdminProtected(selfExe)

	rollback := func(cause error) error {
		if rbErr := ops.moveFileEx(oldPath, selfExe, windows.MOVEFILE_REPLACE_EXISTING); rbErr != nil {
			return fmt.Errorf("%w; rollback failed: %w", cause, rbErr)
		}
		return cause
	}

	if err := ops.moveFileEx(selfExe, oldPath, windows.MOVEFILE_REPLACE_EXISTING); err != nil {
		if elevated || isStagingDirPath(dlPath) || selfProtected {
			return fmt.Errorf("не удалось заменить исполняемый файл %s: %w", selfExe, err)
		}
		if ops.startFn == nil {
			return fmt.Errorf("missing start callback")
		}
		return ops.startFn(dlPath, forwardArgs...)
	}
	if err := ops.moveFileEx(dlPath, selfExe, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_COPY_ALLOWED|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return rollback(err)
	}
	if elevated {
		// Same-volume move from .staging preserves its SY+BA DACL; set BU:RX in Program Files or inherit parent DACL elsewhere.
		var aclErr error
		if selfProtectedDir {
			aclErr = ops.setAdminFileDACL(selfExe, true)
		} else {
			aclErr = ops.resetDACL(selfExe)
		}
		if aclErr != nil {
			return rollback(fmt.Errorf("не удалось настроить права доступа к %s: %w", selfExe, aclErr))
		}
	}

	var startErr error
	if elevated && !selfProtectedDir {
		launchElevatedTray := false
		var elevBin string
		if hasArgFold(forwardArgs, "--tray") && ops.elevatedBinaryPath != nil {
			elevBin = strings.TrimSpace(ops.elevatedBinaryPath())
			if elevBin != "" && ops.isAdminProtected(elevBin) {
				if elevSHA, _, vErr := verifyDiskPEAndSHA256(elevBin, 0); vErr == nil && strings.EqualFold(elevSHA, wantSHA) {
					launchElevatedTray = true
				}
			}
		}
		if launchElevatedTray {
			if ops.startFn == nil {
				startErr = fmt.Errorf("missing start callback")
			} else {
				startErr = ops.startFn(elevBin, forwardArgs...)
			}
		} else if ops.deElevatedStartFn == nil {
			startErr = fmt.Errorf("refusing elevated restart from non-admin-protected path without de-elevation: %s", selfExe)
		} else {
			startErr = ops.deElevatedStartFn(selfExe, forwardArgs...)
		}
	} else if ops.startFn == nil {
		startErr = fmt.Errorf("missing start callback")
	} else {
		startErr = ops.startFn(selfExe, forwardArgs...)
	}

	if startErr != nil {
		if rbErr := ops.moveFileEx(oldPath, selfExe, windows.MOVEFILE_REPLACE_EXISTING); rbErr != nil {
			return fmt.Errorf("%w; rollback failed: %w", startErr, rbErr)
		}
		if elevated && selfProtectedDir {
			_ = ops.setAdminFileDACL(selfExe, true)
		}
		return startErr
	}
	return nil
}

func isProxyOpen(proxyURL string) bool {
	if strings.TrimSpace(proxyURL) == "" {
		return false
	}
	u, err := url.Parse(proxyURL)
	if err != nil || u.Host == "" {
		return false
	}
	c, err := net.DialTimeout("tcp", u.Host, 150*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}
