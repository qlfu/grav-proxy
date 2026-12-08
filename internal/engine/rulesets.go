package engine

import (
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/common/srs"
	sbrule "github.com/sagernet/sing-box/route/rule"
)

const (
	RuleSetRefilterDomains = "refilter-domains"
	RuleSetRefilterIPs     = "refilter-ips"
	RuleSetItdogRUInside   = "itdog-ru-inside"
	RuleSetGeoIPRU         = "geoip-ru"
	RuleSetGeositeRU       = "geosite-ru"

	RuleSetMaxAge = 24 * time.Hour

	minSRSSize                   = 16
	maxSRSValidationCacheEntries = 128
)

type srsValidationCacheEntry struct {
	size      int64
	mtimeNano int64
	maxSize   int64
	maxUncomp int64
	valid     bool
}

var (
	maxSRSSize             int64 = 16 * 1024 * 1024
	maxSRSUncompressedSize int64 = 128 * 1024 * 1024
	ruleSetsWriteSem             = make(chan struct{}, 1)
	renameFileFn                 = os.Rename
	validateSRSBytesFn           = ValidateSRSBytes

	srsValidationCacheMu sync.Mutex
	srsValidationCache   = make(map[string]srsValidationCacheEntry)
)

func invalidateSRSValidationCache(path string) {
	clean := filepath.Clean(path)
	srsValidationCacheMu.Lock()
	delete(srsValidationCache, clean)
	srsValidationCacheMu.Unlock()
}

func acquireRuleSetsWriteLock(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case ruleSetsWriteSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func releaseRuleSetsWriteLock() {
	<-ruleSetsWriteSem
}

func freshValidSRSStat(path string) (os.FileInfo, bool) {
	if !IsValidSRSFile(path) {
		return nil, false
	}
	st, err := os.Stat(path)
	if err != nil || time.Since(st.ModTime()) >= RuleSetMaxAge {
		return nil, false
	}
	return st, true
}

type RuleSetSpec struct {
	Tag      string
	FileName string
	URL      string
	Mode     string // "ru-blocked" | "global"
}

var BuiltinRuleSets = []RuleSetSpec{
	{
		Tag:      RuleSetRefilterDomains,
		FileName: "refilter-domains.srs",
		URL:      "https://github.com/1andrevich/Re-filter-lists/releases/latest/download/ruleset-domain-refilter_domains.srs",
		Mode:     "ru-blocked",
	},
	{
		Tag:      RuleSetRefilterIPs,
		FileName: "refilter-ips.srs",
		URL:      "https://github.com/1andrevich/Re-filter-lists/releases/latest/download/ruleset-ip-refilter_ipsum.srs",
		Mode:     "ru-blocked",
	},
	{
		Tag:      RuleSetItdogRUInside,
		FileName: "itdog-ru-inside.srs",
		URL:      "https://github.com/itdoginfo/allow-domains/releases/latest/download/russia_inside.srs",
		Mode:     "ru-blocked",
	},
	{
		Tag:      RuleSetGeositeRU,
		FileName: "geosite-ru.srs",
		URL:      "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ru.srs",
		Mode:     "global",
	},
	{
		Tag:      RuleSetGeoIPRU,
		FileName: "geoip-ru.srs",
		URL:      "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs",
		Mode:     "global",
	},
}

type RuleSetFileResult struct {
	Tag       string `json:"tag"`
	Path      string `json:"path"`
	SizeBytes int64  `json:"sizeBytes"`
	Updated   bool   `json:"updated"`
	Cached    bool   `json:"cached"`
	Error     string `json:"error,omitempty"`
}

type RuleSetSummary struct {
	Dir       string              `json:"dir"`
	Total     int                 `json:"total"`
	Ready     int                 `json:"ready"`
	Updated   int                 `json:"updated"`
	Files     []RuleSetFileResult `json:"files"`
	UpdatedAt string              `json:"updatedAt,omitempty"`
}

func RuleSetsDir(dataDir string) string {
	return filepath.Join(dataDir, "rulesets")
}

func ValidateSRSBytes(data []byte) error {
	if len(data) < minSRSSize {
		return fmt.Errorf("SRS file too small: %d bytes", len(data))
	}
	if int64(len(data)) > maxSRSSize {
		return fmt.Errorf("SRS file exceeds limit of %d bytes", maxSRSSize)
	}
	if data[0] != 'S' || data[1] != 'R' || data[2] != 'S' {
		return fmt.Errorf("invalid SRS magic header")
	}
	// srs.Read returns after the last rule without draining zlib to EOF, so verify full stream & Adler-32 trailer first.
	zr, err := zlib.NewReader(bytes.NewReader(data[4:]))
	if err != nil {
		return fmt.Errorf("invalid SRS zlib header: %w", err)
	}
	n, copyErr := io.Copy(io.Discard, io.LimitReader(zr, maxSRSUncompressedSize+1))
	closeErr := zr.Close()
	if copyErr != nil {
		return fmt.Errorf("invalid SRS zlib stream: %w", copyErr)
	}
	if n > maxSRSUncompressedSize {
		return fmt.Errorf("SRS uncompressed payload exceeds limit of %d bytes", maxSRSUncompressedSize)
	}
	if closeErr != nil {
		return fmt.Errorf("invalid SRS zlib trailer: %w", closeErr)
	}
	// Match sing-box LocalRuleSet.reloadFile: srs.Read(..., false) -> Upgrade -> NewHeadlessRule.
	ruleSet, err := srs.Read(bytes.NewReader(data), false)
	if err != nil {
		return fmt.Errorf("invalid SRS binary: %w", err)
	}
	plainRuleSet, err := ruleSet.Upgrade()
	if err != nil {
		return fmt.Errorf("unsupported SRS rule-set: %w", err)
	}
	for i, ruleOptions := range plainRuleSet.Rules {
		if _, err := sbrule.NewHeadlessRule(context.Background(), ruleOptions); err != nil {
			return fmt.Errorf("invalid SRS rule[%d]: %w", i, err)
		}
	}
	return nil
}

func IsValidSRSFile(path string) bool {
	clean := filepath.Clean(path)
	limit := maxSRSSize
	uncompLimit := maxSRSUncompressedSize

	st, err := os.Stat(clean)
	if err != nil {
		invalidateSRSValidationCache(clean)
		return false
	}
	if st.IsDir() || st.Size() < minSRSSize || st.Size() > limit {
		return false
	}
	size := st.Size()
	mtimeNano := st.ModTime().UnixNano()

	srsValidationCacheMu.Lock()
	if ent, ok := srsValidationCache[clean]; ok &&
		ent.size == size &&
		ent.mtimeNano == mtimeNano &&
		ent.maxSize == limit &&
		ent.maxUncomp == uncompLimit {
		srsValidationCacheMu.Unlock()
		return ent.valid
	}
	srsValidationCacheMu.Unlock()

	f, err := os.Open(clean)
	if err != nil {
		invalidateSRSValidationCache(clean)
		return false
	}
	defer f.Close()
	fst, err := f.Stat()
	if err != nil || fst.IsDir() || fst.Size() < minSRSSize || fst.Size() > limit {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return false
	}
	valid := validateSRSBytesFn(data) == nil

	srsValidationCacheMu.Lock()
	if _, exists := srsValidationCache[clean]; !exists && len(srsValidationCache) >= maxSRSValidationCacheEntries {
		clear(srsValidationCache)
	}
	srsValidationCache[clean] = srsValidationCacheEntry{
		size:      fst.Size(),
		mtimeNano: fst.ModTime().UnixNano(),
		maxSize:   limit,
		maxUncomp: uncompLimit,
		valid:     valid,
	}
	srsValidationCacheMu.Unlock()
	return valid
}

func AvailableRuleSets(dataDir string) map[string]string {
	out := make(map[string]string, len(BuiltinRuleSets))
	if strings.TrimSpace(dataDir) == "" {
		return out
	}
	dir := RuleSetsDir(dataDir)
	for _, spec := range BuiltinRuleSets {
		p := filepath.Join(dir, spec.FileName)
		if IsValidSRSFile(p) {
			out[spec.Tag] = p
		}
	}
	return out
}

func RuleSetsStatus(dataDir string) RuleSetSummary {
	dir := RuleSetsDir(dataDir)
	sum := RuleSetSummary{
		Dir:   dir,
		Total: len(BuiltinRuleSets),
		Files: make([]RuleSetFileResult, 0, len(BuiltinRuleSets)),
	}
	var newest time.Time
	for _, spec := range BuiltinRuleSets {
		p := filepath.Join(dir, spec.FileName)
		res := RuleSetFileResult{Tag: spec.Tag, Path: p}
		if IsValidSRSFile(p) {
			if st, err := os.Stat(p); err == nil {
				res.SizeBytes = st.Size()
				res.Cached = true
				sum.Ready++
				if st.ModTime().After(newest) {
					newest = st.ModTime()
				}
			}
		}
		sum.Files = append(sum.Files, res)
	}
	if !newest.IsZero() {
		sum.UpdatedAt = newest.Format("02.01 15:04")
	}
	return sum
}

func EnsureRuleSets(ctx context.Context, dataDir, proxyAddr string, force bool) RuleSetSummary {
	return ensureRuleSetsWithSpecs(ctx, dataDir, proxyAddr, force, BuiltinRuleSets)
}

func ensureRuleSetsWithSpecs(ctx context.Context, dataDir, proxyAddr string, force bool, specs []RuleSetSpec) RuleSetSummary {
	dir := RuleSetsDir(dataDir)
	results := make([]RuleSetFileResult, len(specs))
	if err := os.MkdirAll(dir, 0755); err != nil {
		for i, s := range specs {
			results[i] = RuleSetFileResult{
				Tag:   s.Tag,
				Path:  filepath.Join(dir, s.FileName),
				Error: fmt.Sprintf("create rulesets dir: %v", err),
			}
		}
		return RuleSetSummary{
			Dir:   dir,
			Total: len(specs),
			Files: results,
		}
	}

	proxyUp := isLocalProxyReachable(ctx, proxyAddr)

	var wg sync.WaitGroup
	for i, spec := range specs {
		wg.Add(1)
		go func(idx int, s RuleSetSpec) {
			defer wg.Done()
			dst := filepath.Join(dir, s.FileName)
			res := RuleSetFileResult{Tag: s.Tag, Path: dst}
			if !force {
				if st, ok := freshValidSRSStat(dst); ok {
					res.SizeBytes = st.Size()
					res.Cached = true
					results[idx] = res
					return
				}
			}
			data, err := fetchSRSBytes(ctx, s.URL, proxyAddr, proxyUp)
			if err == nil {
				if lockErr := acquireRuleSetsWriteLock(ctx); lockErr != nil {
					err = lockErr
				} else {
					if !force {
						if st, ok := freshValidSRSStat(dst); ok {
							releaseRuleSetsWriteLock()
							res.SizeBytes = st.Size()
							res.Cached = true
							results[idx] = res
							return
						}
					}
					err = writeAtomicallyWithRetryLocked(ctx, dst, data)
					releaseRuleSetsWriteLock()
				}
			}
			if err != nil {
				if IsValidSRSFile(dst) {
					if st, stErr := os.Stat(dst); stErr == nil {
						res.SizeBytes = st.Size()
						res.Cached = true
					}
				}
				res.Error = err.Error()
				results[idx] = res
				return
			}
			res.SizeBytes = int64(len(data))
			res.Updated = true
			res.Cached = true
			results[idx] = res
		}(i, spec)
	}
	wg.Wait()

	sum := RuleSetSummary{
		Dir:   dir,
		Total: len(specs),
		Files: results,
	}
	var newest time.Time
	for _, r := range results {
		if r.Cached || r.Updated {
			sum.Ready++
			if st, err := os.Stat(r.Path); err == nil && st.ModTime().After(newest) {
				newest = st.ModTime()
			}
		}
		if r.Updated {
			sum.Updated++
		}
	}
	if !newest.IsZero() {
		sum.UpdatedAt = newest.Format("02.01 15:04")
	}
	return sum
}

func isLocalProxyReachable(ctx context.Context, proxyAddr string) bool {
	if ctx.Err() != nil || strings.TrimSpace(proxyAddr) == "" {
		return false
	}
	u, err := url.Parse(proxyAddr)
	if err != nil || u.Host == "" {
		return false
	}
	d := net.Dialer{Timeout: 180 * time.Millisecond}
	c, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func fetchSRSBytes(ctx context.Context, rawURL, proxyAddr string, preferProxy bool) ([]byte, error) {
	tryFetch := func(useProxy string) ([]byte, error) {
		tr := &http.Transport{
			DisableKeepAlives:     true,
			ResponseHeaderTimeout: 12 * time.Second,
		}
		defer tr.CloseIdleConnections()
		if useProxy != "" {
			if pu, err := url.Parse(useProxy); err == nil {
				tr.Proxy = http.ProxyURL(pu)
			}
		}
		client := &http.Client{Transport: tr, Timeout: 25 * time.Second}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "GravProxy-RuleSets")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		limit := maxSRSSize
		if resp.ContentLength > limit {
			return nil, fmt.Errorf("SRS response exceeds limit: %d > %d bytes", resp.ContentLength, limit)
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > limit {
			return nil, fmt.Errorf("SRS response exceeds limit of %d bytes", limit)
		}
		if resp.ContentLength > 0 && int64(len(data)) != resp.ContentLength {
			return nil, fmt.Errorf("truncated SRS response: got %d of %d bytes", len(data), resp.ContentLength)
		}
		if err := ValidateSRSBytes(data); err != nil {
			return nil, err
		}
		return data, nil
	}

	var data []byte
	var err error
	if preferProxy && strings.TrimSpace(proxyAddr) != "" {
		data, err = tryFetch(proxyAddr)
		if err != nil && ctx.Err() == nil {
			data, err = tryFetch("")
		}
	} else {
		data, err = tryFetch("")
		if err != nil && ctx.Err() == nil && strings.TrimSpace(proxyAddr) != "" {
			data, err = tryFetch(proxyAddr)
		}
	}
	if err != nil {
		return nil, err
	}
	return data, nil
}

func downloadSRSFile(ctx context.Context, rawURL, dstPath, proxyAddr string, preferProxy bool) (int64, error) {
	data, err := fetchSRSBytes(ctx, rawURL, proxyAddr, preferProxy)
	if err != nil {
		return 0, err
	}
	if err := writeAtomicallyWithRetry(ctx, dstPath, data); err != nil {
		return 0, err
	}
	return int64(len(data)), nil
}

func isTransientRenameError(err error) bool {
	if err == nil {
		return false
	}
	if os.IsPermission(err) {
		return true
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		// Windows ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32), ERROR_LOCK_VIOLATION (33).
		return errno == 5 || errno == 32 || errno == 33
	}
	return false
}

func writeAtomicallyWithRetry(ctx context.Context, dstPath string, data []byte) error {
	if err := acquireRuleSetsWriteLock(ctx); err != nil {
		return err
	}
	defer releaseRuleSetsWriteLock()
	return writeAtomicallyWithRetryLocked(ctx, dstPath, data)
}

func writeAtomicallyWithRetryLocked(ctx context.Context, dstPath string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(dstPath), filepath.Base(dstPath)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return replaceFileWithRetry(ctx, tmpPath, dstPath)
}

func replaceFileWithRetry(ctx context.Context, tmpPath, dstPath string) error {
	backoffs := []time.Duration{25 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond, 200 * time.Millisecond}
	var lastErr error
	for attempt := 0; attempt <= len(backoffs); attempt++ {
		if err := renameFileFn(tmpPath, dstPath); err == nil {
			invalidateSRSValidationCache(dstPath)
			return nil
		} else {
			lastErr = err
			if attempt == len(backoffs) || !isTransientRenameError(err) {
				break
			}
		}
		timer := time.NewTimer(backoffs[attempt])
		select {
		case <-ctx.Done():
			timer.Stop()
			_ = os.Remove(tmpPath)
			return ctx.Err()
		case <-timer.C:
		}
	}
	_ = os.Remove(tmpPath)
	return lastErr
}
