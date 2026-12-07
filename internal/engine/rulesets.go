package engine

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	RuleSetRefilterDomains = "refilter-domains"
	RuleSetRefilterIPs     = "refilter-ips"
	RuleSetItdogRUInside   = "itdog-ru-inside"
	RuleSetGeoIPRU         = "geoip-ru"
	RuleSetGeositeRU       = "geosite-ru"

	RuleSetMaxAge = 24 * time.Hour
)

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

func IsValidSRSFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() < 16 {
		return false
	}
	var hdr [4]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return false
	}
	return hdr[0] == 'S' && hdr[1] == 'R' && hdr[2] == 'S'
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
	_ = os.MkdirAll(dir, 0755)

	results := make([]RuleSetFileResult, len(specs))
	proxyUp := isLocalProxyReachable(proxyAddr)

	var wg sync.WaitGroup
	for i, spec := range specs {
		wg.Add(1)
		go func(idx int, s RuleSetSpec) {
			defer wg.Done()
			dst := filepath.Join(dir, s.FileName)
			res := RuleSetFileResult{Tag: s.Tag, Path: dst}
			if !force && IsValidSRSFile(dst) {
				if st, err := os.Stat(dst); err == nil && time.Since(st.ModTime()) < RuleSetMaxAge {
					res.SizeBytes = st.Size()
					res.Cached = true
					results[idx] = res
					return
				}
			}
			sz, err := downloadSRSFile(ctx, s.URL, dst, proxyAddr, proxyUp)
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
			res.SizeBytes = sz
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
		}
		if r.Updated {
			sum.Updated++
		}
		if st, err := os.Stat(r.Path); err == nil && st.ModTime().After(newest) {
			newest = st.ModTime()
		}
	}
	if !newest.IsZero() {
		sum.UpdatedAt = newest.Format("02.01 15:04")
	}
	return sum
}

func isLocalProxyReachable(proxyAddr string) bool {
	if strings.TrimSpace(proxyAddr) == "" {
		return false
	}
	u, err := url.Parse(proxyAddr)
	if err != nil || u.Host == "" {
		return false
	}
	c, err := net.DialTimeout("tcp", u.Host, 180*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func downloadSRSFile(ctx context.Context, rawURL, dstPath, proxyAddr string, preferProxy bool) (int64, error) {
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
		data, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
		if err != nil {
			return nil, err
		}
		if len(data) < 16 || data[0] != 'S' || data[1] != 'R' || data[2] != 'S' {
			return nil, fmt.Errorf("invalid SRS binary header")
		}
		return data, nil
	}

	var data []byte
	var err error
	if preferProxy && strings.TrimSpace(proxyAddr) != "" {
		data, err = tryFetch(proxyAddr)
		if err != nil {
			data, err = tryFetch("")
		}
	} else {
		data, err = tryFetch("")
		if err != nil && strings.TrimSpace(proxyAddr) != "" {
			data, err = tryFetch(proxyAddr)
		}
	}
	if err != nil {
		return 0, err
	}

	tmp := fmt.Sprintf("%s.tmp.%d.%d", dstPath, os.Getpid(), time.Now().UnixNano())
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp, dstPath); err != nil {
		_ = os.Remove(dstPath)
		if err2 := os.Rename(tmp, dstPath); err2 != nil {
			_ = os.Remove(tmp)
			return 0, err2
		}
	}
	return int64(len(data)), nil
}
