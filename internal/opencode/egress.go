package opencode

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
)

const EgressFileName = "opencode-egress.json"

var (
	egressSaveMu  sync.Mutex
	egressSaveSeq atomic.Uint64
)

type EgressLedger struct {
	Day          string           `json:"day"`
	BurnedNodes  map[string]int64 `json:"burnedNodes,omitempty"`
	BurnedBlocks map[string]int64 `json:"burnedBlocks,omitempty"`
	LastNodeKey  string           `json:"lastNodeKey,omitempty"`
	LastExitIP   string           `json:"lastExitIp,omitempty"`
}

type ExitProbe struct {
	IP         string
	Block      string
	OpenCodeOK bool
	LatencyMs  int64
	Err        string
}

func UTCDay(now time.Time) string {
	return now.UTC().Format("2006-01-02")
}

func NextResetUTC(now time.Time) time.Time {
	u := now.UTC()
	return time.Date(u.Year(), u.Month(), u.Day()+1, 0, 0, 0, 0, time.UTC)
}

func BlockKey(rawIP string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String() + "/32"
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
}

func newEmptyLedger(day string) EgressLedger {
	return EgressLedger{
		Day:          day,
		BurnedNodes:  make(map[string]int64),
		BurnedBlocks: make(map[string]int64),
	}
}

func LoadLedger(dataDir string, now time.Time) EgressLedger {
	egressSaveMu.Lock()
	defer egressSaveMu.Unlock()
	return loadLedgerUnlocked(dataDir, now)
}

func loadLedgerUnlocked(dataDir string, now time.Time) EgressLedger {
	today := UTCDay(now)
	out := newEmptyLedger(today)
	if strings.TrimSpace(dataDir) == "" {
		return out
	}
	raw, err := os.ReadFile(filepath.Join(dataDir, EgressFileName))
	if err != nil {
		return out
	}
	var loaded EgressLedger
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return out
	}
	if loaded.Day != today {
		return out
	}
	if loaded.BurnedNodes == nil {
		loaded.BurnedNodes = make(map[string]int64)
	}
	if loaded.BurnedBlocks == nil {
		loaded.BurnedBlocks = make(map[string]int64)
	}
	return loaded
}

func SaveLedger(dataDir string, ledger EgressLedger) error {
	egressSaveMu.Lock()
	defer egressSaveMu.Unlock()
	return saveLedgerUnlocked(dataDir, ledger)
}

func saveLedgerUnlocked(dataDir string, ledger EgressLedger) error {
	if strings.TrimSpace(dataDir) == "" {
		return fmt.Errorf("empty dataDir")
	}
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return err
	}
	if ledger.BurnedNodes == nil {
		ledger.BurnedNodes = make(map[string]int64)
	}
	if ledger.BurnedBlocks == nil {
		ledger.BurnedBlocks = make(map[string]int64)
	}
	data, err := json.MarshalIndent(ledger, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(dataDir, EgressFileName)
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	tmp := fmt.Sprintf("%s.tmp.%d.%d.%s", path, os.Getpid(), time.Now().UnixNano()+int64(egressSaveSeq.Add(1)), hex.EncodeToString(rnd[:]))
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmp)
		}
	}()
	if err := os.WriteFile(tmp, append(data, '\n'), 0644); err != nil {
		return err
	}
	tmpPtr, err := windows.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	dstPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(tmpPtr, dstPtr, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return err
	}
	keep = true
	return nil
}

func RecordBurned(dataDir string, now time.Time, nodeKey, exitIP string) (EgressLedger, error) {
	egressSaveMu.Lock()
	defer egressSaveMu.Unlock()
	ledger := loadLedgerUnlocked(dataDir, now)
	ts := now.UTC().Unix()
	if k := strings.TrimSpace(nodeKey); k != "" {
		ledger.BurnedNodes[k] = ts
		ledger.LastNodeKey = k
	}
	if blk := BlockKey(exitIP); blk != "" {
		ledger.BurnedBlocks[blk] = ts
		ledger.LastExitIP = strings.TrimSpace(exitIP)
	}
	return ledger, saveLedgerUnlocked(dataDir, ledger)
}

func RecordActiveExit(dataDir string, now time.Time, nodeKey, exitIP string) (EgressLedger, error) {
	egressSaveMu.Lock()
	defer egressSaveMu.Unlock()
	ledger := loadLedgerUnlocked(dataDir, now)
	if k := strings.TrimSpace(nodeKey); k != "" {
		ledger.LastNodeKey = k
	}
	if ip := strings.TrimSpace(exitIP); ip != "" {
		ledger.LastExitIP = ip
	}
	return ledger, saveLedgerUnlocked(dataDir, ledger)
}

func ClearLedger(dataDir string, now time.Time) error {
	return SaveLedger(dataDir, newEmptyLedger(UTCDay(now)))
}

func RemoveLedgerFile(dataDir string) {
	if strings.TrimSpace(dataDir) == "" {
		return
	}
	egressSaveMu.Lock()
	defer egressSaveMu.Unlock()
	_ = os.Remove(filepath.Join(dataDir, EgressFileName))
}

func IsBurned(ledger EgressLedger, nodeKey, exitIP string) bool {
	if k := strings.TrimSpace(nodeKey); k != "" {
		if _, ok := ledger.BurnedNodes[k]; ok {
			return true
		}
	}
	if blk := BlockKey(exitIP); blk != "" {
		if _, ok := ledger.BurnedBlocks[blk]; ok {
			return true
		}
	}
	return false
}

func ProbeExit(ctx context.Context, proxyPort int) ExitProbe {
	if ctx == nil {
		ctx = context.Background()
	}
	if proxyPort <= 0 || proxyPort > 65535 {
		return ExitProbe{Err: fmt.Sprintf("invalid proxy port: %d", proxyPort)}
	}
	proxyURL, err := url.Parse("http://127.0.0.1:" + strconv.Itoa(proxyPort))
	if err != nil {
		return ExitProbe{Err: err.Error()}
	}
	tr := &http.Transport{
		Proxy:               http.ProxyURL(proxyURL),
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 6 * time.Second,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   8 * time.Second,
	}

	start := time.Now()
	ip := fetchTraceIP(ctx, client)
	if ip == "" {
		ip = fetchIpifyIP(ctx, client)
	}
	ocOK, ocErr := checkOpenCodeSite(ctx, client)
	res := ExitProbe{
		IP:         ip,
		Block:      BlockKey(ip),
		OpenCodeOK: ocOK,
		LatencyMs:  time.Since(start).Milliseconds(),
		Err:        ocErr,
	}
	if res.IP == "" && res.Err == "" {
		res.Err = "failed to resolve exit IP"
	}
	return res
}

func fetchTraceIP(ctx context.Context, client *http.Client) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://cloudflare.com/cdn-cgi/trace", nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ip=") {
			cand := strings.TrimSpace(strings.TrimPrefix(line, "ip="))
			if addr, err := netip.ParseAddr(cand); err == nil {
				return addr.Unmap().String()
			}
		}
	}
	return ""
}

func fetchIpifyIP(ctx context.Context, client *http.Client) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api64.ipify.org", nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil {
		return ""
	}
	cand := strings.TrimSpace(string(body))
	if addr, err := netip.ParseAddr(cand); err == nil {
		return addr.Unmap().String()
	}
	return ""
}

func checkOpenCodeSite(ctx context.Context, client *http.Client) (bool, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://opencode.ai/", nil)
	if err != nil {
		return false, err.Error()
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, err.Error()
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4*1024))
	if resp.StatusCode >= 500 {
		return false, fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	return true, ""
}
