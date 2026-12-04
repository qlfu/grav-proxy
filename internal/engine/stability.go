package engine

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/qlfu/grav-proxy/internal/happ"
)

const (
	StabilityFileName = "node-stability.json"
	StabilityCacheTTL = 24 * time.Hour
	DefaultIdleHold   = 68 * time.Second
)

type NodeStabilityState string

const (
	StabilityUnknown NodeStabilityState = "unknown"
	StabilityStable  NodeStabilityState = "stable"
	StabilityCut60s  NodeStabilityState = "cut60s"
)

type NodeStabilityRecord struct {
	Key         string             `json:"key"`
	State       NodeStabilityState `json:"state"`
	HoldMs      int64              `json:"holdMs"`
	RTT2Ms      int64              `json:"rtt2Ms,omitempty"`
	Detail      string             `json:"detail,omitempty"`
	CheckedAt   int64              `json:"checkedAt"`
	Country     string             `json:"country,omitempty"`
	GoogleClean bool               `json:"googleClean,omitempty"`
	GeminiClean bool               `json:"geminiClean,omitempty"`
	NotebookOk  bool               `json:"notebookOk,omitempty"`
	LatencyMs   int64              `json:"latencyMs,omitempty"`
}

var stabilityMu sync.Mutex

func StabilityKey(ep happ.Endpoint) string {
	srv := strings.ToLower(strings.TrimSpace(ep.Server))
	if srv != "" && ep.Port > 0 {
		return srv + ":" + strconv.Itoa(ep.Port)
	}
	return strings.TrimSpace(ep.Raw)
}

func stabilityRank(st NodeStabilityState) int {
	switch st {
	case StabilityStable:
		return 2
	case StabilityCut60s:
		return 0
	default:
		return 1
	}
}

func isStabilityFresh(rec NodeStabilityRecord, now time.Time) bool {
	if rec.CheckedAt <= 0 {
		return false
	}
	return now.Sub(time.Unix(rec.CheckedAt, 0)) <= StabilityCacheTTL
}

func LoadStabilityCache(dataDir string) map[string]NodeStabilityRecord {
	out := make(map[string]NodeStabilityRecord)
	if strings.TrimSpace(dataDir) == "" {
		return out
	}
	stabilityMu.Lock()
	raw, err := os.ReadFile(filepath.Join(dataDir, StabilityFileName))
	stabilityMu.Unlock()
	if err != nil || len(raw) == 0 {
		return out
	}
	var stored map[string]NodeStabilityRecord
	if err := json.Unmarshal(raw, &stored); err != nil {
		return out
	}
	now := time.Now()
	for k, rec := range stored {
		if !isStabilityFresh(rec, now) {
			continue
		}
		if rec.Key == "" {
			rec.Key = k
		}
		if rec.State == "" {
			rec.State = StabilityUnknown
		}
		out[k] = rec
	}
	return out
}

func MergeStabilityCache(dataDir string, updates []NodeStabilityRecord) (map[string]NodeStabilityRecord, error) {
	if strings.TrimSpace(dataDir) == "" {
		res := make(map[string]NodeStabilityRecord, len(updates))
		for _, u := range updates {
			if u.Key != "" {
				res[u.Key] = u
			}
		}
		return res, nil
	}

	stabilityMu.Lock()
	defer stabilityMu.Unlock()

	path := filepath.Join(dataDir, StabilityFileName)
	now := time.Now()
	cur := make(map[string]NodeStabilityRecord)
	if raw, err := os.ReadFile(path); err == nil && len(raw) > 0 {
		var parsed map[string]NodeStabilityRecord
		if json.Unmarshal(raw, &parsed) == nil {
			for k, rec := range parsed {
				if isStabilityFresh(rec, now) {
					cur[k] = rec
				}
			}
		}
	}

	for _, u := range updates {
		if u.Key == "" {
			continue
		}
		prev, hasPrev := cur[u.Key]
		merged := prev
		merged.Key = u.Key
		if u.State != "" && u.State != StabilityUnknown {
			merged.State = u.State
			merged.HoldMs = u.HoldMs
			merged.RTT2Ms = u.RTT2Ms
			merged.Detail = u.Detail
			if u.CheckedAt > 0 {
				merged.CheckedAt = u.CheckedAt
			} else {
				merged.CheckedAt = now.Unix()
			}
		} else if !hasPrev || merged.State == "" {
			merged.State = StabilityUnknown
			if merged.CheckedAt == 0 {
				merged.CheckedAt = now.Unix()
			}
		}
		if u.Country != "" {
			merged.Country = u.Country
		}
		if u.LatencyMs > 0 {
			merged.LatencyMs = u.LatencyMs
			merged.GoogleClean = u.GoogleClean
			merged.GeminiClean = u.GeminiClean
			merged.NotebookOk = u.NotebookOk
			if merged.CheckedAt == 0 {
				merged.CheckedAt = now.Unix()
			}
		}
		cur[u.Key] = merged
	}

	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return cur, err
	}
	data, err := json.MarshalIndent(cur, "", "  ")
	if err != nil {
		return cur, err
	}
	tmp := fmt.Sprintf("%s.tmp.%d", path, now.UnixNano())
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return cur, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(path)
		if err2 := os.Rename(tmp, path); err2 != nil {
			_ = os.Remove(tmp)
			return cur, err2
		}
	}
	return cur, nil
}

func OrderNodesByStability(nodes []happ.Endpoint, cache map[string]NodeStabilityRecord) []happ.Endpoint {
	out := make([]happ.Endpoint, len(nodes))
	copy(out, nodes)
	if len(cache) == 0 || len(out) < 2 {
		return out
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri := cache[StabilityKey(out[i])]
		rj := cache[StabilityKey(out[j])]
		si := stabilityRank(ri.State)
		sj := stabilityRank(rj.State)
		if si != sj {
			return si > sj
		}
		if ri.GoogleClean != rj.GoogleClean {
			return ri.GoogleClean
		}
		li, lj := ri.LatencyMs, rj.LatencyMs
		if li > 0 && lj > 0 && li != lj {
			return li < lj
		}
		return false
	})
	return out
}

func ApplyStabilityAndSort(results []VlessProbeResult, cache map[string]NodeStabilityRecord) {
	for i := range results {
		key := StabilityKey(results[i].Endpoint)
		if rec, ok := cache[key]; ok && rec.State != "" {
			results[i].Stability = rec.State
			results[i].HoldMs = rec.HoldMs
		} else if results[i].Stability == "" {
			results[i].Stability = StabilityUnknown
		}
	}
	sort.SliceStable(results, func(i, j int) bool {
		ci := cleanTier(results[i])
		cj := cleanTier(results[j])
		if ci != cj {
			return ci > cj
		}
		si := stabilityRank(results[i].Stability)
		sj := stabilityRank(results[j].Stability)
		if si != sj {
			return si > sj
		}
		ri := vlessProbeRank(results[i])
		rj := vlessProbeRank(results[j])
		if ri != rj {
			return ri > rj
		}
		li, lj := results[i].LatencyMs, results[j].LatencyMs
		if li > 0 && lj > 0 && li != lj {
			return li < lj
		}
		if li > 0 != (lj > 0) {
			return li > 0
		}
		return false
	})
}

func cleanTier(r VlessProbeResult) int {
	if r.GoogleClean {
		return 2
	}
	if r.Reachable {
		return 1
	}
	return 0
}

func ProbeIdleStability(
	ctx context.Context,
	nodes []happ.Endpoint,
	hold time.Duration,
	onProgress func(done, total int, rec NodeStabilityRecord),
) ([]NodeStabilityRecord, error) {
	return probeIdleStabilityTarget(ctx, nodes, "daily-cloudcode-pa.googleapis.com:443", false, hold, onProgress)
}

func probeIdleStabilityTarget(
	ctx context.Context,
	nodes []happ.Endpoint,
	targetAddr string,
	insecureSkipVerify bool,
	hold time.Duration,
	onProgress func(done, total int, rec NodeStabilityRecord),
) ([]NodeStabilityRecord, error) {
	if hold <= 0 {
		hold = DefaultIdleHold
	}
	var unique []happ.Endpoint
	seen := make(map[string]struct{}, len(nodes))
	for _, n := range nodes {
		if !happ.IsUsableNode(n) {
			continue
		}
		k := StabilityKey(n)
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		unique = append(unique, n)
	}
	if len(unique) == 0 {
		return nil, fmt.Errorf("нет пригодных узлов для проверки стабильности")
	}

	ports, err := ReserveLoopbackPorts(len(unique))
	if err != nil {
		return nil, err
	}

	type slot struct {
		idx  int
		ep   happ.Endpoint
		port int
	}
	var sbSlots, xrSlots []slot
	for i, ep := range unique {
		s := slot{idx: i, ep: ep, port: ports[i]}
		if NeedsXray(ep) {
			xrSlots = append(xrSlots, s)
		} else {
			sbSlots = append(sbSlots, s)
		}
	}

	var stops []func()
	defer func() {
		for _, fn := range stops {
			fn()
		}
	}()

	var readyPorts []int
	if len(sbSlots) > 0 {
		sbNodes := make([]happ.Endpoint, len(sbSlots))
		sbPorts := make([]int, len(sbSlots))
		for i, s := range sbSlots {
			sbNodes[i] = s.ep
			sbPorts[i] = s.port
		}
		stop, err := startSingBoxBatch(sbNodes, sbPorts)
		if err != nil {
			return nil, err
		}
		stops = append(stops, stop)
		readyPorts = append(readyPorts, sbPorts...)
	}
	if len(xrSlots) > 0 {
		xrNodes := make([]happ.Endpoint, len(xrSlots))
		xrPorts := make([]int, len(xrSlots))
		for i, s := range xrSlots {
			xrNodes[i] = s.ep
			xrPorts[i] = s.port
		}
		stop, err := startXrayBatch(xrNodes, xrPorts)
		if err != nil {
			return nil, err
		}
		stops = append(stops, stop)
		readyPorts = append(readyPorts, xrPorts...)
	}

	if err := waitPortsReady(ctx, readyPorts, 4*time.Second); err != nil {
		return nil, err
	}

	results := make([]NodeStabilityRecord, len(unique))
	var doneMu sync.Mutex
	doneCnt := 0
	var wg sync.WaitGroup
	for i, ep := range unique {
		wg.Add(1)
		go func(idx int, endpoint happ.Endpoint, port int) {
			defer wg.Done()
			rec := probeSingleIdleHold(ctx, fmt.Sprintf("127.0.0.1:%d", port), targetAddr, insecureSkipVerify, hold)
			rec.Key = StabilityKey(endpoint)
			results[idx] = rec
			if onProgress != nil {
				doneMu.Lock()
				doneCnt++
				curDone := doneCnt
				doneMu.Unlock()
				onProgress(curDone, len(unique), rec)
			}
		}(i, ep, ports[i])
	}
	wg.Wait()
	return results, nil
}

func ProbeProxyIdleStability(ctx context.Context, proxyAddr string, hold time.Duration) NodeStabilityRecord {
	if hold <= 0 {
		hold = DefaultIdleHold
	}
	return probeSingleIdleHold(ctx, proxyAddr, "daily-cloudcode-pa.googleapis.com:443", false, hold)
}

func probeSingleIdleHold(ctx context.Context, proxyAddr, targetAddr string, insecureSkipVerify bool, hold time.Duration) NodeStabilityRecord {
	now := time.Now().Unix()
	host, _, err := net.SplitHostPort(targetAddr)
	if err != nil {
		host = targetAddr
		targetAddr = net.JoinHostPort(host, "443")
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, 10*time.Second)
	conn, err := (&net.Dialer{Timeout: 8 * time.Second}).DialContext(dialCtx, "tcp", proxyAddr)
	dialCancel()
	if err != nil {
		return NodeStabilityRecord{State: StabilityUnknown, CheckedAt: now, Detail: "dial proxy: " + err.Error()}
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr); err != nil {
		return NodeStabilityRecord{State: StabilityUnknown, CheckedAt: now, Detail: "connect write: " + err.Error()}
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, " 200 ") {
		return NodeStabilityRecord{State: StabilityUnknown, CheckedAt: now, Detail: "connect rejected"}
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return NodeStabilityRecord{State: StabilityUnknown, CheckedAt: now, Detail: "connect header: " + err.Error()}
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	_ = conn.SetDeadline(time.Time{})

	tc := tls.Client(conn, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: insecureSkipVerify,
	})
	hsCtx, hsCancel := context.WithTimeout(ctx, 10*time.Second)
	err = tc.HandshakeContext(hsCtx)
	hsCancel()
	if err != nil {
		return NodeStabilityRecord{State: StabilityUnknown, CheckedAt: now, Detail: "tls: " + err.Error()}
	}

	_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n", host); err != nil {
		return NodeStabilityRecord{State: StabilityUnknown, CheckedAt: now, Detail: "req1 write: " + err.Error()}
	}
	tbr := bufio.NewReader(tc)
	resp, err := http.ReadResponse(tbr, nil)
	if err != nil {
		return NodeStabilityRecord{State: StabilityUnknown, CheckedAt: now, Detail: "req1 read: " + err.Error()}
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	_ = tc.SetDeadline(time.Time{})

	t0 := time.Now()
	type readEvent struct {
		n   int
		err error
		dt  time.Duration
	}
	evCh := make(chan readEvent, 1)
	go func() {
		buf := make([]byte, 32)
		n, rerr := tbr.Read(buf)
		evCh <- readEvent{n: n, err: rerr, dt: time.Since(t0)}
	}()

	timer := time.NewTimer(hold)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		_ = tc.Close()
		return NodeStabilityRecord{State: StabilityUnknown, CheckedAt: time.Now().Unix(), Detail: "cancelled"}
	case ev := <-evCh:
		return NodeStabilityRecord{
			State:     StabilityCut60s,
			HoldMs:    ev.dt.Milliseconds(),
			CheckedAt: time.Now().Unix(),
			Detail:    fmt.Sprintf("обрыв через %.0fs", ev.dt.Seconds()),
		}
	case <-timer.C:
	}

	t2 := time.Now()
	_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n", host); err != nil {
		return NodeStabilityRecord{
			State:     StabilityCut60s,
			HoldMs:    time.Since(t0).Milliseconds(),
			CheckedAt: time.Now().Unix(),
			Detail:    "закрыт при повторном запросе",
		}
	}

	select {
	case <-ctx.Done():
		_ = tc.Close()
		return NodeStabilityRecord{State: StabilityUnknown, CheckedAt: time.Now().Unix(), Detail: "cancelled"}
	case ev := <-evCh:
		rtt2 := time.Since(t2)
		if ev.n > 0 && ev.err == nil {
			return NodeStabilityRecord{
				State:     StabilityStable,
				HoldMs:    time.Since(t0).Milliseconds(),
				RTT2Ms:    rtt2.Milliseconds(),
				CheckedAt: time.Now().Unix(),
				Detail:    fmt.Sprintf("стабильный >%ds (%d ms)", int(hold.Seconds()), rtt2.Milliseconds()),
			}
		}
		return NodeStabilityRecord{
			State:     StabilityCut60s,
			HoldMs:    time.Since(t0).Milliseconds(),
			CheckedAt: time.Now().Unix(),
			Detail:    fmt.Sprintf("обрыв на проверке (%v)", ev.err),
		}
	}
}
