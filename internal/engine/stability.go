package engine

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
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
	StabilityFileName  = "node-stability.json"
	StabilityCacheTTL  = 24 * time.Hour
	DefaultIdleHold    = 68 * time.Second
	stabilityBatchSize = 20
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
	srv := strings.ToLower(strings.Trim(strings.TrimSpace(ep.Server), "[]"))
	if srv == "" || ep.Port <= 0 {
		return strings.TrimSpace(ep.Raw)
	}
	kind := strings.ToLower(strings.TrimSpace(string(ep.Kind)))
	if kind == "" {
		kind = string(happ.KindVLESS)
	}
	hostPort := net.JoinHostPort(srv, strconv.Itoa(ep.Port))
	transport := strings.ToLower(strings.TrimSpace(ep.Transport))
	if transport == "" {
		switch ep.Kind {
		case happ.KindUpstream:
			transport = strings.ToLower(strings.TrimSpace(ep.Protocol))
		case happ.KindSmartDNS:
			transport = strings.ToLower(strings.TrimSpace(ep.DNSType))
		default:
			transport = "tcp"
		}
	}
	if transport == "splithttp" {
		transport = "xhttp"
	}
	security := strings.ToLower(strings.TrimSpace(ep.Security))
	pbk := strings.TrimRight(strings.TrimSpace(ep.PBK), "=")
	if security == "" && pbk != "" {
		security = "reality"
	}
	uid := strings.ToLower(strings.TrimSpace(ep.UUID))
	sni := strings.ToLower(strings.TrimSpace(ep.SNI))
	host := strings.ToLower(strings.TrimSpace(ep.Host))
	path := strings.TrimSpace(ep.Path)
	if path == "" && ep.ServiceName != "" {
		path = strings.TrimSpace(ep.ServiceName)
	}
	if path != "" && !strings.HasPrefix(path, "/") && transport != "grpc" {
		path = "/" + path
	}
	return strings.Join([]string{kind, hostPort, transport, security, pbk, uid, sni, host, path}, "|")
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

func SaveStabilityCache(dataDir string, cache map[string]NodeStabilityRecord) error {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	stabilityMu.Lock()
	defer stabilityMu.Unlock()
	return saveStabilityCacheLocked(dataDir, cache)
}

func saveStabilityCacheLocked(dataDir string, cache map[string]NodeStabilityRecord) error {
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cache, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dataDir, "node-stability-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	dstPath := filepath.Join(dataDir, StabilityFileName)
	backoffs := []time.Duration{
		15 * time.Millisecond,
		30 * time.Millisecond,
		60 * time.Millisecond,
		100 * time.Millisecond,
		150 * time.Millisecond,
	}
	var renameErr error
	for attempt := 0; attempt <= len(backoffs); attempt++ {
		renameErr = os.Rename(tmpPath, dstPath)
		if renameErr == nil {
			cleanupTmp = false
			return nil
		}
		if attempt < len(backoffs) {
			time.Sleep(backoffs[attempt])
		}
	}
	return renameErr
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

		isStabilityOnly := (u.State == StabilityStable || u.State == StabilityCut60s || (u.State == StabilityUnknown && u.Detail != "")) &&
			u.LatencyMs == 0 && u.Country == "" && !u.GoogleClean && !u.GeminiClean && !u.NotebookOk

		if u.State != "" && u.State != StabilityUnknown {
			merged.State = u.State
			merged.HoldMs = u.HoldMs
			merged.RTT2Ms = u.RTT2Ms
			merged.Detail = u.Detail
		} else if !hasPrev || merged.State == "" {
			merged.State = StabilityUnknown
		}
		if u.Country != "" {
			merged.Country = u.Country
		}
		if u.LatencyMs > 0 {
			merged.LatencyMs = u.LatencyMs
		}
		if !isStabilityOnly {
			merged.GoogleClean = u.GoogleClean
			merged.GeminiClean = u.GeminiClean
			merged.NotebookOk = u.NotebookOk
		}
		prevHasRealState := hasPrev && (prev.State == StabilityStable || prev.State == StabilityCut60s)
		if !(prevHasRealState && (u.State == "" || u.State == StabilityUnknown) && merged.CheckedAt > 0) {
			if u.CheckedAt > 0 {
				if u.CheckedAt > merged.CheckedAt {
					merged.CheckedAt = u.CheckedAt
				}
			} else {
				merged.CheckedAt = now.Unix()
			}
		}
		cur[u.Key] = merged
	}

	if err := saveStabilityCacheLocked(dataDir, cur); err != nil {
		return cur, err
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

type stabilityBatchRunner func(
	ctx context.Context,
	batch []happ.Endpoint,
	targetAddr string,
	insecureSkipVerify bool,
	hold time.Duration,
	report func(NodeStabilityRecord),
) ([]NodeStabilityRecord, error)

func validateStabilityNode(ep happ.Endpoint) error {
	ep = normalizeVLESSEndpoint(ep)
	srv := strings.TrimSpace(ep.Server)
	if srv == "" || ep.Port <= 0 || ep.Port > 65535 || strings.ContainsAny(srv, " /\\@?#") {
		return fmt.Errorf("invalid endpoint address %s:%d", ep.Server, ep.Port)
	}
	if NeedsXray(ep) {
		if _, err := BuildXrayConfig(ep, 28080, "none"); err != nil {
			return err
		}
		if net.ParseIP(srv) == nil {
			if _, err := buildXrayOutboundWithOpts(ep, "validate", "", "198.51.100.1"); err != nil {
				return err
			}
		}
		return nil
	}
	if err := validateSingBoxNode(ep); err != nil {
		return err
	}
	outMap := BuildOutboundMap(ep, "validate")
	if outMap == nil {
		return fmt.Errorf("unsupported endpoint kind: %s", ep.Kind)
	}
	outMap["domain_resolver"] = map[string]any{"server": "local-dns", "strategy": "ipv4_only"}
	cfgBytes, err := json.Marshal(map[string]any{
		"log": map[string]any{"level": "error"},
		"dns": map[string]any{
			"servers": []any{
				map[string]any{"tag": "local-dns", "type": "local"},
			},
			"final":    "local-dns",
			"strategy": "ipv4_only",
		},
		"inbounds":  []any{map[string]any{"type": "mixed", "tag": "in-0", "listen": "127.0.0.1", "listen_port": 28080}},
		"outbounds": []any{outMap, map[string]any{"type": "direct", "tag": "direct-out"}},
		"route": map[string]any{
			"auto_detect_interface": true,
			"rules":                 []any{map[string]any{"inbound": []string{"in-0"}, "outbound": "validate"}},
			"final":                 "direct-out",
		},
	})
	if err != nil {
		return err
	}
	_, _, err = ParseSingBoxOptions(cfgBytes)
	return err
}

func probeIdleStabilityTarget(
	ctx context.Context,
	nodes []happ.Endpoint,
	targetAddr string,
	insecureSkipVerify bool,
	hold time.Duration,
	onProgress func(done, total int, rec NodeStabilityRecord),
) ([]NodeStabilityRecord, error) {
	return probeIdleStabilityWithRunner(ctx, nodes, targetAddr, insecureSkipVerify, hold, onProgress, runStabilityBatch)
}

func probeIdleStabilityWithRunner(
	ctx context.Context,
	nodes []happ.Endpoint,
	targetAddr string,
	insecureSkipVerify bool,
	hold time.Duration,
	onProgress func(done, total int, rec NodeStabilityRecord),
	runner stabilityBatchRunner,
) ([]NodeStabilityRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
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
		if err := validateStabilityNode(n); err != nil {
			continue
		}
		seen[k] = struct{}{}
		unique = append(unique, n)
	}
	if len(unique) == 0 {
		return nil, fmt.Errorf("нет пригодных узлов для проверки стабильности")
	}

	total := len(unique)
	var progressMu sync.Mutex
	doneCnt := 0
	report := func(rec NodeStabilityRecord) {
		if onProgress == nil {
			return
		}
		progressMu.Lock()
		defer progressMu.Unlock()
		doneCnt++
		onProgress(doneCnt, total, rec)
	}

	results := make([]NodeStabilityRecord, 0, total)
	var firstErr error
	for start := 0; start < total; start += stabilityBatchSize {
		if ctx.Err() != nil {
			if firstErr == nil {
				firstErr = ctx.Err()
			}
			break
		}
		end := start + stabilityBatchSize
		if end > total {
			end = total
		}
		batch := unique[start:end]
		part, err := runner(ctx, batch, targetAddr, insecureSkipVerify, hold, report)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			if len(part) == 0 {
				now := time.Now().Unix()
				for _, ep := range batch {
					rec := NodeStabilityRecord{
						Key:       StabilityKey(ep),
						State:     StabilityUnknown,
						CheckedAt: now,
						Detail:    "batch init: " + err.Error(),
					}
					results = append(results, rec)
					report(rec)
				}
				continue
			}
		}
		results = append(results, part...)
	}
	if len(results) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return results, nil
}

type stabilityGroupStarter func(nodes []happ.Endpoint, ports []int) (func(), error)

type stabilitySingleProbeFunc func(ctx context.Context, proxyAddr, targetAddr string, insecureSkipVerify bool, hold time.Duration) NodeStabilityRecord

func startStabilityGroupWithRetry(nodes []happ.Endpoint, starter stabilityGroupStarter) ([]int, func(), error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		ports, err := ReserveLoopbackPorts(len(nodes))
		if err != nil {
			return nil, nil, err
		}
		stop, err := starter(nodes, ports)
		if err == nil {
			return ports, stop, nil
		}
		lastErr = err
		if attempt == 0 && isAddrInUseError(err) {
			continue
		}
		return nil, nil, err
	}
	return nil, nil, lastErr
}

func runStabilityBatch(
	ctx context.Context,
	batch []happ.Endpoint,
	targetAddr string,
	insecureSkipVerify bool,
	hold time.Duration,
	report func(NodeStabilityRecord),
) ([]NodeStabilityRecord, error) {
	xrStart := func(nodes []happ.Endpoint, ports []int) (func(), error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		bindIface, resolvedIPs := resolveXrayBatchTargets(ctx, nodes)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return startXrayBatchWithResolved(nodes, ports, bindIface, resolvedIPs, true)
	}
	return runStabilityBatchWithDeps(ctx, batch, targetAddr, insecureSkipVerify, hold, report, startSingBoxBatch, xrStart, probeSingleIdleHold)
}

func runStabilityBatchWithDeps(
	ctx context.Context,
	batch []happ.Endpoint,
	targetAddr string,
	insecureSkipVerify bool,
	hold time.Duration,
	report func(NodeStabilityRecord),
	sbStart stabilityGroupStarter,
	xrStart stabilityGroupStarter,
	probeFn stabilitySingleProbeFunc,
) ([]NodeStabilityRecord, error) {
	emit := func(rec NodeStabilityRecord) {
		if report != nil {
			report(rec)
		}
	}

	type slot struct {
		idx  int
		ep   happ.Endpoint
		port int
	}
	var sbSlots, xrSlots []slot
	for i, ep := range batch {
		s := slot{idx: i, ep: ep}
		if NeedsXray(ep) {
			xrSlots = append(xrSlots, s)
		} else {
			sbSlots = append(sbSlots, s)
		}
	}

	var stops []func()
	defer func() {
		for _, fn := range stops {
			if fn != nil {
				fn()
			}
		}
	}()

	results := make([]NodeStabilityRecord, len(batch))
	var activeSlots []slot
	var readyPorts []int
	var firstErr error

	startGroup := func(slots []slot, label string, starter stabilityGroupStarter) {
		if len(slots) == 0 {
			return
		}
		nodes := make([]happ.Endpoint, len(slots))
		for i, s := range slots {
			nodes[i] = s.ep
		}
		ports, stop, err := startStabilityGroupWithRetry(nodes, starter)
		if err == nil {
			stops = append(stops, stop)
			for i := range slots {
				slots[i].port = ports[i]
				readyPorts = append(readyPorts, ports[i])
				activeSlots = append(activeSlots, slots[i])
			}
			return
		}
		if len(slots) > 1 && ctx.Err() == nil {
			for _, s := range slots {
				if ctx.Err() != nil {
					rec := NodeStabilityRecord{
						Key:       StabilityKey(s.ep),
						State:     StabilityUnknown,
						CheckedAt: time.Now().Unix(),
						Detail:    "cancelled",
					}
					results[s.idx] = rec
					emit(rec)
					continue
				}
				p1, stop1, err1 := startStabilityGroupWithRetry([]happ.Endpoint{s.ep}, starter)
				if err1 != nil {
					if firstErr == nil {
						firstErr = err1
					}
					rec := NodeStabilityRecord{
						Key:       StabilityKey(s.ep),
						State:     StabilityUnknown,
						CheckedAt: time.Now().Unix(),
						Detail:    label + " init: " + err1.Error(),
					}
					results[s.idx] = rec
					emit(rec)
					continue
				}
				stops = append(stops, stop1)
				s.port = p1[0]
				readyPorts = append(readyPorts, p1[0])
				activeSlots = append(activeSlots, s)
			}
			return
		}
		if firstErr == nil {
			firstErr = err
		}
		now := time.Now().Unix()
		for _, s := range slots {
			rec := NodeStabilityRecord{
				Key:       StabilityKey(s.ep),
				State:     StabilityUnknown,
				CheckedAt: now,
				Detail:    label + " init: " + err.Error(),
			}
			results[s.idx] = rec
			emit(rec)
		}
	}

	startGroup(sbSlots, "sing-box", sbStart)
	startGroup(xrSlots, "xray", xrStart)

	if len(activeSlots) == 0 {
		return results, firstErr
	}

	if err := waitPortsReady(ctx, readyPorts, 4*time.Second); err != nil {
		now := time.Now().Unix()
		for _, s := range activeSlots {
			rec := NodeStabilityRecord{
				Key:       StabilityKey(s.ep),
				State:     StabilityUnknown,
				CheckedAt: now,
				Detail:    "ports wait: " + err.Error(),
			}
			results[s.idx] = rec
			emit(rec)
		}
		return results, err
	}

	var wg sync.WaitGroup
	for _, s := range activeSlots {
		wg.Add(1)
		go func(sl slot) {
			defer wg.Done()
			rec := probeFn(ctx, fmt.Sprintf("127.0.0.1:%d", sl.port), targetAddr, insecureSkipVerify, hold)
			rec.Key = StabilityKey(sl.ep)
			results[sl.idx] = rec
			emit(rec)
		}(s)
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

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func isValidProbeRead(n int, err error) bool {
	return n > 0 && (err == nil || errors.Is(err, io.EOF))
}

func headerHasToken(values []string, token string) bool {
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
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

	stopClose := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
		_ = conn.Close()
	})
	defer stopClose()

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

	var tlsBase net.Conn = conn
	if br.Buffered() > 0 {
		tlsBase = &bufferedConn{Conn: conn, r: br}
	}
	tc := tls.Client(tlsBase, &tls.Config{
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
	_, copyErr := io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if copyErr != nil {
		return NodeStabilityRecord{State: StabilityUnknown, CheckedAt: time.Now().Unix(), Detail: "req1 body: " + copyErr.Error()}
	}
	_ = tc.SetDeadline(time.Time{})

	if resp.Close || headerHasToken(resp.Header.Values("Connection"), "close") {
		return NodeStabilityRecord{
			State:     StabilityUnknown,
			CheckedAt: time.Now().Unix(),
			Detail:    "target sent Connection: close",
		}
	}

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
		if ctx.Err() != nil {
			return NodeStabilityRecord{State: StabilityUnknown, CheckedAt: time.Now().Unix(), Detail: "cancelled"}
		}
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
		if ctx.Err() != nil {
			return NodeStabilityRecord{State: StabilityUnknown, CheckedAt: time.Now().Unix(), Detail: "cancelled"}
		}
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
		if ctx.Err() != nil {
			return NodeStabilityRecord{State: StabilityUnknown, CheckedAt: time.Now().Unix(), Detail: "cancelled"}
		}
		rtt2 := time.Since(t2)
		if isValidProbeRead(ev.n, ev.err) {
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
