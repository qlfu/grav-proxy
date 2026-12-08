package engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/qlfu/grav-proxy/internal/happ"
)

const (
	relayQueryTimeout       = 3500 * time.Millisecond
	relayProbeTimeout       = 3000 * time.Millisecond
	relayCacheTTL           = 90 * time.Second
	relayNegCacheTTL        = 30 * time.Second
	maxRelayCacheEntries    = 2048
	maxRelayNegCacheEntries = 512
	relayRefreshCooldown    = 45 * time.Second
)

var errUpstreamNXDomain = errors.New("upstream DNS NXDOMAIN")

type dnsCacheEntry struct {
	ips     []net.IP
	expires time.Time
}

type tlsProbeFunc func(ctx context.Context, ip, sni string) (time.Duration, error)

type inflightCall struct {
	done chan struct{}
	ips  []net.IP
	err  error
}

type SmartDNSRelay struct {
	ep        happ.Endpoint
	pc        net.PacketConn
	srv       *dns.Server
	port      int
	ctx       context.Context
	cancel    context.CancelFunc
	closed    chan struct{}
	closeOnce sync.Once

	mu             sync.RWMutex
	upstreamIPs    []string
	pinnedUpstream string
	liveIPs        []string
	deadIPs        map[string]struct{}
	cache          map[string]dnsCacheEntry
	negCache       map[string]time.Time
	lastRefresh    time.Time

	refreshing atomic.Bool

	inflightMu sync.Mutex
	inflight   map[string]*inflightCall

	dohMu      sync.Mutex
	dohClients map[string]*http.Client

	tlsProbe        tlsProbeFunc
	resolveUpstream func(ctx context.Context, ep happ.Endpoint) ([]string, error)
	sysResolve      func(ctx context.Context, domain string) ([]net.IP, error)
}

func StartSmartDNSRelay(ctx context.Context, ep happ.Endpoint) (*SmartDNSRelay, error) {
	return startSmartDNSRelay(ctx, ep, probeTLSHTTP)
}

func startSmartDNSRelay(ctx context.Context, ep happ.Endpoint, probeFn tlsProbeFunc) (*SmartDNSRelay, error) {
	if ep.Kind != happ.KindSmartDNS {
		return nil, fmt.Errorf("expected SmartDNS endpoint, got %s", ep.Kind)
	}
	if ep.IsAuto {
		return nil, fmt.Errorf("smartdns://auto must be resolved before starting relay")
	}
	if probeFn == nil {
		probeFn = probeTLSHTTP
	}

	upstreamIPs, err := resolveUpstreamIPs(ctx, ep)
	if err != nil {
		return nil, err
	}

	relayCtx, relayCancel := context.WithCancel(context.Background())
	r := &SmartDNSRelay{
		ep:          ep,
		ctx:         relayCtx,
		cancel:      relayCancel,
		closed:      make(chan struct{}),
		upstreamIPs: upstreamIPs,
		deadIPs:     make(map[string]struct{}),
		cache:       make(map[string]dnsCacheEntry),
		negCache:    make(map[string]time.Time),
		inflight:    make(map[string]*inflightCall),
		dohClients:  make(map[string]*http.Client),
		tlsProbe:    probeFn,
	}

	pinned, _, err := r.raceUpstreamIPs(ctx, "daily-cloudcode-pa.googleapis.com")
	if err != nil {
		_ = r.Close()
		return nil, fmt.Errorf("upstream %s unreachable: %w", ep.Server, err)
	}
	r.mu.Lock()
	r.pinnedUpstream = pinned
	r.mu.Unlock()

	if err := r.probeSNIProxyPool(ctx); err != nil {
		_ = r.Close()
		return nil, err
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		_ = r.Close()
		return nil, err
	}
	r.pc = pc
	r.port = pc.LocalAddr().(*net.UDPAddr).Port

	started := make(chan struct{})
	srv := &dns.Server{
		PacketConn:        pc,
		Handler:           dns.HandlerFunc(r.handleDNS),
		NotifyStartedFunc: func() { close(started) },
	}
	r.srv = srv

	errCh := make(chan error, 1)
	go func() {
		if sErr := srv.ActivateAndServe(); sErr != nil {
			select {
			case <-r.closed:
			default:
				errCh <- sErr
			}
		}
	}()

	select {
	case <-started:
		return r, nil
	case sErr := <-errCh:
		_ = r.Close()
		return nil, sErr
	case <-ctx.Done():
		_ = r.Close()
		return nil, ctx.Err()
	}
}

func (r *SmartDNSRelay) Port() int {
	return r.port
}

func (r *SmartDNSRelay) LiveIPs() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, len(r.liveIPs))
	copy(out, r.liveIPs)
	return out
}

func (r *SmartDNSRelay) DeadIPCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.deadIPs)
}

func (r *SmartDNSRelay) Close() error {
	var err error
	r.closeOnce.Do(func() {
		if r.cancel != nil {
			r.cancel()
		}
		if r.closed != nil {
			close(r.closed)
		}
		if r.srv != nil {
			sCtx, sCancel := context.WithTimeout(context.Background(), 2*time.Second)
			err = r.srv.ShutdownContext(sCtx)
			sCancel()
		}
		if r.pc != nil {
			_ = r.pc.Close()
		}
		r.closeClients()
	})
	return err
}

func (r *SmartDNSRelay) closeClients() {
	r.dohMu.Lock()
	defer r.dohMu.Unlock()
	for k, c := range r.dohClients {
		if tr, ok := c.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
		delete(r.dohClients, k)
	}
}

func (r *SmartDNSRelay) pruneDoHClients(keepIPs []string) {
	keep := make(map[string]struct{}, len(keepIPs))
	for _, ip := range keepIPs {
		keep[ip] = struct{}{}
	}
	r.dohMu.Lock()
	defer r.dohMu.Unlock()
	for k, c := range r.dohClients {
		if _, ok := keep[k]; ok {
			continue
		}
		if tr, ok := c.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
		delete(r.dohClients, k)
	}
}

func resolveUpstreamIPs(ctx context.Context, ep happ.Endpoint) ([]string, error) {
	if ep.IsIP {
		trimmed := strings.Trim(strings.TrimSpace(ep.Server), "[]")
		if parsed := net.ParseIP(trimmed); parsed != nil {
			if v4 := parsed.To4(); v4 != nil {
				return []string{v4.String()}, nil
			}
			return []string{parsed.String()}, nil
		}
		return []string{trimmed}, nil
	}
	lCtx, cancel := context.WithTimeout(ctx, relayQueryTimeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(lCtx, "ip4", ep.Server)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", ep.Server, err)
	}
	seen := make(map[string]struct{}, len(ips))
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		v4 := ip.To4()
		if v4 == nil {
			continue
		}
		s := v4.String()
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no IPv4 addresses for %s", ep.Server)
	}
	return out, nil
}

func (r *SmartDNSRelay) raceUpstreamIPs(ctx context.Context, probeDomain string) (string, []net.IP, error) {
	r.mu.RLock()
	ips := append([]string(nil), r.upstreamIPs...)
	r.mu.RUnlock()
	if len(ips) == 0 {
		return "", nil, errors.New("no upstream IPs")
	}

	type raceHit struct {
		ip  string
		ans []net.IP
		err error
	}

	rCtx, cancel := context.WithTimeout(ctx, relayQueryTimeout)
	defer cancel()
	ch := make(chan raceHit, len(ips))
	for _, ip := range ips {
		go func(target string) {
			ans, err := r.queryUpstreamIP(rCtx, target, probeDomain)
			ch <- raceHit{ip: target, ans: ans, err: err}
		}(ip)
	}

	var firstErr error
	var nxIP string
	var noDataIP string
	for i := 0; i < len(ips); i++ {
		select {
		case res := <-ch:
			if res.err == nil && len(res.ans) > 0 {
				return res.ip, res.ans, nil
			}
			if res.err == nil {
				if noDataIP == "" {
					noDataIP = res.ip
				}
			} else if errors.Is(res.err, errUpstreamNXDomain) {
				if nxIP == "" {
					nxIP = res.ip
				}
			} else if firstErr == nil && res.err != nil {
				firstErr = res.err
			}
		case <-rCtx.Done():
			if noDataIP != "" {
				return noDataIP, nil, nil
			}
			if nxIP != "" {
				return nxIP, nil, errUpstreamNXDomain
			}
			if firstErr != nil {
				return "", nil, firstErr
			}
			return "", nil, rCtx.Err()
		}
	}
	if noDataIP != "" {
		return noDataIP, nil, nil
	}
	if nxIP != "" {
		return nxIP, nil, errUpstreamNXDomain
	}
	if firstErr == nil {
		firstErr = fmt.Errorf("no A records for %s", probeDomain)
	}
	return "", nil, firstErr
}

func (r *SmartDNSRelay) probeSNIProxyPool(ctx context.Context) error {
	probeDomains := []string{
		"daily-cloudcode-pa.googleapis.com",
		"cloudcode-pa.googleapis.com",
		"notebook.google.com",
		"api.anthropic.com",
	}

	r.mu.RLock()
	pinned := r.pinnedUpstream
	r.mu.RUnlock()
	if pinned == "" {
		return errors.New("no pinned SmartDNS upstream IP")
	}

	type domAns struct {
		domain string
		ips    []net.IP
	}
	domCh := make(chan domAns, len(probeDomains))
	for _, d := range probeDomains {
		go func(dom string) {
			qCtx, cancel := context.WithTimeout(ctx, relayQueryTimeout)
			defer cancel()
			ips, err := r.queryUpstreamIP(qCtx, pinned, dom)
			if err != nil {
				domCh <- domAns{domain: dom}
				return
			}
			domCh <- domAns{domain: dom, ips: ips}
		}(d)
	}

	// Prefer daily-cloudcode-pa.googleapis.com as SNI probe if returned on multiple domains.
	ipSNI := make(map[string]string)
	for i := 0; i < len(probeDomains); i++ {
		res := <-domCh
		for _, ip := range res.ips {
			v4 := ip.To4()
			if v4 == nil {
				continue
			}
			s := v4.String()
			prev, exists := ipSNI[s]
			if !exists || res.domain == "daily-cloudcode-pa.googleapis.com" {
				ipSNI[s] = res.domain
			} else if prev == "" {
				ipSNI[s] = res.domain
			}
		}
	}

	if len(ipSNI) == 0 {
		return errors.New("SmartDNS returned no IPv4 addresses for probe domains")
	}

	type ipCheck struct {
		ip  string
		lat time.Duration
		ok  bool
	}
	checkCh := make(chan ipCheck, len(ipSNI))
	for ip, sni := range ipSNI {
		go func(targetIP, targetSNI string) {
			pCtx, cancel := context.WithTimeout(ctx, relayProbeTimeout)
			defer cancel()
			lat, err := r.tlsProbe(pCtx, targetIP, targetSNI)
			checkCh <- ipCheck{ip: targetIP, lat: lat, ok: err == nil}
		}(ip, sni)
	}

	var liveHits []ipCheck
	dead := make(map[string]struct{})
	for i := 0; i < len(ipSNI); i++ {
		c := <-checkCh
		if c.ok {
			liveHits = append(liveHits, c)
		} else {
			dead[c.ip] = struct{}{}
		}
	}

	sort.SliceStable(liveHits, func(i, j int) bool {
		return liveHits[i].lat < liveHits[j].lat
	})

	live := make([]string, len(liveHits))
	for i, h := range liveHits {
		live[i] = h.ip
	}

	if len(live) == 0 {
		return fmt.Errorf("no reachable SmartDNS proxy IPs (checked %d)", len(ipSNI))
	}

	r.mu.Lock()
	r.liveIPs = live
	r.deadIPs = dead
	if len(dead) > 0 && len(r.cache) > 0 {
		for domain, ent := range r.cache {
			for _, ip := range ent.ips {
				if v4 := ip.To4(); v4 != nil {
					if _, isDead := dead[v4.String()]; isDead {
						delete(r.cache, domain)
						break
					}
				}
			}
		}
	}
	r.mu.Unlock()
	return nil
}

func (r *SmartDNSRelay) filterIPs(raw []net.IP) []net.IP {
	if len(raw) == 0 {
		return nil
	}

	r.mu.RLock()
	live := append([]string(nil), r.liveIPs...)
	dead := r.deadIPs
	rawList := make([]string, 0, len(raw))
	rawSet := make(map[string]struct{}, len(raw))
	for _, ip := range raw {
		v4 := ip.To4()
		if v4 == nil {
			continue
		}
		s := v4.String()
		if _, dup := rawSet[s]; !dup {
			rawSet[s] = struct{}{}
			rawList = append(rawList, s)
		}
	}
	var hasLive bool
	var nonDead []net.IP
	for _, s := range rawList {
		if _, isDead := dead[s]; isDead {
			continue
		}
		nonDead = append(nonDead, net.ParseIP(s).To4())
	}

	var matchedLive []net.IP
	for _, ls := range live {
		if _, ok := rawSet[ls]; ok {
			hasLive = true
			matchedLive = append(matchedLive, net.ParseIP(ls).To4())
		}
	}
	r.mu.RUnlock()

	if hasLive {
		return matchedLive
	}
	if len(nonDead) > 0 {
		return nonDead
	}
	if len(live) > 0 {
		out := make([]net.IP, len(live))
		for i, ls := range live {
			out[i] = net.ParseIP(ls).To4()
		}
		return out
	}
	return raw
}

func (r *SmartDNSRelay) handleDNS(w dns.ResponseWriter, req *dns.Msg) {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = false
	resp.RecursionAvailable = true

	if len(req.Question) == 0 {
		_ = w.WriteMsg(resp)
		return
	}

	q := req.Question[0]
	if q.Qtype == dns.TypeAAAA {
		_ = w.WriteMsg(resp)
		return
	}
	if q.Qtype != dns.TypeA {
		_ = w.WriteMsg(resp)
		return
	}

	domain := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	if domain == "" {
		_ = w.WriteMsg(resp)
		return
	}

	ips, err := r.lookupFilteredA(domain)
	if err != nil {
		if errors.Is(err, errUpstreamNXDomain) {
			resp.Rcode = dns.RcodeNameError
		} else {
			resp.Rcode = dns.RcodeServerFailure
		}
		_ = w.WriteMsg(resp)
		return
	}
	for _, ip := range ips {
		v4 := ip.To4()
		if v4 == nil {
			continue
		}
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{
				Name:   q.Name,
				Rrtype: dns.TypeA,
				Class:  dns.ClassINET,
				Ttl:    60,
			},
			A: v4,
		})
	}
	_ = w.WriteMsg(resp)
}

var smartDNSAIDomainSuffixes = []string{
	"googleapis.com",
	"google.com",
	"gstatic.com",
	"googleusercontent.com",
	"antigravity.google",
	"anthropic.com",
	"claude.ai",
	"claude.com",
	"v0.app",
	"v0.dev",
	"vercel.com",
	"opencode.ai",
	"openrouter.ai",
	"openai.com",
	"chatgpt.com",
}

func isSmartDNSAIDomain(domain string) bool {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	for _, sfx := range smartDNSAIDomainSuffixes {
		if d == sfx || strings.HasSuffix(d, "."+sfx) {
			return true
		}
	}
	return false
}

func (r *SmartDNSRelay) livePoolIPs() []net.IP {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.liveIPs) == 0 {
		return nil
	}
	out := make([]net.IP, 0, len(r.liveIPs))
	for _, s := range r.liveIPs {
		if ip := net.ParseIP(s); ip != nil && ip.To4() != nil {
			out = append(out, ip.To4())
		}
	}
	return out
}

func cloneIPs(in []net.IP) []net.IP {
	if len(in) == 0 {
		return nil
	}
	return append([]net.IP(nil), in...)
}

func (r *SmartDNSRelay) lookupFilteredA(domain string) ([]net.IP, error) {
	now := time.Now()
	var stale []net.IP
	r.mu.RLock()
	if ent, ok := r.cache[domain]; ok {
		if now.Before(ent.expires) {
			out := cloneIPs(ent.ips)
			r.mu.RUnlock()
			return out, nil
		}
		stale = cloneIPs(ent.ips)
	}
	if negExp, ok := r.negCache[domain]; ok && now.Before(negExp) {
		r.mu.RUnlock()
		return nil, errUpstreamNXDomain
	}
	pinned := r.pinnedUpstream
	r.mu.RUnlock()

	r.inflightMu.Lock()
	if r.inflight == nil {
		r.inflight = make(map[string]*inflightCall)
	}
	if call, ok := r.inflight[domain]; ok {
		r.inflightMu.Unlock()
		<-call.done
		return cloneIPs(call.ips), call.err
	}
	now = time.Now()
	r.mu.RLock()
	if ent, ok := r.cache[domain]; ok && now.Before(ent.expires) {
		out := cloneIPs(ent.ips)
		r.mu.RUnlock()
		r.inflightMu.Unlock()
		return out, nil
	}
	if negExp, ok := r.negCache[domain]; ok && now.Before(negExp) {
		r.mu.RUnlock()
		r.inflightMu.Unlock()
		return nil, errUpstreamNXDomain
	}
	r.mu.RUnlock()

	call := &inflightCall{done: make(chan struct{})}
	r.inflight[domain] = call
	r.inflightMu.Unlock()

	defer func() {
		r.inflightMu.Lock()
		delete(r.inflight, domain)
		r.inflightMu.Unlock()
		close(call.done)
	}()

	call.ips, call.err = r.fetchFilteredA(domain, stale, pinned)
	return cloneIPs(call.ips), call.err
}

func (r *SmartDNSRelay) fetchFilteredA(domain string, stale []net.IP, pinned string) ([]net.IP, error) {
	baseCtx := r.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(baseCtx, relayQueryTimeout+time.Second)
	defer cancel()

	var raw []net.IP
	var err error
	var upstreamOK bool
	if pinned != "" {
		raw, err = r.queryUpstreamIP(ctx, pinned, domain)
		if errors.Is(err, errUpstreamNXDomain) {
			r.putNegCache(domain)
			return nil, errUpstreamNXDomain
		}
		if err == nil {
			upstreamOK = true
		}
	}
	if err != nil || (pinned == "" && len(raw) == 0) {
		newPin, raced, rErr := r.raceUpstreamIPs(ctx, domain)
		if errors.Is(rErr, errUpstreamNXDomain) {
			if newPin != "" {
				r.mu.Lock()
				r.pinnedUpstream = newPin
				r.mu.Unlock()
			}
			r.putNegCache(domain)
			return nil, errUpstreamNXDomain
		}
		if rErr == nil {
			raw = raced
			err = nil
			upstreamOK = true
			if newPin != "" {
				r.mu.Lock()
				r.pinnedUpstream = newPin
				r.mu.Unlock()
			}
		} else if err == nil {
			err = rErr
		}
	}
	if len(raw) == 0 {
		if upstreamOK && err == nil {
			return nil, nil
		}
		r.triggerPoolRefresh()
		if len(stale) > 0 {
			if filtered := r.filterIPs(stale); len(filtered) > 0 {
				return filtered, nil
			}
		}
		if isSmartDNSAIDomain(domain) {
			if pool := r.livePoolIPs(); len(pool) > 0 {
				return pool, nil
			}
			if err == nil {
				err = errors.New("upstream DNS query failed")
			}
			return nil, err
		}
		sysFn := r.sysResolve
		if sysFn == nil {
			sysFn = func(sctx context.Context, d string) ([]net.IP, error) {
				return net.DefaultResolver.LookupIP(sctx, "ip4", d)
			}
		}
		if sysIPs, sErr := sysFn(ctx, domain); sErr == nil && len(sysIPs) > 0 {
			raw = sysIPs
		} else if err == nil && sErr != nil {
			err = sErr
		}
		if len(raw) == 0 {
			if err == nil {
				err = errors.New("upstream DNS query failed")
			}
			return nil, err
		}
		return r.filterIPs(raw), nil
	}

	filtered := r.filterIPs(raw)
	if len(filtered) > 0 {
		r.putCache(domain, filtered)
	}
	return filtered, nil
}

func (r *SmartDNSRelay) putCache(domain string, ips []net.IP) {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.cache[domain]; !exists && len(r.cache) >= maxRelayCacheEntries {
		for k, v := range r.cache {
			if !now.Before(v.expires) {
				delete(r.cache, k)
			}
		}
		for len(r.cache) >= maxRelayCacheEntries {
			var oldestKey string
			var oldestExp time.Time
			for k, v := range r.cache {
				if oldestKey == "" || v.expires.Before(oldestExp) {
					oldestKey = k
					oldestExp = v.expires
				}
			}
			if oldestKey == "" {
				break
			}
			delete(r.cache, oldestKey)
		}
	}
	if r.cache == nil {
		r.cache = make(map[string]dnsCacheEntry)
	}
	if r.negCache != nil {
		delete(r.negCache, domain)
	}
	r.cache[domain] = dnsCacheEntry{
		ips:     append([]net.IP(nil), ips...),
		expires: now.Add(relayCacheTTL),
	}
}

func (r *SmartDNSRelay) putNegCache(domain string) {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cache != nil {
		delete(r.cache, domain)
	}
	if r.negCache == nil {
		r.negCache = make(map[string]time.Time)
	}
	if _, exists := r.negCache[domain]; !exists && len(r.negCache) >= maxRelayNegCacheEntries {
		for k, exp := range r.negCache {
			if !now.Before(exp) {
				delete(r.negCache, k)
			}
		}
		for len(r.negCache) >= maxRelayNegCacheEntries {
			var oldestKey string
			var oldestExp time.Time
			for k, exp := range r.negCache {
				if oldestKey == "" || exp.Before(oldestExp) {
					oldestKey = k
					oldestExp = exp
				}
			}
			if oldestKey == "" {
				break
			}
			delete(r.negCache, oldestKey)
		}
	}
	r.negCache[domain] = now.Add(relayNegCacheTTL)
}

func (r *SmartDNSRelay) refreshUpstreamAndPool(ctx context.Context) error {
	resolveFn := r.resolveUpstream
	if resolveFn == nil {
		resolveFn = resolveUpstreamIPs
	}
	if newIPs, err := resolveFn(ctx, r.ep); err == nil && len(newIPs) > 0 {
		r.mu.Lock()
		r.upstreamIPs = append([]string(nil), newIPs...)
		r.mu.Unlock()
		r.pruneDoHClients(newIPs)
	}
	if newPin, _, err := r.raceUpstreamIPs(ctx, "daily-cloudcode-pa.googleapis.com"); err == nil && newPin != "" {
		r.mu.Lock()
		r.pinnedUpstream = newPin
		r.mu.Unlock()
	} else {
		r.mu.Lock()
		if len(r.upstreamIPs) > 0 {
			found := false
			for _, ip := range r.upstreamIPs {
				if ip == r.pinnedUpstream {
					found = true
					break
				}
			}
			if !found {
				r.pinnedUpstream = r.upstreamIPs[0]
			}
		}
		r.mu.Unlock()
	}
	return r.probeSNIProxyPool(ctx)
}

func (r *SmartDNSRelay) triggerPoolRefresh() {
	if r.ctx == nil || r.ctx.Err() != nil {
		return
	}
	r.mu.Lock()
	if !r.lastRefresh.IsZero() && time.Since(r.lastRefresh) < relayRefreshCooldown {
		r.mu.Unlock()
		return
	}
	if !r.refreshing.CompareAndSwap(false, true) {
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()

	go func() {
		defer r.refreshing.Store(false)
		pCtx, cancel := context.WithTimeout(r.ctx, 15*time.Second)
		defer cancel()
		if err := r.refreshUpstreamAndPool(pCtx); err == nil {
			r.mu.Lock()
			r.lastRefresh = time.Now()
			r.mu.Unlock()
		}
	}()
}

func (r *SmartDNSRelay) dotTLSConfig() *tls.Config {
	return &tls.Config{
		ServerName: strings.Trim(strings.TrimSpace(r.ep.Server), "[]"),
		MinVersion: tls.VersionTLS12,
	}
}

func (r *SmartDNSRelay) queryUpstreamIP(ctx context.Context, ip, domain string) ([]net.IP, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	msg.RecursionDesired = true

	var resp *dns.Msg
	var err error
	cleanIP := strings.Trim(strings.TrimSpace(ip), "[]")

	switch r.ep.DNSType {
	case "https":
		resp, err = r.queryDoH(ctx, cleanIP, msg)
	case "tls":
		port := r.ep.Port
		if port <= 0 {
			port = 853
		}
		c := &dns.Client{
			Net:       "tcp-tls",
			Timeout:   relayQueryTimeout,
			TLSConfig: r.dotTLSConfig(),
		}
		resp, _, err = c.ExchangeContext(ctx, msg, net.JoinHostPort(cleanIP, strconv.Itoa(port)))
	default:
		port := r.ep.Port
		if port <= 0 {
			port = 53
		}
		addr := net.JoinHostPort(cleanIP, strconv.Itoa(port))
		c := &dns.Client{
			Net:     "udp",
			Timeout: relayQueryTimeout,
		}
		resp, _, err = c.ExchangeContext(ctx, msg, addr)
		if resp != nil && resp.Truncated {
			tcpClient := &dns.Client{
				Net:     "tcp",
				Timeout: relayQueryTimeout,
			}
			resp, _, err = tcpClient.ExchangeContext(ctx, msg.Copy(), addr)
		}
	}

	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, errors.New("empty DNS response")
	}
	if resp.Rcode == dns.RcodeNameError {
		return nil, errUpstreamNXDomain
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("DNS rcode %s", dns.RcodeToString[resp.Rcode])
	}

	var ips []net.IP
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok && a.A != nil {
			if v4 := a.A.To4(); v4 != nil {
				ips = append(ips, v4)
			}
		}
	}
	return ips, nil
}

func (r *SmartDNSRelay) dohClientForIP(ip string) *http.Client {
	r.dohMu.Lock()
	defer r.dohMu.Unlock()
	if r.closed != nil {
		select {
		case <-r.closed:
			return nil
		default:
		}
	}
	if r.dohClients == nil {
		r.dohClients = make(map[string]*http.Client)
	}
	if c, ok := r.dohClients[ip]; ok {
		return c
	}
	port := r.ep.Port
	if port <= 0 {
		port = 443
	}
	targetAddr := net.JoinHostPort(strings.Trim(strings.TrimSpace(ip), "[]"), strconv.Itoa(port))
	serverName := strings.Trim(strings.TrimSpace(r.ep.Server), "[]")
	tr := &http.Transport{
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: relayQueryTimeout}).DialContext(dctx, "tcp", targetAddr)
		},
		TLSClientConfig: &tls.Config{
			ServerName: serverName,
			MinVersion: tls.VersionTLS12,
		},
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: relayQueryTimeout,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     30 * time.Second,
	}
	c := &http.Client{
		Transport: tr,
		Timeout:   relayQueryTimeout,
	}
	r.dohClients[ip] = c
	return c
}

func formatDoHEndpointURL(server string, port int, path string) string {
	if port <= 0 {
		port = 443
	}
	if path == "" {
		path = "/dns-query"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	host := strings.Trim(strings.TrimSpace(server), "[]")
	hostPart := host
	if port != 443 {
		hostPart = net.JoinHostPort(host, strconv.Itoa(port))
	} else if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() {
		hostPart = "[" + host + "]"
	}
	return fmt.Sprintf("https://%s%s", hostPart, path)
}

func (r *SmartDNSRelay) queryDoH(ctx context.Context, ip string, query *dns.Msg) (*dns.Msg, error) {
	wire, err := query.Pack()
	if err != nil {
		return nil, err
	}
	endpointURL := formatDoHEndpointURL(r.ep.Server, r.ep.Port, r.ep.Path)
	client := r.dohClientForIP(ip)
	if client == nil {
		return nil, errors.New("relay closed")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		// Fallback to RFC 8484 GET ?dns= for servers restricting POST.
		b64 := base64.RawURLEncoding.EncodeToString(wire)
		sep := "?"
		if strings.Contains(endpointURL, "?") {
			sep = "&"
		}
		getReq, gErr := http.NewRequestWithContext(ctx, http.MethodGet, endpointURL+sep+"dns="+b64, nil)
		if gErr == nil {
			getReq.Header.Set("Accept", "application/dns-message")
			if gResp, gDoErr := client.Do(getReq); gDoErr == nil {
				gBody, gReadErr := io.ReadAll(io.LimitReader(gResp.Body, 64*1024))
				_ = gResp.Body.Close()
				if gResp.StatusCode == http.StatusOK && gReadErr == nil {
					out := new(dns.Msg)
					if uErr := out.Unpack(gBody); uErr == nil {
						return out, nil
					}
				}
			}
		}
		return nil, fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}
	if readErr != nil {
		return nil, readErr
	}

	out := new(dns.Msg)
	if err := out.Unpack(body); err != nil {
		return nil, err
	}
	return out, nil
}

func probeTLSHTTP(ctx context.Context, ip, sni string) (time.Duration, error) {
	return probeTLSHTTPAddr(ctx, net.JoinHostPort(ip, "443"), sni, false)
}

func probeTLSHTTPAddr(ctx context.Context, addr, sni string, insecureSkipVerify bool) (time.Duration, error) {
	start := time.Now()
	d := &net.Dialer{Timeout: relayProbeTimeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return time.Since(start), err
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(relayProbeTimeout))
	}

	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         sni,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecureSkipVerify,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return time.Since(start), err
	}

	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
		_ = tlsConn.Close()
	})
	defer stop()

	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", sni)
	if _, err := tlsConn.Write([]byte(req)); err != nil {
		return time.Since(start), err
	}

	var buf [16]byte
	n, err := io.ReadAtLeast(tlsConn, buf[:], 5)
	if err != nil {
		return time.Since(start), err
	}
	if !bytes.HasPrefix(buf[:n], []byte("HTTP/")) {
		return time.Since(start), fmt.Errorf("unexpected TLS/HTTP banner: %q", string(buf[:n]))
	}
	return time.Since(start), nil
}
