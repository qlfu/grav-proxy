package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	sbdns "github.com/sagernet/sing-box/dns"
	sbtransport "github.com/sagernet/sing-box/dns/transport"
	sblocal "github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/option"
	sbdirect "github.com/sagernet/sing-box/protocol/direct"
	sbhttp "github.com/sagernet/sing-box/protocol/http"
	sbmixed "github.com/sagernet/sing-box/protocol/mixed"
	sbsocks "github.com/sagernet/sing-box/protocol/socks"
	sbtun "github.com/sagernet/sing-box/protocol/tun"
	sbvless "github.com/sagernet/sing-box/protocol/vless"
	xraycore "github.com/xtls/xray-core/core"

	"github.com/qlfu/grav-proxy/internal/happ"
)

func BuildConfigJSON(ep happ.Endpoint, listenPort int, logLevel string) ([]byte, error) {
	return BuildConfigJSONWithLocalDNS(ep, listenPort, 0, logLevel)
}

func BuildConfigJSONWithLocalDNS(ep happ.Endpoint, listenPort int, localDNSPort int, logLevel string) ([]byte, error) {
	if logLevel == "" {
		logLevel = "warn"
	}
	if listenPort <= 0 || listenPort > 65535 {
		listenPort = 28080
	}

	if ep.Kind == happ.KindDirect {
		cfg := map[string]any{
			"log": map[string]any{"level": logLevel, "timestamp": true},
			"dns": map[string]any{
				"servers":  []any{map[string]any{"tag": "local-dns", "type": "local"}},
				"final":    "local-dns",
				"strategy": "ipv4_only",
			},
			"inbounds": []any{
				map[string]any{
					"type":        "mixed",
					"tag":         "ag-in",
					"listen":      "127.0.0.1",
					"listen_port": listenPort,
				},
			},
			"outbounds": []any{
				map[string]any{
					"type":                    "direct",
					"tag":                     "direct-out",
					"tcp_keep_alive":          "15s",
					"tcp_keep_alive_interval": "10s",
					"domain_resolver":         map[string]any{"server": "local-dns", "strategy": "ipv4_only"},
				},
			},
			"route": map[string]any{
				"default_domain_resolver": "local-dns",
				"final":                   "direct-out",
			},
		}
		return json.MarshalIndent(cfg, "", "  ")
	}

	if ep.Kind == happ.KindSmartDNS {
		if ep.IsAuto {
			return nil, fmt.Errorf("smartdns://auto must be resolved before building config")
		}
		var servers []any
		if localDNSPort > 0 {
			servers = []any{
				map[string]any{
					"tag":         "smartdns",
					"type":        "udp",
					"server":      "127.0.0.1",
					"server_port": localDNSPort,
				},
			}
		} else {
			sdns := map[string]any{
				"tag":         "smartdns",
				"type":        ep.DNSType,
				"server":      ep.Server,
				"server_port": ep.Port,
			}
			if ep.DNSType == "https" {
				path := ep.Path
				if path == "" {
					path = "/dns-query"
				}
				sdns["path"] = path
			}
			if !ep.IsIP {
				sdns["domain_resolver"] = "bootstrap"
			}
			servers = []any{
				map[string]any{"tag": "bootstrap", "type": "local"},
				sdns,
			}
		}
		cfg := map[string]any{
			"log": map[string]any{"level": logLevel, "timestamp": true},
			"dns": map[string]any{
				"servers":  servers,
				"final":    "smartdns",
				"strategy": "ipv4_only",
			},
			"inbounds": []any{
				map[string]any{
					"type":        "mixed",
					"tag":         "ag-in",
					"listen":      "127.0.0.1",
					"listen_port": listenPort,
				},
			},
			"outbounds": []any{
				map[string]any{
					"type":                    "direct",
					"tag":                     "vps-out",
					"tcp_keep_alive":          "15s",
					"tcp_keep_alive_interval": "10s",
					"domain_resolver":         map[string]any{"server": "smartdns", "strategy": "ipv4_only"},
				},
				map[string]any{
					"type":                    "direct",
					"tag":                     "direct-out",
					"tcp_keep_alive":          "15s",
					"tcp_keep_alive_interval": "10s",
				},
			},
			"route": map[string]any{
				"default_domain_resolver": "smartdns",
				"rules": []any{
					map[string]any{"domain_suffix": []string{"localhost", "local", "lan"}, "outbound": "direct-out"},
					map[string]any{"ip_cidr": privateCIDRs(), "outbound": "direct-out"},
				},
				"final": "vps-out",
			},
		}
		return json.MarshalIndent(cfg, "", "  ")
	}

	out := BuildOutboundMap(ep, "vps-out")
	if out == nil {
		return nil, fmt.Errorf("unsupported endpoint kind: %s", ep.Kind)
	}
	out["domain_resolver"] = map[string]any{"server": "local-dns", "strategy": "ipv4_only"}
	cfg := map[string]any{
		"log": map[string]any{"level": logLevel, "timestamp": true},
		"dns": map[string]any{
			"servers": []any{
				map[string]any{"tag": "local-dns", "type": "local"},
			},
			"final":    "local-dns",
			"strategy": "ipv4_only",
		},
		"inbounds": []any{
			map[string]any{
				"type":        "mixed",
				"tag":         "ag-in",
				"listen":      "127.0.0.1",
				"listen_port": listenPort,
			},
		},
		"outbounds": []any{
			out,
			map[string]any{
				"type":                    "direct",
				"tag":                     "direct-out",
				"tcp_keep_alive":          "15s",
				"tcp_keep_alive_interval": "10s",
			},
		},
		"route": map[string]any{
			"rules": []any{
				map[string]any{"domain_suffix": []string{"localhost", "local", "lan"}, "outbound": "direct-out"},
				map[string]any{"ip_cidr": privateCIDRs(), "outbound": "direct-out"},
			},
			"final": "vps-out",
		},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

func BuildOutboundMap(ep happ.Endpoint, tag string) map[string]any {
	if ep.Kind == happ.KindUpstream {
		out := map[string]any{
			"type":                    ep.Protocol,
			"tag":                     tag,
			"server":                  ep.Server,
			"server_port":             ep.Port,
			"tcp_keep_alive":          "15s",
			"tcp_keep_alive_interval": "10s",
		}
		if ep.Protocol == "socks" {
			out["version"] = "5"
		}
		if ep.Username != "" {
			out["username"] = ep.Username
		}
		if ep.Password != "" {
			out["password"] = ep.Password
		}
		return out
	}
	if ep.Kind != happ.KindVLESS {
		return nil
	}

	out := map[string]any{
		"type":                    "vless",
		"tag":                     tag,
		"server":                  ep.Server,
		"server_port":             ep.Port,
		"uuid":                    ep.UUID,
		"tcp_keep_alive":          "15s",
		"tcp_keep_alive_interval": "10s",
	}
	if ep.Flow != "" {
		out["flow"] = ep.Flow
	}
	if ep.Security == "reality" || ep.Security == "tls" || ep.PBK != "" {
		sni, fp := resolveTLSParams(ep)
		tlsObj := map[string]any{
			"enabled":     true,
			"server_name": sni,
			"utls": map[string]any{
				"enabled":     true,
				"fingerprint": fp,
			},
		}
		if ep.Security == "reality" || ep.PBK != "" {
			tlsObj["reality"] = map[string]any{
				"enabled":    true,
				"public_key": ep.PBK,
				"short_id":   ep.SID,
			}
		} else if alpns := parseALPNList(ep.ALPN); len(alpns) > 0 {
			tlsObj["alpn"] = alpns
		}
		out["tls"] = tlsObj
	}

	switch ep.Transport {
	case "grpc":
		out["transport"] = map[string]any{
			"type":         "grpc",
			"service_name": ep.ServiceName,
			"idle_timeout": "15s",
			"ping_timeout": "15s",
		}
	case "ws":
		ws := map[string]any{
			"type": "ws",
			"path": defaultSlash(ep.Path),
		}
		if ep.Host != "" {
			ws["headers"] = map[string]any{"Host": ep.Host}
		}
		out["transport"] = ws
	case "httpupgrade":
		hu := map[string]any{
			"type": "httpupgrade",
			"path": defaultSlash(ep.Path),
		}
		if ep.Host != "" {
			hu["host"] = ep.Host
		}
		out["transport"] = hu
	case "http", "h2":
		h2 := map[string]any{
			"type":         "http",
			"path":         defaultSlash(ep.Path),
			"idle_timeout": "15s",
			"ping_timeout": "15s",
		}
		if ep.Host != "" {
			h2["host"] = []string{ep.Host}
		}
		out["transport"] = h2
	}
	return out
}

func defaultSlash(p string) string {
	if p == "" {
		return "/"
	}
	return p
}

func privateCIDRs() []string {
	return []string{
		"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
		"169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
	}
}

func resolveTLSParams(ep happ.Endpoint) (sni, fp string) {
	sni = ep.SNI
	if sni == "" {
		sni = ep.Server
	}
	fp = ep.FP
	if fp == "" {
		fp = "chrome"
	}
	return sni, fp
}

func parseALPNList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func newProxyTransport(proxyAddr string) (*http.Transport, error) {
	pURL, err := url.Parse(proxyAddr)
	if err != nil {
		return nil, err
	}
	return &http.Transport{
		Proxy:             http.ProxyURL(pURL),
		DisableKeepAlives: true,
	}, nil
}

func minimalSingBoxContext(ctx context.Context) context.Context {
	inReg := inbound.NewRegistry()
	sbmixed.RegisterInbound(inReg)
	sbtun.RegisterInbound(inReg)

	outReg := outbound.NewRegistry()
	sbdirect.RegisterOutbound(outReg)
	sbvless.RegisterOutbound(outReg)
	sbsocks.RegisterOutbound(outReg)
	sbhttp.RegisterOutbound(outReg)

	dnsReg := sbdns.NewTransportRegistry()
	sbtransport.RegisterUDP(dnsReg)
	sbtransport.RegisterTLS(dnsReg)
	sbtransport.RegisterHTTPS(dnsReg)
	sblocal.RegisterTransport(dnsReg)

	return box.Context(ctx, inReg, outReg, endpoint.NewRegistry(), dnsReg, service.NewRegistry(), certificate.NewRegistry())
}

func ParseSingBoxOptions(cfgJSON []byte) (context.Context, option.Options, error) {
	ctx := minimalSingBoxContext(context.Background())
	var opts option.Options
	if err := opts.UnmarshalJSONContext(ctx, cfgJSON); err != nil {
		return nil, opts, err
	}
	return ctx, opts, nil
}

type Manager struct {
	opMu      sync.Mutex
	mu        sync.Mutex
	instance  *box.Box
	xrayInst  *xraycore.Instance
	relay     *SmartDNSRelay
	active    happ.Endpoint
	port      int
	vpnOpts   VPNOptions
	tunActive bool
	lastErr   string
}

func NewManager() *Manager {
	return &Manager{port: 28080}
}

func closeEngineResources(b *box.Box, x *xraycore.Instance, r *SmartDNSRelay) {
	if b != nil {
		_ = b.Close()
	}
	if x != nil {
		_ = x.Close()
	}
	if r != nil {
		_ = r.Close()
	}
}

func (m *Manager) setLastErr(err error) error {
	m.mu.Lock()
	if err != nil {
		m.lastErr = err.Error()
	} else {
		m.lastErr = ""
	}
	m.mu.Unlock()
	return err
}

func (m *Manager) prepareEngine(ep happ.Endpoint, listenPort int, vpn VPNOptions) (*box.Box, *xraycore.Instance, *SmartDNSRelay, bool, error) {
	wantTUN := vpn.Enabled && (ep.Kind == happ.KindVLESS || ep.Kind == happ.KindUpstream)
	if wantTUN {
		var xInst *xraycore.Instance
		xraySocksPort := 0
		if NeedsXray(ep) {
			ports, err := ReserveLoopbackPorts(1)
			if err != nil {
				return nil, nil, nil, false, fmt.Errorf("reserve xray socks port: %w", err)
			}
			xraySocksPort = ports[0]
			pbCfg, err := BuildXraySocksConfig(ep, xraySocksPort, "warning")
			if err != nil {
				return nil, nil, nil, false, fmt.Errorf("invalid xray TUN bridge config: %w", err)
			}
			xInst, err = xraycore.New(pbCfg)
			if err != nil {
				return nil, nil, nil, false, fmt.Errorf("xray TUN bridge init failed: %w", err)
			}
		}
		cfgBytes, err := BuildSingBoxTUNConfig(ep, listenPort, vpn, xraySocksPort, "warn")
		if err != nil {
			closeEngineResources(nil, xInst, nil)
			return nil, nil, nil, false, err
		}
		ctx, opts, err := ParseSingBoxOptions(cfgBytes)
		if err != nil {
			closeEngineResources(nil, xInst, nil)
			return nil, nil, nil, false, fmt.Errorf("invalid sing-box TUN config: %w", err)
		}
		inst, err := box.New(box.Options{
			Context: ctx,
			Options: opts,
		})
		if err != nil {
			closeEngineResources(nil, xInst, nil)
			return nil, nil, nil, false, fmt.Errorf("sing-box TUN init failed: %w", err)
		}
		return inst, xInst, nil, true, nil
	}

	if NeedsXray(ep) {
		pbCfg, err := BuildXrayConfig(ep, listenPort, "warning")
		if err != nil {
			return nil, nil, nil, false, fmt.Errorf("invalid xray config: %w", err)
		}
		xInst, err := xraycore.New(pbCfg)
		if err != nil {
			return nil, nil, nil, false, fmt.Errorf("xray init failed: %w", err)
		}
		return nil, xInst, nil, false, nil
	}

	var newRelay *SmartDNSRelay
	localDNSPort := 0
	if ep.Kind == happ.KindSmartDNS {
		rCtx, rCancel := context.WithTimeout(context.Background(), 12*time.Second)
		relay, err := StartSmartDNSRelay(rCtx, ep)
		rCancel()
		if err != nil {
			return nil, nil, nil, false, err
		}
		newRelay = relay
		localDNSPort = relay.Port()
	}

	cfgBytes, err := BuildConfigJSONWithLocalDNS(ep, listenPort, localDNSPort, "warn")
	if err != nil {
		closeEngineResources(nil, nil, newRelay)
		return nil, nil, nil, false, err
	}
	ctx, opts, err := ParseSingBoxOptions(cfgBytes)
	if err != nil {
		closeEngineResources(nil, nil, newRelay)
		return nil, nil, nil, false, fmt.Errorf("invalid sing-box config: %w", err)
	}
	inst, err := box.New(box.Options{
		Context: ctx,
		Options: opts,
	})
	if err != nil {
		closeEngineResources(nil, nil, newRelay)
		return nil, nil, nil, false, fmt.Errorf("sing-box init failed: %w", err)
	}
	return inst, nil, newRelay, false, nil
}

func (m *Manager) startPrepared(b *box.Box, x *xraycore.Instance) error {
	if x != nil {
		if err := x.Start(); err != nil {
			return fmt.Errorf("xray start failed: %w", err)
		}
	}
	if b != nil {
		if err := b.Start(); err != nil {
			if x != nil {
				_ = x.Close()
			}
			return fmt.Errorf("sing-box start failed: %w", err)
		}
	}
	return nil
}

func (m *Manager) Start(ep happ.Endpoint, listenPort int) error {
	return m.StartWithOptions(ep, listenPort, VPNOptions{})
}

func (m *Manager) StartWithOptions(ep happ.Endpoint, listenPort int, vpn VPNOptions) error {
	if listenPort <= 0 || listenPort > 65535 {
		listenPort = 28080
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()

	newBox, newXray, newRelay, newTUN, err := m.prepareEngine(ep, listenPort, vpn)
	if err != nil {
		return m.setLastErr(err)
	}

	m.mu.Lock()
	hadConflict := (m.port == listenPort || m.tunActive || newTUN) && (m.instance != nil || m.xrayInst != nil)
	prevActive := m.active
	prevPort := m.port
	prevVPN := m.vpnOpts
	var oldBox *box.Box
	var oldXray *xraycore.Instance
	var oldRelay *SmartDNSRelay
	if hadConflict {
		oldBox, oldXray, oldRelay = m.instance, m.xrayInst, m.relay
		m.instance, m.xrayInst, m.relay = nil, nil, nil
		m.tunActive = false
	}
	m.mu.Unlock()

	if hadConflict {
		closeEngineResources(oldBox, oldXray, oldRelay)
	}

	if err := m.startPrepared(newBox, newXray); err != nil {
		closeEngineResources(newBox, newXray, newRelay)
		if hadConflict && prevActive.Kind != "" {
			rbBox, rbXray, rbRelay, rbTUN, rbErr := m.prepareEngine(prevActive, prevPort, prevVPN)
			if rbErr == nil && m.startPrepared(rbBox, rbXray) == nil {
				m.mu.Lock()
				m.instance, m.xrayInst, m.relay = rbBox, rbXray, rbRelay
				m.active, m.port, m.vpnOpts, m.tunActive = prevActive, prevPort, prevVPN, rbTUN
				m.lastErr = err.Error()
				m.mu.Unlock()
				return err
			}
			closeEngineResources(rbBox, rbXray, rbRelay)
			m.mu.Lock()
			m.active = happ.Endpoint{}
			m.tunActive = false
			m.lastErr = err.Error()
			m.mu.Unlock()
			return err
		}
		return m.setLastErr(err)
	}

	m.mu.Lock()
	prevBox, prevXray, prevRelay := m.instance, m.xrayInst, m.relay
	m.instance = newBox
	m.xrayInst = newXray
	m.relay = newRelay
	m.active = ep
	m.port = listenPort
	m.vpnOpts = vpn
	m.tunActive = newTUN
	m.lastErr = ""
	m.mu.Unlock()

	closeEngineResources(prevBox, prevXray, prevRelay)
	return nil
}

func (m *Manager) Stop() {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.Lock()
	inst, xInst, relay := m.instance, m.xrayInst, m.relay
	m.instance, m.xrayInst, m.relay = nil, nil, nil
	m.tunActive = false
	m.mu.Unlock()

	closeEngineResources(inst, xInst, relay)
}

func (m *Manager) Running() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.instance != nil || m.xrayInst != nil
}

func (m *Manager) TUNActive() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tunActive && m.instance != nil
}

func (m *Manager) Active() (happ.Endpoint, int, bool, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active, m.port, m.instance != nil || m.xrayInst != nil, m.lastErr
}

func ReserveLoopbackPorts(count int) ([]int, error) {
	listeners := make([]net.Listener, 0, count)
	ports := make([]int, 0, count)
	defer func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}()
	for i := 0; i < count; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		listeners = append(listeners, ln)
		ports = append(ports, ln.Addr().(*net.TCPAddr).Port)
	}
	return ports, nil
}

type SmartDNSProbeResult struct {
	Endpoint   happ.Endpoint `json:"endpoint"`
	Name       string        `json:"name"`
	Server     string        `json:"server"`
	URL        string        `json:"url"`
	Score      int           `json:"score"`
	AgOk       bool          `json:"agOk"`
	NotebookOk bool          `json:"notebookOk"`
	GeminiOk   bool          `json:"geminiOk"`
	AnthOk     bool          `json:"anthOk"`
	LatencyMs  int64         `json:"latencyMs"`
	Error      string        `json:"error,omitempty"`
}

func ProbeSmartDNS(ctx context.Context, candidates []happ.Endpoint) ([]SmartDNSProbeResult, error) {
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no SmartDNS candidates supplied")
	}

	relays := make([]*SmartDNSRelay, len(candidates))
	relayErrs := make([]error, len(candidates))
	var rWg sync.WaitGroup
	for i, c := range candidates {
		rWg.Add(1)
		go func(idx int, ep happ.Endpoint) {
			defer rWg.Done()
			rCtx, cancel := context.WithTimeout(ctx, 9*time.Second)
			defer cancel()
			relays[idx], relayErrs[idx] = StartSmartDNSRelay(rCtx, ep)
		}(i, c)
	}
	rWg.Wait()

	defer func() {
		for _, r := range relays {
			if r != nil {
				_ = r.Close()
			}
		}
	}()

	results := make([]SmartDNSProbeResult, len(candidates))
	var liveIndices []int
	for i, c := range candidates {
		if relays[i] != nil {
			liveIndices = append(liveIndices, i)
			continue
		}
		errMsg := "unreachable"
		if relayErrs[i] != nil {
			errMsg = relayErrs[i].Error()
		}
		results[i] = SmartDNSProbeResult{
			Endpoint: c,
			Name:     c.Name,
			Server:   c.Server,
			URL:      c.Raw,
			Error:    errMsg,
		}
	}
	if len(liveIndices) == 0 {
		return results, nil
	}

	ports, err := ReserveLoopbackPorts(len(liveIndices))
	if err != nil {
		return nil, err
	}

	dnsServers := []any{map[string]any{"tag": "bootstrap", "type": "local"}}
	inbounds := make([]any, 0, len(liveIndices))
	outbounds := make([]any, 0, len(liveIndices)+1)
	rules := make([]any, 0, len(liveIndices))

	for slot, idx := range liveIndices {
		dTag := fmt.Sprintf("sdns-%d", idx)
		inTag := fmt.Sprintf("in-%d", idx)
		outTag := fmt.Sprintf("out-%d", idx)
		dnsServers = append(dnsServers, map[string]any{
			"tag":         dTag,
			"type":        "udp",
			"server":      "127.0.0.1",
			"server_port": relays[idx].Port(),
		})
		inbounds = append(inbounds, map[string]any{
			"type": "mixed", "tag": inTag, "listen": "127.0.0.1", "listen_port": ports[slot],
		})
		outbounds = append(outbounds, map[string]any{
			"type":            "direct",
			"tag":             outTag,
			"domain_resolver": map[string]any{"server": dTag, "strategy": "ipv4_only"},
		})
		rules = append(rules, map[string]any{
			"inbound": []string{inTag}, "outbound": outTag,
		})
	}
	outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "direct-out"})

	cfgMap := map[string]any{
		"log":       map[string]any{"level": "error"},
		"dns":       map[string]any{"servers": dnsServers, "final": "bootstrap", "strategy": "ipv4_only"},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route":     map[string]any{"default_domain_resolver": "bootstrap", "rules": rules, "final": "direct-out"},
	}
	cfgBytes, err := json.Marshal(cfgMap)
	if err != nil {
		return nil, err
	}
	sCtx, opts, err := ParseSingBoxOptions(cfgBytes)
	if err != nil {
		return nil, err
	}
	inst, err := box.New(box.Options{Context: sCtx, Options: opts})
	if err != nil {
		return nil, err
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return nil, err
	}
	defer inst.Close()

	if err := waitPortsReady(ctx, ports, 3*time.Second); err != nil {
		return nil, err
	}

	var wg sync.WaitGroup
	for slot, idx := range liveIndices {
		wg.Add(1)
		go func(resIdx int, ep happ.Endpoint, port int) {
			defer wg.Done()
			results[resIdx] = probeOneSmartDNS(ctx, ep, port)
		}(idx, candidates[idx], ports[slot])
	}
	wg.Wait()
	return results, nil
}

func probeOneSmartDNS(ctx context.Context, ep happ.Endpoint, port int) SmartDNSProbeResult {
	tr, err := newProxyTransport(fmt.Sprintf("http://127.0.0.1:%d", port))
	if err != nil {
		return SmartDNSProbeResult{Endpoint: ep, Name: ep.Name, Server: ep.Server, URL: ep.Raw, Error: err.Error()}
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   7 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var nb, gem, ag, ant httpProbeOut
	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		nb = probeURL(ctx, client, http.MethodGet, "https://notebook.google.com/", "")
	}()
	go func() {
		defer wg.Done()
		gem = probeURL(ctx, client, http.MethodGet, "https://gemini.google.com/", "")
	}()
	go func() {
		defer wg.Done()
		ag = probeURL(ctx, client, http.MethodGet, "https://daily-cloudcode-pa.googleapis.com/", "")
	}()
	go func() {
		defer wg.Done()
		ant = probeURL(ctx, client, http.MethodPost, "https://api.anthropic.com/v1/messages", "{}")
	}()
	wg.Wait()

	nbOk := nb.code == 200
	gemOk := gem.code == 200 && !sorryLocationRe.MatchString(gem.loc)
	agOk := ag.code == 200 || ag.code == 401 || ag.code == 404
	anthOk := ant.code == 401 && (strings.Contains(ant.body, "x-api-key") || strings.Contains(ant.body, "authentication_error"))

	score := 0
	if nbOk && gemOk && agOk && anthOk {
		score = 4
	} else if nbOk && agOk && anthOk {
		score = 3
	} else if (nbOk && agOk) || (agOk && anthOk) {
		score = 2
	} else if agOk {
		score = 1
	}

	avgMs := (nb.ms + ag.ms + ant.ms) / 3
	errStr := ""
	if score == 0 {
		for _, r := range []httpProbeOut{ag, nb, ant} {
			if r.err != "" {
				errStr = r.err
				break
			}
		}
	}
	return SmartDNSProbeResult{
		Endpoint:   ep,
		Name:       ep.Name,
		Server:     ep.Server,
		URL:        ep.Raw,
		Score:      score,
		AgOk:       agOk,
		NotebookOk: nbOk,
		GeminiOk:   gemOk,
		AnthOk:     anthOk,
		LatencyMs:  avgMs,
		Error:      errStr,
	}
}

func ResolveSmartDNSAuto(ctx context.Context, excludeURL string) (happ.Endpoint, []SmartDNSProbeResult, error) {
	presets := happ.SmartDNSPresets()
	cands := make([]happ.Endpoint, 0, len(presets))
	for _, pr := range presets {
		if excludeURL != "" && strings.EqualFold(pr.URL, excludeURL) {
			continue
		}
		if ep, ok := happ.ParseSmartDNSURL(pr.URL); ok {
			cands = append(cands, ep)
		}
	}
	if len(cands) == 0 {
		for _, pr := range presets {
			if ep, ok := happ.ParseSmartDNSURL(pr.URL); ok {
				cands = append(cands, ep)
			}
		}
	}
	results, err := ProbeSmartDNS(ctx, cands)
	if err != nil {
		return happ.Endpoint{}, nil, err
	}
	var working []SmartDNSProbeResult
	for _, r := range results {
		if r.Score >= 2 {
			working = append(working, r)
		}
	}
	if len(working) == 0 {
		for _, r := range results {
			if r.Score >= 1 {
				working = append(working, r)
			}
		}
	}
	sort.SliceStable(working, func(i, j int) bool {
		if working[i].Score != working[j].Score {
			return working[i].Score > working[j].Score
		}
		return working[i].LatencyMs < working[j].LatencyMs
	})
	if len(working) == 0 {
		var parts []string
		for _, r := range results {
			parts = append(parts, fmt.Sprintf("%s(AG=%v/NB=%v/Ant=%v)", r.Name, r.AgOk, r.NotebookOk, r.AnthOk))
		}
		return happ.Endpoint{}, results, fmt.Errorf("ни один из встроенных SmartDNS не отвечает (%s)", strings.Join(parts, ", "))
	}
	return working[0].Endpoint, results, nil
}

type VlessProbeResult struct {
	Endpoint    happ.Endpoint      `json:"endpoint"`
	Reachable   bool               `json:"reachable"`
	GoogleClean bool               `json:"googleClean"`
	GeminiClean bool               `json:"geminiClean"`
	NotebookOk  bool               `json:"notebookOk"`
	Country     string             `json:"country"`
	LatencyMs   int64              `json:"latencyMs"`
	Stability   NodeStabilityState `json:"stability,omitempty"`
	HoldMs      int64              `json:"holdMs,omitempty"`
	Diagnostics string             `json:"diagnostics,omitempty"`
}

var (
	sorryLocationRe   = regexp.MustCompile(`(?i)/sorry|unsupported`)
	blockedCountryRe  = regexp.MustCompile(`(?i)^(Russia|Russian Federation|Belarus|China|Hong Kong|Macau|Iran|North Korea|Syria|Cuba|Crimea)$`)
	googleRegionMatch = regexp.MustCompile(`(?i)Country version:</a>\s*([^<]+)</p>`)
	unsupportedGoogle = regexp.MustCompile(`(?i)region is not supported|not available in your country`)
)

func vlessProbeRank(r VlessProbeResult) int {
	if r.GoogleClean && r.GeminiClean && r.NotebookOk {
		return 5
	}
	if r.GeminiClean && r.NotebookOk {
		return 4
	}
	if r.GoogleClean && r.NotebookOk {
		return 3
	}
	if r.GoogleClean {
		return 2
	}
	if r.Reachable {
		return 1
	}
	return 0
}

func ProbeVlessNodes(ctx context.Context, nodes []happ.Endpoint) ([]VlessProbeResult, error) {
	return ProbeVlessNodesWithOptions(ctx, nodes, nil, 3)
}

func ProbeVlessNodesCached(ctx context.Context, dataDir string, nodes []happ.Endpoint, probeAll bool) ([]VlessProbeResult, error) {
	cache := LoadStabilityCache(dataDir)
	earlyStop := 3
	if probeAll {
		earlyStop = 0
	}
	res, err := ProbeVlessNodesWithOptions(ctx, nodes, cache, earlyStop)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(dataDir) != "" && len(res) > 0 {
		now := time.Now().Unix()
		updates := make([]NodeStabilityRecord, 0, len(res))
		for _, r := range res {
			if !r.Reachable {
				continue
			}
			updates = append(updates, NodeStabilityRecord{
				Key:         StabilityKey(r.Endpoint),
				Country:     r.Country,
				GoogleClean: r.GoogleClean,
				GeminiClean: r.GeminiClean,
				NotebookOk:  r.NotebookOk,
				LatencyMs:   r.LatencyMs,
				CheckedAt:   now,
			})
		}
		if len(updates) > 0 {
			_, _ = MergeStabilityCache(dataDir, updates)
		}
	}
	return res, nil
}

func ProbeVlessNodesWithOptions(ctx context.Context, nodes []happ.Endpoint, cache map[string]NodeStabilityRecord, earlyStopTopHits int) ([]VlessProbeResult, error) {
	ordered := OrderNodesByStability(nodes, cache)
	var singboxNodes, xrayNodes []happ.Endpoint
	for _, n := range ordered {
		if !happ.IsUsableNode(n) {
			continue
		}
		if NeedsXray(n) {
			xrayNodes = append(xrayNodes, n)
		} else {
			singboxNodes = append(singboxNodes, n)
		}
	}
	if len(singboxNodes) == 0 && len(xrayNodes) == 0 {
		return nil, fmt.Errorf("нет пригодных VLESS-узлов (отфильтрованы FakeIP / заглушки)")
	}

	const batchSize = 20
	var all []VlessProbeResult
	topRankCount := func(list []VlessProbeResult) int {
		n := 0
		for _, r := range list {
			if vlessProbeRank(r) >= 5 {
				n++
			}
		}
		return n
	}

	probeGroup := func(group []happ.Endpoint, fn func(context.Context, []happ.Endpoint, int) ([]VlessProbeResult, error)) error {
		for start := 0; start < len(group); start += batchSize {
			if ctx.Err() != nil || (earlyStopTopHits > 0 && topRankCount(all) >= earlyStopTopHits) {
				break
			}
			end := start + batchSize
			if end > len(group) {
				end = len(group)
			}
			part, err := fn(ctx, group[start:end], earlyStopTopHits)
			if err != nil {
				return err
			}
			all = append(all, part...)
		}
		return nil
	}

	var firstErr error
	if err := probeGroup(singboxNodes, probeVlessBatch); err != nil {
		firstErr = err
	}
	if ctx.Err() == nil && (earlyStopTopHits <= 0 || topRankCount(all) < earlyStopTopHits) {
		if err := probeGroup(xrayNodes, probeXrayBatch); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if len(all) == 0 && firstErr != nil {
		return nil, firstErr
	}

	ApplyStabilityAndSort(all, cache)
	return all, nil
}

func probeNodeBatch(ctx context.Context, nodes []happ.Endpoint, earlyStopTopHits int, startFn func(ports []int) (func(), error)) ([]VlessProbeResult, error) {
	ports, err := ReserveLoopbackPorts(len(nodes))
	if err != nil {
		return nil, err
	}
	stop, err := startFn(ports)
	if err != nil {
		return nil, err
	}
	defer stop()

	if err := waitPortsReady(ctx, ports, 3*time.Second); err != nil {
		return nil, err
	}

	batchCtx, batchCancel := context.WithCancel(ctx)
	defer batchCancel()

	res := make([]VlessProbeResult, len(nodes))
	var topHits atomic.Int32
	var wg sync.WaitGroup
	for i, n := range nodes {
		wg.Add(1)
		go func(idx int, ep happ.Endpoint, port int) {
			defer wg.Done()
			r := probeSingleVlessNode(batchCtx, ep, port)
			res[idx] = r
			if earlyStopTopHits > 0 && vlessProbeRank(r) >= 5 && int(topHits.Add(1)) >= earlyStopTopHits {
				batchCancel()
			}
		}(i, n, ports[i])
	}
	wg.Wait()
	return res, nil
}

func startSingBoxBatch(nodes []happ.Endpoint, ports []int) (func(), error) {
	inbounds := make([]any, 0, len(nodes))
	outbounds := make([]any, 0, len(nodes)+1)
	rules := make([]any, 0, len(nodes))
	for i, n := range nodes {
		inTag := fmt.Sprintf("in-%d", i)
		outTag := fmt.Sprintf("out-%d", i)
		inbounds = append(inbounds, map[string]any{"type": "mixed", "tag": inTag, "listen": "127.0.0.1", "listen_port": ports[i]})
		outMap := BuildOutboundMap(n, outTag)
		if outMap != nil {
			outMap["domain_resolver"] = map[string]any{"server": "local-dns", "strategy": "ipv4_only"}
		}
		outbounds = append(outbounds, outMap)
		rules = append(rules, map[string]any{"inbound": []string{inTag}, "outbound": outTag})
	}
	outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "direct-out"})
	cfgBytes, err := json.Marshal(map[string]any{
		"log": map[string]any{"level": "error"},
		"dns": map[string]any{
			"servers":  []any{map[string]any{"tag": "local-dns", "type": "local"}},
			"final":    "local-dns",
			"strategy": "ipv4_only",
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route":     map[string]any{"rules": rules, "final": "direct-out"},
	})
	if err != nil {
		return nil, err
	}
	sCtx, opts, err := ParseSingBoxOptions(cfgBytes)
	if err != nil {
		return nil, err
	}
	inst, err := box.New(box.Options{Context: sCtx, Options: opts})
	if err != nil {
		return nil, err
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return nil, err
	}
	return func() { _ = inst.Close() }, nil
}

func probeVlessBatch(ctx context.Context, nodes []happ.Endpoint, earlyStopTopHits int) ([]VlessProbeResult, error) {
	return probeNodeBatch(ctx, nodes, earlyStopTopHits, func(ports []int) (func(), error) {
		return startSingBoxBatch(nodes, ports)
	})
}

func probeSingleVlessNode(ctx context.Context, ep happ.Endpoint, port int) VlessProbeResult {
	tr, err := newProxyTransport(fmt.Sprintf("http://127.0.0.1:%d", port))
	if err != nil {
		return VlessProbeResult{Endpoint: ep, Diagnostics: err.Error()}
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   8 * time.Second,
	}
	noRedirClient := &http.Client{
		Transport: tr,
		Timeout:   6 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	geo := probeURL(ctx, client, http.MethodGet, "https://policies.google.com/terms?hl=en", "")
	country := ""
	if m := googleRegionMatch.FindStringSubmatch(geo.body); len(m) > 1 {
		country = strings.TrimSpace(m[1])
	}

	clean := geo.code == 200 && country != "" && country != "?" &&
		!blockedCountryRe.MatchString(country) &&
		!unsupportedGoogle.MatchString(geo.body) &&
		!sorryLocationRe.MatchString(geo.loc)

	var nbOk, gemClean bool
	shouldProbeServices := geo.code == 200 &&
		!blockedCountryRe.MatchString(country) &&
		!unsupportedGoogle.MatchString(geo.body) &&
		!sorryLocationRe.MatchString(geo.loc)
	if shouldProbeServices {
		var pWg sync.WaitGroup
		var nb, gem httpProbeOut
		pWg.Add(2)
		go func() {
			defer pWg.Done()
			nb = probeURL(ctx, noRedirClient, http.MethodGet, "https://notebook.google.com/", "")
		}()
		go func() {
			defer pWg.Done()
			gem = probeURL(ctx, noRedirClient, http.MethodGet, "https://gemini.google.com/app", "")
		}()
		pWg.Wait()
		nbOk = nb.code == 200
		gemClean = (gem.code == 200 || gem.code == 301 || gem.code == 302 || gem.code == 307 || gem.code == 308) &&
			!sorryLocationRe.MatchString(gem.loc) &&
			!sorryLocationRe.MatchString(gem.body)
	}

	diag := geo.err
	if diag == "" && !clean {
		diag = fmt.Sprintf("HTTP %d / country=%s", geo.code, country)
	}
	return VlessProbeResult{
		Endpoint:    ep,
		Reachable:   geo.code > 0,
		GoogleClean: clean,
		GeminiClean: gemClean,
		NotebookOk:  nbOk,
		Country:     country,
		LatencyMs:   geo.ms,
		Diagnostics: diag,
	}
}

type ConnectivityCheckItem struct {
	Name       string `json:"name"`
	OK         bool   `json:"ok"`
	StatusCode int    `json:"statusCode"`
	Detail     string `json:"detail"`
	LatencyMs  int64  `json:"latencyMs"`
	Optional   bool   `json:"optional"`
}

func EvalGoogleGeo(code int, loc, body string) (allowed bool, country, detail string) {
	if m := googleRegionMatch.FindStringSubmatch(body); len(m) > 1 {
		country = strings.TrimSpace(m[1])
	}
	if code == 0 {
		return false, "", ""
	}
	if country != "" && country != "?" {
		if blockedCountryRe.MatchString(country) {
			return false, country, fmt.Sprintf("%s (region blocked)", country)
		}
		if unsupportedGoogle.MatchString(body) || sorryLocationRe.MatchString(loc) {
			return false, country, fmt.Sprintf("%s (region unsupported)", country)
		}
		if code == 200 {
			return true, country, fmt.Sprintf("%s (allowed)", country)
		}
		return false, country, fmt.Sprintf("%s (HTTP %d)", country, code)
	}
	if unsupportedGoogle.MatchString(body) || sorryLocationRe.MatchString(loc) {
		return false, "", "region unsupported"
	}
	if code == 200 {
		return true, "", "region allowed"
	}
	return false, "", fmt.Sprintf("HTTP %d", code)
}

func evalGoogleGeo(code int, loc, body string) (allowed bool, country, detail string) {
	return EvalGoogleGeo(code, loc, body)
}

func TestConnectivity(ctx context.Context, proxyAddr string, isSmartDNS bool) []ConnectivityCheckItem {
	tr, err := newProxyTransport(proxyAddr)
	if err != nil {
		return []ConnectivityCheckItem{{Name: "Proxy URL", OK: false, Detail: err.Error()}}
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   8 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	geoClient := &http.Client{
		Transport: tr,
		Timeout:   8 * time.Second,
	}
	agURL := "https://cloudcode-pa.googleapis.com"
	if isSmartDNS {
		agURL = "https://daily-cloudcode-pa.googleapis.com"
	}

	type target struct {
		name     string
		url      string
		kind     string
		expect   []int
		optional bool
	}
	targets := []target{
		{name: "Внешний IP (ipinfo.io)", url: "https://ipinfo.io/json", kind: "ip", expect: []int{200}, optional: isSmartDNS},
		{name: "Google GeoIP", url: "https://policies.google.com/terms?hl=en", kind: "geo", expect: []int{200}, optional: isSmartDNS},
		{name: "Antigravity 2.0", url: agURL, kind: "http", expect: []int{200, 401, 404}},
		{name: "v0.app", url: "https://v0.app", kind: "http", expect: []int{200, 301, 302, 307, 308}, optional: isSmartDNS},
		{name: "Gemini", url: "https://gemini.google.com/app", kind: "http", expect: []int{200, 301, 302, 307, 308}, optional: isSmartDNS},
		{name: "NotebookLM", url: "https://notebook.google.com/", kind: "http", expect: []int{200}},
		{name: "OpenCode", url: "https://opencode.ai", kind: "http", expect: []int{200, 301, 302, 307, 308}, optional: isSmartDNS},
		{name: "OpenRouter", url: "https://openrouter.ai/api/v1/models", kind: "http", expect: []int{200}, optional: isSmartDNS},
		{name: "Claude / Anthropic API", url: "https://api.anthropic.com", kind: "http", expect: []int{200, 401, 403, 404}},
	}

	items := make([]ConnectivityCheckItem, len(targets))
	var wg sync.WaitGroup
	for i, tg := range targets {
		wg.Add(1)
		go func(idx int, t target) {
			defer wg.Done()
			cli := client
			if t.kind == "geo" {
				cli = geoClient
			}
			r := probeURL(ctx, cli, http.MethodGet, t.url, "")
			ok := containsInt(t.expect, r.code)
			detail := fmt.Sprintf("HTTP %d", r.code)
			if r.code == 0 {
				detail = r.err
			} else if t.kind == "ip" {
				ipStr, ctry := parseIPInfoJSON(r.body)
				if r.code == 200 && ipStr != "" {
					if ctry != "" {
						detail = fmt.Sprintf("%s (%s)", ipStr, ctry)
					} else {
						detail = ipStr
					}
				} else {
					fb := probeURL(ctx, client, http.MethodGet, "https://api.ipify.org?format=json", "")
					fbIP, _ := parseIPInfoJSON(fb.body)
					if fb.code == 200 && fbIP != "" {
						ok = true
						detail = fmt.Sprintf("%s (ipify)", fbIP)
					} else {
						ok = false
						detail = fmt.Sprintf("ipinfo HTTP %d", r.code)
					}
				}
			} else if t.kind == "geo" {
				ok, _, detail = evalGoogleGeo(r.code, r.loc, r.body)
			} else if t.name == "Gemini" && ok && sorryLocationRe.MatchString(r.loc) {
				ok = false
				if isSmartDNS {
					detail = fmt.Sprintf("HTTP %d (Google /sorry — для Gemini нужен VLESS)", r.code)
				} else {
					detail = fmt.Sprintf("HTTP %d (Google /sorry — смените узел)", r.code)
				}
			}
			items[idx] = ConnectivityCheckItem{
				Name:       t.name,
				OK:         ok,
				StatusCode: r.code,
				Detail:     detail,
				LatencyMs:  r.ms,
				Optional:   t.optional,
			}
		}(i, tg)
	}
	wg.Wait()
	return items
}

type httpProbeOut struct {
	code int
	loc  string
	body string
	ms   int64
	err  string
}

func probeURL(ctx context.Context, client *http.Client, method, targetURL, body string) httpProbeOut {
	start := time.Now()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return httpProbeOut{ms: time.Since(start).Milliseconds(), err: err.Error()}
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return httpProbeOut{ms: time.Since(start).Milliseconds(), err: err.Error()}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	return httpProbeOut{
		code: resp.StatusCode,
		loc:  resp.Header.Get("Location"),
		body: string(raw),
		ms:   time.Since(start).Milliseconds(),
	}
}

func waitPortsReady(ctx context.Context, ports []int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	pending := append([]int(nil), ports...)
	dialer := &net.Dialer{Timeout: 35 * time.Millisecond}
	for len(pending) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		ready := make([]bool, len(pending))
		var wg sync.WaitGroup
		for i, pt := range pending {
			wg.Add(1)
			go func(idx, port int) {
				defer wg.Done()
				c, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
				if err == nil {
					_ = c.Close()
					ready[idx] = true
				}
			}(i, pt)
		}
		wg.Wait()

		var next []int
		for i, pt := range pending {
			if !ready[i] {
				next = append(next, pt)
			}
		}
		pending = next
		if len(pending) == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for %d probe ports", len(pending))
		}
		timer := time.NewTimer(30 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return nil
}

func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func strAny(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func parseIPInfoJSON(body string) (ip, country string) {
	if strings.TrimSpace(body) == "" {
		return "", ""
	}
	var m map[string]any
	if json.Unmarshal([]byte(body), &m) != nil {
		return "", ""
	}
	return strings.TrimSpace(strAny(m["ip"])), strings.TrimSpace(strAny(m["country"]))
}
