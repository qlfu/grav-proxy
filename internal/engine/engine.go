package engine

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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
	sblog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	sbdirect "github.com/sagernet/sing-box/protocol/direct"
	sbhttp "github.com/sagernet/sing-box/protocol/http"
	sbmixed "github.com/sagernet/sing-box/protocol/mixed"
	sbsocks "github.com/sagernet/sing-box/protocol/socks"
	sbtun "github.com/sagernet/sing-box/protocol/tun"
	sbvless "github.com/sagernet/sing-box/protocol/vless"
	"github.com/xtls/xray-core/common/uuid"
	xraycore "github.com/xtls/xray-core/core"

	"github.com/qlfu/grav-proxy/internal/happ"
)

func BuildConfigJSON(ep happ.Endpoint, listenPort int, logLevel string) ([]byte, error) {
	return BuildConfigJSONWithLocalDNS(ep, listenPort, 0, logLevel)
}

func BuildConfigJSONWithLocalDNS(ep happ.Endpoint, listenPort int, localDNSPort int, logLevel string) ([]byte, error) {
	return BuildConfigJSONWithOptions(ep, listenPort, localDNSPort, "", logLevel)
}

func applyRouteBindInterface(route map[string]any, bindIface string) {
	if iface := strings.TrimSpace(bindIface); iface != "" {
		route["auto_detect_interface"] = true
		route["default_interface"] = iface
	}
}

func BuildConfigJSONWithOptions(ep happ.Endpoint, listenPort int, localDNSPort int, bindIface, logLevel string) ([]byte, error) {
	if logLevel == "" {
		logLevel = "warn"
	}
	if listenPort <= 0 || listenPort > 65535 {
		listenPort = 28080
	}

	if ep.Kind == happ.KindDirect {
		route := map[string]any{
			"default_domain_resolver": "local-dns",
			"final":                   "direct-out",
		}
		applyRouteBindInterface(route, bindIface)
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
			"route": route,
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
				map[string]any{"tag": "bootstrap", "type": "local"},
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
					"domain_resolver":         "bootstrap",
				},
			},
			"route": func() map[string]any {
				route := map[string]any{
					"default_domain_resolver": "smartdns",
					"rules": []any{
						map[string]any{"domain_suffix": []string{"localhost", "local", "lan"}, "outbound": "direct-out"},
						map[string]any{"ip_cidr": privateCIDRs(), "outbound": "direct-out"},
					},
					"final": "vps-out",
				}
				applyRouteBindInterface(route, bindIface)
				return route
			}(),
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
		"route": func() map[string]any {
			route := map[string]any{
				"rules": []any{
					map[string]any{"domain_suffix": []string{"localhost", "local", "lan"}, "outbound": "direct-out"},
					map[string]any{"ip_cidr": privateCIDRs(), "outbound": "direct-out"},
				},
				"final": "vps-out",
			}
			applyRouteBindInterface(route, bindIface)
			return route
		}(),
	}
	return json.MarshalIndent(cfg, "", "  ")
}

func normalizeSingBoxUTLSFingerprint(fp string) string {
	switch strings.ToLower(strings.TrimSpace(fp)) {
	case "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized",
		"chrome_psk", "chrome_psk_shuffle", "chrome_padding_psk_shuffle", "chrome_pq", "chrome_pq_psk":
		return strings.ToLower(strings.TrimSpace(fp))
	default:
		return "chrome"
	}
}

func normalizeVLESSFlow(flow, transport, security, pbk string) string {
	tr := strings.ToLower(strings.TrimSpace(transport))
	if tr != "" && tr != "tcp" {
		return ""
	}
	f := strings.ToLower(strings.TrimSpace(flow))
	f = strings.TrimSuffix(f, "-udp443")
	if f == "" {
		return ""
	}
	sec := strings.ToLower(strings.TrimSpace(security))
	if sec != "tls" && sec != "reality" && strings.TrimSpace(pbk) == "" {
		return ""
	}
	if f == "xtls-rprx-vision" {
		return f
	}
	return ""
}

func normalizeVLESSEndpoint(ep happ.Endpoint) happ.Endpoint {
	if ep.Kind != happ.KindVLESS {
		return ep
	}
	ep.Server = strings.TrimSpace(ep.Server)
	ep.UUID = strings.TrimSpace(ep.UUID)
	ep.Security = strings.ToLower(strings.TrimSpace(ep.Security))
	ep.Transport = strings.ToLower(strings.TrimSpace(ep.Transport))
	ep.PBK = strings.TrimRight(strings.TrimSpace(ep.PBK), "=")
	ep.SID = strings.TrimSpace(ep.SID)
	ep.FP = strings.ToLower(strings.TrimSpace(ep.FP))
	ep.Flow = normalizeVLESSFlow(ep.Flow, ep.Transport, ep.Security, ep.PBK)
	return ep
}

func validateSingBoxNode(ep happ.Endpoint) error {
	ep = normalizeVLESSEndpoint(ep)
	if BuildOutboundMap(ep, "check") == nil {
		return fmt.Errorf("unsupported endpoint kind: %s", ep.Kind)
	}
	if strings.TrimSpace(ep.Server) == "" {
		return fmt.Errorf("empty server address")
	}
	if ep.Port <= 0 || ep.Port > 65535 {
		return fmt.Errorf("invalid port: %d", ep.Port)
	}
	if ep.Kind == happ.KindVLESS {
		if _, err := uuid.ParseString(strings.TrimSpace(ep.UUID)); err != nil {
			return fmt.Errorf("invalid VLESS UUID: %w", err)
		}
		if ep.Security == "reality" || ep.PBK != "" {
			pbk, err := base64.RawURLEncoding.DecodeString(ep.PBK)
			if err != nil || len(pbk) != 32 {
				return fmt.Errorf("invalid Reality public key")
			}
			if ep.SID != "" {
				if len(ep.SID) > 16 || len(ep.SID)%2 != 0 {
					return fmt.Errorf("invalid Reality shortId")
				}
				if _, err := hex.DecodeString(ep.SID); err != nil {
					return fmt.Errorf("invalid Reality shortId: %w", err)
				}
			}
		}
	}
	return nil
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

	ep = normalizeVLESSEndpoint(ep)
	out := map[string]any{
		"type":                    "vless",
		"tag":                     tag,
		"server":                  ep.Server,
		"server_port":             ep.Port,
		"uuid":                    ep.UUID,
		"connect_timeout":         "10s",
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

func stripHostPort(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return strings.Trim(strings.TrimSpace(h), "[]")
	}
	return strings.Trim(s, "[]")
}

func resolveTLSParams(ep happ.Endpoint) (sni, fp string) {
	sni = strings.TrimSpace(ep.SNI)
	if sni == "" && strings.EqualFold(strings.TrimSpace(ep.Security), "tls") && strings.TrimSpace(ep.PBK) == "" {
		sni = stripHostPort(ep.Host)
	}
	if sni == "" {
		sni = strings.Trim(strings.TrimSpace(ep.Server), "[]")
	}
	fp = normalizeSingBoxUTLSFingerprint(ep.FP)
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
	// sing-box marks LogOptions.DisableColor as json:"-", so disable ANSI output after unmarshaling.
	if opts.Log == nil {
		opts.Log = &option.LogOptions{}
	}
	opts.Log.DisableColor = true
	return ctx, opts, nil
}

type Manager struct {
	opMu            sync.Mutex
	mu              sync.Mutex
	instance        *box.Box
	xrayInst        *xraycore.Instance
	relay           *SmartDNSRelay
	releaseDynBind  func()
	active          happ.Endpoint
	port            int
	vpnOpts         VPNOptions
	tunActive       bool
	physIface       string
	lastErr         string
	logSink         func(level, msg string)
	startPreparedFn func(b *box.Box, x *xraycore.Instance) error
}

func NewManager() *Manager {
	return &Manager{port: 28080}
}

func (m *Manager) SetLogSink(fn func(level, msg string)) {
	m.mu.Lock()
	m.logSink = fn
	m.mu.Unlock()
}

var (
	ansiCSIRe        = regexp.MustCompile(`\x1b\[[0-9;?]*[a-zA-Z]`)
	logLevelPrefixRe = regexp.MustCompile(`^(?:TRACE|DEBUG|INFO|WARN|ERROR|FATAL|PANIC)\[\d+\]\s*`)
	logConnPrefixRe  = regexp.MustCompile(`^\[\d+(?:\s+[^\]]+)?\]\s*`)
)

func stripANSI(s string) string {
	if !strings.ContainsRune(s, '\x1b') {
		return s
	}
	return ansiCSIRe.ReplaceAllString(s, "")
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	count := 0
	for i := range s {
		if count == maxRunes {
			return s[:i] + "…"
		}
		count++
	}
	return s
}

func normalizeLogThrottleKey(msg string) string {
	k := strings.TrimSpace(stripANSI(msg))
	k = strings.TrimSpace(logLevelPrefixRe.ReplaceAllString(k, ""))
	k = strings.TrimSpace(logConnPrefixRe.ReplaceAllString(k, ""))
	return strings.ToLower(k)
}

type singBoxLogAdapter struct {
	mu   sync.Mutex
	sink func(level, msg string)
	seen map[string]time.Time
}

const (
	logThrottleWindow     = 10 * time.Second
	maxLogThrottleEntries = 128
)

func (w *singBoxLogAdapter) WriteMessage(level sblog.Level, message string) {
	if w.sink == nil || level > sblog.LevelWarn {
		return
	}
	// sing-box's platformFormatter leaves DisableColors=false, so strip ANSI before filtering and forwarding.
	msg := strings.TrimSpace(stripANSI(message))
	if msg == "" {
		return
	}
	if level == sblog.LevelWarn {
		low := strings.ToLower(msg)
		if !strings.Contains(low, "forwarding") && !strings.Contains(low, "tun") && !strings.Contains(low, "interface") {
			return
		}
	}
	now := time.Now()
	key := normalizeLogThrottleKey(msg)
	w.mu.Lock()
	if w.seen == nil {
		w.seen = make(map[string]time.Time)
	}
	if lastAt, ok := w.seen[key]; ok && now.Sub(lastAt) < logThrottleWindow {
		w.mu.Unlock()
		return
	}
	if len(w.seen) >= maxLogThrottleEntries {
		for k, ts := range w.seen {
			if now.Sub(ts) >= logThrottleWindow {
				delete(w.seen, k)
			}
		}
		if len(w.seen) >= maxLogThrottleEntries {
			var oldestKey string
			var oldestAt time.Time
			for k, ts := range w.seen {
				if oldestKey == "" || ts.Before(oldestAt) {
					oldestKey = k
					oldestAt = ts
				}
			}
			delete(w.seen, oldestKey)
		}
	}
	w.seen[key] = now
	w.mu.Unlock()
	msg = truncateRunes(msg, 240)
	lvl := "WARN"
	if level <= sblog.LevelError {
		lvl = "CORE"
	}
	w.sink(lvl, msg)
}

func (m *Manager) attachLogSink(inst *box.Box) {
	if inst == nil {
		return
	}
	m.mu.Lock()
	sink := m.logSink
	m.mu.Unlock()
	if sink == nil {
		return
	}
	if lf := inst.LogFactory(); lf != nil {
		lf.AttachPlatformWriter(&singBoxLogAdapter{sink: sink})
	}
}

func closeEngineResources(b *box.Box, x *xraycore.Instance, r *SmartDNSRelay, releaseBind ...func()) {
	if b != nil {
		_ = b.Close()
	}
	if x != nil {
		_ = x.Close()
	}
	if r != nil {
		_ = r.Close()
	}
	for _, fn := range releaseBind {
		if fn != nil {
			fn()
		}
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

func isAddrInUseError(err error) bool {
	if err == nil {
		return false
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		if errno == syscall.EADDRINUSE || errno == 10048 {
			return true
		}
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		var sysErr *os.SyscallError
		if errors.As(opErr.Err, &sysErr) {
			if e, ok := sysErr.Err.(syscall.Errno); ok && (e == syscall.EADDRINUSE || e == 10048) {
				return true
			}
		}
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "address already in use") ||
		strings.Contains(low, "wsaeaddrinuse") ||
		strings.Contains(low, "only one usage of each socket address")
}

type preparedEnginePlan struct {
	ep             happ.Endpoint
	listenPort     int
	vpn            VPNOptions
	wantTUN        bool
	needsXray      bool
	bindIface      string
	resolvedIPs    []string
	hasResolved    bool
	boxCtx         context.Context
	boxOpts        option.Options
	hasBoxOpts     bool
	xrayCfg        *xraycore.Config
	boxInst        *box.Box
	xrayInst       *xraycore.Instance
	relay          *SmartDNSRelay
	releaseDynBind func()
}

func (m *Manager) prepareEnginePlan(ep happ.Endpoint, listenPort int, vpn VPNOptions) (*preparedEnginePlan, error) {
	return m.prepareEnginePlanCtx(context.Background(), ep, listenPort, vpn)
}

func (m *Manager) prepareEnginePlanCtx(ctx context.Context, ep happ.Endpoint, listenPort int, vpn VPNOptions) (*preparedEnginePlan, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	wantTUN := vpn.Enabled && (ep.Kind == happ.KindVLESS || ep.Kind == happ.KindUpstream)
	if wantTUN {
		if err := validateTUNEndpoint(ep); err != nil {
			return nil, err
		}
		resolvedCIDRs := resolveServerDirectCIDRsFn(ep.Server)
		resolvedIPs := cidrsToIPs(resolvedCIDRs)
		bindIface := DefaultPhysicalInterfaceName()

		if NeedsXray(ep) {
			if !isLoopbackHost(ep.Server) {
				if err := validatePhysicalInterfaceBinding(bindIface); err != nil {
					return nil, fmt.Errorf("invalid xray TUN bridge config: %w", err)
				}
			}
			// Validate both configs without allocating box.New fsnotify watchers before xray starts.
			if _, err := buildXraySocksConfigWithOpts(ep, 28081, bindIface, resolvedIPs, true, "warning"); err != nil {
				return nil, fmt.Errorf("invalid xray TUN bridge config: %w", err)
			}
			cfgBytes, err := buildSingBoxTUNConfigWithResolved(ep, listenPort, vpn, 28081, resolvedIPs, true, "warn")
			if err != nil {
				return nil, err
			}
			if _, _, err := ParseSingBoxOptions(cfgBytes); err != nil {
				return nil, fmt.Errorf("invalid sing-box TUN config: %w", err)
			}
			return &preparedEnginePlan{
				ep:          ep,
				listenPort:  listenPort,
				vpn:         vpn,
				wantTUN:     true,
				needsXray:   true,
				bindIface:   bindIface,
				resolvedIPs: resolvedIPs,
				hasResolved: true,
			}, nil
		}

		cfgBytes, err := buildSingBoxTUNConfigWithResolved(ep, listenPort, vpn, 0, resolvedIPs, true, "warn")
		if err != nil {
			return nil, err
		}
		ctx, opts, err := ParseSingBoxOptions(cfgBytes)
		if err != nil {
			return nil, fmt.Errorf("invalid sing-box TUN config: %w", err)
		}
		return &preparedEnginePlan{
			ep:          ep,
			listenPort:  listenPort,
			vpn:         vpn,
			wantTUN:     true,
			bindIface:   bindIface,
			resolvedIPs: resolvedIPs,
			hasResolved: true,
			boxCtx:      ctx,
			boxOpts:     opts,
			hasBoxOpts:  true,
		}, nil
	}

	bindIface := ""
	if vpn.BindPhysical {
		candIface := strings.TrimSpace(DefaultPhysicalInterfaceName())
		if candIface != "" && validatePhysicalInterfaceBinding(candIface) == nil {
			bindIface = candIface
		}
	}

	if NeedsXray(ep) {
		resolvedIP := ""
		if vpn.BindPhysical && !isIPLiteral(ep.Server) {
			rCtx, rCancel := context.WithTimeout(ctx, 3*time.Second)
			if ips := resolveIPv4BypassTUNFn(rCtx, ep.Server); len(ips) > 0 {
				resolvedIP = ips[0]
			}
			rCancel()
		}
		// Dial domain directly in non-TUN mode (no static IPv4 pinning) and defer xraycore.New until after any old Xray closes.
		pbCfg, err := buildXrayConfigWithOpts(ep, listenPort, bindIface, resolvedIP, "warning")
		if err != nil {
			return nil, fmt.Errorf("invalid xray config: %w", err)
		}
		return &preparedEnginePlan{
			ep:         ep,
			listenPort: listenPort,
			vpn:        vpn,
			bindIface:  bindIface,
			needsXray:  true,
			xrayCfg:    pbCfg,
		}, nil
	}

	var newRelay *SmartDNSRelay
	localDNSPort := 0
	if ep.Kind == happ.KindSmartDNS {
		rCtx, rCancel := context.WithTimeout(ctx, 12*time.Second)
		relay, err := StartSmartDNSRelay(rCtx, ep)
		rCancel()
		if err != nil {
			return nil, err
		}
		newRelay = relay
		localDNSPort = relay.Port()
	}
	if err := ctx.Err(); err != nil {
		closeEngineResources(nil, nil, newRelay)
		return nil, err
	}

	cfgBytes, err := BuildConfigJSONWithOptions(ep, listenPort, localDNSPort, bindIface, "warn")
	if err != nil {
		closeEngineResources(nil, nil, newRelay)
		return nil, err
	}
	ctx, opts, err := ParseSingBoxOptions(cfgBytes)
	if err != nil {
		closeEngineResources(nil, nil, newRelay)
		return nil, fmt.Errorf("invalid sing-box config: %w", err)
	}
	inst, err := box.New(box.Options{
		Context: ctx,
		Options: opts,
	})
	if err != nil {
		closeEngineResources(nil, nil, newRelay)
		return nil, fmt.Errorf("sing-box init failed: %w", err)
	}
	m.attachLogSink(inst)
	return &preparedEnginePlan{
		ep:         ep,
		listenPort: listenPort,
		vpn:        vpn,
		boxInst:    inst,
		relay:      newRelay,
	}, nil
}

func (m *Manager) callStartPrepared(b *box.Box, x *xraycore.Instance) error {
	if m.startPreparedFn != nil {
		return m.startPreparedFn(b, x)
	}
	return m.startPrepared(b, x)
}

func (m *Manager) startEnginePlan(plan *preparedEnginePlan) error {
	if plan.wantTUN && plan.needsXray {
		releaseBind := acquireXrayDynamicPhysBind()
		var xInst *xraycore.Instance
		var xrayPort int
		var startErr error
		for attempt := 0; attempt < 2; attempt++ {
			ports, err := reserveLoopbackTCPUDPPorts(1)
			if err != nil {
				releaseBind()
				return fmt.Errorf("reserve xray socks port: %w", err)
			}
			xrayPort = ports[0]
			pbCfg, err := buildXraySocksConfigWithOpts(plan.ep, xrayPort, plan.bindIface, plan.resolvedIPs, plan.hasResolved, "warning")
			if err != nil {
				releaseBind()
				return fmt.Errorf("invalid xray TUN bridge config: %w", err)
			}
			candX, err := newXrayInstance(pbCfg)
			if err != nil {
				releaseBind()
				return fmt.Errorf("xray TUN bridge init failed: %w", err)
			}
			if err := m.callStartPrepared(nil, candX); err != nil {
				_ = candX.Close()
				startErr = err
				if attempt == 0 && isAddrInUseError(err) {
					continue
				}
				releaseBind()
				return err
			}
			xInst = candX
			startErr = nil
			break
		}
		if startErr != nil {
			releaseBind()
			return startErr
		}
		plan.xrayInst = xInst
		plan.releaseDynBind = releaseBind

		// Create sing-box only after xray starts so NewLocalRuleSet fsnotify watchers never leak on xray failure.
		cfgBytes, err := buildSingBoxTUNConfigWithResolved(plan.ep, plan.listenPort, plan.vpn, xrayPort, plan.resolvedIPs, plan.hasResolved, "warn")
		if err != nil {
			closeEngineResources(nil, xInst, nil, releaseBind)
			plan.xrayInst = nil
			plan.releaseDynBind = nil
			return err
		}
		ctx, opts, err := ParseSingBoxOptions(cfgBytes)
		if err != nil {
			closeEngineResources(nil, xInst, nil, releaseBind)
			plan.xrayInst = nil
			plan.releaseDynBind = nil
			return fmt.Errorf("invalid sing-box TUN config: %w", err)
		}
		bInst, err := box.New(box.Options{Context: ctx, Options: opts})
		if err != nil {
			closeEngineResources(nil, xInst, nil, releaseBind)
			plan.xrayInst = nil
			plan.releaseDynBind = nil
			return fmt.Errorf("sing-box TUN init failed: %w", err)
		}
		m.attachLogSink(bInst)
		if err := m.callStartPrepared(bInst, nil); err != nil {
			closeEngineResources(bInst, xInst, nil, releaseBind)
			plan.xrayInst = nil
			plan.releaseDynBind = nil
			return err
		}
		plan.boxInst = bInst
		return nil
	}

	if plan.xrayCfg != nil && plan.xrayInst == nil {
		var releaseBind func()
		if plan.vpn.BindPhysical {
			releaseBind = acquireXrayDynamicPhysBind()
		}
		xInst, err := newXrayInstance(plan.xrayCfg)
		if err != nil {
			if releaseBind != nil {
				releaseBind()
			}
			return fmt.Errorf("xray init failed: %w", err)
		}
		plan.xrayInst = xInst
		plan.releaseDynBind = releaseBind
	}
	if plan.hasBoxOpts && plan.boxInst == nil {
		bInst, err := box.New(box.Options{Context: plan.boxCtx, Options: plan.boxOpts})
		if err != nil {
			return fmt.Errorf("sing-box TUN init failed: %w", err)
		}
		m.attachLogSink(bInst)
		plan.boxInst = bInst
	}
	return m.callStartPrepared(plan.boxInst, plan.xrayInst)
}

func (m *Manager) startPrepared(b *box.Box, x *xraycore.Instance) error {
	if x != nil {
		if err := startXrayInstance(x); err != nil {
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
	return m.StartWithOptionsContext(context.Background(), ep, listenPort, VPNOptions{})
}

func (m *Manager) StartContext(ctx context.Context, ep happ.Endpoint, listenPort int) error {
	return m.StartWithOptionsContext(ctx, ep, listenPort, VPNOptions{})
}

func (m *Manager) StartWithOptions(ep happ.Endpoint, listenPort int, vpn VPNOptions) error {
	return m.StartWithOptionsContext(context.Background(), ep, listenPort, vpn)
}

func (m *Manager) StartWithOptionsContext(ctx context.Context, ep happ.Endpoint, listenPort int, vpn VPNOptions) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if listenPort <= 0 || listenPort > 65535 {
		listenPort = 28080
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}

	m.mu.Lock()
	wasTUN := m.tunActive
	prevActive := m.active
	prevPort := m.port
	prevVPN := m.vpnOpts
	var preClosedBox *box.Box
	var preClosedXray *xraycore.Instance
	var preClosedRelay *SmartDNSRelay
	var preClosedBind func()
	preClosed := false
	if wasTUN && (m.instance != nil || m.xrayInst != nil || m.relay != nil) {
		preClosed = true
		preClosedBox, preClosedXray, preClosedRelay, preClosedBind = m.instance, m.xrayInst, m.relay, m.releaseDynBind
		m.instance, m.xrayInst, m.relay, m.releaseDynBind = nil, nil, nil, nil
		m.tunActive = false
		m.physIface = ""
	}
	m.mu.Unlock()

	if preClosed {
		closeEngineResources(preClosedBox, preClosedXray, preClosedRelay, preClosedBind)
	}

	rollback := func(origErr error) error {
		if prevActive.Kind != "" {
			rbPlan, rbErr := m.prepareEnginePlan(prevActive, prevPort, prevVPN)
			if rbErr == nil {
				if rbStartErr := m.startEnginePlan(rbPlan); rbStartErr == nil {
					m.mu.Lock()
					m.instance, m.xrayInst, m.relay, m.releaseDynBind = rbPlan.boxInst, rbPlan.xrayInst, rbPlan.relay, rbPlan.releaseDynBind
					m.active, m.port, m.vpnOpts, m.tunActive = prevActive, prevPort, prevVPN, rbPlan.wantTUN
					if rbPlan.wantTUN {
						m.physIface = rbPlan.bindIface
					} else {
						m.physIface = ""
					}
					m.lastErr = origErr.Error()
					m.mu.Unlock()
					return origErr
				}
				closeEngineResources(rbPlan.boxInst, rbPlan.xrayInst, rbPlan.relay, rbPlan.releaseDynBind)
			}
		}
		m.mu.Lock()
		m.active = happ.Endpoint{}
		m.tunActive = false
		m.physIface = ""
		m.lastErr = origErr.Error()
		m.mu.Unlock()
		return origErr
	}

	plan, err := m.prepareEnginePlanCtx(ctx, ep, listenPort, vpn)
	if err != nil {
		if preClosed && ctx.Err() == nil {
			return rollback(err)
		}
		return m.setLastErr(err)
	}
	if err := ctx.Err(); err != nil {
		closeEngineResources(plan.boxInst, plan.xrayInst, plan.relay, plan.releaseDynBind)
		return m.setLastErr(err)
	}

	m.mu.Lock()
	hadConflict := !preClosed && (m.port == listenPort || m.tunActive || plan.wantTUN || (m.xrayInst != nil && plan.needsXray)) && (m.instance != nil || m.xrayInst != nil)
	if hadConflict {
		prevActive = m.active
		prevPort = m.port
		prevVPN = m.vpnOpts
	}
	var oldBox *box.Box
	var oldXray *xraycore.Instance
	var oldRelay *SmartDNSRelay
	var oldBind func()
	if hadConflict {
		oldBox, oldXray, oldRelay, oldBind = m.instance, m.xrayInst, m.relay, m.releaseDynBind
		m.instance, m.xrayInst, m.relay, m.releaseDynBind = nil, nil, nil, nil
		m.tunActive = false
		m.physIface = ""
	}
	m.mu.Unlock()

	if hadConflict {
		closeEngineResources(oldBox, oldXray, oldRelay, oldBind)
	}

	if err := m.startEnginePlan(plan); err != nil {
		closeEngineResources(plan.boxInst, plan.xrayInst, plan.relay, plan.releaseDynBind)
		if preClosed || hadConflict {
			return rollback(err)
		}
		return m.setLastErr(err)
	}

	m.mu.Lock()
	prevBox, prevXray, prevRelay, prevBind := m.instance, m.xrayInst, m.relay, m.releaseDynBind
	m.instance = plan.boxInst
	m.xrayInst = plan.xrayInst
	m.relay = plan.relay
	m.releaseDynBind = plan.releaseDynBind
	m.active = ep
	m.port = listenPort
	m.vpnOpts = vpn
	m.tunActive = plan.wantTUN
	if plan.wantTUN {
		m.physIface = plan.bindIface
	} else {
		m.physIface = ""
	}
	m.lastErr = ""
	m.mu.Unlock()

	closeEngineResources(prevBox, prevXray, prevRelay, prevBind)
	return nil
}

func (m *Manager) Stop() {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.Lock()
	inst, xInst, relay, relBind := m.instance, m.xrayInst, m.relay, m.releaseDynBind
	m.instance, m.xrayInst, m.relay, m.releaseDynBind = nil, nil, nil, nil
	m.tunActive = false
	m.physIface = ""
	m.mu.Unlock()

	closeEngineResources(inst, xInst, relay, relBind)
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

func (m *Manager) ActivePhysicalIface() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.physIface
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

func reserveLoopbackTCPUDPPorts(count int) ([]int, error) {
	listeners := make([]net.Listener, 0, count)
	packetConns := make([]net.PacketConn, 0, count)
	ports := make([]int, 0, count)
	defer func() {
		for _, l := range listeners {
			_ = l.Close()
		}
		for _, pc := range packetConns {
			_ = pc.Close()
		}
	}()
	for i := 0; i < count; i++ {
		var boundPort int
		var lastErr error
		for attempt := 0; attempt < 32; attempt++ {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				return nil, err
			}
			p := ln.Addr().(*net.TCPAddr).Port
			pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", p))
			if err != nil {
				_ = ln.Close()
				lastErr = err
				continue
			}
			listeners = append(listeners, ln)
			packetConns = append(packetConns, pc)
			boundPort = p
			lastErr = nil
			break
		}
		if lastErr != nil {
			return nil, fmt.Errorf("reserve TCP+UDP loopback port: %w", lastErr)
		}
		ports = append(ports, boundPort)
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

	var ports []int
	var inst *box.Box
	for attempt := 0; attempt < 2; attempt++ {
		var err error
		ports, err = ReserveLoopbackPorts(len(liveIndices))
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
		cand, err := box.New(box.Options{Context: sCtx, Options: opts})
		if err != nil {
			return nil, err
		}
		if err := cand.Start(); err != nil {
			_ = cand.Close()
			if attempt == 0 && isAddrInUseError(err) {
				continue
			}
			return nil, err
		}
		inst = cand
		break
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
	gemOk := isGeminiProbeOK(gem)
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
	sorryLocationRe     = regexp.MustCompile(`(?i)/sorry|unsupported`)
	blockedCountryRe    = regexp.MustCompile(`(?i)^(Russia|Russian Federation|Belarus|China|Hong Kong|Macau|Iran|North Korea|Syria|Cuba|Crimea)$`)
	googleRegionMatch   = regexp.MustCompile(`(?i)Country version:</a>\s*([^<]+)</p>`)
	unsupportedGoogle   = regexp.MustCompile(`(?i)region is not supported|not available in your country`)
	geminiBlockedBodyRe = regexp.MustCompile(`(?i)gemini isn['’]t currently supported in your country|isn['’]t available in your country|country is not supported|accounts\.google\.com/ServiceLogin.*unsupported|www\.google\.com/sorry`)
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
	return ProbeVlessNodesWithOptions(ctx, nodes, nil, 5)
}

func ProbeVlessNodesCached(ctx context.Context, dataDir string, nodes []happ.Endpoint, probeAll bool) ([]VlessProbeResult, error) {
	cache := LoadStabilityCache(dataDir)
	earlyStop := 5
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

	var firstErr error
	probedAny := false
	probeGroup := func(group []happ.Endpoint, fn func(context.Context, []happ.Endpoint, int) ([]VlessProbeResult, error)) {
		for start := 0; start < len(group); start += batchSize {
			if ctx.Err() != nil {
				break
			}
			remaining := 0
			if earlyStopTopHits > 0 {
				remaining = earlyStopTopHits - topRankCount(all)
				if remaining <= 0 {
					break
				}
			}
			end := start + batchSize
			if end > len(group) {
				end = len(group)
			}
			batch := group[start:end]
			part, err := fn(ctx, batch, remaining)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				if len(batch) > 1 && ctx.Err() == nil {
					for j := range batch {
						if ctx.Err() != nil {
							break
						}
						rem := 0
						if earlyStopTopHits > 0 {
							rem = earlyStopTopHits - topRankCount(all)
							if rem <= 0 {
								break
							}
						}
						singlePart, singleErr := fn(ctx, batch[j:j+1], rem)
						if singleErr != nil {
							all = append(all, VlessProbeResult{
								Endpoint:    batch[j],
								Diagnostics: singleErr.Error(),
							})
							continue
						}
						probedAny = true
						all = append(all, singlePart...)
					}
					continue
				}
				if len(part) > 0 {
					all = append(all, part...)
				} else if ctx.Err() == nil {
					for _, ep := range batch {
						all = append(all, VlessProbeResult{
							Endpoint:    ep,
							Diagnostics: err.Error(),
						})
					}
				}
				continue
			}
			probedAny = true
			all = append(all, part...)
		}
	}

	probeGroup(singboxNodes, probeVlessBatch)
	if ctx.Err() == nil && (earlyStopTopHits <= 0 || topRankCount(all) < earlyStopTopHits) {
		probeGroup(xrayNodes, probeXrayBatch)
	}
	if !probedAny && firstErr != nil {
		return nil, firstErr
	}

	ApplyStabilityAndSort(all, cache)
	return all, nil
}

var probeSingleVlessNodeFn = probeSingleVlessNode

func probeNodeBatch(ctx context.Context, nodes []happ.Endpoint, earlyStopTopHits int, startFn func(ports []int) (func(), error)) ([]VlessProbeResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var ports []int
	var stop func()
	for attempt := 0; attempt < 2; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var err error
		ports, err = ReserveLoopbackPorts(len(nodes))
		if err != nil {
			return nil, err
		}
		stop, err = startFn(ports)
		if err != nil {
			if attempt == 0 && isAddrInUseError(err) {
				continue
			}
			return nil, err
		}
		break
	}
	defer stop()

	if err := waitPortsReady(ctx, ports, 3*time.Second); err != nil {
		return nil, err
	}

	batchCtx, batchCancel := context.WithCancel(ctx)
	defer batchCancel()

	res := make([]VlessProbeResult, len(nodes))
	canceled := make([]bool, len(nodes))
	var topHits atomic.Int32
	var earlyStopped atomic.Bool
	var wg sync.WaitGroup
	for i, n := range nodes {
		wg.Add(1)
		go func(idx int, ep happ.Endpoint, port int) {
			defer wg.Done()
			r, wasCanceled := probeSingleVlessNodeFn(batchCtx, ep, port)
			res[idx] = r
			canceled[idx] = wasCanceled
			if !wasCanceled && earlyStopTopHits > 0 && vlessProbeRank(r) >= 5 && int(topHits.Add(1)) >= earlyStopTopHits {
				earlyStopped.Store(true)
				batchCancel()
			}
		}(i, n, ports[i])
	}
	wg.Wait()

	if earlyStopped.Load() && ctx.Err() == nil {
		filtered := make([]VlessProbeResult, 0, len(res))
		for i, r := range res {
			if canceled[i] {
				continue
			}
			filtered = append(filtered, r)
		}
		return filtered, nil
	}
	return res, nil
}

func buildSingBoxBatchConfig(nodes []happ.Endpoint, ports []int) ([]byte, error) {
	if len(nodes) == 0 {
		return nil, fmt.Errorf("empty sing-box batch")
	}
	inbounds := make([]any, 0, len(nodes))
	outbounds := make([]any, 0, len(nodes)+1)
	rules := make([]any, 0, len(nodes))
	for i, n := range nodes {
		inTag := fmt.Sprintf("in-%d", i)
		outTag := fmt.Sprintf("out-%d", i)
		outMap := BuildOutboundMap(n, outTag)
		if outMap == nil {
			return nil, fmt.Errorf("unsupported endpoint kind in sing-box batch: %s", n.Kind)
		}
		outMap["domain_resolver"] = map[string]any{"server": "local-dns", "strategy": "ipv4_only"}
		inbounds = append(inbounds, map[string]any{"type": "mixed", "tag": inTag, "listen": "127.0.0.1", "listen_port": ports[i]})
		outbounds = append(outbounds, outMap)
		rules = append(rules, map[string]any{"inbound": []string{inTag}, "outbound": outTag})
	}
	outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "direct-out"})
	return json.Marshal(map[string]any{
		"log": map[string]any{"level": "error"},
		"dns": map[string]any{
			"servers": []any{
				map[string]any{"tag": "local-dns", "type": "local"},
			},
			"final":    "local-dns",
			"strategy": "ipv4_only",
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route": map[string]any{
			"auto_detect_interface": true,
			"rules":                 rules,
			"final":                 "direct-out",
		},
	})
}

func startSingBoxBatch(nodes []happ.Endpoint, ports []int) (func(), error) {
	cfgBytes, err := buildSingBoxBatchConfig(nodes, ports)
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
	var validNodes []happ.Endpoint
	var invalidResults []VlessProbeResult
	for _, n := range nodes {
		if err := validateSingBoxNode(n); err != nil {
			invalidResults = append(invalidResults, VlessProbeResult{
				Endpoint:    n,
				Reachable:   false,
				Diagnostics: err.Error(),
			})
			continue
		}
		validNodes = append(validNodes, n)
	}
	if len(validNodes) == 0 {
		return invalidResults, nil
	}
	probed, err := probeNodeBatch(ctx, validNodes, earlyStopTopHits, func(ports []int) (func(), error) {
		return startSingBoxBatch(validNodes, ports)
	})
	if err != nil {
		return invalidResults, err
	}
	return append(probed, invalidResults...), nil
}

func isGeminiProbeOK(gem httpProbeOut) bool {
	return (gem.code == 200 || gem.code == 301 || gem.code == 302 || gem.code == 307 || gem.code == 308) &&
		!sorryLocationRe.MatchString(gem.loc) &&
		!sorryLocationRe.MatchString(gem.finalURL) &&
		!unsupportedGoogle.MatchString(gem.body) &&
		!geminiBlockedBodyRe.MatchString(gem.body)
}

func probeSingleVlessNode(ctx context.Context, ep happ.Endpoint, port int) (VlessProbeResult, bool) {
	tr, err := newProxyTransport(fmt.Sprintf("http://127.0.0.1:%d", port))
	if err != nil {
		return VlessProbeResult{Endpoint: ep, Diagnostics: err.Error()}, false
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
	if geo.code == 0 && errors.Is(geo.rawErr, context.Canceled) {
		return VlessProbeResult{Endpoint: ep, LatencyMs: geo.ms, Diagnostics: geo.err}, true
	}
	country := ""
	if m := googleRegionMatch.FindStringSubmatch(geo.body); len(m) > 1 {
		country = strings.TrimSpace(m[1])
	}

	geoLoc := geo.redirectOrFinalURL()
	clean := geo.code == 200 && country != "" && country != "?" &&
		!blockedCountryRe.MatchString(country) &&
		!unsupportedGoogle.MatchString(geo.body) &&
		!sorryLocationRe.MatchString(geoLoc)

	var nbOk, gemClean bool
	shouldProbeServices := geo.code == 200 &&
		!blockedCountryRe.MatchString(country) &&
		!unsupportedGoogle.MatchString(geo.body) &&
		!sorryLocationRe.MatchString(geoLoc)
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
		if errors.Is(nb.rawErr, context.Canceled) || errors.Is(gem.rawErr, context.Canceled) {
			return VlessProbeResult{Endpoint: ep, LatencyMs: geo.ms, Diagnostics: context.Canceled.Error()}, true
		}
		nbOk = nb.code == 200
		gemClean = isGeminiProbeOK(gem)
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
	}, false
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

func WaitProxyReady(ctx context.Context, proxyAddr string, maxWait time.Duration) bool {
	if maxWait <= 0 {
		maxWait = 6 * time.Second
	}
	tr, err := newProxyTransport(proxyAddr)
	if err != nil {
		return false
	}
	defer tr.CloseIdleConnections()

	deadline := time.Now().Add(maxWait)
	for {
		rem := time.Until(deadline)
		if rem <= 250*time.Millisecond || ctx.Err() != nil {
			return false
		}
		perTry := 3500 * time.Millisecond
		if rem < perTry {
			perTry = rem
		}
		cli := &http.Client{
			Transport: tr,
			Timeout:   perTry,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		r := probeURLWithLimit(ctx, cli, http.MethodGet, "https://www.gstatic.com/generate_204", "", 4096)
		if r.code > 0 {
			return true
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return false
		}
		timer := time.NewTimer(300 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false
		case <-timer.C:
		}
	}
}

var newConnectivityTransportFn = func(proxyAddr string) (http.RoundTripper, func(), error) {
	tr, err := newProxyTransport(proxyAddr)
	if err != nil {
		return nil, nil, err
	}
	return tr, tr.CloseIdleConnections, nil
}

func TestConnectivity(ctx context.Context, proxyAddr string, isSmartDNS bool) []ConnectivityCheckItem {
	tr, cleanup, err := newConnectivityTransportFn(proxyAddr)
	if err != nil {
		return []ConnectivityCheckItem{{Name: "Proxy URL", OK: false, Detail: err.Error()}}
	}
	if cleanup != nil {
		defer cleanup()
	}

	client := &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	geoClient := &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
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
			maxBytes := int64(64 * 1024)
			if t.kind == "geo" {
				cli = geoClient
				maxBytes = 2 * 1024 * 1024
			} else if t.kind == "ip" {
				maxBytes = 256 * 1024
			}
			r := probeURLWithLimit(ctx, cli, http.MethodGet, t.url, "", maxBytes)
			ok := containsInt(t.expect, r.code)
			detail := fmt.Sprintf("HTTP %d", r.code)
			if t.kind == "ip" {
				ipStr, ctry := parseIPInfoJSON(r.body)
				if r.code == 200 && ipStr != "" {
					if ctry != "" {
						detail = fmt.Sprintf("%s (%s)", ipStr, ctry)
					} else {
						detail = ipStr
					}
				} else {
					fb := probeURLWithLimit(ctx, client, http.MethodGet, "https://api.ipify.org?format=json", "", 64*1024)
					fbIP, _ := parseIPInfoJSON(fb.body)
					if fb.code == 200 && fbIP != "" {
						ok = true
						r.code = fb.code
						r.ms = fb.ms
						detail = fmt.Sprintf("%s (ipify)", fbIP)
					} else {
						ok = false
						if r.code == 0 && r.err != "" {
							detail = r.err
						} else {
							detail = fmt.Sprintf("ipinfo HTTP %d", r.code)
						}
					}
				}
			} else if r.code == 0 {
				detail = r.err
			} else if t.kind == "geo" {
				ok, _, detail = evalGoogleGeo(r.code, r.redirectOrFinalURL(), r.body)
			} else if t.name == "Gemini" && ok && !isGeminiProbeOK(r) {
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
	code     int
	loc      string
	finalURL string
	body     string
	ms       int64
	err      string
	rawErr   error
}

func (o httpProbeOut) redirectOrFinalURL() string {
	if sorryLocationRe.MatchString(o.loc) {
		return o.loc
	}
	if sorryLocationRe.MatchString(o.finalURL) {
		return o.finalURL
	}
	if o.loc != "" {
		return o.loc
	}
	return o.finalURL
}

func probeURL(ctx context.Context, client *http.Client, method, targetURL, body string) httpProbeOut {
	return probeURLWithLimit(ctx, client, method, targetURL, body, 2*1024*1024)
}

func probeURLWithLimit(ctx context.Context, client *http.Client, method, targetURL, body string, maxBytes int64) httpProbeOut {
	if maxBytes <= 0 {
		maxBytes = 2 * 1024 * 1024
	}
	start := time.Now()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return httpProbeOut{ms: time.Since(start).Milliseconds(), err: err.Error(), rawErr: err}
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return httpProbeOut{ms: time.Since(start).Milliseconds(), err: err.Error(), rawErr: err}
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	finalURL := ""
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	if readErr != nil {
		return httpProbeOut{
			loc:      resp.Header.Get("Location"),
			finalURL: finalURL,
			body:     string(raw),
			ms:       time.Since(start).Milliseconds(),
			err:      readErr.Error(),
			rawErr:   readErr,
		}
	}
	return httpProbeOut{
		code:     resp.StatusCode,
		loc:      resp.Header.Get("Location"),
		finalURL: finalURL,
		body:     string(raw),
		ms:       time.Since(start).Milliseconds(),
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
