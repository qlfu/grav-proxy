package engine

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/app/dispatcher"
	applog "github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/router"
	clog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/uuid"
	xraycore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/proxy/vless"
	vlessout "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	xtls "github.com/xtls/xray-core/transport/internet/tls"

	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	_ "github.com/xtls/xray-core/proxy/http"
	_ "github.com/xtls/xray-core/transport/internet/tagged/taggedimpl"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/udp"

	"github.com/qlfu/grav-proxy/internal/happ"
)

func NeedsXray(ep happ.Endpoint) bool {
	return ep.Kind == happ.KindVLESS && (ep.Transport == "xhttp" || ep.Transport == "splithttp")
}

type xhttpXmuxJSON struct {
	MaxConcurrency   json.RawMessage `json:"maxConcurrency"`
	MaxConnections   json.RawMessage `json:"maxConnections"`
	CMaxReuseTimes   json.RawMessage `json:"cMaxReuseTimes"`
	HMaxRequestTimes json.RawMessage `json:"hMaxRequestTimes"`
	HMaxReusableSecs json.RawMessage `json:"hMaxReusableSecs"`
	HKeepAlivePeriod int64           `json:"hKeepAlivePeriod"`
}

type xhttpExtraJSON struct {
	Headers              map[string]string `json:"headers"`
	XPaddingBytes        json.RawMessage   `json:"xPaddingBytes"`
	XPaddingObfsMode     bool              `json:"xPaddingObfsMode"`
	XPaddingKey          string            `json:"xPaddingKey"`
	XPaddingHeader       string            `json:"xPaddingHeader"`
	XPaddingPlacement    string            `json:"xPaddingPlacement"`
	XPaddingMethod       string            `json:"xPaddingMethod"`
	UplinkHTTPMethod     string            `json:"uplinkHTTPMethod"`
	SessionPlacement     string            `json:"sessionPlacement"`
	SessionKey           string            `json:"sessionKey"`
	SeqPlacement         string            `json:"seqPlacement"`
	SeqKey               string            `json:"seqKey"`
	UplinkDataPlacement  string            `json:"uplinkDataPlacement"`
	UplinkDataKey        string            `json:"uplinkDataKey"`
	UplinkChunkSize      json.RawMessage   `json:"uplinkChunkSize"`
	NoGRPCHeader         bool              `json:"noGRPCHeader"`
	NoSSEHeader          bool              `json:"noSSEHeader"`
	ScMaxEachPostBytes   json.RawMessage   `json:"scMaxEachPostBytes"`
	ScMinPostsIntervalMs json.RawMessage   `json:"scMinPostsIntervalMs"`
	ScMaxBufferedPosts   int64             `json:"scMaxBufferedPosts"`
	ScStreamUpServerSecs json.RawMessage   `json:"scStreamUpServerSecs"`
	ServerMaxHeaderBytes int32             `json:"serverMaxHeaderBytes"`
	Xmux                 *xhttpXmuxJSON    `json:"xmux"`
}

func parseXrayRange(raw json.RawMessage) *splithttp.RangeConfig {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return &splithttp.RangeConfig{}
	}
	if n, err := strconv.ParseInt(s, 10, 32); err == nil {
		return &splithttp.RangeConfig{From: int32(n), To: int32(n)}
	}
	var str string
	if err := json.Unmarshal(raw, &str); err != nil {
		return &splithttp.RangeConfig{}
	}
	str = strings.TrimSpace(str)
	if str == "" {
		return &splithttp.RangeConfig{}
	}
	parts := strings.SplitN(str, "-", 2)
	from, err := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 32)
	if err != nil {
		return &splithttp.RangeConfig{}
	}
	to := from
	if len(parts) == 2 {
		if v, err := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 32); err == nil {
			to = v
		}
	}
	if to < from {
		from, to = to, from
	}
	return &splithttp.RangeConfig{From: int32(from), To: int32(to)}
}

func buildSplitHTTPConfig(ep happ.Endpoint) (*splithttp.Config, error) {
	mode := strings.ToLower(strings.TrimSpace(ep.XHTTPMode))
	switch mode {
	case "":
		mode = "auto"
	case "auto", "packet-up", "stream-up", "stream-one":
	default:
		return nil, fmt.Errorf("unsupported xhttp mode: %s", mode)
	}

	var ex xhttpExtraJSON
	if raw := strings.TrimSpace(ep.XHTTPExtra); raw != "" {
		_ = json.Unmarshal([]byte(raw), &ex)
	}

	host := strings.TrimSpace(ep.Host)
	var headers map[string]string
	if len(ex.Headers) > 0 {
		headers = make(map[string]string, len(ex.Headers))
		for k, v := range ex.Headers {
			if strings.EqualFold(k, "host") {
				if host == "" {
					host = strings.TrimSpace(v)
				}
				continue
			}
			headers[k] = v
		}
	}

	xPadKey := ex.XPaddingKey
	if xPadKey == "" {
		xPadKey = "x_padding"
	}
	xPadHdr := ex.XPaddingHeader
	if xPadHdr == "" {
		xPadHdr = "X-Padding"
	}
	xPadPlace := ex.XPaddingPlacement
	if xPadPlace == "" {
		xPadPlace = "queryInHeader"
	}
	xPadMethod := ex.XPaddingMethod
	if xPadMethod == "" {
		xPadMethod = "repeat-x"
	}
	upMethod := strings.ToUpper(strings.TrimSpace(ex.UplinkHTTPMethod))
	if upMethod == "" {
		upMethod = "POST"
	}
	sessPlace := ex.SessionPlacement
	if sessPlace == "" {
		sessPlace = "path"
	}
	seqPlace := ex.SeqPlacement
	if seqPlace == "" {
		seqPlace = "path"
	}
	sessKey := ex.SessionKey
	if sessPlace != "path" && sessKey == "" {
		if sessPlace == "header" {
			sessKey = "X-Session"
		} else {
			sessKey = "x_session"
		}
	}
	seqKey := ex.SeqKey
	if seqPlace != "path" && seqKey == "" {
		if seqPlace == "header" {
			seqKey = "X-Seq"
		} else {
			seqKey = "x_seq"
		}
	}
	upPlace := ex.UplinkDataPlacement
	if upPlace == "" {
		upPlace = splithttp.PlacementAuto
	}
	upKey := ex.UplinkDataKey
	if upPlace != splithttp.PlacementBody && upKey == "" {
		if upPlace == splithttp.PlacementCookie {
			upKey = "x_data"
		} else {
			upKey = "X-Data"
		}
	}

	xmux := &splithttp.XmuxConfig{
		MaxConcurrency:   &splithttp.RangeConfig{From: 1, To: 1},
		MaxConnections:   &splithttp.RangeConfig{},
		CMaxReuseTimes:   &splithttp.RangeConfig{},
		HMaxRequestTimes: &splithttp.RangeConfig{From: 600, To: 900},
		HMaxReusableSecs: &splithttp.RangeConfig{From: 1800, To: 3000},
		HKeepAlivePeriod: 15,
	}
	if ex.Xmux != nil {
		xmux = &splithttp.XmuxConfig{
			MaxConcurrency:   parseXrayRange(ex.Xmux.MaxConcurrency),
			MaxConnections:   parseXrayRange(ex.Xmux.MaxConnections),
			CMaxReuseTimes:   parseXrayRange(ex.Xmux.CMaxReuseTimes),
			HMaxRequestTimes: parseXrayRange(ex.Xmux.HMaxRequestTimes),
			HMaxReusableSecs: parseXrayRange(ex.Xmux.HMaxReusableSecs),
			HKeepAlivePeriod: ex.Xmux.HKeepAlivePeriod,
		}
		if xmux.MaxConnections.To > 0 && xmux.MaxConcurrency.To > 0 {
			xmux.MaxConnections = &splithttp.RangeConfig{}
		}
		if xmux.MaxConcurrency.To == 0 && xmux.MaxConnections.To > 0 {
			if xmux.MaxConnections.To < 4 {
				xmux.MaxConnections = &splithttp.RangeConfig{From: 4, To: 6}
			} else if xmux.MaxConnections.From < 4 {
				xmux.MaxConnections.From = 4
			}
		}
		if xmux.HKeepAlivePeriod == 0 {
			xmux.HKeepAlivePeriod = 15
		}
	}

	return &splithttp.Config{
		Host:                 host,
		Path:                 defaultSlash(ep.Path),
		Mode:                 mode,
		Headers:              headers,
		XPaddingBytes:        parseXrayRange(ex.XPaddingBytes),
		XPaddingObfsMode:     ex.XPaddingObfsMode,
		XPaddingKey:          xPadKey,
		XPaddingHeader:       xPadHdr,
		XPaddingPlacement:    xPadPlace,
		XPaddingMethod:       xPadMethod,
		UplinkHTTPMethod:     upMethod,
		SessionPlacement:     sessPlace,
		SeqPlacement:         seqPlace,
		SessionKey:           sessKey,
		SeqKey:               seqKey,
		UplinkDataPlacement:  upPlace,
		UplinkDataKey:        upKey,
		UplinkChunkSize:      parseXrayRange(ex.UplinkChunkSize),
		NoGRPCHeader:         ex.NoGRPCHeader,
		NoSSEHeader:          ex.NoSSEHeader,
		ScMaxEachPostBytes:   parseXrayRange(ex.ScMaxEachPostBytes),
		ScMinPostsIntervalMs: parseXrayRange(ex.ScMinPostsIntervalMs),
		ScMaxBufferedPosts:   ex.ScMaxBufferedPosts,
		ScStreamUpServerSecs: parseXrayRange(ex.ScStreamUpServerSecs),
		ServerMaxHeaderBytes: ex.ServerMaxHeaderBytes,
		Xmux:                 xmux,
	}, nil
}

func buildXrayOutbound(ep happ.Endpoint, tag string) (*xraycore.OutboundHandlerConfig, error) {
	if ep.Kind != happ.KindVLESS {
		return nil, fmt.Errorf("unsupported xray endpoint kind: %s", ep.Kind)
	}
	parsedUUID, err := uuid.ParseString(ep.UUID)
	if err != nil {
		return nil, fmt.Errorf("invalid VLESS UUID: %w", err)
	}

	account := &vless.Account{
		Id:         parsedUUID.String(),
		Flow:       ep.Flow,
		Encryption: "none",
	}
	vlessCfg := &vlessout.Config{
		Vnext: &protocol.ServerEndpoint{
			Address: xnet.NewIPOrDomain(xnet.ParseAddress(ep.Server)),
			Port:    uint32(ep.Port),
			User: &protocol.User{
				Account: serial.ToTypedMessage(account),
			},
		},
	}

	stream := &internet.StreamConfig{
		ProtocolName: "splithttp",
		SocketSettings: &internet.SocketConfig{
			DomainStrategy:       internet.DomainStrategy_USE_IP4,
			TcpKeepAliveIdle:     15,
			TcpKeepAliveInterval: 10,
		},
	}

	shCfg, err := buildSplitHTTPConfig(ep)
	if err != nil {
		return nil, err
	}
	stream.TransportSettings = []*internet.TransportConfig{
		{
			ProtocolName: "splithttp",
			Settings:     serial.ToTypedMessage(shCfg),
		},
	}

	if ep.Security == "reality" || ep.PBK != "" {
		sni, fp := resolveTLSParams(ep)
		fp = strings.ToLower(fp)
		if fp == "unsafe" || fp == "hellogolang" || xtls.GetFingerprint(fp) == nil {
			fp = "chrome"
		}
		pbk, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(ep.PBK), "="))
		if err != nil || len(pbk) != 32 {
			return nil, fmt.Errorf("invalid Reality public key")
		}
		sid := make([]byte, 8)
		if s := strings.TrimSpace(ep.SID); s != "" {
			if len(s) > 16 {
				return nil, fmt.Errorf("invalid Reality shortId: too long")
			}
			if _, err = hex.Decode(sid, []byte(s)); err != nil {
				return nil, fmt.Errorf("invalid Reality shortId: %w", err)
			}
		}
		rCfg := &reality.Config{
			ServerName:  sni,
			Fingerprint: fp,
			PublicKey:   pbk,
			ShortId:     sid,
			SpiderX:     "/",
			SpiderY:     make([]int64, 10),
		}
		tm := serial.ToTypedMessage(rCfg)
		stream.SecurityType = tm.Type
		stream.SecuritySettings = []*serial.TypedMessage{tm}
	} else if ep.Security == "tls" {
		sni, fp := resolveTLSParams(ep)
		fp = strings.ToLower(fp)
		if fp != "unsafe" && xtls.GetFingerprint(fp) == nil {
			fp = "chrome"
		}
		tCfg := &xtls.Config{
			ServerName:   sni,
			Fingerprint:  fp,
			NextProtocol: parseALPNList(ep.ALPN),
		}
		tm := serial.ToTypedMessage(tCfg)
		stream.SecurityType = tm.Type
		stream.SecuritySettings = []*serial.TypedMessage{tm}
	}

	return &xraycore.OutboundHandlerConfig{
		Tag: tag,
		SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
			StreamSettings: stream,
		}),
		ProxySettings: serial.ToTypedMessage(vlessCfg),
	}, nil
}

func buildXrayMixedInbound(tag string, port int) *xraycore.InboundHandlerConfig {
	return buildXraySocksInbound(tag, port, false)
}

func buildXraySocksInbound(tag string, port int, udpEnabled bool) *xraycore.InboundHandlerConfig {
	p := uint32(port)
	return &xraycore.InboundHandlerConfig{
		Tag: tag,
		ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
			Listen: xnet.NewIPOrDomain(xnet.LocalHostIP),
			PortList: &xnet.PortList{
				Range: []*xnet.PortRange{{From: p, To: p}},
			},
		}),
		ProxySettings: serial.ToTypedMessage(&socks.ServerConfig{
			AuthType:   socks.AuthType_NO_AUTH,
			UdpEnabled: udpEnabled,
			Address:    xnet.NewIPOrDomain(xnet.LocalHostIP),
		}),
	}
}

func BuildXraySocksConfig(ep happ.Endpoint, socksPort int, logLevel string) (*xraycore.Config, error) {
	if socksPort <= 0 || socksPort > 65535 {
		return nil, fmt.Errorf("invalid xray socks port: %d", socksPort)
	}
	vlessOut, err := buildXrayOutbound(ep, "vps-out")
	if err != nil {
		return nil, err
	}
	return &xraycore.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(xrayLogConfig(logLevel)),
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(xraySessionPolicy()),
		},
		Inbound:  []*xraycore.InboundHandlerConfig{buildXraySocksInbound("socks-in", socksPort, true)},
		Outbound: []*xraycore.OutboundHandlerConfig{vlessOut},
	}, nil
}

func buildXrayPrivateCIDRs() []*router.CIDR {
	raw := privateCIDRs()
	out := make([]*router.CIDR, 0, len(raw))
	for _, s := range raw {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			continue
		}
		out = append(out, &router.CIDR{
			Ip:     pfx.Addr().AsSlice(),
			Prefix: uint32(pfx.Bits()),
		})
	}
	return out
}

func xrayLogConfig(logLevel string) *applog.Config {
	sev := clog.Severity_Warning
	errType := applog.LogType_Console
	switch strings.ToLower(strings.TrimSpace(logLevel)) {
	case "none", "error":
		sev = clog.Severity_Error
		errType = applog.LogType_None
	}
	return &applog.Config{
		ErrorLogType:  errType,
		ErrorLogLevel: sev,
		AccessLogType: applog.LogType_None,
	}
}

func xraySessionPolicy() *policy.Config {
	return &policy.Config{
		Level: map[uint32]*policy.Policy{
			0: {
				Timeout: &policy.Policy_Timeout{
					Handshake:      &policy.Second{Value: 60},
					ConnectionIdle: &policy.Second{Value: 900},
					UplinkOnly:     &policy.Second{Value: 5},
					DownlinkOnly:   &policy.Second{Value: 10},
				},
			},
		},
	}
}

func BuildXrayConfig(ep happ.Endpoint, listenPort int, logLevel string) (*xraycore.Config, error) {
	if listenPort <= 0 || listenPort > 65535 {
		listenPort = 28080
	}
	vlessOut, err := buildXrayOutbound(ep, "vps-out")
	if err != nil {
		return nil, err
	}
	directOut := &xraycore.OutboundHandlerConfig{
		Tag:           "direct-out",
		ProxySettings: serial.ToTypedMessage(&freedom.Config{}),
	}

	routerCfg := &router.Config{
		DomainStrategy: router.Config_AsIs,
		Rule: []*router.RoutingRule{
			{
				TargetTag: &router.RoutingRule_Tag{Tag: "direct-out"},
				Domain: []*router.Domain{
					{Type: router.Domain_Domain, Value: "localhost"},
					{Type: router.Domain_Domain, Value: "local"},
					{Type: router.Domain_Domain, Value: "lan"},
				},
			},
			{
				TargetTag: &router.RoutingRule_Tag{Tag: "direct-out"},
				Geoip: []*router.GeoIP{
					{Cidr: buildXrayPrivateCIDRs()},
				},
			},
		},
	}

	return &xraycore.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(xrayLogConfig(logLevel)),
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(xraySessionPolicy()),
			serial.ToTypedMessage(routerCfg),
		},
		Inbound:  []*xraycore.InboundHandlerConfig{buildXrayMixedInbound("ag-in", listenPort)},
		Outbound: []*xraycore.OutboundHandlerConfig{vlessOut, directOut},
	}, nil
}

func startXrayBatch(nodes []happ.Endpoint, ports []int) (func(), error) {
	inbounds := make([]*xraycore.InboundHandlerConfig, 0, len(nodes))
	outbounds := make([]*xraycore.OutboundHandlerConfig, 0, len(nodes))
	rules := make([]*router.RoutingRule, 0, len(nodes))
	for i, n := range nodes {
		inTag := fmt.Sprintf("in-%d", i)
		outTag := fmt.Sprintf("out-%d", i)
		ob, err := buildXrayOutbound(n, outTag)
		if err != nil {
			return nil, err
		}
		inbounds = append(inbounds, buildXrayMixedInbound(inTag, ports[i]))
		outbounds = append(outbounds, ob)
		rules = append(rules, &router.RoutingRule{
			TargetTag:  &router.RoutingRule_Tag{Tag: outTag},
			InboundTag: []string{inTag},
		})
	}

	pbCfg := &xraycore.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(xrayLogConfig("none")),
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(xraySessionPolicy()),
			serial.ToTypedMessage(&router.Config{
				DomainStrategy: router.Config_AsIs,
				Rule:           rules,
			}),
		},
		Inbound:  inbounds,
		Outbound: outbounds,
	}
	inst, err := xraycore.New(pbCfg)
	if err != nil {
		return nil, fmt.Errorf("xray init failed: %w", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return nil, fmt.Errorf("xray start failed: %w", err)
	}
	return func() { _ = inst.Close() }, nil
}

func probeXrayBatch(ctx context.Context, nodes []happ.Endpoint, earlyStopTopHits int) ([]VlessProbeResult, error) {
	return probeNodeBatch(ctx, nodes, earlyStopTopHits, func(ports []int) (func(), error) {
		return startXrayBatch(nodes, ports)
	})
}
