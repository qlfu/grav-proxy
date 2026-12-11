package engine

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/xtls/xray-core/app/dispatcher"
	applog "github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/router"
	xbuf "github.com/xtls/xray-core/common/buf"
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
	tr := strings.ToLower(strings.TrimSpace(ep.Transport))
	return ep.Kind == happ.KindVLESS && (tr == "xhttp" || tr == "splithttp")
}

// xraycore.New writes unsynchronized globals via internet.InitSystemDialer.
var (
	xrayLifecycleMu    sync.Mutex
	xrayLogHandlerInit bool
	xrayDynBindCount   atomic.Int32
)

type noopXrayLogHandler struct{}

func (noopXrayLogHandler) Handle(clog.Message) {}

func init() {
	// Register once at init before any Dial goroutine exists; DefaultSystemDialer.controllers has no mutex.
	_ = internet.RegisterDialerController(xrayDynamicPhysicalBindControl)
}

func acquireXrayDynamicPhysBind() func() {
	xrayDynBindCount.Add(1)
	var once sync.Once
	return func() {
		once.Do(func() {
			xrayDynBindCount.Add(-1)
		})
	}
}

func xrayDynamicPhysicalBindControl(network, address string, c syscall.RawConn) error {
	if xrayDynBindCount.Load() <= 0 {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil || isLoopbackHost(host) {
		return nil
	}
	ifIdx := DefaultPhysicalInterfaceIndex()
	if ifIdx <= 0 {
		return nil
	}
	return bindSocketToInterface(ifIdx)(network, address, c)
}

func hasXrayLogApp(pbCfg *xraycore.Config) bool {
	if pbCfg == nil {
		return false
	}
	logType := serial.GetMessageType(&applog.Config{})
	for _, app := range pbCfg.App {
		if app != nil && app.Type == logType {
			return true
		}
	}
	return false
}

func newXrayInstance(pbCfg *xraycore.Config) (*xraycore.Instance, error) {
	xrayLifecycleMu.Lock()
	defer xrayLifecycleMu.Unlock()
	if hasXrayLogApp(pbCfg) {
		xrayLogHandlerInit = true
	} else if !xrayLogHandlerInit {
		clog.RegisterHandler(noopXrayLogHandler{})
		xrayLogHandlerInit = true
	}
	return xraycore.New(pbCfg)
}

func startXrayInstance(inst *xraycore.Instance) error {
	xrayLifecycleMu.Lock()
	defer xrayLifecycleMu.Unlock()
	return inst.Start()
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
	DownloadSettings     json.RawMessage   `json:"downloadSettings"`
}

const (
	maxXHTTPPaddingBytes        = 65536
	maxXHTTPPostBytes           = 64 * 1024 * 1024
	maxXHTTPPostIntervalMs      = 60000
	maxXHTTPBufferedPosts       = 4096
	maxXHTTPStreamUpServerSecs  = 86400
	maxXHTTPServerHeaderBytes   = 1 << 20
	maxXHTTPHeaders             = 64
	maxXHTTPXmuxConcurrency     = 1024
	maxXHTTPXmuxConnections     = 256
	maxXHTTPXmuxReuseOrRequests = 1_000_000
	maxXHTTPXmuxReusableSecs    = 86400
	maxXHTTPXmuxKeepAliveSecs   = 86400
)

type xrayRangeRule struct {
	allowZero bool
	minVal    int32
	maxVal    int32
}

var (
	rangeRuleXPaddingBytes        = xrayRangeRule{minVal: 1, maxVal: maxXHTTPPaddingBytes}
	rangeRuleScMaxEachPostBytes   = xrayRangeRule{minVal: 1, maxVal: maxXHTTPPostBytes}
	rangeRuleUplinkChunkSize      = xrayRangeRule{minVal: 1, maxVal: maxXHTTPPostBytes}
	rangeRuleScMinPostsIntervalMs = xrayRangeRule{minVal: 1, maxVal: maxXHTTPPostIntervalMs}
	rangeRuleScStreamUpServerSecs = xrayRangeRule{minVal: 1, maxVal: maxXHTTPStreamUpServerSecs}
	rangeRuleXmuxMaxConcurrency   = xrayRangeRule{allowZero: true, minVal: 1, maxVal: maxXHTTPXmuxConcurrency}
	rangeRuleXmuxMaxConnections   = xrayRangeRule{allowZero: true, minVal: 1, maxVal: maxXHTTPXmuxConnections}
	rangeRuleXmuxCMaxReuseTimes   = xrayRangeRule{allowZero: true, minVal: 1, maxVal: maxXHTTPXmuxReuseOrRequests}
	rangeRuleXmuxHMaxRequestTimes = xrayRangeRule{allowZero: true, minVal: 1, maxVal: maxXHTTPXmuxReuseOrRequests}
	rangeRuleXmuxHMaxReusableSecs = xrayRangeRule{allowZero: true, minVal: 1, maxVal: maxXHTTPXmuxReusableSecs}
)

func isHTTPToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func hasInvalidHeaderValue(s string) bool {
	for i := 0; i < len(s); i++ {
		if (s[i] < 0x20 && s[i] != '\t') || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func hasWhitespaceOrControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

func parseIPv6Literal(s string) (netip.Addr, bool) {
	inner := s
	if strings.HasPrefix(inner, "[") || strings.HasSuffix(inner, "]") {
		if !strings.HasPrefix(inner, "[") || !strings.HasSuffix(inner, "]") {
			return netip.Addr{}, false
		}
		inner = inner[1 : len(inner)-1]
	}
	addr, err := netip.ParseAddr(inner)
	if err != nil || !addr.Is6() || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr, true
}

func isIPLiteral(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	if _, ok := parseIPv6Literal(s); ok {
		return true
	}
	addr, err := netip.ParseAddr(s)
	return err == nil && addr.Is4()
}

func validateXrayServerHost(raw string) (string, error) {
	if !utf8.ValidString(raw) || hasControlChars(raw) {
		return "", fmt.Errorf("invalid xray server address: %q", raw)
	}
	server := strings.Trim(raw, " ")
	if server == "" || hasWhitespaceOrControl(server) || strings.ContainsAny(server, "/\\@?#%") {
		return "", fmt.Errorf("invalid xray server address: %q", raw)
	}
	checkHost := server
	if strings.ContainsAny(server, ":[]") {
		addr, ok := parseIPv6Literal(server)
		if !ok {
			return "", fmt.Errorf("invalid xray server address: %q", raw)
		}
		checkHost = "[" + addr.String() + "]"
	}
	u := url.URL{Scheme: "https", Host: checkHost, Path: "/"}
	req, err := http.NewRequest(http.MethodPost, u.String(), nil)
	if err != nil {
		return "", fmt.Errorf("invalid xray server address %q: %w", raw, err)
	}
	if err := req.Write(io.Discard); err != nil {
		return "", fmt.Errorf("invalid xray server address %q: %w", raw, err)
	}
	return server, nil
}

func validateXraySNI(raw string) (string, error) {
	if !utf8.ValidString(raw) || hasControlChars(raw) {
		return "", fmt.Errorf("invalid xray SNI: %q", raw)
	}
	sni := strings.Trim(raw, " ")
	if sni == "" {
		return "", nil
	}
	if hasWhitespaceOrControl(sni) || strings.ContainsAny(sni, "/\\@?#%:[]") {
		return "", fmt.Errorf("invalid xray SNI: %q", raw)
	}
	u := url.URL{Scheme: "https", Host: sni, Path: "/"}
	req, err := http.NewRequest(http.MethodPost, u.String(), nil)
	if err != nil {
		return "", fmt.Errorf("invalid xray SNI %q: %w", raw, err)
	}
	if err := req.Write(io.Discard); err != nil {
		return "", fmt.Errorf("invalid xray SNI %q: %w", raw, err)
	}
	return sni, nil
}

func parseXrayRange(raw json.RawMessage, field string, rule xrayRangeRule) (*splithttp.RangeConfig, error) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return &splithttp.RangeConfig{}, nil
	}

	var from, to int64
	if s[0] == '"' {
		var str string
		if err := json.Unmarshal(raw, &str); err != nil {
			return nil, fmt.Errorf("invalid xhttp %s range: %w", field, err)
		}
		str = strings.TrimSpace(str)
		if str == "" {
			return &splithttp.RangeConfig{}, nil
		}
		if strings.HasPrefix(str, "-") {
			return nil, fmt.Errorf("invalid xhttp %s range %q: negative values are not allowed", field, str)
		}
		parts := strings.Split(str, "-")
		switch len(parts) {
		case 1:
			v, err := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 64)
			if err != nil {
				return nil, fmt.Errorf("invalid xhttp %s range %q: %w", field, str, err)
			}
			from, to = v, v
		case 2:
			p0, p1 := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
			if p0 == "" || p1 == "" {
				return nil, fmt.Errorf("invalid xhttp %s range %q", field, str)
			}
			v0, err := strconv.ParseInt(p0, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("invalid xhttp %s range %q: %w", field, str, err)
			}
			v1, err := strconv.ParseInt(p1, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("invalid xhttp %s range %q: %w", field, str, err)
			}
			from, to = v0, v1
		default:
			return nil, fmt.Errorf("invalid xhttp %s range %q", field, str)
		}
	} else {
		if strings.HasPrefix(s, "-") {
			return nil, fmt.Errorf("invalid xhttp %s range %s: negative values are not allowed", field, s)
		}
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid xhttp %s range %s: expected integer or \"min-max\" string", field, s)
		}
		from, to = v, v
	}

	if from < 0 || to < 0 {
		return nil, fmt.Errorf("invalid xhttp %s range: negative values are not allowed (%d-%d)", field, from, to)
	}
	if from > to {
		return nil, fmt.Errorf("invalid xhttp %s range: min (%d) > max (%d)", field, from, to)
	}
	if from > math.MaxInt32 || to > math.MaxInt32 {
		return nil, fmt.Errorf("invalid xhttp %s range: exceeds int32 bounds (%d-%d)", field, from, to)
	}
	if from == 0 && to == 0 {
		if rule.allowZero {
			return &splithttp.RangeConfig{}, nil
		}
		return nil, fmt.Errorf("invalid xhttp %s range: must be >= %d", field, rule.minVal)
	}
	if from < int64(rule.minVal) {
		return nil, fmt.Errorf("invalid xhttp %s range: min (%d) < %d", field, from, rule.minVal)
	}
	if rule.maxVal > 0 && to > int64(rule.maxVal) {
		return nil, fmt.Errorf("invalid xhttp %s range: max (%d) > %d", field, to, rule.maxVal)
	}
	return &splithttp.RangeConfig{From: int32(from), To: int32(to)}, nil
}

func buildSplitHTTPConfig(ep happ.Endpoint) (*splithttp.Config, error) {
	return buildSplitHTTPConfigWithProbe(ep, false)
}

func buildSplitHTTPConfigWithProbe(ep happ.Endpoint, forProbe bool) (*splithttp.Config, error) {
	if !utf8.ValidString(ep.XHTTPMode) || !utf8.ValidString(ep.XHTTPExtra) || !utf8.ValidString(ep.Host) || !utf8.ValidString(ep.Path) {
		return nil, fmt.Errorf("invalid UTF-8 in xhttp endpoint fields")
	}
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
		if raw[0] != '{' {
			return nil, fmt.Errorf("invalid xhttp extra JSON: expected object")
		}
		if err := json.Unmarshal([]byte(raw), &ex); err != nil {
			return nil, fmt.Errorf("invalid xhttp extra JSON: %w", err)
		}
	}

	if ds := strings.TrimSpace(string(ex.DownloadSettings)); ds != "" && ds != "null" {
		if mode == "stream-one" {
			return nil, fmt.Errorf("xhttp downloadSettings cannot be used in stream-one mode")
		}
		return nil, fmt.Errorf("xhttp downloadSettings is not supported")
	}

	if hasControlChars(ep.Host) {
		return nil, fmt.Errorf("invalid xhttp host: %q", ep.Host)
	}
	host := strings.Trim(ep.Host, " ")
	var headers map[string]string
	if len(ex.Headers) > maxXHTTPHeaders {
		return nil, fmt.Errorf("too many xhttp headers: %d", len(ex.Headers))
	}
	if len(ex.Headers) > 0 {
		headers = make(map[string]string, len(ex.Headers))
		for k, v := range ex.Headers {
			if !utf8.ValidString(k) || !isHTTPToken(k) {
				return nil, fmt.Errorf("invalid xhttp header name: %q", k)
			}
			if !utf8.ValidString(v) || hasInvalidHeaderValue(v) {
				return nil, fmt.Errorf("invalid xhttp header value for %q", k)
			}
			if strings.EqualFold(k, "host") {
				if hasControlChars(v) {
					return nil, fmt.Errorf("invalid xhttp host: %q", v)
				}
				if host == "" {
					host = strings.Trim(v, " ")
				}
				continue
			}
			headers[k] = v
		}
	}
	if host != "" && (hasWhitespaceOrControl(host) || strings.ContainsAny(host, "/\\@?#%")) {
		return nil, fmt.Errorf("invalid xhttp host: %q", host)
	}

	path := defaultSlash(ep.Path)
	if hasControlChars(path) {
		return nil, fmt.Errorf("invalid xhttp path: %q", ep.Path)
	}

	xPadBytes, err := parseXrayRange(ex.XPaddingBytes, "xPaddingBytes", rangeRuleXPaddingBytes)
	if err != nil {
		return nil, err
	}
	uplinkChunkSize, err := parseXrayRange(ex.UplinkChunkSize, "uplinkChunkSize", rangeRuleUplinkChunkSize)
	if err != nil {
		return nil, err
	}
	scMaxEachPostBytes, err := parseXrayRange(ex.ScMaxEachPostBytes, "scMaxEachPostBytes", rangeRuleScMaxEachPostBytes)
	if err != nil {
		return nil, err
	}
	scMinPostsIntervalMs, err := parseXrayRange(ex.ScMinPostsIntervalMs, "scMinPostsIntervalMs", rangeRuleScMinPostsIntervalMs)
	if err != nil {
		return nil, err
	}
	scStreamUpServerSecs, err := parseXrayRange(ex.ScStreamUpServerSecs, "scStreamUpServerSecs", rangeRuleScStreamUpServerSecs)
	if err != nil {
		return nil, err
	}

	if ex.ScMaxBufferedPosts < 0 || ex.ScMaxBufferedPosts > maxXHTTPBufferedPosts {
		return nil, fmt.Errorf("invalid xhttp scMaxBufferedPosts: %d", ex.ScMaxBufferedPosts)
	}
	if ex.ServerMaxHeaderBytes < 0 || ex.ServerMaxHeaderBytes > maxXHTTPServerHeaderBytes {
		return nil, fmt.Errorf("invalid xhttp serverMaxHeaderBytes: %d", ex.ServerMaxHeaderBytes)
	}

	if !utf8.ValidString(ex.XPaddingKey) || hasControlChars(ex.XPaddingKey) {
		return nil, fmt.Errorf("invalid xhttp xPaddingKey")
	}
	xPadKey := strings.TrimSpace(ex.XPaddingKey)
	if xPadKey == "" {
		xPadKey = "x_padding"
	}
	if !utf8.ValidString(ex.XPaddingHeader) || hasControlChars(ex.XPaddingHeader) {
		return nil, fmt.Errorf("invalid xhttp xPaddingHeader: %q", ex.XPaddingHeader)
	}
	xPadHdr := strings.TrimSpace(ex.XPaddingHeader)
	if xPadHdr == "" {
		xPadHdr = "X-Padding"
	}
	if !isHTTPToken(xPadHdr) {
		return nil, fmt.Errorf("invalid xhttp xPaddingHeader: %q", xPadHdr)
	}
	xPadPlace := strings.TrimSpace(ex.XPaddingPlacement)
	switch xPadPlace {
	case "":
		xPadPlace = splithttp.PlacementQueryInHeader
	case splithttp.PlacementCookie, splithttp.PlacementHeader, splithttp.PlacementQuery, splithttp.PlacementQueryInHeader:
	default:
		return nil, fmt.Errorf("unsupported xhttp xPaddingPlacement: %s", xPadPlace)
	}
	xPadMethod := strings.TrimSpace(ex.XPaddingMethod)
	switch xPadMethod {
	case "":
		xPadMethod = string(splithttp.PaddingMethodRepeatX)
	case string(splithttp.PaddingMethodRepeatX), string(splithttp.PaddingMethodTokenish):
	default:
		return nil, fmt.Errorf("unsupported xhttp xPaddingMethod: %s", xPadMethod)
	}

	if !utf8.ValidString(ex.UplinkHTTPMethod) || hasControlChars(ex.UplinkHTTPMethod) {
		return nil, fmt.Errorf("invalid xhttp uplinkHTTPMethod: %q", ex.UplinkHTTPMethod)
	}
	upMethod := strings.ToUpper(strings.TrimSpace(ex.UplinkHTTPMethod))
	if upMethod == "" {
		upMethod = "POST"
	}
	if len(upMethod) > 32 || !isHTTPToken(upMethod) {
		return nil, fmt.Errorf("invalid xhttp uplinkHTTPMethod: %q", upMethod)
	}
	if upMethod == "GET" && mode != "packet-up" {
		return nil, fmt.Errorf("xhttp uplinkHTTPMethod GET is only allowed in packet-up mode")
	}

	sessPlace := strings.TrimSpace(ex.SessionPlacement)
	switch sessPlace {
	case "":
		sessPlace = splithttp.PlacementPath
	case splithttp.PlacementPath, splithttp.PlacementCookie, splithttp.PlacementHeader, splithttp.PlacementQuery:
	default:
		return nil, fmt.Errorf("unsupported xhttp sessionPlacement: %s", sessPlace)
	}
	seqPlace := strings.TrimSpace(ex.SeqPlacement)
	switch seqPlace {
	case "":
		seqPlace = splithttp.PlacementPath
	case splithttp.PlacementPath, splithttp.PlacementCookie, splithttp.PlacementHeader, splithttp.PlacementQuery:
	default:
		return nil, fmt.Errorf("unsupported xhttp seqPlacement: %s", seqPlace)
	}
	if !utf8.ValidString(ex.SessionKey) || hasControlChars(ex.SessionKey) {
		return nil, fmt.Errorf("invalid xhttp sessionKey: %q", ex.SessionKey)
	}
	sessKey := strings.TrimSpace(ex.SessionKey)
	if sessPlace != splithttp.PlacementPath && sessKey == "" {
		if sessPlace == splithttp.PlacementHeader {
			sessKey = "X-Session"
		} else {
			sessKey = "x_session"
		}
	}
	if sessPlace == splithttp.PlacementHeader && !isHTTPToken(sessKey) {
		return nil, fmt.Errorf("invalid xhttp sessionKey: %q", sessKey)
	}
	if !utf8.ValidString(ex.SeqKey) || hasControlChars(ex.SeqKey) {
		return nil, fmt.Errorf("invalid xhttp seqKey: %q", ex.SeqKey)
	}
	seqKey := strings.TrimSpace(ex.SeqKey)
	if seqPlace != splithttp.PlacementPath && seqKey == "" {
		if seqPlace == splithttp.PlacementHeader {
			seqKey = "X-Seq"
		} else {
			seqKey = "x_seq"
		}
	}
	if seqPlace == splithttp.PlacementHeader && !isHTTPToken(seqKey) {
		return nil, fmt.Errorf("invalid xhttp seqKey: %q", seqKey)
	}

	upPlace := strings.TrimSpace(ex.UplinkDataPlacement)
	switch upPlace {
	case "":
		upPlace = splithttp.PlacementAuto
	case splithttp.PlacementAuto, splithttp.PlacementBody:
	case splithttp.PlacementCookie, splithttp.PlacementHeader:
		if mode != "packet-up" {
			return nil, fmt.Errorf("xhttp uplinkDataPlacement %s is only allowed in packet-up mode", upPlace)
		}
	default:
		return nil, fmt.Errorf("unsupported xhttp uplinkDataPlacement: %s", upPlace)
	}
	if !utf8.ValidString(ex.UplinkDataKey) || hasControlChars(ex.UplinkDataKey) {
		return nil, fmt.Errorf("invalid xhttp uplinkDataKey: %q", ex.UplinkDataKey)
	}
	upKey := strings.TrimSpace(ex.UplinkDataKey)
	if upPlace != splithttp.PlacementBody && upKey == "" {
		if upPlace == splithttp.PlacementCookie {
			upKey = "x_data"
		} else {
			upKey = "X-Data"
		}
	}
	if (upPlace == splithttp.PlacementHeader || upPlace == splithttp.PlacementAuto) && !isHTTPToken(upKey) {
		return nil, fmt.Errorf("invalid xhttp uplinkDataKey: %q", upKey)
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
		maxConc, err := parseXrayRange(ex.Xmux.MaxConcurrency, "xmux.maxConcurrency", rangeRuleXmuxMaxConcurrency)
		if err != nil {
			return nil, err
		}
		maxConn, err := parseXrayRange(ex.Xmux.MaxConnections, "xmux.maxConnections", rangeRuleXmuxMaxConnections)
		if err != nil {
			return nil, err
		}
		cMaxReuse, err := parseXrayRange(ex.Xmux.CMaxReuseTimes, "xmux.cMaxReuseTimes", rangeRuleXmuxCMaxReuseTimes)
		if err != nil {
			return nil, err
		}
		hMaxReq, err := parseXrayRange(ex.Xmux.HMaxRequestTimes, "xmux.hMaxRequestTimes", rangeRuleXmuxHMaxRequestTimes)
		if err != nil {
			return nil, err
		}
		hMaxSecs, err := parseXrayRange(ex.Xmux.HMaxReusableSecs, "xmux.hMaxReusableSecs", rangeRuleXmuxHMaxReusableSecs)
		if err != nil {
			return nil, err
		}
		if ex.Xmux.HKeepAlivePeriod < -1 || ex.Xmux.HKeepAlivePeriod > maxXHTTPXmuxKeepAliveSecs {
			return nil, fmt.Errorf("invalid xhttp xmux.hKeepAlivePeriod: %d", ex.Xmux.HKeepAlivePeriod)
		}
		if maxConn.To > 0 && maxConc.To > 0 {
			return nil, fmt.Errorf("xhttp xmux maxConnections cannot be specified together with maxConcurrency")
		}
		allZero := maxConc.To == 0 &&
			maxConn.To == 0 &&
			cMaxReuse.To == 0 &&
			hMaxReq.To == 0 &&
			hMaxSecs.To == 0 &&
			ex.Xmux.HKeepAlivePeriod == 0
		if !allZero {
			xmux = &splithttp.XmuxConfig{
				MaxConcurrency:   maxConc,
				MaxConnections:   maxConn,
				CMaxReuseTimes:   cMaxReuse,
				HMaxRequestTimes: hMaxReq,
				HMaxReusableSecs: hMaxSecs,
				HKeepAlivePeriod: ex.Xmux.HKeepAlivePeriod,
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
	}

	if forProbe {
		// splithttp.globalDialerMap is unexported in xray-core and retains MemoryStreamConfig keys; disable H2 keepalive on ephemeral probes.
		xmux = &splithttp.XmuxConfig{
			MaxConcurrency:   &splithttp.RangeConfig{From: 1, To: 1},
			MaxConnections:   &splithttp.RangeConfig{},
			CMaxReuseTimes:   &splithttp.RangeConfig{},
			HMaxRequestTimes: &splithttp.RangeConfig{From: 16, To: 16},
			HMaxReusableSecs: &splithttp.RangeConfig{From: 15, To: 15},
			HKeepAlivePeriod: -1,
		}
	}

	cfg := &splithttp.Config{
		Host:                 host,
		Path:                 path,
		Mode:                 mode,
		Headers:              headers,
		XPaddingBytes:        xPadBytes,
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
		UplinkChunkSize:      uplinkChunkSize,
		NoGRPCHeader:         ex.NoGRPCHeader,
		NoSSEHeader:          ex.NoSSEHeader,
		ScMaxEachPostBytes:   scMaxEachPostBytes,
		ScMinPostsIntervalMs: scMinPostsIntervalMs,
		ScMaxBufferedPosts:   ex.ScMaxBufferedPosts,
		ScStreamUpServerSecs: scStreamUpServerSecs,
		ServerMaxHeaderBytes: ex.ServerMaxHeaderBytes,
		Xmux:                 xmux,
	}

	// Mirror splithttp/client.go:62,121 so neither NewRequest nor common.Must(req.Write) can panic on untrusted IDNA/UTF-8.
	checkHost := cfg.Host
	if checkHost == "" {
		checkHost = "example.com"
	}
	checkURL := url.URL{
		Scheme:   "https",
		Host:     checkHost,
		Path:     cfg.GetNormalizedPath(),
		RawQuery: cfg.GetNormalizedQuery(),
	}
	if err := validateXHTTPRequestWrite(cfg, upMethod, checkURL); err != nil {
		return nil, fmt.Errorf("invalid xhttp request URL or method: %w", err)
	}

	return cfg, nil
}

func validateXHTTPRequestWrite(cfg *splithttp.Config, method string, reqURL url.URL) error {
	req, err := http.NewRequest(method, reqURL.String(), nil)
	if err != nil {
		return err
	}
	if err := cfg.FillPacketRequest(req, "00000000-0000-0000-0000-000000000000", "0", xbuf.MultiBuffer{xbuf.FromBytes([]byte("x"))}); err != nil {
		return err
	}
	return req.Write(io.Discard)
}

func buildXrayOutbound(ep happ.Endpoint, tag string) (*xraycore.OutboundHandlerConfig, error) {
	return buildXrayOutboundInternal(ep, tag, "", "", false)
}

func buildXrayOutboundWithOpts(ep happ.Endpoint, tag, bindIface, resolvedIP string) (*xraycore.OutboundHandlerConfig, error) {
	return buildXrayOutboundInternal(ep, tag, bindIface, resolvedIP, false)
}

func buildXrayOutboundInternal(ep happ.Endpoint, tag, bindIface, resolvedIP string, forProbe bool) (*xraycore.OutboundHandlerConfig, error) {
	if ep.Kind != happ.KindVLESS {
		return nil, fmt.Errorf("unsupported xray endpoint kind: %s", ep.Kind)
	}
	if _, err := validateXrayServerHost(ep.Server); err != nil {
		return nil, err
	}
	if _, err := validateXraySNI(ep.SNI); err != nil {
		return nil, err
	}
	ep = normalizeVLESSEndpoint(ep)
	if ep.Port <= 0 || ep.Port > 65535 {
		return nil, fmt.Errorf("invalid xray server port: %d", ep.Port)
	}
	parsedUUID, err := uuid.ParseString(ep.UUID)
	if err != nil {
		return nil, fmt.Errorf("invalid VLESS UUID: %w", err)
	}

	server := ep.Server
	dialAddr := server
	if resolvedIP != "" && !isIPLiteral(server) {
		validatedIP, err := validateXrayServerHost(resolvedIP)
		if err != nil {
			return nil, fmt.Errorf("invalid xray resolved IP: %w", err)
		}
		dialAddr = validatedIP
	}
	parsedAddr := xnet.ParseAddress(dialAddr)
	if parsedAddr == nil {
		return nil, fmt.Errorf("invalid xray dial address: %q", dialAddr)
	}

	// XTLS flow is incompatible with splithttp (xray-core proxy/vless/outbound/outbound.go:284).
	account := &vless.Account{
		Id:         parsedUUID.String(),
		Flow:       "",
		Encryption: "none",
	}
	vlessCfg := &vlessout.Config{
		Vnext: &protocol.ServerEndpoint{
			Address: xnet.NewIPOrDomain(parsedAddr),
			Port:    uint32(ep.Port),
			User: &protocol.User{
				Account: serial.ToTypedMessage(account),
			},
		},
	}

	// Keep AsIs so xray-core's DialSystem never reads unsynchronized global internet.dnsClient.
	sockCfg := &internet.SocketConfig{
		DomainStrategy:       internet.DomainStrategy_AS_IS,
		TcpKeepAliveIdle:     15,
		TcpKeepAliveInterval: 10,
	}
	// Dynamic physical NIC binding is applied per-dial via xrayDynamicPhysicalBindControl so Wi-Fi/Ethernet switches never blackhole.
	bindIface = strings.TrimSpace(bindIface)
	if bindIface != "" && !isLoopbackHost(dialAddr) {
		if isVirtualOrVPNName(bindIface) {
			return nil, fmt.Errorf("refusing to bind xray outbound to virtual/TUN interface %q", bindIface)
		}
	}
	stream := &internet.StreamConfig{
		ProtocolName:   "splithttp",
		SocketSettings: sockCfg,
	}

	shCfg, err := buildSplitHTTPConfigWithProbe(ep, forProbe)
	if err != nil {
		return nil, err
	}
	if shCfg.Host == "" && dialAddr != server && !isIPLiteral(server) {
		if sni := strings.TrimSpace(ep.SNI); sni != "" {
			shCfg.Host = sni
		} else {
			shCfg.Host = server
		}
	}
	if shCfg.Host == "" && strings.TrimSpace(ep.SNI) == "" {
		if addr, ok := parseIPv6Literal(server); ok {
			shCfg.Host = "[" + addr.String() + "]"
		}
	}
	stream.TransportSettings = []*internet.TransportConfig{
		{
			ProtocolName: "splithttp",
			Settings:     serial.ToTypedMessage(shCfg),
		},
	}

	var rCfg *reality.Config
	var tCfg *xtls.Config
	if ep.Security == "reality" || ep.PBK != "" {
		sni, fp := resolveTLSParams(ep)
		if addr, ok := parseIPv6Literal(sni); ok {
			sni = addr.String()
		} else if _, err := validateXraySNI(sni); err != nil {
			return nil, fmt.Errorf("invalid Reality serverName: %w", err)
		}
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
		rCfg = &reality.Config{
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
		if addr, ok := parseIPv6Literal(sni); ok {
			sni = addr.String()
		} else if _, err := validateXraySNI(sni); err != nil {
			return nil, fmt.Errorf("invalid TLS serverName: %w", err)
		}
		fp = strings.ToLower(fp)
		if xtls.GetFingerprint(fp) == nil {
			fp = "chrome"
		}
		tCfg = &xtls.Config{
			ServerName:   sni,
			Fingerprint:  fp,
			NextProtocol: parseALPNList(ep.ALPN),
		}
		tm := serial.ToTypedMessage(tCfg)
		stream.SecurityType = tm.Type
		stream.SecuritySettings = []*serial.TypedMessage{tm}
	}

	// Mirror splithttp/dialer.go:360-377 and splithttp/client.go:121 to catch both nil req and req.Write (idna.ToASCII) panics.
	scheme := "http"
	if tCfg != nil || rCfg != nil {
		scheme = "https"
	}
	effectiveHost := shCfg.Host
	if effectiveHost == "" && tCfg != nil {
		effectiveHost = tCfg.ServerName
	}
	if effectiveHost == "" && rCfg != nil {
		effectiveHost = rCfg.ServerName
	}
	if effectiveHost == "" {
		effectiveHost = parsedAddr.String()
	}
	checkURL := url.URL{
		Scheme:   scheme,
		Host:     effectiveHost,
		Path:     shCfg.GetNormalizedPath(),
		RawQuery: shCfg.GetNormalizedQuery(),
	}
	if err := validateXHTTPRequestWrite(shCfg, shCfg.GetNormalizedUplinkHTTPMethod(), checkURL); err != nil {
		return nil, fmt.Errorf("invalid xhttp effective request URL: %w", err)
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
	return buildXraySocksInbound(tag, port, true)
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

func validatePhysicalInterfaceBinding(bindIface string) error {
	bindIface = strings.TrimSpace(bindIface)
	if bindIface == "" {
		return fmt.Errorf("no active physical network interface found for Xray TUN bridge")
	}
	if isVirtualOrVPNName(bindIface) {
		return fmt.Errorf("refusing to bind Xray TUN bridge to virtual/TUN interface %q", bindIface)
	}
	iface, err := interfaceByNameFn(bindIface)
	if err != nil || iface == nil {
		return fmt.Errorf("physical interface %q not found for Xray TUN bridge: %w", bindIface, err)
	}
	if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || isGravProxyTUNInterface(iface) {
		return fmt.Errorf("physical interface %q is not an active non-TUN adapter", bindIface)
	}
	return nil
}

func BuildXraySocksConfig(ep happ.Endpoint, socksPort int, logLevel string) (*xraycore.Config, error) {
	return buildXraySocksConfigWithOpts(ep, socksPort, "", nil, false, logLevel)
}

func buildXraySocksConfigWithOpts(ep happ.Endpoint, socksPort int, bindIface string, resolvedIPs []string, hasResolved bool, logLevel string) (*xraycore.Config, error) {
	if socksPort <= 0 || socksPort > 65535 {
		return nil, fmt.Errorf("invalid xray socks port: %d", socksPort)
	}
	if ep.Kind != happ.KindVLESS {
		return nil, fmt.Errorf("unsupported xray endpoint kind: %s", ep.Kind)
	}
	if _, err := validateXrayServerHost(ep.Server); err != nil {
		return nil, err
	}
	if _, err := validateXraySNI(ep.SNI); err != nil {
		return nil, err
	}
	bindIface = strings.TrimSpace(bindIface)
	if bindIface == "" {
		bindIface = DefaultPhysicalInterfaceName()
	}
	if !isLoopbackHost(ep.Server) {
		if err := validatePhysicalInterfaceBinding(bindIface); err != nil {
			return nil, err
		}
	}
	resolvedIP := ""
	if !isIPLiteral(ep.Server) {
		if hasResolved {
			if len(resolvedIPs) > 0 {
				resolvedIP = resolvedIPs[0]
			}
		} else {
			rCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			if ips := resolveIPv4BypassTUNFn(rCtx, ep.Server); len(ips) > 0 {
				resolvedIP = ips[0]
			}
			cancel()
		}
	}
	vlessOut, err := buildXrayOutboundWithOpts(ep, "vps-out", bindIface, resolvedIP)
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
	return buildXrayConfigWithOpts(ep, listenPort, "", "", logLevel)
}

func buildXrayConfigWithOpts(ep happ.Endpoint, listenPort int, bindIface, resolvedIP, logLevel string) (*xraycore.Config, error) {
	if listenPort <= 0 || listenPort > 65535 {
		listenPort = 28080
	}
	vlessOut, err := buildXrayOutboundWithOpts(ep, "vps-out", bindIface, resolvedIP)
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

func resolveXrayBatchTargets(ctx context.Context, nodes []happ.Endpoint) (string, []string) {
	bindIface := DefaultPhysicalInterfaceName()
	resolvedIPs := make([]string, len(nodes))
	if bindIface == "" || ctx.Err() != nil {
		return bindIface, resolvedIPs
	}
	rCtx, rCancel := context.WithTimeout(ctx, 3*time.Second)
	var rWg sync.WaitGroup
	for i, n := range nodes {
		if isIPLiteral(n.Server) {
			continue
		}
		rWg.Add(1)
		go func(idx int, srv string) {
			defer rWg.Done()
			if ips := resolveIPv4BypassTUNFn(rCtx, srv); len(ips) > 0 {
				resolvedIPs[idx] = ips[0]
			}
		}(i, n.Server)
	}
	rWg.Wait()
	rCancel()
	return bindIface, resolvedIPs
}

func buildXrayBatchConfig(nodes []happ.Endpoint, ports []int, bindIface string, resolvedIPs []string, forProbe bool) (*xraycore.Config, error) {
	if len(nodes) == 0 {
		return nil, fmt.Errorf("empty xray batch")
	}
	inbounds := make([]*xraycore.InboundHandlerConfig, 0, len(nodes))
	outbounds := make([]*xraycore.OutboundHandlerConfig, 0, len(nodes))
	rules := make([]*router.RoutingRule, 0, len(nodes))
	for i, n := range nodes {
		inTag := fmt.Sprintf("in-%d", i)
		outTag := fmt.Sprintf("out-%d", i)
		resolved := ""
		if i < len(resolvedIPs) {
			resolved = resolvedIPs[i]
		}
		ob, err := buildXrayOutboundInternal(n, outTag, bindIface, resolved, forProbe)
		if err != nil {
			return nil, err
		}
		inbounds = append(inbounds, buildXraySocksInbound(inTag, ports[i], false))
		outbounds = append(outbounds, ob)
		rules = append(rules, &router.RoutingRule{
			TargetTag:  &router.RoutingRule_Tag{Tag: outTag},
			InboundTag: []string{inTag},
		})
	}

	// Omit applog.Config so ephemeral probe instances never overwrite or close a live Xray instance's global log handler.
	return &xraycore.Config{
		App: []*serial.TypedMessage{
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
	}, nil
}

func startXrayBatchWithResolved(nodes []happ.Endpoint, ports []int, bindIface string, resolvedIPs []string, forProbe bool) (func(), error) {
	pbCfg, err := buildXrayBatchConfig(nodes, ports, bindIface, resolvedIPs, forProbe)
	if err != nil {
		return nil, err
	}
	var releaseDynBind func()
	if strings.TrimSpace(bindIface) != "" {
		releaseDynBind = acquireXrayDynamicPhysBind()
	}
	inst, err := newXrayInstance(pbCfg)
	if err != nil {
		if releaseDynBind != nil {
			releaseDynBind()
		}
		return nil, fmt.Errorf("xray init failed: %w", err)
	}
	if err := startXrayInstance(inst); err != nil {
		_ = inst.Close()
		if releaseDynBind != nil {
			releaseDynBind()
		}
		return nil, fmt.Errorf("xray start failed: %w", err)
	}
	var stopOnce sync.Once
	return func() {
		stopOnce.Do(func() {
			_ = inst.Close()
			if releaseDynBind != nil {
				releaseDynBind()
			}
		})
	}, nil
}

func probeXrayBatch(ctx context.Context, nodes []happ.Endpoint, earlyStopTopHits int) ([]VlessProbeResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var validNodes []happ.Endpoint
	var invalidResults []VlessProbeResult
	for _, n := range nodes {
		if _, err := buildXrayOutboundInternal(n, "check", "", "", true); err != nil {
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

	bindIface, resolvedIPs := resolveXrayBatchTargets(ctx, validNodes)
	if err := ctx.Err(); err != nil {
		return invalidResults, err
	}
	probed, err := probeNodeBatch(ctx, validNodes, earlyStopTopHits, func(ports []int) (func(), error) {
		return startXrayBatchWithResolved(validNodes, ports, bindIface, resolvedIPs, true)
	})
	if err != nil {
		return invalidResults, err
	}
	return append(probed, invalidResults...), nil
}
