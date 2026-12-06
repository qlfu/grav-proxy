package happ

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows/registry"
)

type Kind string

const (
	KindVLESS    Kind = "vless"
	KindUpstream Kind = "upstream"
	KindSmartDNS Kind = "smartdns"
	KindDirect   Kind = "direct"
)

type Endpoint struct {
	Kind        Kind   `json:"kind"`
	Raw         string `json:"raw"`
	Name        string `json:"name"`
	Server      string `json:"server"`
	Port        int    `json:"port"`
	UUID        string `json:"uuid,omitempty"`
	Security    string `json:"security,omitempty"`
	SNI         string `json:"sni,omitempty"`
	FP          string `json:"fp,omitempty"`
	PBK         string `json:"pbk,omitempty"`
	SID         string `json:"sid,omitempty"`
	Transport   string `json:"transport,omitempty"`
	ServiceName string `json:"serviceName,omitempty"`
	Path        string `json:"path,omitempty"`
	Host        string `json:"host,omitempty"`
	Flow        string `json:"flow,omitempty"`
	ALPN        string `json:"alpn,omitempty"`
	XHTTPMode   string `json:"xhttpMode,omitempty"`
	XHTTPExtra  string `json:"xhttpExtra,omitempty"`
	Protocol    string `json:"protocol,omitempty"` // "socks" | "http"
	Username    string `json:"username,omitempty"`
	Password    string `json:"password,omitempty"`
	IsAuto      bool   `json:"isAuto,omitempty"`
	DNSType     string `json:"dnsType,omitempty"` // "https" | "tls" | "udp"
	IsIP        bool   `json:"isIp,omitempty"`
}

func (e Endpoint) Summary() string {
	switch e.Kind {
	case KindSmartDNS:
		if e.IsAuto {
			return "SmartDNS (auto)"
		}
		return fmt.Sprintf("SmartDNS: %s (%s)", e.Server, strings.ToUpper(e.DNSType))
	case KindDirect:
		if e.Name != "" {
			return fmt.Sprintf("Прямой (VPN: %s)", e.Name)
		}
		return "Прямой (системный VPN)"
	case KindUpstream:
		proto := e.Protocol
		if proto == "socks" {
			proto = "socks5"
		}
		return fmt.Sprintf("%s:%d (%s proxy)", e.Server, e.Port, proto)
	default:
		sec := e.Security
		if sec == "" {
			sec = "none"
		}
		tr := e.Transport
		if tr == "" {
			tr = "tcp"
		}
		return fmt.Sprintf("%s:%d (%s/%s)", e.Server, e.Port, sec, tr)
	}
}

type SmartDNSPreset struct {
	Key  string `json:"key"`
	Name string `json:"name"`
	URL  string `json:"url"`
}

func SmartDNSPresets() []SmartDNSPreset {
	return []SmartDNSPreset{
		{Key: "dns-ai", Name: "DNS-AI", URL: "smartdns://https://dns.dns-ai.ru/dns-query"},
		{Key: "geohide-eu", Name: "GeoHide EU", URL: "smartdns://https://eu.geohide.ru/dns-query"},
		{Key: "geohide-us", Name: "GeoHide US", URL: "smartdns://https://us.geohide.ru/dns-query"},
		{Key: "malw", Name: "MalwDNS", URL: "smartdns://https://dns.malw.link/dns-query"},
		{Key: "commonnet", Name: "CommonNet", URL: "smartdns://https://dns.commonnet.work/dns-query"},
	}
}

func ParseVlessURL(raw string) (Endpoint, bool) {
	clean := cleanEndpointRaw(raw)
	if len(clean) < 8 || !strings.HasPrefix(strings.ToLower(clean), "vless://") {
		return Endpoint{}, false
	}
	u, err := url.Parse(clean)
	if err != nil {
		return Endpoint{}, false
	}
	uuid := ""
	if u.User != nil {
		uuid = u.User.Username()
	}
	server := u.Hostname()
	port, ok := parsePort(u.Port(), 443)
	if !ok {
		return Endpoint{}, false
	}
	if strings.TrimSpace(uuid) == "" || strings.TrimSpace(server) == "" {
		return Endpoint{}, false
	}
	if strings.HasPrefix(uuid, "${") || strings.HasPrefix(server, "${") {
		return Endpoint{}, false
	}

	q := firstQueryValues(u.RawQuery)
	sec := strings.ToLower(q["security"])
	pbk := q["pbk"]
	if sec == "" && pbk != "" {
		sec = "reality"
	}
	if sec == "" {
		sec = "none"
	}
	tr := strings.ToLower(q["type"])
	if tr == "" {
		tr = "tcp"
	} else if tr == "splithttp" {
		tr = "xhttp"
	}

	rawNoFrag := clean
	if idx := strings.IndexByte(clean, '#'); idx >= 0 {
		rawNoFrag = clean[:idx]
	}

	name := u.Fragment
	if unesc, err := url.PathUnescape(name); err == nil && unesc != "" {
		name = unesc
	}

	return Endpoint{
		Kind:        KindVLESS,
		Raw:         rawNoFrag,
		Name:        strings.TrimSpace(name),
		Server:      server,
		Port:        port,
		UUID:        uuid,
		Security:    sec,
		SNI:         q["sni"],
		FP:          q["fp"],
		PBK:         pbk,
		SID:         q["sid"],
		Transport:   tr,
		ServiceName: q["servicename"],
		Path:        q["path"],
		Host:        q["host"],
		Flow:        q["flow"],
		ALPN:        q["alpn"],
		XHTTPMode:   strings.ToLower(strings.TrimSpace(q["mode"])),
		XHTTPExtra:  strings.TrimSpace(q["extra"]),
	}, true
}

func ParseUpstreamProxyURL(raw string) (Endpoint, bool) {
	clean := cleanEndpointRaw(raw)
	low := strings.ToLower(clean)
	if !strings.HasPrefix(low, "socks5://") && !strings.HasPrefix(low, "socks://") && !strings.HasPrefix(low, "http://") {
		return Endpoint{}, false
	}
	u, err := url.Parse(clean)
	if err != nil {
		return Endpoint{}, false
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.Trim(u.Hostname(), "[]")
	if host == "" {
		return Endpoint{}, false
	}
	portStr := u.Port()
	defPort := 0
	if scheme == "http" {
		defPort = 80
	}
	port, ok := parsePort(portStr, defPort)
	if !ok {
		return Endpoint{}, false
	}

	ip := net.ParseIP(host)
	isLoop := strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback())
	if scheme == "http" {
		if u.Path != "" && u.Path != "/" {
			return Endpoint{}, false
		}
		if u.RawQuery != "" {
			return Endpoint{}, false
		}
		hasExplicitNon80 := portStr != "" && port != 80
		if !isLoop && ip == nil && !hasExplicitNon80 && u.User == nil {
			return Endpoint{}, false
		}
	}
	if isLoop && (port == 28080 || port == 28081) {
		return Endpoint{}, false
	}

	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}

	normScheme := "socks5"
	proto := "socks"
	if scheme == "http" {
		normScheme = "http"
		proto = "http"
	}
	hostURI := formatHostURI(host)
	authPart := ""
	if user != "" || pass != "" {
		authPart = url.QueryEscape(user) + ":" + url.QueryEscape(pass) + "@"
	}
	normRaw := fmt.Sprintf("%s://%s%s:%d", normScheme, authPart, hostURI, port)
	return Endpoint{
		Kind:     KindUpstream,
		Raw:      normRaw,
		Name:     normScheme + " proxy",
		Server:   host,
		Port:     port,
		Protocol: proto,
		Security: "proxy",
		Username: user,
		Password: pass,
		IsIP:     ip != nil,
	}, true
}

func ParseSmartDNSURL(raw string) (Endpoint, bool) {
	clean := cleanEndpointRaw(raw)
	if clean == "" {
		return Endpoint{}, false
	}
	if strings.EqualFold(clean, "smartdns://auto") || strings.EqualFold(clean, "auto") {
		return Endpoint{
			Kind:     KindSmartDNS,
			Raw:      "smartdns://auto",
			Name:     "Автоподбор SmartDNS",
			Server:   "auto",
			Port:     443,
			DNSType:  "https",
			Path:     "/dns-query",
			Security: "doh",
			IsAuto:   true,
		}, true
	}

	inner := clean
	if len(inner) > len("smartdns://") && strings.EqualFold(inner[:len("smartdns://")], "smartdns://") {
		inner = strings.TrimSpace(inner[len("smartdns://"):])
	}
	if inner == "" {
		return Endpoint{}, false
	}

	var dnsType, server, path, normRaw, sec string
	var port int

	lowInner := strings.ToLower(inner)
	switch {
	case strings.HasPrefix(lowInner, "https://"):
		u, err := url.Parse(inner)
		if err != nil || strings.TrimSpace(u.Hostname()) == "" {
			return Endpoint{}, false
		}
		server = strings.Trim(u.Hostname(), "[]")
		var ok bool
		port, ok = parsePort(u.Port(), 443)
		if !ok {
			return Endpoint{}, false
		}
		path = u.EscapedPath()
		if path == "" || path == "/" {
			path = "/dns-query"
		}
		if u.RawQuery != "" {
			path += "?" + u.RawQuery
		}
		dnsType = "https"
		sec = "doh"
		hostURI := formatHostURI(server)
		portPart := ""
		if port != 443 {
			portPart = fmt.Sprintf(":%d", port)
		}
		normRaw = fmt.Sprintf("smartdns://https://%s%s%s", hostURI, portPart, path)

	case strings.HasPrefix(lowInner, "tls://"):
		u, err := url.Parse("http://" + strings.TrimSpace(inner[len("tls://"):]))
		if err != nil || strings.TrimSpace(u.Hostname()) == "" {
			return Endpoint{}, false
		}
		if (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
			return Endpoint{}, false
		}
		server = strings.Trim(u.Hostname(), "[]")
		var ok bool
		port, ok = parsePort(u.Port(), 853)
		if !ok {
			return Endpoint{}, false
		}
		dnsType = "tls"
		sec = "dot"
		normRaw = fmt.Sprintf("smartdns://tls://%s:%d", formatHostURI(server), port)

	default:
		rest := inner
		hadUDP := false
		if strings.HasPrefix(lowInner, "udp://") {
			hadUDP = true
			rest = strings.TrimSpace(rest[len("udp://"):])
		}
		if strings.Contains(rest, "://") {
			return Endpoint{}, false
		}
		u, err := url.Parse("http://" + rest)
		if err != nil || strings.TrimSpace(u.Hostname()) == "" {
			return Endpoint{}, false
		}
		if u.Path != "" && u.Path != "/" {
			return Endpoint{}, false
		}
		server = strings.Trim(u.Hostname(), "[]")
		if !hadUDP && net.ParseIP(server) == nil {
			return Endpoint{}, false
		}
		var ok bool
		port, ok = parsePort(u.Port(), 53)
		if !ok {
			return Endpoint{}, false
		}
		dnsType = "udp"
		sec = "udp"
		normRaw = fmt.Sprintf("smartdns://udp://%s:%d", formatHostURI(server), port)
	}

	ip := net.ParseIP(server)
	if strings.EqualFold(server, "localhost") || (ip != nil && (ip.IsLoopback() || ip.IsUnspecified())) {
		return Endpoint{}, false
	}

	name := server
	for _, pr := range SmartDNSPresets() {
		if strings.EqualFold(pr.URL, normRaw) {
			name = pr.Name
			break
		}
	}

	return Endpoint{
		Kind:     KindSmartDNS,
		Raw:      normRaw,
		Name:     name,
		Server:   server,
		Port:     port,
		DNSType:  dnsType,
		Path:     path,
		Security: sec,
		IsIP:     ip != nil,
	}, true
}

func ParseProxyEndpointURL(raw string) (Endpoint, bool) {
	if ep, ok := ParseVlessURL(raw); ok {
		return ep, true
	}
	if ep, ok := ParseUpstreamProxyURL(raw); ok {
		return ep, true
	}
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasPrefix(trimmed, "smartdns://") || strings.HasPrefix(trimmed, "tls://") {
		return ParseSmartDNSURL(raw)
	}
	return Endpoint{}, false
}

var (
	vlessRe         = regexp.MustCompile("(?i)vless://[^\\s\"'<>\\\\`)\\]]+")
	httpURLRe       = regexp.MustCompile("(?i)https?://[^\\s\"'<>\\\\`)\\]]+")
	fakeStubRe      = regexp.MustCompile(`(?i)только\s+tg|tg\s+бот|истек|expired|лимит|limit|используйте\s+happ|use\s+happ`)
	whitelistNodeRe = regexp.MustCompile(`(?i)бел(?:ый|ые|ого|ому|ых)\s+спис|whitelist|обход\s+бс|(?:^|[\s\[\(\-_·|/])(?:wl|бс)(?:$|[\s\]\)\-_·|/])`)
	happNameRe      = regexp.MustCompile(`(?i)(^|[^a-z])happ`)
	happCryptoRe    = regexp.MustCompile(`(?i)happ://crypto`)
)

func IsFakeIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)
}

func IsUsableServer(server string) bool {
	s := strings.TrimSpace(server)
	if s == "" || strings.EqualFold(s, "localhost") {
		return false
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return true
	}
	return !ip.IsLoopback() && !ip.IsUnspecified() && !IsFakeIP(ip)
}

func IsWhitelistNode(ep Endpoint) bool {
	return ep.Name != "" && whitelistNodeRe.MatchString(ep.Name)
}

func IsUsableNode(ep Endpoint) bool {
	if !IsUsableServer(ep.Server) {
		return false
	}
	if ep.Name != "" && (fakeStubRe.MatchString(ep.Name) || whitelistNodeRe.MatchString(ep.Name)) {
		return false
	}
	return true
}

func ExtractAllVless(payload string) []Endpoint {
	if strings.TrimSpace(payload) == "" {
		return nil
	}
	var out []Endpoint
	seen := make(map[string]struct{})
	addURI := func(u string) {
		u = strings.TrimRight(u, ",;.")
		ep, ok := ParseVlessURL(u)
		if !ok {
			return
		}
		if _, dup := seen[ep.Raw]; dup {
			return
		}
		seen[ep.Raw] = struct{}{}
		out = append(out, ep)
	}
	scanText := func(t string) {
		norm := strings.ReplaceAll(strings.ReplaceAll(t, `\u0026`, "&"), `\/`, `/`)
		for _, m := range vlessRe.FindAllString(norm, -1) {
			addURI(m)
		}
	}

	scanText(payload)
	if len(out) == 0 {
		if decoded, ok := tryDecodeBase64(payload); ok {
			scanText(decoded)
			if len(out) == 0 {
				trimmed := strings.TrimSpace(decoded)
				if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
					payload = decoded
				}
			}
		}
	}
	if len(out) == 0 {
		trimmed := strings.TrimSpace(payload)
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			for _, u := range extractVlessFromJSON(trimmed) {
				addURI(u)
			}
		}
	}
	return out
}

func MeasurePayload(payload string) (total, usable int) {
	all := ExtractAllVless(payload)
	total = len(all)
	for _, ep := range all {
		if IsUsableNode(ep) {
			usable++
		}
	}
	return total, usable
}

type SubscriptionResult struct {
	Body  string
	Via   string
	Error string
	Nodes []Endpoint
}

var schemeBoundaryRe = regexp.MustCompile(`(?i)\s+(?:vless|https?|blook|socks5?|smartdns|tls)://`)

func splitLineBySchemes(s string) []string {
	locs := schemeBoundaryRe.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return []string{s}
	}
	parts := make([]string, 0, len(locs)+1)
	prev := 0
	for _, loc := range locs {
		cut := loc[0]
		for cut < loc[1] && (s[cut] == ' ' || s[cut] == '\t') {
			cut++
		}
		if prev < loc[0] {
			parts = append(parts, s[prev:loc[0]])
		}
		prev = cut
	}
	if prev < len(s) {
		parts = append(parts, s[prev:])
	}
	return parts
}

func SplitSources(raw string) []string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\r", "\n")
	var out []string
	seen := make(map[string]struct{})
	add := func(item string) {
		s := strings.TrimSpace(item)
		if s == "" || strings.HasPrefix(s, "#") {
			return
		}
		key := s
		if IsBlookAutoURL(s) {
			key = BlookAutoURL
			s = BlookAutoURL
		}
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, s)
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for _, semi := range strings.Split(line, ";") {
			semi = strings.TrimSpace(semi)
			if semi == "" {
				continue
			}
			for _, part := range splitLineBySchemes(semi) {
				add(part)
			}
		}
	}
	return out
}

func JoinSources(sources []string) string {
	return strings.Join(SplitSources(strings.Join(sources, "\n")), "\n")
}

func parseDirectPoolEndpoint(s string) (Endpoint, bool) {
	if ep, ok := ParseVlessURL(s); ok {
		return ep, true
	}
	low := strings.ToLower(strings.TrimSpace(s))
	if strings.HasPrefix(low, "socks5://") || strings.HasPrefix(low, "socks://") {
		return ParseUpstreamProxyURL(s)
	}
	return Endpoint{}, false
}

func IsMultiSource(raw string) bool {
	sources := SplitSources(raw)
	if len(sources) > 1 {
		return true
	}
	if len(sources) == 1 {
		s := sources[0]
		if IsBlookAutoURL(s) {
			return true
		}
		if _, ok := parseDirectPoolEndpoint(s); ok {
			return false
		}
		low := strings.ToLower(s)
		return strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://")
	}
	return false
}

func HasRemoteSource(raw string) bool {
	for _, s := range SplitSources(raw) {
		if IsBlookAutoURL(s) {
			continue
		}
		if _, ok := parseDirectPoolEndpoint(s); ok {
			continue
		}
		low := strings.ToLower(s)
		if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
			return true
		}
	}
	return false
}

func endpointDedupKey(ep Endpoint) string {
	return strings.ToLower(strings.TrimSpace(ep.Server)) + ":" + strconv.Itoa(ep.Port) + "|" +
		strings.ToLower(strings.TrimSpace(ep.UUID)) + "|" +
		strings.ToLower(strings.TrimSpace(ep.SNI)) + "|" +
		strings.ToLower(strings.TrimSpace(ep.Transport)) + "|" +
		strings.TrimSpace(ep.Path) + "|" +
		strings.TrimSpace(ep.ServiceName) + "|" +
		strings.ToLower(strings.TrimSpace(ep.Security))
}

func shortSourceTag(src string) string {
	if IsBlookAutoURL(src) {
		return "Blook"
	}
	if u, err := url.Parse(src); err == nil && u.Hostname() != "" {
		h := strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
		if len(h) > 22 {
			h = h[:22]
		}
		return h
	}
	return "Sub"
}

func tagMergedNodes(nodes []Endpoint, tag string, isBlook bool) []Endpoint {
	out := make([]Endpoint, len(nodes))
	for i, n := range nodes {
		name := strings.TrimSpace(n.Name)
		if isBlook {
			if name == "" {
				n.Name = "Blook " + n.Server
			} else if !strings.Contains(strings.ToLower(name), "blook") {
				n.Name = "[Blook] " + name
			}
		} else if tag != "" {
			if name == "" {
				n.Name = "[" + tag + "] " + n.Server
			} else if !strings.HasPrefix(name, "[") {
				n.Name = "[" + tag + "] " + name
			}
		}
		out[i] = n
	}
	return out
}

func FetchSubscriptionDetailed(ctx context.Context, subURL string) SubscriptionResult {
	sources := SplitSources(subURL)
	if len(sources) == 0 {
		return SubscriptionResult{Error: "empty subscription URL"}
	}
	if len(sources) == 1 {
		s := sources[0]
		if ep, ok := parseDirectPoolEndpoint(s); ok {
			return SubscriptionResult{Via: "ручной ключ", Nodes: []Endpoint{ep}}
		}
		return fetchSingleSubscriptionDetailed(ctx, s)
	}
	if len(sources) > 16 {
		sources = sources[:16]
	}

	type fetchOut struct {
		direct bool
		label  string
		nodes  []Endpoint
		err    string
	}
	results := make([]fetchOut, len(sources))
	var wg sync.WaitGroup
	for i, src := range sources {
		wg.Add(1)
		go func(idx int, s string) {
			defer wg.Done()
			if ep, ok := parseDirectPoolEndpoint(s); ok {
				if strings.TrimSpace(ep.Name) == "" {
					ep.Name = ep.Server
				}
				results[idx] = fetchOut{direct: true, label: ep.Name, nodes: []Endpoint{ep}}
				return
			}
			res := fetchSingleSubscriptionDetailed(ctx, s)
			if len(res.Nodes) == 0 {
				results[idx] = fetchOut{label: shortSourceTag(s), err: res.Error}
				return
			}
			isBlook := IsBlookAutoURL(s)
			tag := shortSourceTag(s)
			results[idx] = fetchOut{
				label: tag,
				nodes: tagMergedNodes(res.Nodes, tag, isBlook),
			}
		}(i, src)
	}
	wg.Wait()

	var merged []Endpoint
	seen := make(map[string]struct{})
	appendUnique := func(ep Endpoint) {
		k := endpointDedupKey(ep)
		if _, dup := seen[k]; dup {
			return
		}
		seen[k] = struct{}{}
		merged = append(merged, ep)
	}

	var subBuckets [][]Endpoint
	var viaParts []string
	var errs []string
	directCnt := 0

	for _, r := range results {
		if len(r.nodes) == 0 {
			if r.err != "" {
				errs = append(errs, r.label+": "+r.err)
			}
			continue
		}
		if r.direct {
			for _, n := range r.nodes {
				appendUnique(n)
				directCnt++
			}
			continue
		}
		subBuckets = append(subBuckets, r.nodes)
		viaParts = append(viaParts, fmt.Sprintf("%s (%d)", r.label, len(r.nodes)))
	}
	if directCnt > 0 {
		viaParts = append([]string{fmt.Sprintf("ключи (%d)", directCnt)}, viaParts...)
	}

	maxLen := 0
	for _, b := range subBuckets {
		if len(b) > maxLen {
			maxLen = len(b)
		}
	}
	for i := 0; i < maxLen; i++ {
		for _, b := range subBuckets {
			if i < len(b) {
				appendUnique(b[i])
			}
		}
	}

	if len(merged) == 0 {
		errMsg := strings.Join(errs, "; ")
		if errMsg == "" {
			errMsg = "подписки не содержат валидных VLESS-узлов"
		}
		return SubscriptionResult{Error: errMsg}
	}

	via := strings.Join(viaParts, " + ")
	if len(errs) > 0 {
		via += " [ошибки: " + strings.Join(errs, "; ") + "]"
	}
	return SubscriptionResult{Via: via, Nodes: merged}
}

func fetchSingleSubscriptionDetailed(ctx context.Context, subURL string) SubscriptionResult {
	subURL = strings.TrimSpace(subURL)
	if subURL == "" {
		return SubscriptionResult{Error: "empty subscription URL"}
	}
	if IsBlookAutoURL(subURL) {
		nodes, src, err := LoadBlookNodes()
		if err != nil {
			return SubscriptionResult{Error: err.Error()}
		}
		return SubscriptionResult{Via: src, Nodes: nodes}
	}

	type routeSpec struct {
		label string
		proxy func(*http.Request) (*url.URL, error)
	}
	specs := []routeSpec{
		{label: "direct", proxy: nil},
		{label: "system proxy", proxy: http.ProxyFromEnvironment},
	}
	ports := []int{10809, 10808, 2080, 2081, 7890}
	openPorts := make([]bool, len(ports))
	var wg sync.WaitGroup
	dialer := net.Dialer{Timeout: 180 * time.Millisecond}
	for i, pt := range ports {
		wg.Add(1)
		go func(idx, port int) {
			defer wg.Done()
			c, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			if err == nil {
				_ = c.Close()
				openPorts[idx] = true
			}
		}(i, pt)
	}
	wg.Wait()
	for i, pt := range ports {
		if openPorts[i] {
			pURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", pt))
			specs = append(specs, routeSpec{
				label: fmt.Sprintf("local proxy :%d", pt),
				proxy: http.ProxyURL(pURL),
			})
		}
	}

	uas := []string{"v2rayN/6.45", "Happ/2.0"}
	var bestBody, bestVia, lastErr string
	var bestNodes []Endpoint
	bestCount, bestReal := 0, -1

	for _, sp := range specs {
		for _, ua := range uas {
			body, err := httpGetText(ctx, subURL, ua, sp.proxy)
			if err != nil {
				lastErr = err.Error()
				continue
			}
			if strings.TrimSpace(body) == "" {
				continue
			}
			all := ExtractAllVless(body)
			usable := 0
			for _, n := range all {
				if IsUsableNode(n) {
					usable++
				}
			}
			via := sp.label + " " + ua
			if usable >= 2 {
				return SubscriptionResult{Body: body, Via: via, Nodes: all}
			}
			if len(all) > 0 && (usable > bestReal || (usable == bestReal && len(all) > bestCount)) {
				bestBody = body
				bestVia = via
				bestNodes = all
				bestCount = len(all)
				bestReal = usable
			}
		}
		if bestCount > 0 {
			return SubscriptionResult{Body: bestBody, Via: bestVia, Nodes: bestNodes}
		}
	}

	if lastErr == "" {
		lastErr = "подписка не содержит валидных VLESS-узлов"
	}
	return SubscriptionResult{Error: lastErr}
}

type AllSourcesDiscovery struct {
	Sources        []string `json:"sources"`
	Combined       string   `json:"combined"`
	HappFound      bool     `json:"happFound"`
	HappSource     string   `json:"happSource"`
	BlookAvailable bool     `json:"blookAvailable"`
	BlookNodeCount int      `json:"blookNodeCount"`
	EncryptedOnly  bool     `json:"encryptedOnly"`
}

func FindAllSources(extraRoots ...string) AllSourcesDiscovery {
	disc := FindHappConfig(extraRoots...)
	out := AllSourcesDiscovery{
		BlookAvailable: disc.BlookAvailable,
		BlookNodeCount: disc.BlookNodeCount,
		EncryptedOnly:  disc.EncryptedOnly,
	}
	var sources []string
	for _, u := range disc.SubURLs {
		if strings.TrimSpace(u) != "" && !IsBlookAutoURL(u) {
			sources = append(sources, u)
			out.HappFound = true
		}
	}
	if !out.HappFound && disc.SubURL != "" && !IsBlookAutoURL(disc.SubURL) {
		sources = append(sources, disc.SubURL)
		out.HappFound = true
	}
	if !out.HappFound && disc.EndpointURL != "" {
		sources = append(sources, disc.EndpointURL)
		out.HappFound = true
	}
	if out.HappFound {
		out.HappSource = disc.Source
	}
	if disc.BlookAvailable || IsBlookAutoURL(disc.SubURL) {
		out.BlookAvailable = true
		sources = append(sources, BlookAutoURL)
	}
	out.Sources = SplitSources(strings.Join(sources, "\n"))
	out.Combined = strings.Join(out.Sources, "\n")
	return out
}

type HappDiscovery struct {
	EndpointURL    string   `json:"endpointUrl"`
	SubURL         string   `json:"subUrl"`
	SubURLs        []string `json:"subUrls"`
	Source         string   `json:"source"`
	EncryptedOnly  bool     `json:"encryptedOnly"`
	BlookAvailable bool     `json:"blookAvailable,omitempty"`
	BlookNodeCount int      `json:"blookNodeCount,omitempty"`
}

func FindHappConfig(extraRoots ...string) HappDiscovery {
	var roots []string
	seen := make(map[string]struct{})
	addRoot := func(dir string) {
		if strings.TrimSpace(dir) == "" {
			return
		}
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			return
		}
		abs, err := filepath.Abs(dir)
		if err != nil {
			abs = dir
		}
		low := strings.ToLower(abs)
		if _, ok := seen[low]; ok {
			return
		}
		seen[low] = struct{}{}
		roots = append(roots, abs)
	}

	for _, er := range extraRoots {
		addRoot(er)
	}
	for _, base := range appDataDirs() {
		for _, sub := range []string{"Happ", "happ-desktop", "com.happ.app", filepath.Join("Programs", "Happ")} {
			addRoot(filepath.Join(base, sub))
		}
		if entries, err := os.ReadDir(base); err == nil {
			for _, ent := range entries {
				if ent.IsDir() && happNameRe.MatchString(ent.Name()) {
					addRoot(filepath.Join(base, ent.Name()))
				}
			}
		}
	}

	type fileEntry struct {
		path  string
		name  string
		ext   string
		mtime time.Time
	}
	allowedExt := map[string]bool{
		".json": true, ".ini": true, ".conf": true, ".cfg": true,
		".txt": true, ".db": true, ".sqlite": true, ".sqlite3": true, ".log": true,
	}
	var files []fileEntry
	for _, r := range roots {
		collectFilesMaxDepth(r, 0, 3, 5*1024*1024, allowedExt, func(p string, info os.FileInfo) {
			files = append(files, fileEntry{
				path:  p,
				name:  info.Name(),
				ext:   strings.ToLower(filepath.Ext(info.Name())),
				mtime: info.ModTime(),
			})
		})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mtime.After(files[j].mtime) })

	blook := FindBlookConfig(extraRoots...)
	attachBlook := func(d HappDiscovery) HappDiscovery {
		if blook.BlookAvailable {
			d.BlookAvailable = true
			d.BlookNodeCount = blook.BlookNodeCount
		}
		return d
	}

	sawEncrypted := false
	for _, f := range files {
		if strings.EqualFold(f.name, "subs.db") {
			sawEncrypted = true
		}
		raw, err := os.ReadFile(f.path)
		if err != nil || len(raw) == 0 {
			continue
		}
		text := bytesToPrintableUTF8(raw)
		if happCryptoRe.MatchString(text) {
			sawEncrypted = true
		}
		if nodes := ExtractAllVless(text); len(nodes) > 0 {
			for _, n := range nodes {
				if IsUsableNode(n) {
					return attachBlook(HappDiscovery{EndpointURL: n.Raw, Source: fmt.Sprintf("Happ (%s)", f.name)})
				}
			}
			return attachBlook(HappDiscovery{EndpointURL: nodes[0].Raw, Source: fmt.Sprintf("Happ (%s)", f.name)})
		}
	}

	if sub := findHappRegistryVLESS(&sawEncrypted); sub != "" {
		return attachBlook(HappDiscovery{EndpointURL: sub, Source: "Happ (Registry)"})
	}

	subURLs := findHappSubscriptionURLs(roots)
	if len(subURLs) > 0 {
		return attachBlook(HappDiscovery{
			SubURL:  subURLs[0],
			SubURLs: subURLs,
			Source:  "Happ (subscription_log.txt)",
		})
	}

	if blook.BlookAvailable {
		blook.EncryptedOnly = sawEncrypted
		return blook
	}

	return HappDiscovery{EncryptedOnly: sawEncrypted}
}

func findHappRegistryVLESS(sawEncrypted *bool) string {
	k, err := registry.OpenKey(registry.CURRENT_USER, "Software", registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return ""
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return ""
	}
	for _, n := range names {
		if !happNameRe.MatchString(n) {
			continue
		}
		if u := scanRegKeyForVless(registry.CURRENT_USER, `Software\`+n, 0, sawEncrypted); u != "" {
			return u
		}
	}
	return ""
}

func scanRegKeyForVless(root registry.Key, path string, depth int, sawEncrypted *bool) string {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return ""
	}
	defer k.Close()
	if valNames, err := k.ReadValueNames(-1); err == nil {
		for _, vn := range valNames {
			if s, _, err := k.GetStringValue(vn); err == nil && s != "" {
				if happCryptoRe.MatchString(s) {
					*sawEncrypted = true
				}
				if nodes := ExtractAllVless(s); len(nodes) > 0 {
					return nodes[0].Raw
				}
			}
		}
	}
	if depth < 2 {
		if subs, err := k.ReadSubKeyNames(-1); err == nil {
			for _, sub := range subs {
				if u := scanRegKeyForVless(root, path+`\`+sub, depth+1, sawEncrypted); u != "" {
					return u
				}
			}
		}
	}
	return ""
}

func findHappSubscriptionURLs(roots []string) []string {
	var logPaths []string
	addLog := func(p string) {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			logPaths = append(logPaths, p)
		}
	}
	for _, r := range roots {
		addLog(filepath.Join(r, "subscription_log.txt"))
		addLog(filepath.Join(r, "logs", "subscription_log.txt"))
	}
	for _, b := range appDataDirs() {
		addLog(filepath.Join(b, "Happ", "logs", "subscription_log.txt"))
	}

	var urls []string
	seen := make(map[string]struct{})
	for _, lp := range logPaths {
		raw, err := os.ReadFile(lp)
		if err != nil {
			continue
		}
		lines := strings.Split(string(raw), "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			for _, m := range httpURLRe.FindAllString(lines[i], -1) {
				u := strings.TrimRight(m, ",;.")
				if _, ok := seen[u]; !ok {
					seen[u] = struct{}{}
					urls = append(urls, u)
				}
			}
		}
	}
	return urls
}

func collectFilesMaxDepth(dir string, depth, maxDepth int, maxBytes int64, exts map[string]bool, fn func(string, os.FileInfo)) {
	if depth > maxDepth {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		p := filepath.Join(dir, ent.Name())
		if ent.IsDir() {
			collectFilesMaxDepth(p, depth+1, maxDepth, maxBytes, exts, fn)
			continue
		}
		ext := strings.ToLower(filepath.Ext(ent.Name()))
		if !exts[ext] {
			continue
		}
		info, err := ent.Info()
		if err != nil || info.Size() <= 0 || info.Size() > maxBytes {
			continue
		}
		fn(p, info)
	}
}

func bytesToPrintableUTF8(b []byte) string {
	cp := make([]byte, len(b))
	for i, c := range b {
		if c < 0x20 && c != '\t' && c != '\n' && c != '\r' {
			cp[i] = ' '
		} else {
			cp[i] = c
		}
	}
	s := string(cp)
	return strings.TrimPrefix(s, "\uFEFF")
}

func cleanEndpointRaw(raw string) string {
	s := strings.Trim(strings.TrimSpace(raw), `"'`)
	s = strings.ReplaceAll(s, `\u0026`, "&")
	s = strings.ReplaceAll(s, `\/`, "/")
	return s
}

func firstQueryValues(rawQuery string) map[string]string {
	out := make(map[string]string)
	if rawQuery == "" {
		return out
	}
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" {
			continue
		}
		kv := strings.SplitN(pair, "=", 2)
		k, err := url.QueryUnescape(kv[0])
		if err != nil {
			k = kv[0]
		}
		k = strings.ToLower(strings.TrimSpace(k))
		if k == "" {
			continue
		}
		if _, exists := out[k]; exists {
			continue
		}
		v := ""
		if len(kv) > 1 {
			if uv, err := url.QueryUnescape(kv[1]); err == nil {
				v = uv
			} else {
				v = kv[1]
			}
		}
		out[k] = v
	}
	return out
}

func tryDecodeBase64(s string) (string, bool) {
	b := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, s)
	if len(b) <= 8 {
		return "", false
	}
	b = strings.ReplaceAll(strings.ReplaceAll(b, "-", "+"), "_", "/")
	if rem := len(b) % 4; rem != 0 {
		b += strings.Repeat("=", 4-rem)
	}
	raw, err := base64.StdEncoding.DecodeString(b)
	if err != nil {
		return "", false
	}
	return string(raw), true
}

func extractVlessFromJSON(raw string) []string {
	var root map[string]any
	if err := json.Unmarshal([]byte(raw), &root); err != nil {
		var arr []map[string]any
		if err2 := json.Unmarshal([]byte(raw), &arr); err2 != nil {
			return nil
		}
		root = map[string]any{"outbounds": arr}
	}
	var obs []map[string]any
	if list, ok := root["outbounds"].([]any); ok {
		for _, item := range list {
			if m, ok := item.(map[string]any); ok {
				obs = append(obs, m)
			}
		}
	} else if list, ok := root["outbounds"].([]map[string]any); ok {
		obs = append(obs, list...)
	}
	if strVal(root["protocol"]) == "vless" || strVal(root["type"]) == "vless" {
		obs = append(obs, root)
	}

	var uris []string
	for _, ob := range obs {
		if strVal(ob["type"]) == "vless" {
			if u := vlessFromSingBoxMap(ob); u != "" {
				uris = append(uris, u)
			}
		} else if strVal(ob["protocol"]) == "vless" {
			if u := vlessFromXrayMap(ob); u != "" {
				uris = append(uris, u)
			}
		}
	}
	return uris
}

func vlessFromSingBoxMap(ob map[string]any) string {
	server := strVal(ob["server"])
	uuid := strVal(ob["uuid"])
	port := intVal(ob["server_port"], 443)
	if server == "" || uuid == "" || port < 1 || port > 65535 {
		return ""
	}
	params := url.Values{}
	if f := strVal(ob["flow"]); f != "" {
		params.Set("flow", f)
	}
	if tlsMap, ok := ob["tls"].(map[string]any); ok && boolVal(tlsMap["enabled"]) {
		if realMap, ok := tlsMap["reality"].(map[string]any); ok && boolVal(realMap["enabled"]) {
			params.Set("security", "reality")
			if v := strVal(realMap["public_key"]); v != "" {
				params.Set("pbk", v)
			}
			if v := strVal(realMap["short_id"]); v != "" {
				params.Set("sid", v)
			}
		} else {
			params.Set("security", "tls")
		}
		if v := strVal(tlsMap["server_name"]); v != "" {
			params.Set("sni", v)
		}
		if utlsMap, ok := tlsMap["utls"].(map[string]any); ok {
			if v := strVal(utlsMap["fingerprint"]); v != "" {
				params.Set("fp", v)
			}
		}
	}
	if trMap, ok := ob["transport"].(map[string]any); ok {
		if t := strVal(trMap["type"]); t != "" {
			params.Set("type", t)
		}
		if v := strVal(trMap["service_name"]); v != "" {
			params.Set("serviceName", v)
		}
		if v := strVal(trMap["path"]); v != "" {
			params.Set("path", v)
		}
	}
	return buildVlessURI(uuid, server, port, params)
}

func vlessFromXrayMap(ob map[string]any) string {
	settings, _ := ob["settings"].(map[string]any)
	vnextList, _ := settings["vnext"].([]any)
	if len(vnextList) == 0 {
		return ""
	}
	vnext, _ := vnextList[0].(map[string]any)
	users, _ := vnext["users"].([]any)
	if len(users) == 0 {
		return ""
	}
	user, _ := users[0].(map[string]any)
	server := strVal(vnext["address"])
	uuid := strVal(user["id"])
	port := intVal(vnext["port"], 443)
	if server == "" || uuid == "" || port < 1 || port > 65535 {
		return ""
	}
	params := url.Values{}
	if f := strVal(user["flow"]); f != "" {
		params.Set("flow", f)
	}
	if stream, ok := ob["streamSettings"].(map[string]any); ok {
		if t := strVal(stream["network"]); t != "" {
			params.Set("type", t)
		}
		if s := strVal(stream["security"]); s != "" {
			params.Set("security", s)
		}
		if rs, ok := stream["realitySettings"].(map[string]any); ok {
			if v := strVal(rs["serverName"]); v != "" {
				params.Set("sni", v)
			}
			if v := strVal(rs["fingerprint"]); v != "" {
				params.Set("fp", v)
			}
			if v := strVal(rs["publicKey"]); v != "" {
				params.Set("pbk", v)
			}
			if v := strVal(rs["shortId"]); v != "" {
				params.Set("sid", v)
			}
		} else if ts, ok := stream["tlsSettings"].(map[string]any); ok {
			if v := strVal(ts["serverName"]); v != "" {
				params.Set("sni", v)
			}
			if v := strVal(ts["fingerprint"]); v != "" {
				params.Set("fp", v)
			}
		}
		if gs, ok := stream["grpcSettings"].(map[string]any); ok {
			if v := strVal(gs["serviceName"]); v != "" {
				params.Set("serviceName", v)
			}
		}
		if ws, ok := stream["wsSettings"].(map[string]any); ok {
			if v := strVal(ws["path"]); v != "" {
				params.Set("path", v)
			}
		}
		for _, key := range []string{"xhttpSettings", "splithttpSettings"} {
			if xs, ok := stream[key].(map[string]any); ok {
				if v := strVal(xs["path"]); v != "" {
					params.Set("path", v)
				}
				if v := strVal(xs["host"]); v != "" {
					params.Set("host", v)
				}
				if v := strVal(xs["mode"]); v != "" {
					params.Set("mode", v)
				}
				if ex, ok := xs["extra"]; ok && ex != nil {
					if b, err := json.Marshal(ex); err == nil && len(b) > 2 {
						params.Set("extra", string(b))
					}
				}
				break
			}
		}
	}
	return buildVlessURI(uuid, server, port, params)
}

func buildVlessURI(uuid, server string, port int, params url.Values) string {
	hostPart := formatHostURI(server)
	q := params.Encode()
	if q != "" {
		return fmt.Sprintf("vless://%s@%s:%d?%s", url.PathEscape(uuid), hostPart, port, q)
	}
	return fmt.Sprintf("vless://%s@%s:%d", url.PathEscape(uuid), hostPart, port)
}

func httpGetText(ctx context.Context, targetURL, ua string, proxyFn func(*http.Request) (*url.URL, error)) (string, error) {
	jar, _ := cookiejar.New(nil)
	tr := &http.Transport{Proxy: proxyFn}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   7 * time.Second,
		Jar:       jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			req.Header.Set("User-Agent", ua)
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", ua)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	return string(b), err
}

func formatHostURI(host string) string {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if strings.Contains(h, ":") {
		return "[" + h + "]"
	}
	return h
}

func parsePort(raw string, def int) (int, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		if def < 1 || def > 65535 {
			return 0, false
		}
		return def, true
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, false
	}
	return p, true
}

func appDataDirs() []string {
	var dirs []string
	seen := make(map[string]struct{})
	for _, envName := range []string{"LOCALAPPDATA", "APPDATA"} {
		if base := strings.TrimSpace(os.Getenv(envName)); base != "" {
			low := strings.ToLower(filepath.Clean(base))
			if _, ok := seen[low]; ok {
				continue
			}
			seen[low] = struct{}{}
			dirs = append(dirs, base)
		}
	}
	return dirs
}

func strVal(v any) string {
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func boolVal(v any) bool {
	b, _ := v.(bool)
	return b
}

func intVal(v any, def int) int {
	switch x := v.(type) {
	case float64:
		if int(x) > 0 {
			return int(x)
		}
	case int:
		if x > 0 {
			return x
		}
	}
	return def
}
