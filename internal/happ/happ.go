package happ

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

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
		return fmt.Sprintf("%s (%s proxy)", net.JoinHostPort(strings.Trim(e.Server, "[]"), strconv.Itoa(e.Port)), proto)
	default:
		sec := e.Security
		if sec == "" {
			sec = "none"
		}
		tr := e.Transport
		if tr == "" {
			tr = "tcp"
		}
		return fmt.Sprintf("%s (%s/%s)", net.JoinHostPort(strings.Trim(e.Server, "[]"), strconv.Itoa(e.Port)), sec, tr)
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
	rawNoFrag := clean
	rawFrag := ""
	if idx := strings.IndexByte(clean, '#'); idx >= 0 {
		rawNoFrag = clean[:idx]
		rawFrag = clean[idx+1:]
	}
	u, err := url.Parse(rawNoFrag)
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

	name := rawFrag
	if unesc, err := url.PathUnescape(rawFrag); err == nil {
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
	if ip != nil && ip.IsUnspecified() {
		return Endpoint{}, false
	}
	isLoop := strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback())
	if scheme == "http" {
		if u.Path != "" && u.Path != "/" {
			return Endpoint{}, false
		}
		if u.RawQuery != "" {
			return Endpoint{}, false
		}
		hasExplicitProxyPort := portStr != "" && port != 80 && port != 443
		if !isLoop && ip == nil && !hasExplicitProxyPort && u.User == nil {
			return Endpoint{}, false
		}
	}
	if isLoop && (port == 28080 || port == 28081) {
		return Endpoint{}, false
	}

	var user, pass string
	hasPass := false
	if u.User != nil {
		user = u.User.Username()
		pass, hasPass = u.User.Password()
	}

	normScheme := "socks5"
	proto := "socks"
	if scheme == "http" {
		normScheme = "http"
		proto = "http"
	}
	hostURI := formatHostURI(host)
	authPart := ""
	if hasPass {
		authPart = url.UserPassword(user, pass).String() + "@"
	} else if user != "" {
		authPart = url.User(user).String() + "@"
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
		rest := strings.TrimSpace(inner[len("tls://"):])
		if ip := net.ParseIP(rest); ip != nil {
			server = ip.String()
			port = 853
		} else {
			u, err := url.Parse("http://" + rest)
			if err != nil || strings.TrimSpace(u.Hostname()) == "" {
				return Endpoint{}, false
			}
			if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
				return Endpoint{}, false
			}
			server = strings.Trim(u.Hostname(), "[]")
			var ok bool
			port, ok = parsePort(u.Port(), 853)
			if !ok {
				return Endpoint{}, false
			}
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
		if ip := net.ParseIP(rest); ip != nil {
			server = ip.String()
			port = 53
		} else {
			u, err := url.Parse("http://" + rest)
			if err != nil || strings.TrimSpace(u.Hostname()) == "" {
				return Endpoint{}, false
			}
			if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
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
	vlessRe                    = regexp.MustCompile("(?i)vless://(?:[^\\s\"'<>\\\\`)\\]@/?#]+@)?(?:\\[[0-9a-fA-F:.]+\\]|[^\\s\"'<>\\\\`)\\]\\[/?#]+)[^\\s\"'<>\\\\`)\\]]*")
	httpURLRe                  = regexp.MustCompile("(?i)https?://(?:[^\\s\"'<>\\\\`)\\]@/?#]+@)?(?:\\[[0-9a-fA-F:.]+\\]|[^\\s\"'<>\\\\`)\\]\\[/?#]+)[^\\s\"'<>\\\\`)\\]]*")
	vlessLineBoundaryRe        = regexp.MustCompile(`(?i)(?:\s|;|\\r\\n|\\n|\\r)+vless://`)
	iniKeyVlessRe              = regexp.MustCompile(`(?i)^[A-Za-z0-9_.-]+\s*=\s*(["']?vless://.*)$`)
	quotedDoubleVlessRe        = regexp.MustCompile(`(?i)"(vless://(?:\\.|[^"\\\r\n])+)"`)
	escapedQuotedDoubleVlessRe = regexp.MustCompile(`(?i)\\"(vless://(?:\\\\\\"|\\[^"\r\n]|[^"\\\r\n])+)\\"`)
	quotedSingleVlessRe        = regexp.MustCompile(`(?i)'(vless://[^'\r\n]+)'`)
	fakeStubRe          = regexp.MustCompile(`(?i)только\s+tg|tg\s+бот|ист[её]к|expired|(?:^|[^\p{L}])лимит\s+(?:исчерпан|превышен|трафика)|(?:превышен|исчерпан)\s+лимит|\b(?:traffic|over|data)\s+limit\b|\blimit\s+(?:exceeded|reached)\b|используйте\s+happ|use\s+happ`)
	whitelistNodeRe     = regexp.MustCompile(`(?i)бел(?:ый|ые|ого|ому|ых)\s+спис|whitelist|обход\s+бс|(?:^|[\s\[\(\-_·|/])(?:wl|бс)(?:$|[\s\]\)\-_·|/])`)
	happNameRe          = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])happ(?:$|[^a-z]|proxy|vpn)`)
	happCryptoRe        = regexp.MustCompile(`(?i)happ://crypt`)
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
	addURI := func(u string, trimPunct bool) bool {
		if trimPunct {
			u = strings.TrimRight(u, ",;.")
		}
		ep, ok := ParseVlessURL(u)
		if !ok {
			return false
		}
		k := endpointDedupKey(ep)
		if _, dup := seen[k]; dup {
			return true
		}
		seen[k] = struct{}{}
		out = append(out, ep)
		return true
	}
	addCandidate := func(text string) {
		locs := vlessLineBoundaryRe.FindAllStringIndex(text, -1)
		var parts []string
		if len(locs) == 0 {
			parts = []string{text}
		} else {
			prev := 0
			for _, loc := range locs {
				cut := loc[1] - len("vless://")
				if prev < loc[0] {
					parts = append(parts, strings.TrimSpace(text[prev:loc[0]]))
				}
				prev = cut
			}
			if prev < len(text) {
				parts = append(parts, strings.TrimSpace(text[prev:]))
			}
		}
		for _, part := range parts {
			beforeFrag := part
			if idx := strings.IndexByte(part, '#'); idx >= 0 {
				beforeFrag = part[:idx]
			}
			if !strings.ContainsAny(beforeFrag, " \t") && addURI(part, false) {
				continue
			}
			for _, m := range vlessRe.FindAllString(part, -1) {
				addURI(m, true)
			}
		}
	}
	countPrecedingBackslashes := func(b []byte, idx int) int {
		n := 0
		for i := idx - 1; i >= 0 && b[i] == '\\'; i-- {
			n++
		}
		return n
	}
	blankSpan := func(b []byte, start, end int) {
		for i := start; i < end; i++ {
			b[i] = ' '
		}
	}
	scanText := func(t string) {
		norm := strings.TrimPrefix(t, "\xEF\xBB\xBF")
		norm = strings.ReplaceAll(norm, `\u0026`, "&")
		norm = strings.ReplaceAll(norm, `\/`, `/`)
		norm = strings.ReplaceAll(norm, "\r\n", "\n")
		norm = strings.ReplaceAll(norm, "\r", "\n")
		for _, rawLine := range strings.Split(norm, "\n") {
			line := strings.TrimSpace(rawLine)
			if line == "" {
				continue
			}
			if m := iniKeyVlessRe.FindStringSubmatch(line); len(m) >= 2 {
				line = strings.TrimSpace(m[1])
			}
			if len(line) >= 2 && ((line[0] == '"' && line[len(line)-1] == '"') || (line[0] == '\'' && line[len(line)-1] == '\'')) && !strings.ContainsRune(line[1:len(line)-1], rune(line[0])) {
				line = strings.TrimSpace(line[1 : len(line)-1])
			}
			if len(line) >= 8 && strings.HasPrefix(strings.ToLower(line), "vless://") {
				addCandidate(strings.ReplaceAll(line, `\"`, `"`))
				continue
			}
			// Keep escaped quotes intact while matching quoted spans, then blank matched spans so vlessRe cannot emit truncated ghosts.
			rest := []byte(line)
			for pos := 0; pos < len(rest); {
				loc := quotedDoubleVlessRe.FindSubmatchIndex(rest[pos:])
				if loc == nil {
					break
				}
				absStart, absEnd := pos+loc[0], pos+loc[1]
				if countPrecedingBackslashes(rest, absStart)%2 != 0 {
					pos = absStart + 1
					continue
				}
				cand := strings.TrimSpace(string(rest[pos+loc[2] : pos+loc[3]]))
				addCandidate(strings.ReplaceAll(cand, `\"`, `"`))
				blankSpan(rest, absStart, absEnd)
				pos = absEnd
			}
			for pos := 0; pos < len(rest); {
				loc := escapedQuotedDoubleVlessRe.FindSubmatchIndex(rest[pos:])
				if loc == nil {
					break
				}
				absStart, absEnd := pos+loc[0], pos+loc[1]
				if countPrecedingBackslashes(rest, absStart)%2 != 0 {
					pos = absStart + 1
					continue
				}
				cand := strings.TrimSpace(string(rest[pos+loc[2] : pos+loc[3]]))
				cand = strings.ReplaceAll(cand, `\\\"`, `"`)
				cand = strings.ReplaceAll(cand, `\"`, `"`)
				addCandidate(cand)
				blankSpan(rest, absStart, absEnd)
				pos = absEnd
			}
			for _, loc := range quotedSingleVlessRe.FindAllSubmatchIndex(rest, -1) {
				cand := strings.TrimSpace(string(rest[loc[2]:loc[3]]))
				addCandidate(strings.ReplaceAll(cand, `\"`, `"`))
				blankSpan(rest, loc[0], loc[1])
			}
			for _, m := range vlessRe.FindAllString(string(rest), -1) {
				addURI(m, true)
			}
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
		trimmed := strings.TrimSpace(strings.TrimPrefix(payload, "\xEF\xBB\xBF"))
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			for _, u := range extractVlessFromJSON(trimmed) {
				addURI(u, false)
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

var schemeBoundaryRe = regexp.MustCompile(`(?i)(?:\s*;+\s*|\s+)(?:vless|https?|blook|socks5?|smartdns|tls|happ)://`)

func splitLineBySchemes(s string) []string {
	locs := schemeBoundaryRe.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return []string{s}
	}
	parts := make([]string, 0, len(locs)+1)
	prev := 0
	for _, loc := range locs {
		cut := loc[0]
		for cut < loc[1] && (s[cut] == ' ' || s[cut] == '\t' || s[cut] == ';') {
			cut++
		}
		hasSemi := strings.ContainsRune(s[loc[0]:cut], ';')
		nextScheme := strings.ToLower(s[cut:loc[1]])
		cur := strings.TrimSpace(s[prev:loc[0]])
		if !hasSemi && (nextScheme == "http://" || nextScheme == "https://") &&
			len(cur) >= 8 && strings.HasPrefix(strings.ToLower(cur), "vless://") &&
			strings.ContainsRune(cur, '#') {
			continue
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
		s := strings.TrimSpace(strings.TrimRight(strings.TrimSpace(item), "; \t"))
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
		for _, part := range splitLineBySchemes(line) {
			add(part)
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
	if ep, ok := ParseUpstreamProxyURL(s); ok {
		return ep, true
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
	return strings.Join([]string{
		strings.ToLower(strings.TrimSpace(string(ep.Kind))),
		strings.ToLower(strings.TrimSpace(ep.Protocol)),
		strings.ToLower(strings.TrimSpace(ep.Server)) + ":" + strconv.Itoa(ep.Port),
		strings.ToLower(strings.TrimSpace(ep.UUID)),
		strings.ToLower(strings.TrimSpace(ep.SNI)),
		strings.ToLower(strings.TrimSpace(ep.FP)),
		strings.ToLower(strings.TrimSpace(ep.Transport)),
		strings.TrimSpace(ep.Path),
		strings.TrimSpace(ep.ServiceName),
		strings.ToLower(strings.TrimSpace(ep.Security)),
		strings.TrimSpace(ep.PBK),
		strings.ToLower(strings.TrimSpace(ep.SID)),
		strings.ToLower(strings.TrimSpace(ep.Host)),
		strings.ToLower(strings.TrimSpace(ep.Flow)),
		strings.ToLower(strings.TrimSpace(ep.ALPN)),
		strings.ToLower(strings.TrimSpace(ep.XHTTPMode)),
		strings.TrimSpace(ep.XHTTPExtra),
		ep.Username,
		ep.Password,
	}, "\x00")
}

func normalizeSubURLKey(raw string) string {
	s := strings.TrimSpace(raw)
	if IsBlookAutoURL(s) {
		return BlookAutoURL
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return s
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	return u.String()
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
	rawSources := SplitSources(subURL)
	if len(rawSources) == 0 {
		return SubscriptionResult{Error: "empty subscription URL"}
	}

	const maxRemoteSources = 16
	var sources []string
	seenDirect := make(map[string]struct{})
	seenRemote := make(map[string]struct{})
	remoteCount := 0
	for _, s := range rawSources {
		if ep, ok := parseDirectPoolEndpoint(s); ok {
			k := endpointDedupKey(ep)
			if _, dup := seenDirect[k]; dup {
				continue
			}
			seenDirect[k] = struct{}{}
			sources = append(sources, s)
			continue
		}
		k := normalizeSubURLKey(s)
		if _, dup := seenRemote[k]; dup {
			continue
		}
		if !IsBlookAutoURL(s) {
			if remoteCount >= maxRemoteSources {
				continue
			}
			remoteCount++
		}
		seenRemote[k] = struct{}{}
		sources = append(sources, s)
	}

	if len(sources) == 1 {
		s := sources[0]
		if ep, ok := parseDirectPoolEndpoint(s); ok {
			return SubscriptionResult{Via: "ручной ключ", Nodes: []Endpoint{ep}}
		}
		return fetchSingleSubscriptionDetailed(ctx, s)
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
	appendUnique := func(ep Endpoint) bool {
		k := endpointDedupKey(ep)
		if _, dup := seen[k]; dup {
			return false
		}
		seen[k] = struct{}{}
		merged = append(merged, ep)
		return true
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
				if appendUnique(n) {
					directCnt++
				}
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

type localProxyCandidate struct {
	scheme string
	port   int
}

func defaultLocalProxyCandidates() []localProxyCandidate {
	return []localProxyCandidate{
		{scheme: "http", port: 10809},
		{scheme: "socks5", port: 10808},
		{scheme: "socks5", port: 2080},
		{scheme: "http", port: 2081},
		{scheme: "http", port: 7890},
		{scheme: "http", port: 28080},
	}
}

var (
	localProxyCandidates       = defaultLocalProxyCandidates()
	subscriptionFallbackDNS    = "77.88.8.8:53"
	subscriptionDirectResolver *net.Resolver
	systemProxyFunc            = http.ProxyFromEnvironment
	allowPrivateRedirects      = false
)

func isDNSLookupError(err error) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr)
}

func fetchSingleSubscriptionDetailed(ctx context.Context, subURL string) SubscriptionResult {
	subURL = strings.TrimSpace(subURL)
	if subURL == "" {
		return SubscriptionResult{Error: "empty subscription URL"}
	}
	if err := ctx.Err(); err != nil {
		return SubscriptionResult{Error: err.Error()}
	}
	if IsBlookAutoURL(subURL) {
		nodes, src, err := LoadBlookNodes()
		if err != nil {
			return SubscriptionResult{Error: err.Error()}
		}
		return SubscriptionResult{Via: src, Nodes: nodes}
	}

	parsedSubURL, _ := url.Parse(subURL)
	subHost := ""
	if parsedSubURL != nil {
		subHost = strings.Trim(parsedSubURL.Hostname(), "[]")
	}
	hostIsIP := subHost == "" || net.ParseIP(subHost) != nil

	type routeSpec struct {
		label              string
		proxy              func(*http.Request) (*url.URL, error)
		dnsServer          string
		onlyOnDirectDNSErr bool
	}
	specs := []routeSpec{
		{label: "direct", proxy: nil},
	}
	if !hostIsIP && subscriptionFallbackDNS != "" {
		specs = append(specs, routeSpec{
			label:              "direct (DNS " + strings.TrimSuffix(subscriptionFallbackDNS, ":53") + ")",
			proxy:              nil,
			dnsServer:          subscriptionFallbackDNS,
			onlyOnDirectDNSErr: true,
		})
	}
	if systemProxyFunc != nil && parsedSubURL != nil {
		if pURL, err := systemProxyFunc(&http.Request{URL: parsedSubURL}); err == nil && pURL != nil {
			specs = append(specs, routeSpec{label: "system proxy", proxy: systemProxyFunc})
		}
	}

	uas := []string{"v2rayN/6.45", "Happ/2.0"}
	var bestBody, bestVia, lastErr string
	var bestNodes []Endpoint
	bestCount, bestReal := 0, -1
	directDNSErr := false

	tryRoutes := func(routeList []routeSpec) (SubscriptionResult, bool) {
		for _, sp := range routeList {
			if err := ctx.Err(); err != nil {
				lastErr = err.Error()
				return SubscriptionResult{}, false
			}
			if sp.onlyOnDirectDNSErr && !directDNSErr {
				continue
			}
			for _, ua := range uas {
				if err := ctx.Err(); err != nil {
					lastErr = err.Error()
					return SubscriptionResult{}, false
				}
				body, err := httpGetTextWithDNS(ctx, subURL, ua, sp.proxy, sp.dnsServer)
				if err != nil {
					if sp.label == "direct" && isDNSLookupError(err) {
						directDNSErr = true
					}
					lastErr = err.Error()
					if !strings.HasPrefix(lastErr, "HTTP ") {
						break
					}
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
					return SubscriptionResult{Body: body, Via: via, Nodes: all}, true
				}
				if len(all) > 0 && (usable > bestReal || (usable == bestReal && len(all) > bestCount)) {
					bestBody = body
					bestVia = via
					bestNodes = all
					bestCount = len(all)
					bestReal = usable
				}
			}
			if bestReal > 0 {
				return SubscriptionResult{Body: bestBody, Via: bestVia, Nodes: bestNodes}, true
			}
		}
		return SubscriptionResult{}, false
	}

	if res, ok := tryRoutes(specs); ok {
		return res
	}

	if ctx.Err() == nil && len(localProxyCandidates) > 0 {
		candidates := localProxyCandidates
		openPorts := make([]bool, len(candidates))
		var wg sync.WaitGroup
		dialer := net.Dialer{Timeout: 180 * time.Millisecond}
		for i, lp := range candidates {
			wg.Add(1)
			go func(idx, port int) {
				defer wg.Done()
				c, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
				if err == nil {
					_ = c.Close()
					openPorts[idx] = true
				}
			}(i, lp.port)
		}
		wg.Wait()
		var localSpecs []routeSpec
		for i, lp := range candidates {
			if openPorts[i] {
				pURL, _ := url.Parse(fmt.Sprintf("%s://127.0.0.1:%d", lp.scheme, lp.port))
				localSpecs = append(localSpecs, routeSpec{
					label: fmt.Sprintf("local %s proxy :%d", lp.scheme, lp.port),
					proxy: http.ProxyURL(pURL),
				})
			}
		}
		if res, ok := tryRoutes(localSpecs); ok {
			return res
		}
	}

	if bestCount > 0 && ctx.Err() == nil {
		return SubscriptionResult{Body: bestBody, Via: bestVia, Nodes: bestNodes}
	}
	if lastErr == "" {
		if err := ctx.Err(); err != nil {
			lastErr = err.Error()
		} else {
			lastErr = "подписка не содержит валидных VLESS-узлов"
		}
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

	isolated := len(extraRoots) > 0
	if isolated {
		for _, er := range extraRoots {
			addRoot(er)
		}
	} else {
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
	fallbackEndpoint := ""
	fallbackSource := ""
	for _, f := range files {
		if strings.EqualFold(f.name, "subs.db") {
			sawEncrypted = true
		}
		raw, err := readFileCapped(f.path, 5*1024*1024)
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
			if fallbackEndpoint == "" {
				fallbackEndpoint = nodes[0].Raw
				fallbackSource = fmt.Sprintf("Happ (%s)", f.name)
			}
		}
	}

	if !isolated {
		if sub, usable := findHappRegistryVLESS(&sawEncrypted); sub != "" {
			if usable {
				return attachBlook(HappDiscovery{EndpointURL: sub, Source: "Happ (Registry)"})
			}
			if fallbackEndpoint == "" {
				fallbackEndpoint = sub
				fallbackSource = "Happ (Registry)"
			}
		}
	}

	subURLs := findHappSubscriptionURLs(roots, !isolated)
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

	if fallbackEndpoint != "" {
		return attachBlook(HappDiscovery{
			EndpointURL:   fallbackEndpoint,
			Source:        fallbackSource,
			EncryptedOnly: sawEncrypted,
		})
	}

	return HappDiscovery{EncryptedOnly: sawEncrypted}
}

func findHappRegistryVLESS(sawEncrypted *bool) (string, bool) {
	k, err := registry.OpenKey(registry.CURRENT_USER, "Software", registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return "", false
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return "", false
	}
	fallback := ""
	for _, n := range names {
		if !happNameRe.MatchString(n) {
			continue
		}
		if u, usable := scanRegKeyForVless(registry.CURRENT_USER, `Software\`+n, 0, sawEncrypted); u != "" {
			if usable {
				return u, true
			}
			if fallback == "" {
				fallback = u
			}
		}
	}
	return fallback, false
}

func scanRegKeyForVless(root registry.Key, path string, depth int, sawEncrypted *bool) (string, bool) {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return "", false
	}
	defer k.Close()
	fallback := ""
	if valNames, err := k.ReadValueNames(-1); err == nil {
		for _, vn := range valNames {
			if s, _, err := k.GetStringValue(vn); err == nil && s != "" {
				if happCryptoRe.MatchString(s) {
					*sawEncrypted = true
				}
				if nodes := ExtractAllVless(s); len(nodes) > 0 {
					for _, n := range nodes {
						if IsUsableNode(n) {
							return n.Raw, true
						}
					}
					if fallback == "" {
						fallback = nodes[0].Raw
					}
				}
			}
		}
	}
	if depth < 2 {
		if subs, err := k.ReadSubKeyNames(-1); err == nil {
			for _, sub := range subs {
				if u, usable := scanRegKeyForVless(root, path+`\`+sub, depth+1, sawEncrypted); u != "" {
					if usable {
						return u, true
					}
					if fallback == "" {
						fallback = u
					}
				}
			}
		}
	}
	return fallback, false
}

const maxSubLogBytes = 2 * 1024 * 1024

var nonSubAssetExts = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true,
	".svg": true, ".ico": true, ".bmp": true, ".avif": true,
	".css": true, ".js": true, ".mjs": true, ".map": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".mp4": true, ".webm": true, ".mp3": true,
	".pdf": true, ".exe": true, ".msi": true, ".dmg": true, ".apk": true, ".zip": true,
}

func isLikelySubscriptionURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	host := strings.ToLower(strings.Trim(u.Hostname(), "[]"))
	if host == "" || isLoopbackOrPrivateHost(host) {
		return false
	}
	if host == "t.me" || strings.HasSuffix(host, ".t.me") ||
		host == "telegram.me" || strings.HasSuffix(host, ".telegram.me") ||
		host == "telegram.org" || strings.HasSuffix(host, ".telegram.org") {
		return false
	}
	pathLow := strings.ToLower(u.Path)
	if (host == "github.com" || host == "www.github.com") && !strings.Contains(pathLow, "/raw/") {
		return false
	}
	if nonSubAssetExts[path.Ext(pathLow)] {
		return false
	}
	return true
}

func readTailCapped(filePath string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err == nil && info.Size() > maxBytes {
		_, _ = f.Seek(info.Size()-maxBytes, io.SeekStart)
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func readFileCapped(filePath string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err == nil && info.Size() > maxBytes {
		return nil, fmt.Errorf("file size %d exceeds limit of %d bytes", info.Size(), maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeds limit of %d bytes", maxBytes)
	}
	return data, nil
}

func findHappSubscriptionURLs(roots []string, includeSystemDirs bool) []string {
	var logPaths []string
	seenPaths := make(map[string]struct{})
	addLog := func(p string) {
		clean := filepath.Clean(p)
		low := strings.ToLower(clean)
		if _, dup := seenPaths[low]; dup {
			return
		}
		if st, err := os.Stat(clean); err == nil && !st.IsDir() {
			seenPaths[low] = struct{}{}
			logPaths = append(logPaths, clean)
		}
	}
	for _, r := range roots {
		addLog(filepath.Join(r, "subscription_log.txt"))
		addLog(filepath.Join(r, "logs", "subscription_log.txt"))
	}
	if includeSystemDirs {
		for _, b := range appDataDirs() {
			addLog(filepath.Join(b, "Happ", "logs", "subscription_log.txt"))
		}
	}

	var urls []string
	seen := make(map[string]struct{})
	for _, lp := range logPaths {
		raw, err := readTailCapped(lp, maxSubLogBytes)
		if err != nil {
			continue
		}
		lines := strings.Split(string(raw), "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			for _, m := range httpURLRe.FindAllString(lines[i], -1) {
				u := strings.TrimRight(m, ",;.")
				if !isLikelySubscriptionURL(u) {
					continue
				}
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
	var sb strings.Builder
	sb.Grow(len(b))
	for i := 0; i < len(b); {
		if b[i] < utf8.RuneSelf {
			c := b[i]
			if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c == 0x7F {
				sb.WriteByte(' ')
			} else {
				sb.WriteByte(c)
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && size == 1 {
			sb.WriteByte(' ')
			i++
			continue
		}
		if r == '\uFEFF' {
			i += size
			continue
		}
		if !unicode.IsPrint(r) {
			sb.WriteByte(' ')
			i += size
			continue
		}
		sb.WriteRune(r)
		i += size
	}
	return sb.String()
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
		k, err := url.PathUnescape(kv[0])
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
			if uv, err := url.PathUnescape(kv[1]); err == nil {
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
	s = strings.TrimPrefix(s, "\xEF\xBB\xBF")
	b := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == '\uFEFF' {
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
	return strings.TrimPrefix(string(raw), "\xEF\xBB\xBF"), true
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

func joinStringList(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case []any:
		var parts []string
		for _, item := range x {
			if s := strVal(item); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ",")
	case []string:
		var parts []string
		for _, item := range x {
			if s := strings.TrimSpace(item); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ",")
	}
	return ""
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
		if alpn := joinStringList(tlsMap["alpn"]); alpn != "" {
			params.Set("alpn", alpn)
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
	return buildVlessURI(uuid, server, port, params, strVal(ob["tag"]))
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
		sec := strings.ToLower(strVal(stream["security"]))
		if sec != "" {
			params.Set("security", sec)
		}
		applyReality := func(rs map[string]any) {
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
		}
		applyTLS := func(ts map[string]any) {
			if v := strVal(ts["serverName"]); v != "" {
				params.Set("sni", v)
			}
			if v := strVal(ts["fingerprint"]); v != "" {
				params.Set("fp", v)
			}
			if alpn := joinStringList(ts["alpn"]); alpn != "" {
				params.Set("alpn", alpn)
			}
		}
		switch sec {
		case "reality":
			if rs, ok := stream["realitySettings"].(map[string]any); ok {
				applyReality(rs)
			}
		case "tls":
			if ts, ok := stream["tlsSettings"].(map[string]any); ok {
				applyTLS(ts)
			}
		case "":
			if rs, ok := stream["realitySettings"].(map[string]any); ok && len(rs) > 0 {
				params.Set("security", "reality")
				applyReality(rs)
			} else if ts, ok := stream["tlsSettings"].(map[string]any); ok && len(ts) > 0 {
				params.Set("security", "tls")
				applyTLS(ts)
			}
		}
		applyGRPC := func() bool {
			gs, ok := stream["grpcSettings"].(map[string]any)
			if !ok {
				return false
			}
			if v := strVal(gs["serviceName"]); v != "" {
				params.Set("serviceName", v)
				return true
			}
			return false
		}
		applyWS := func() bool {
			ws, ok := stream["wsSettings"].(map[string]any)
			if !ok {
				return false
			}
			set := false
			if v := strVal(ws["path"]); v != "" {
				params.Set("path", v)
				set = true
			}
			wsHost := ""
			if hdrs, ok := ws["headers"].(map[string]any); ok {
				for k, hv := range hdrs {
					if strings.EqualFold(strings.TrimSpace(k), "host") {
						if v := strVal(hv); v != "" {
							wsHost = v
							break
						}
					}
				}
			}
			if wsHost == "" {
				wsHost = strVal(ws["host"])
			}
			if wsHost != "" {
				params.Set("host", wsHost)
				set = true
			}
			return set
		}
		applyXHTTP := func() bool {
			for _, key := range []string{"xhttpSettings", "splithttpSettings"} {
				xs, ok := stream[key].(map[string]any)
				if !ok || len(xs) == 0 {
					continue
				}
				set := false
				if v := strVal(xs["path"]); v != "" {
					params.Set("path", v)
					set = true
				}
				if v := strVal(xs["host"]); v != "" {
					params.Set("host", v)
					set = true
				}
				if v := strVal(xs["mode"]); v != "" {
					params.Set("mode", v)
					set = true
				}
				if ex, ok := xs["extra"]; ok && ex != nil {
					switch s := ex.(type) {
					case string:
						s = strings.TrimSpace(s)
						if s != "" && s != "{}" && s != "null" {
							params.Set("extra", s)
							set = true
						}
					default:
						if b, err := json.Marshal(ex); err == nil && len(b) > 2 && string(b) != "null" {
							params.Set("extra", string(b))
							set = true
						}
					}
				}
				if set {
					return true
				}
			}
			return false
		}
		netType := strings.ToLower(strings.TrimSpace(strVal(stream["network"])))
		switch netType {
		case "grpc":
			applyGRPC()
		case "ws":
			applyWS()
		case "xhttp", "splithttp":
			applyXHTTP()
		case "":
			applyGRPC()
			if !applyWS() {
				applyXHTTP()
			}
		}
	}
	return buildVlessURI(uuid, server, port, params, strVal(ob["tag"]))
}

func buildVlessURI(uuid, server string, port int, params url.Values, name string) string {
	hostPart := formatHostURI(server)
	q := strings.ReplaceAll(params.Encode(), "+", "%20")
	base := fmt.Sprintf("vless://%s@%s:%d", url.PathEscape(uuid), hostPart, port)
	if q != "" {
		base += "?" + q
	}
	if name != "" {
		base += "#" + url.PathEscape(name)
	}
	return base
}

func isBlockedPrivateIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
		if v4[0] == 0 {
			return true
		}
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return true
		}
		if v4[0] == 255 && v4[1] == 255 && v4[2] == 255 && v4[3] == 255 {
			return true
		}
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

func looksLikeNonCanonicalIPv4(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		if strings.HasPrefix(p, "0x") {
			if len(p) == 2 {
				return false
			}
			for i := 2; i < len(p); i++ {
				c := p[i]
				if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
					return false
				}
			}
			continue
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	return true
}

func isLoopbackOrPrivateHost(host string) bool {
	h := strings.ToLower(strings.TrimRight(strings.Trim(strings.TrimSpace(host), "[]"), "."))
	if idx := strings.IndexByte(h, '%'); idx >= 0 {
		h = h[:idx]
	}
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return isBlockedPrivateIP(ip)
	}
	return looksLikeNonCanonicalIPv4(h)
}

func canonicalProxyAddr(u *url.URL) string {
	host := strings.ToLower(strings.Trim(u.Hostname(), "[]"))
	if host == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "http":
			port = "80"
		case "https":
			port = "443"
		case "socks5", "socks5h", "socks":
			port = "1080"
		default:
			return ""
		}
	}
	return net.JoinHostPort(host, port)
}

func checkSafeSubscriptionControlAddr(address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	if idx := strings.IndexByte(cleanHost, '%'); idx >= 0 {
		cleanHost = cleanHost[:idx]
	}
	ip := net.ParseIP(cleanHost)
	if ip == nil || isBlockedPrivateIP(ip) {
		return fmt.Errorf("refused connection to private or loopback IP %s", host)
	}
	return nil
}

func safeSubscriptionDialContext(baseDialer *net.Dialer, resolver *net.Resolver) func(context.Context, string, string) (net.Conn, error) {
	var d net.Dialer
	if baseDialer != nil {
		d = *baseDialer
	} else {
		d = net.Dialer{Timeout: 5 * time.Second}
	}
	if resolver != nil {
		d.Resolver = resolver
	}
	if d.ControlContext != nil {
		prev := d.ControlContext
		d.ControlContext = func(ctx context.Context, network, address string, c syscall.RawConn) error {
			if err := checkSafeSubscriptionControlAddr(address); err != nil {
				return err
			}
			return prev(ctx, network, address, c)
		}
	} else {
		prev := d.Control
		d.Control = func(network, address string, c syscall.RawConn) error {
			if err := checkSafeSubscriptionControlAddr(address); err != nil {
				return err
			}
			if prev != nil {
				return prev(network, address, c)
			}
			return nil
		}
	}
	return func(dialCtx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if isLoopbackOrPrivateHost(host) {
			return nil, fmt.Errorf("refused connection to private or loopback host %q", host)
		}
		return d.DialContext(dialCtx, network, addr)
	}
}

func checkSubscriptionRedirect(req *http.Request, via []*http.Request, ua string) error {
	if len(via) >= 10 {
		return fmt.Errorf("stopped after 10 redirects")
	}
	nextScheme := strings.ToLower(req.URL.Scheme)
	if nextScheme != "http" && nextScheme != "https" {
		return fmt.Errorf("redirect to unsupported scheme %q", req.URL.Scheme)
	}
	if len(via) > 0 {
		prevScheme := strings.ToLower(via[len(via)-1].URL.Scheme)
		if prevScheme == "https" && nextScheme == "http" {
			return fmt.Errorf("refused HTTPS to HTTP redirect downgrade")
		}
	}
	if !allowPrivateRedirects && isLoopbackOrPrivateHost(req.URL.Hostname()) {
		return fmt.Errorf("refused redirect to private or loopback host %q", req.URL.Hostname())
	}
	req.Header.Set("User-Agent", ua)
	return nil
}

func httpGetTextWithDNS(ctx context.Context, targetURL, ua string, proxyFn func(*http.Request) (*url.URL, error), dnsServer string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", err
	}
	if !allowPrivateRedirects && isLoopbackOrPrivateHost(req.URL.Hostname()) {
		return "", fmt.Errorf("refused request to private or loopback host %q", req.URL.Hostname())
	}
	jar, _ := cookiejar.New(nil)
	tr := &http.Transport{}
	var proxyMu sync.Mutex
	proxyAddrs := make(map[string]struct{})
	if proxyFn != nil {
		origProxy := proxyFn
		tr.Proxy = func(r *http.Request) (*url.URL, error) {
			pURL, err := origProxy(r)
			if err == nil && pURL != nil {
				if h := canonicalProxyAddr(pURL); h != "" {
					proxyMu.Lock()
					proxyAddrs[h] = struct{}{}
					proxyMu.Unlock()
				}
			}
			return pURL, err
		}
	}
	var resolver *net.Resolver
	if dnsServer != "" && proxyFn == nil {
		resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(dCtx context.Context, network, _ string) (net.Conn, error) {
				if network == "" {
					network = "udp"
				}
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(dCtx, network, dnsServer)
			},
		}
	} else if proxyFn == nil && subscriptionDirectResolver != nil {
		resolver = subscriptionDirectResolver
	}
	baseDialer := &net.Dialer{Timeout: 5 * time.Second, Resolver: resolver}
	if !allowPrivateRedirects {
		safeDial := safeSubscriptionDialContext(baseDialer, resolver)
		tr.DialContext = func(dCtx context.Context, network, addr string) (net.Conn, error) {
			if proxyFn != nil {
				if h, p, err := net.SplitHostPort(addr); err == nil {
					key := net.JoinHostPort(strings.ToLower(strings.Trim(h, "[]")), p)
					proxyMu.Lock()
					_, isProxy := proxyAddrs[key]
					proxyMu.Unlock()
					if isProxy {
						return baseDialer.DialContext(dCtx, network, addr)
					}
				}
			}
			return safeDial(dCtx, network, addr)
		}
	} else if resolver != nil {
		tr.DialContext = baseDialer.DialContext
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   7 * time.Second,
		Jar:       jar,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			return checkSubscriptionRedirect(r, via, ua)
		},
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
	if v == nil {
		return def
	}
	switch x := v.(type) {
	case float64:
		if x != float64(int(x)) {
			return 0
		}
		return int(x)
	case int:
		return x
	case int64:
		return int(x)
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return int(n)
		}
		return 0
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return def
		}
		if n, err := strconv.Atoi(s); err == nil {
			return n
		}
		return 0
	}
	return 0
}
