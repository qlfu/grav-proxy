package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/qlfu/grav-proxy/internal/happ"
	"github.com/qlfu/grav-proxy/internal/pac"
)

const (
	VPNModeRUBlocked = "ru-blocked"
	VPNModeGlobal    = "global"

	DefaultTUNInterfaceName = "GravProxy"
	DefaultTUNAddress       = "172.19.0.1/30"
	DefaultTUNMTU           = 1400
)

type VPNOptions struct {
	Enabled       bool
	BindPhysical  bool
	Mode          string // "ru-blocked" | "global"
	DataDir       string
	InterfaceName string
}

func NormalizeVPNMode(mode string) string {
	if strings.EqualFold(strings.TrimSpace(mode), VPNModeGlobal) {
		return VPNModeGlobal
	}
	return VPNModeRUBlocked
}

var VPNFallbackBlockedDomains = []string{
	"discord.com",
	"discord.gg",
	"discordapp.com",
	"discordapp.net",
	"discord.media",
	"discordstatus.com",
	"instagram.com",
	"cdninstagram.com",
	"facebook.com",
	"fbcdn.net",
	"messenger.com",
	"threads.net",
	"x.com",
	"twitter.com",
	"twimg.com",
	"t.co",
	"openai.com",
	"chatgpt.com",
	"oaistatic.com",
	"oaiusercontent.com",
	"sora.com",
	"cursor.sh",
	"cursor.com",
	"perplexity.ai",
	"grok.com",
	"x.ai",
	"midjourney.com",
	"spotify.com",
	"scdn.co",
	"soundcloud.com",
	"netflix.com",
	"nflxvideo.net",
	"patreon.com",
	"medium.com",
	"linkedin.com",
	"licdn.com",
	"rutracker.org",
	"nnmclub.to",
	"rutor.info",
	"ntc.party",
	"4pda.to",
	"roblox.com",
	"rbxcdn.com",
	"supercell.com",
	"brawlstarsgame.com",
	"canva.com",
	"notion.so",
	"figma.com",
	"jetbrains.com",
	"docker.io",
	"docker.com",
	"intel.com",
	"dell.com",
	"nvidia.com",
	"proton.me",
	"protonmail.com",
	"tutanota.com",
	"signal.org",
	"viber.com",
	"whatsapp.com",
	"whatsapp.net",
	"telegram.org",
	"t.me",
	"telegra.ph",
	"bbc.com",
	"bbc.co.uk",
	"dw.com",
	"meduza.io",
	"theins.ru",
	"svoboda.org",
}

var VPNRussianDirectSuffixes = []string{
	"ru",
	"su",
	"xn--p1ai",
	"by",
	"yandex.net",
	"yandex.com",
	"yastatic.net",
	"vk.com",
	"vk.me",
	"vkuservideo.net",
	"userapi.com",
	"mycdn.me",
	"mail.ru",
	"ozon.ru",
	"wildberries.ru",
	"wbstatic.net",
	"avito.ru",
	"sberbank.ru",
	"tbank.ru",
	"tinkoff.ru",
	"alfabank.ru",
	"vtb.ru",
	"gosuslugi.ru",
	"nalog.gov.ru",
	"mos.ru",
	"rzd.ru",
	"kinopoisk.ru",
	"2gis.com",
	"habr.com",
}

var VPNTelegramCIDRs = []string{
	"149.154.160.0/20",
	"91.108.4.0/22",
	"91.108.8.0/22",
	"91.108.12.0/22",
	"91.108.16.0/22",
	"91.108.20.0/22",
	"91.108.56.0/22",
	"91.105.192.0/23",
	"185.76.151.0/24",
}

func parseIPLiteral(host string) (netip.Addr, bool) {
	h := strings.TrimSpace(host)
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = strings.TrimSpace(h[1 : len(h)-1])
	}
	addr, err := netip.ParseAddr(h)
	return addr, err == nil
}

func resolveServerDirectCIDRs(host string) []string {
	h := strings.TrimSpace(host)
	if h == "" {
		return nil
	}
	if addr, ok := parseIPLiteral(h); ok {
		if addr.Is4() {
			return []string{addr.String() + "/32"}
		}
		if addr.Is6() {
			return []string{addr.String() + "/128"}
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return directCIDRsFromIPs(h, resolveIPv4BypassTUNFn(ctx, h))
}

func directCIDRsFromIPs(host string, ips []string) []string {
	if h := strings.TrimSpace(host); h != "" {
		if addr, ok := parseIPLiteral(h); ok {
			if addr.Is4() {
				return []string{addr.String() + "/32"}
			}
			if addr.Is6() {
				return []string{addr.String() + "/128"}
			}
			return nil
		}
	}
	if len(ips) == 0 {
		return nil
	}
	out := make([]string, 0, len(ips))
	for _, s := range ips {
		addr, ok := parseIPLiteral(s)
		if !ok {
			continue
		}
		if addr.Is4() {
			out = append(out, addr.String()+"/32")
		} else if addr.Is6() {
			out = append(out, addr.String()+"/128")
		}
	}
	return out
}

func cidrsToIPs(cidrs []string) []string {
	if len(cidrs) == 0 {
		return nil
	}
	out := make([]string, 0, len(cidrs))
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(strings.TrimSpace(c)); err == nil {
			out = append(out, p.Addr().String())
		}
	}
	return out
}

func mergedInlineBlockedDomains() []string {
	seen := make(map[string]struct{}, len(pac.DefaultDomains)+len(pac.YouTubeDomains)+len(VPNFallbackBlockedDomains))
	var out []string
	add := func(list []string) {
		for _, d := range list {
			d = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "."))
			if d == "" {
				continue
			}
			if _, ok := seen[d]; ok {
				continue
			}
			seen[d] = struct{}{}
			out = append(out, d)
		}
	}
	add(pac.DefaultDomains)
	add(pac.YouTubeDomains)
	add(VPNFallbackBlockedDomains)
	return out
}

var resolveServerDirectCIDRsFn = resolveServerDirectCIDRs

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSpace(h)
	if h == "" {
		return false
	}
	low := strings.ToLower(strings.TrimSuffix(h, "."))
	if low == "localhost" || strings.HasSuffix(low, ".localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		addr = addr.WithZone("").Unmap()
		return addr.IsLoopback() || addr.IsUnspecified()
	}
	return false
}

func allLoopbackOrUnspecifiedCIDRs(cidrs []string) bool {
	if len(cidrs) == 0 {
		return false
	}
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return false
		}
		addr := p.Addr().Unmap()
		if !addr.IsLoopback() && !addr.IsUnspecified() {
			return false
		}
	}
	return true
}

func loopbackUpstreamTUNError(host string) error {
	return fmt.Errorf(
		"локальный upstream-прокси (%s) нельзя использовать в режиме TUN VPN (Wintun): трафик внешнего прокси-клиента попадёт в петлю маршрутизации (routing loop) — отключите TUN VPN или используйте VLESS / удалённый upstream",
		strings.TrimSpace(host),
	)
}

func validateTUNEndpoint(ep happ.Endpoint) error {
	if ep.Kind != happ.KindVLESS && ep.Kind != happ.KindUpstream {
		return fmt.Errorf("TUN VPN mode requires VLESS or upstream proxy (got %s)", ep.Kind)
	}
	// Loopback upstream causes Wintun to recapture the external proxy process's own remote traffic.
	if ep.Kind == happ.KindUpstream && isLoopbackHost(ep.Server) {
		return loopbackUpstreamTUNError(ep.Server)
	}
	return nil
}

func isHTTPUpstreamEndpoint(ep happ.Endpoint) bool {
	return ep.Kind == happ.KindUpstream && strings.EqualFold(strings.TrimSpace(ep.Protocol), "http")
}

func BuildSingBoxTUNConfig(ep happ.Endpoint, listenPort int, vpn VPNOptions, xraySocksPort int, logLevel string) ([]byte, error) {
	return buildSingBoxTUNConfigWithResolved(ep, listenPort, vpn, xraySocksPort, nil, false, logLevel)
}

func buildSingBoxTUNConfigWithResolved(ep happ.Endpoint, listenPort int, vpn VPNOptions, xraySocksPort int, resolvedIPs []string, hasResolved bool, logLevel string) ([]byte, error) {
	if err := validateTUNEndpoint(ep); err != nil {
		return nil, err
	}
	if logLevel == "" {
		logLevel = "warn"
	}
	if listenPort <= 0 || listenPort > 65535 {
		listenPort = 28080
	}
	ifName := strings.TrimSpace(vpn.InterfaceName)
	if ifName == "" {
		ifName = DefaultTUNInterfaceName
	}
	mode := NormalizeVPNMode(vpn.Mode)

	inlineBlocked := mergedInlineBlockedDomains()
	var serverDirectCIDRs []string
	if hasResolved {
		serverDirectCIDRs = directCIDRsFromIPs(ep.Server, resolvedIPs)
	} else {
		serverDirectCIDRs = resolveServerDirectCIDRsFn(ep.Server)
	}
	if ep.Kind == happ.KindUpstream && allLoopbackOrUnspecifiedCIDRs(serverDirectCIDRs) {
		return nil, loopbackUpstreamTUNError(ep.Server)
	}

	var vpsOut map[string]any
	if xraySocksPort > 0 {
		vpsOut = map[string]any{
			"type":        "socks",
			"tag":         "vps-out",
			"server":      "127.0.0.1",
			"server_port": xraySocksPort,
			"version":     "5",
		}
	} else {
		vpsOut = BuildOutboundMap(ep, "vps-out")
		if vpsOut == nil {
			return nil, fmt.Errorf("unsupported endpoint kind for TUN: %s", ep.Kind)
		}
		if len(serverDirectCIDRs) > 0 {
			if _, ok := parseIPLiteral(ep.Server); !ok {
				resolvedIP := strings.TrimSuffix(strings.TrimSuffix(serverDirectCIDRs[0], "/32"), "/128")
				if ep.Kind == happ.KindUpstream && isLoopbackHost(resolvedIP) {
					return nil, loopbackUpstreamTUNError(ep.Server)
				}
				if trMap, ok := vpsOut["transport"].(map[string]any); ok && strings.TrimSpace(ep.Host) == "" {
					fallbackHost := strings.TrimSpace(ep.SNI)
					if fallbackHost == "" {
						fallbackHost = strings.TrimSpace(ep.Server)
					}
					switch trMap["type"] {
					case "ws":
						if _, has := trMap["headers"]; !has {
							trMap["headers"] = map[string]any{"Host": fallbackHost}
						}
					case "httpupgrade":
						if _, has := trMap["host"]; !has {
							trMap["host"] = fallbackHost
						}
					case "http":
						if _, has := trMap["host"]; !has {
							trMap["host"] = []string{fallbackHost}
						}
					}
				}
				vpsOut["server"] = resolvedIP
			}
		}
		vpsOut["domain_resolver"] = map[string]any{"server": "local-dns", "strategy": "ipv4_only"}
	}

	available := AvailableRuleSets(vpn.DataDir)
	var ruleSets []any
	addLocalRS := func(tag string) bool {
		p, ok := available[tag]
		if !ok || p == "" {
			return false
		}
		ruleSets = append(ruleSets, map[string]any{
			"tag":    tag,
			"type":   "local",
			"format": "binary",
			"path":   p,
		})
		return true
	}

	tunRouteExcludes := append([]string{
		"127.0.0.0/8",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"169.254.0.0/16",
		"224.0.0.0/4",
		"255.255.255.255/32",
	}, serverDirectCIDRs...)

	dnsServers := []any{
		map[string]any{
			"tag":         "remote-dns",
			"type":        "https",
			"server":      "1.1.1.1",
			"server_port": 443,
			"path":        "/dns-query",
			"detour":      "vps-out",
		},
		map[string]any{
			"tag":  "local-dns",
			"type": "local",
		},
	}

	dnsRules := []any{
		map[string]any{
			"domain_suffix": []string{"localhost", "local", "lan", "home.arpa"},
			"server":        "local-dns",
		},
	}
	if serverHost := strings.TrimSpace(ep.Server); serverHost != "" {
		if _, ok := parseIPLiteral(serverHost); !ok {
			dnsRules = append(dnsRules, map[string]any{
				"domain": []string{serverHost},
				"server": "local-dns",
			})
		}
	}

	// sing-box http outbound is TCP-only (reject all proxied UDP); non-HTTP tunnels reject proxied UDP:443 so QUIC falls back cleanly to TCP while keeping non-443 UDP intact.
	isHTTPUpstream := xraySocksPort == 0 && isHTTPUpstreamEndpoint(ep)
	routeRules := []any{
		map[string]any{"action": "sniff"},
		map[string]any{"protocol": "dns", "action": "hijack-dns"},
		map[string]any{"domain_suffix": []string{"localhost", "local", "lan", "home.arpa"}, "outbound": "local-out"},
		map[string]any{"ip_is_private": true, "outbound": "direct-out"},
	}
	appendProxiedRule := func(match map[string]any) {
		if isHTTPUpstream {
			udpReject := make(map[string]any, len(match)+2)
			for k, v := range match {
				udpReject[k] = v
			}
			udpReject["network"] = "udp"
			udpReject["action"] = "reject"
			routeRules = append(routeRules, udpReject)
		} else {
			quicReject := make(map[string]any, len(match)+3)
			for k, v := range match {
				quicReject[k] = v
			}
			quicReject["network"] = "udp"
			quicReject["port"] = 443
			quicReject["action"] = "reject"
			routeRules = append(routeRules, quicReject)
		}
		route := make(map[string]any, len(match)+1)
		for k, v := range match {
			route[k] = v
		}
		route["outbound"] = "vps-out"
		routeRules = append(routeRules, route)
	}
	appendProxiedRule(map[string]any{"inbound": []string{"ag-in"}})
	if len(serverDirectCIDRs) > 0 {
		routeRules = append(routeRules, map[string]any{
			"ip_cidr":  serverDirectCIDRs,
			"outbound": "direct-out",
		})
	}
	if serverHost := strings.TrimSpace(ep.Server); serverHost != "" {
		if _, ok := parseIPLiteral(serverHost); !ok {
			routeRules = append(routeRules, map[string]any{
				"domain":   []string{serverHost},
				"outbound": "direct-out",
			})
		}
	}

	var dnsFinal string
	var routeFinal string

	if mode == VPNModeGlobal {
		dnsFinal = "remote-dns"
		routeFinal = "vps-out"

		var ruDomainRS []string
		if addLocalRS(RuleSetGeositeRU) {
			ruDomainRS = append(ruDomainRS, RuleSetGeositeRU)
		}
		var ruIPRS []string
		if addLocalRS(RuleSetGeoIPRU) {
			ruIPRS = append(ruIPRS, RuleSetGeoIPRU)
		}

		dnsRules = append(dnsRules, map[string]any{
			"domain_suffix": VPNRussianDirectSuffixes,
			"server":        "local-dns",
		})
		if len(ruDomainRS) > 0 {
			dnsRules = append(dnsRules, map[string]any{
				"rule_set": ruDomainRS,
				"server":   "local-dns",
			})
		}

		// Telegram DC IPs and ISP-hosted Google GGC video nodes can appear in geoip-ru; proxy them on tun-in before RU direct rules.
		appendProxiedRule(map[string]any{"inbound": []string{"tun-in"}, "ip_cidr": VPNTelegramCIDRs})
		appendProxiedRule(map[string]any{"inbound": []string{"tun-in"}, "domain_suffix": pac.YouTubeDomains})
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": VPNRussianDirectSuffixes,
			"outbound":      "direct-out",
		})
		if len(ruDomainRS) > 0 {
			routeRules = append(routeRules, map[string]any{
				"rule_set": ruDomainRS,
				"outbound": "direct-out",
			})
		}
		if len(ruIPRS) > 0 {
			routeRules = append(routeRules, map[string]any{
				"rule_set": ruIPRS,
				"outbound": "direct-out",
			})
		}
		if isHTTPUpstream {
			routeRules = append(routeRules, map[string]any{
				"network": "udp",
				"action":  "reject",
			})
		} else {
			routeRules = append(routeRules, map[string]any{
				"network": "udp",
				"port":    443,
				"action":  "reject",
			})
		}
	} else {
		dnsFinal = "local-dns"
		routeFinal = "direct-out"

		var blockedDomainRS []string
		if addLocalRS(RuleSetRefilterDomains) {
			blockedDomainRS = append(blockedDomainRS, RuleSetRefilterDomains)
		}
		if addLocalRS(RuleSetItdogRUInside) {
			blockedDomainRS = append(blockedDomainRS, RuleSetItdogRUInside)
		}
		var blockedIPRS []string
		if addLocalRS(RuleSetRefilterIPs) {
			blockedIPRS = append(blockedIPRS, RuleSetRefilterIPs)
		}

		dnsRules = append(dnsRules, map[string]any{
			"domain_suffix": inlineBlocked,
			"server":        "remote-dns",
		})
		if len(blockedDomainRS) > 0 {
			dnsRules = append(dnsRules, map[string]any{
				"rule_set": blockedDomainRS,
				"server":   "remote-dns",
			})
		}

		appendProxiedRule(map[string]any{"domain_suffix": inlineBlocked})
		if len(blockedDomainRS) > 0 {
			appendProxiedRule(map[string]any{"rule_set": blockedDomainRS})
		}
		// Keep Telegram DC IPs proxied on tun-in even offline without .srs rule-sets.
		appendProxiedRule(map[string]any{"inbound": []string{"tun-in"}, "ip_cidr": VPNTelegramCIDRs})
		if len(blockedIPRS) > 0 {
			appendProxiedRule(map[string]any{"rule_set": blockedIPRS})
		}
	}

	routeObj := map[string]any{
		"auto_detect_interface":   true,
		"default_domain_resolver": map[string]any{"server": "local-dns", "strategy": "ipv4_only"},
		"rules":                   routeRules,
		"final":                   routeFinal,
	}
	if len(ruleSets) > 0 {
		routeObj["rule_set"] = ruleSets
	}

	cfg := map[string]any{
		"log": map[string]any{"level": logLevel, "timestamp": true},
		"dns": map[string]any{
			"servers":         dnsServers,
			"rules":           dnsRules,
			"final":           dnsFinal,
			"strategy":        "ipv4_only",
			"reverse_mapping": true,
		},
		"inbounds": []any{
			map[string]any{
				"type":        "mixed",
				"tag":         "ag-in",
				"listen":      "127.0.0.1",
				"listen_port": listenPort,
			},
			// strict_route enables sing-tun's Windows WFP filters blocking non-TUN port-53 DNS (SMHNR) and IPv6 leaks while permitting GravProxy.exe by AppID; without IPv6 TUN this also blocks local [::1] for other Windows processes.
			map[string]any{
				"type":                  "tun",
				"tag":                   "tun-in",
				"interface_name":        ifName,
				"address":               []string{DefaultTUNAddress},
				"mtu":                   DefaultTUNMTU,
				"auto_route":            true,
				"strict_route":          true,
				"stack":                 "system",
				"route_exclude_address": tunRouteExcludes,
			},
		},
		"outbounds": []any{
			vpsOut,
			map[string]any{
				"type":                    "direct",
				"tag":                     "direct-out",
				"tcp_keep_alive":          "15s",
				"tcp_keep_alive_interval": "10s",
			},
			map[string]any{
				"type":                    "direct",
				"tag":                     "local-out",
				"tcp_keep_alive":          "15s",
				"tcp_keep_alive_interval": "10s",
				"domain_resolver":         map[string]any{"server": "local-dns", "strategy": "ipv4_only"},
			},
		},
		"route": routeObj,
	}
	return json.MarshalIndent(cfg, "", "  ")
}
