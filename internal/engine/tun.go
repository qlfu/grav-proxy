package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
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

func resolveServerDirectCIDRs(host string) []string {
	h := strings.TrimSpace(host)
	if h == "" {
		return nil
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		if addr.Is4() {
			return []string{addr.String() + "/32"}
		}
		if addr.Is6() {
			return []string{addr.String() + "/128"}
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, h)
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{}, len(ips))
	var out []string
	for _, ipAddr := range ips {
		v4 := ipAddr.IP.To4()
		if v4 == nil {
			continue
		}
		cidr := v4.String() + "/32"
		if _, dup := seen[cidr]; dup {
			continue
		}
		seen[cidr] = struct{}{}
		out = append(out, cidr)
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

func BuildSingBoxTUNConfig(ep happ.Endpoint, listenPort int, vpn VPNOptions, xraySocksPort int, logLevel string) ([]byte, error) {
	if ep.Kind != happ.KindVLESS && ep.Kind != happ.KindUpstream {
		return nil, fmt.Errorf("TUN VPN mode requires VLESS or upstream proxy (got %s)", ep.Kind)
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
		vpsOut["domain_resolver"] = map[string]any{"server": "direct-dns", "strategy": "ipv4_only"}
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

	inlineBlocked := mergedInlineBlockedDomains()
	serverDirectCIDRs := resolveServerDirectCIDRs(ep.Server)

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
			"tag":         "direct-dns",
			"type":        "udp",
			"server":      "77.88.8.8",
			"server_port": 53,
			"detour":      "direct-out",
		},
	}

	dnsRules := []any{
		map[string]any{
			"domain_suffix": []string{"localhost", "local", "lan", "home.arpa"},
			"server":        "direct-dns",
		},
	}
	if serverHost := strings.TrimSpace(ep.Server); serverHost != "" {
		if _, err := netip.ParseAddr(serverHost); err != nil {
			dnsRules = append(dnsRules, map[string]any{
				"domain": []string{serverHost},
				"server": "direct-dns",
			})
		}
	}

	routeRules := []any{
		map[string]any{"action": "sniff"},
		map[string]any{"protocol": "dns", "action": "hijack-dns"},
		map[string]any{"inbound": []string{"ag-in"}, "outbound": "vps-out"},
		map[string]any{"domain_suffix": []string{"localhost", "local", "lan", "home.arpa"}, "outbound": "direct-out"},
		map[string]any{"ip_is_private": true, "outbound": "direct-out"},
	}
	if len(serverDirectCIDRs) > 0 {
		routeRules = append(routeRules, map[string]any{
			"ip_cidr":  serverDirectCIDRs,
			"outbound": "direct-out",
		})
	}
	if serverHost := strings.TrimSpace(ep.Server); serverHost != "" {
		if _, err := netip.ParseAddr(serverHost); err != nil {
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
			"server":        "direct-dns",
		})
		if len(ruDomainRS) > 0 {
			dnsRules = append(dnsRules, map[string]any{
				"rule_set": ruDomainRS,
				"server":   "direct-dns",
			})
		}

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
	} else {
		dnsFinal = "direct-dns"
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

		routeRules = append(routeRules, map[string]any{
			"domain_suffix": inlineBlocked,
			"outbound":      "vps-out",
		})
		if len(blockedDomainRS) > 0 {
			routeRules = append(routeRules, map[string]any{
				"rule_set": blockedDomainRS,
				"outbound": "vps-out",
			})
		}
		if len(blockedIPRS) > 0 {
			routeRules = append(routeRules, map[string]any{
				"rule_set": blockedIPRS,
				"outbound": "vps-out",
			})
		}
	}

	routeObj := map[string]any{
		"auto_detect_interface":   true,
		"default_domain_resolver": map[string]any{"server": "direct-dns", "strategy": "ipv4_only"},
		"rules":                   routeRules,
		"final":                   routeFinal,
	}
	if len(ruleSets) > 0 {
		routeObj["rule_set"] = ruleSets
	}

	cfg := map[string]any{
		"log": map[string]any{"level": logLevel, "timestamp": true},
		"dns": map[string]any{
			"servers":  dnsServers,
			"rules":    dnsRules,
			"final":    dnsFinal,
			"strategy": "ipv4_only",
		},
		"inbounds": []any{
			map[string]any{
				"type":        "mixed",
				"tag":         "ag-in",
				"listen":      "127.0.0.1",
				"listen_port": listenPort,
			},
			map[string]any{
				"type":                  "tun",
				"tag":                   "tun-in",
				"interface_name":        ifName,
				"address":               []string{DefaultTUNAddress},
				"mtu":                   DefaultTUNMTU,
				"auto_route":            true,
				"strict_route":          false,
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
		},
		"route": routeObj,
	}
	return json.MarshalIndent(cfg, "", "  ")
}
