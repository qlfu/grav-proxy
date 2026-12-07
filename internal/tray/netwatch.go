package tray

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/qlfu/grav-proxy/internal/engine"
)

var (
	nonVPNVirtualIfaces = []string{
		"vethernet", "wsl", "docker", "hyper-v", "vmware", "virtualbox", "vbox",
		"loopback", "bluetooth", "npcap", "teredo", "isatap",
	}
	knownVPNTunnelMarkers = []string{
		"blook", "happ", "wintun", "wireguard", "amnezia", "sing-tun", "utun",
		"clash", "mihomo", "nekoray", "xray", "v2ray", "openvpn", "proton",
		"nordlynx", "mullvad", "outline", "hiddify", "tun0", "wg0",
	}
)

func matchVPNTunnelInterface(name string, ipv4s []net.IP) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == strings.ToLower(engine.DefaultTUNInterfaceName) || strings.HasPrefix(low, "gravproxy") {
		return false
	}
	for _, skip := range nonVPNVirtualIfaces {
		if strings.Contains(low, skip) {
			return false
		}
	}
	for _, ip := range ipv4s {
		v4 := ip.To4()
		if v4 != nil && v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
			return true
		}
	}
	for _, marker := range knownVPNTunnelMarkers {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

func detectExternalVPNTunnel() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		var v4s []net.IP
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			if v4 := ipNet.IP.To4(); v4 != nil && !v4.IsLoopback() && !v4.IsLinkLocalUnicast() {
				v4s = append(v4s, v4)
			}
		}
		if len(v4s) == 0 {
			continue
		}
		if matchVPNTunnelInterface(ifc.Name, v4s) {
			return ifc.Name
		}
	}
	return ""
}

func checkDirectVPNRoute(ctx context.Context) (bool, string) {
	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()

	geoClient := &http.Client{Transport: tr, Timeout: 6 * time.Second}
	apiClient := &http.Client{
		Transport: tr,
		Timeout:   6 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var (
		geoOK     bool
		geoDetail string
		agOK      bool
		anthOK    bool
		wg        sync.WaitGroup
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://policies.google.com/terms?hl=en", nil)
		if err != nil {
			return
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
		resp, err := geoClient.Do(req)
		if err != nil {
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
		_ = resp.Body.Close()
		geoOK, _, geoDetail = engine.EvalGoogleGeo(resp.StatusCode, resp.Header.Get("Location"), string(raw))
	}()
	go func() {
		defer wg.Done()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://daily-cloudcode-pa.googleapis.com/", nil)
		if err != nil {
			return
		}
		resp, err := apiClient.Do(req)
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		agOK = resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusNotFound
	}()
	go func() {
		defer wg.Done()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.anthropic.com", nil)
		if err != nil {
			return
		}
		resp, err := apiClient.Do(req)
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		anthOK = resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound
	}()
	wg.Wait()

	if geoOK && agOK && anthOK {
		return true, geoDetail
	}
	return false, geoDetail
}

func networkFingerprint() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var parts []string
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		var ips []string
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || v4.IsLoopback() || v4.IsLinkLocalUnicast() {
				continue
			}
			ips = append(ips, v4.String())
		}
		if len(ips) == 0 {
			continue
		}
		sort.Strings(ips)
		parts = append(parts, ifc.Name+"="+strings.Join(ips, ","))
	}
	sort.Strings(parts)
	return strings.Join(parts, ";")
}

func quickProxyCheck(proxyPort int) (bool, int, string) {
	return quickProxyCheckURLs(proxyPort, "https://cloudcode-pa.googleapis.com", "https://www.google.com/generate_204")
}

func quickProxyCheckURLs(proxyPort int, primaryURL, fallbackURL string) (bool, int, string) {
	if proxyPort <= 0 {
		proxyPort = 28080
	}
	pURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", proxyPort))
	if err != nil {
		return false, 0, err.Error()
	}
	tr := &http.Transport{
		Proxy:             http.ProxyURL(pURL),
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   6 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	probe := func(target string) (int, int, error) {
		start := time.Now()
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
		if err != nil {
			return 0, 0, err
		}
		resp, err := client.Do(req)
		lat := int(time.Since(start).Milliseconds())
		if err != nil {
			return 0, lat, err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return resp.StatusCode, lat, nil
	}

	code, lat, err := probe(primaryURL)
	if err == nil && (code == http.StatusOK || code == http.StatusUnauthorized || code == http.StatusNotFound) {
		return true, lat, fmt.Sprintf("HTTP %d", code)
	}
	primaryDetail := ""
	if err != nil {
		primaryDetail = err.Error()
	} else {
		primaryDetail = fmt.Sprintf("HTTP %d", code)
	}

	fbCode, fbLat, fbErr := probe(fallbackURL)
	if fbErr == nil && fbCode == http.StatusNoContent {
		return true, fbLat, fmt.Sprintf("HTTP %d (fallback)", fbCode)
	}
	if fbErr == nil {
		return false, fbLat, fmt.Sprintf("%s; fallback HTTP %d", primaryDetail, fbCode)
	}
	return false, lat, primaryDetail
}
