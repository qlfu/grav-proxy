package tray

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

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
	}
	start := time.Now()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://cloudcode-pa.googleapis.com", nil)
	if err != nil {
		return false, 0, err.Error()
	}
	resp, err := client.Do(req)
	lat := int(time.Since(start).Milliseconds())
	if err != nil {
		return false, lat, err.Error()
	}
	_ = resp.Body.Close()
	ok := resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNotFound
	return ok, lat, fmt.Sprintf("HTTP %d", resp.StatusCode)
}
