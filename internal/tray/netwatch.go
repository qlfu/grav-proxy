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
