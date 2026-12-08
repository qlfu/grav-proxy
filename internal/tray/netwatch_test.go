package tray

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestNetworkFingerprintFiltersVirtualAndOwnTUN(t *testing.T) {
	snaps := []netIfaceSnapshot{
		{Name: "Ethernet", IPs: []string{"192.168.1.10"}},
		{Name: "vEthernet (WSL)", IPs: []string{"172.24.0.1"}},
		{Name: "vEthernet (Default Switch)", IPs: []string{"172.25.16.1"}},
		{Name: "DockerNAT", IPs: []string{"10.0.75.1"}},
		{Name: "Hyper-V Virtual Ethernet Adapter", IPs: []string{"172.26.0.1"}},
		{Name: "VMware Network Adapter VMnet8", IPs: []string{"192.168.184.1"}},
		{Name: "VirtualBox Host-Only Network", IPs: []string{"192.168.56.1"}},
		{Name: "GravProxyTUN", IPs: []string{"172.19.0.1"}},
		{Name: "Wintun Userspace Tunnel", IPs: []string{"172.19.0.1"}},
		{Name: "Wi-Fi", IPs: []string{"10.0.0.5"}},
	}

	got := buildNetworkFingerprint(snaps)
	want := "Ethernet=192.168.1.10;Wi-Fi=10.0.0.5"
	if got != want {
		t.Fatalf("buildNetworkFingerprint() = %q, want %q", got, want)
	}
}

func TestMatchVPNTunnelInterfaceExcludesOwnTUNIP(t *testing.T) {
	if matchVPNTunnelInterface("Wintun Userspace Tunnel", []net.IP{net.ParseIP("172.19.0.1")}) {
		t.Fatal("interface with 172.19.0.1 must be excluded as own Wintun adapter")
	}
	if matchVPNTunnelInterface("sing-tun", []net.IP{net.ParseIP("172.19.0.1"), net.ParseIP("198.18.0.1")}) {
		t.Fatal("interface carrying 172.19.0.1 must be excluded even with marker name or FakeIP")
	}
	if !matchVPNTunnelInterface("Wintun External", []net.IP{net.ParseIP("10.10.0.2")}) {
		t.Fatal("external Wintun adapter without 172.19.0.1 should still match")
	}
}

func TestQuickProxyCheckRejects403WithoutFallbackAndHonorsCancel(t *testing.T) {
	var fallbackCalled bool
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/primary":
			w.WriteHeader(http.StatusForbidden)
		case "/generate_204":
			fallbackCalled = true
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer proxySrv.Close()

	u, err := url.Parse(proxySrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	ok, _, detail := quickProxyCheckURLs(context.Background(), port, proxySrv.URL+"/primary", proxySrv.URL+"/generate_204")
	if ok {
		t.Fatalf("expected HTTP 403 on primary to fail, got ok=true detail=%q", detail)
	}
	if fallbackCalled {
		t.Fatal("quickProxyCheck must NOT fall back to generate_204 when primary returns HTTP 403")
	}
	if !strings.Contains(detail, "403") {
		t.Fatalf("expected detail to mention 403, got %q", detail)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ok, _, _ = quickProxyCheckURLs(ctx, port, proxySrv.URL+"/primary", proxySrv.URL+"/generate_204")
	if ok {
		t.Fatal("cancelled context must fail quickProxyCheckURLs")
	}
}

func TestCheckDirectVPNRouteRejectsAnthropic403(t *testing.T) {
	anthStatus := http.StatusForbidden
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/geo":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("Google Terms of Service"))
		case "/ag":
			w.WriteHeader(http.StatusUnauthorized)
		case "/anth":
			w.WriteHeader(anthStatus)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	if ok, _ := checkDirectVPNRouteURLs(context.Background(), srv.URL+"/geo", srv.URL+"/ag", srv.URL+"/anth"); ok {
		t.Fatal("checkDirectVPNRoute must reject HTTP 403 from Anthropic")
	}

	anthStatus = http.StatusUnauthorized
	if ok, _ := checkDirectVPNRouteURLs(context.Background(), srv.URL+"/geo", srv.URL+"/ag", srv.URL+"/anth"); !ok {
		t.Fatal("checkDirectVPNRoute should accept HTTP 401 from Anthropic")
	}

	anthStatus = http.StatusNotFound
	if ok, _ := checkDirectVPNRouteURLs(context.Background(), srv.URL+"/geo", srv.URL+"/ag", srv.URL+"/anth"); !ok {
		t.Fatal("checkDirectVPNRoute should accept HTTP 404 from Anthropic")
	}
}

func TestCheckDirectVPNRouteDetectsRedirectedSorryURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/geo":
			http.Redirect(w, r, "/sorry/index?continue=https://policies.google.com/terms", http.StatusFound)
		case "/sorry/index":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><body>Unusual traffic detected</body></html>"))
		case "/ag", "/anth":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ok, detail := checkDirectVPNRouteURLs(context.Background(), srv.URL+"/geo", srv.URL+"/ag", srv.URL+"/anth")
	if ok {
		t.Fatalf("expected redirected /sorry URL to fail direct VPN check, got ok=true detail=%q", detail)
	}
	if !strings.Contains(strings.ToLower(detail), "unsupported") {
		t.Fatalf("expected unsupported detail for /sorry redirect, got %q", detail)
	}
}
