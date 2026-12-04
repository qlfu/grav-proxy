package engine

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/qlfu/grav-proxy/internal/happ"
)

func TestStabilityCacheRoundTripAndTTL(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Unix()

	_, err := MergeStabilityCache(dir, []NodeStabilityRecord{
		{Key: "pl-waw-1.example:443", State: StabilityStable, HoldMs: 70000, RTT2Ms: 55, CheckedAt: now, Country: "Poland", GoogleClean: true, LatencyMs: 120},
		{Key: "de-fra-26.example:443", State: StabilityCut60s, HoldMs: 64950, CheckedAt: now, Country: "Germany", GoogleClean: true, LatencyMs: 80},
		{Key: "old.example:443", State: StabilityStable, HoldMs: 70000, CheckedAt: now - int64((25*time.Hour).Seconds())},
	})
	if err != nil {
		t.Fatalf("MergeStabilityCache failed: %v", err)
	}

	// Merging quick GeoIP update (State empty/unknown) must preserve existing StabilityStable state.
	_, err = MergeStabilityCache(dir, []NodeStabilityRecord{
		{Key: "pl-waw-1.example:443", Country: "Poland", GoogleClean: true, LatencyMs: 95, CheckedAt: now},
	})
	if err != nil {
		t.Fatalf("second MergeStabilityCache failed: %v", err)
	}

	got := LoadStabilityCache(dir)
	if _, ok := got["old.example:443"]; ok {
		t.Fatal("expired >24h stability record should not be loaded")
	}
	pl := got["pl-waw-1.example:443"]
	if pl.State != StabilityStable || pl.LatencyMs != 95 || !pl.GoogleClean {
		t.Fatalf("expected preserved StabilityStable + updated latency 95, got %+v", pl)
	}
	de := got["de-fra-26.example:443"]
	if de.State != StabilityCut60s || de.HoldMs != 64950 {
		t.Fatalf("expected de-fra-26 StabilityCut60s, got %+v", de)
	}
}

func TestOrderAndApplyStabilityRanking(t *testing.T) {
	epCut := happ.Endpoint{Kind: happ.KindVLESS, Server: "de-fra.example", Port: 443, Raw: "vless://u@de-fra.example:443"}
	epUnk := happ.Endpoint{Kind: happ.KindVLESS, Server: "fr-cdg.example", Port: 443, Raw: "vless://u@fr-cdg.example:443"}
	epStableSlow := happ.Endpoint{Kind: happ.KindVLESS, Server: "ee-tll.example", Port: 443, Raw: "vless://u@ee-tll.example:443"}
	epStableFast := happ.Endpoint{Kind: happ.KindVLESS, Server: "pl-waw.example", Port: 443, Raw: "vless://u@pl-waw.example:443"}

	cache := map[string]NodeStabilityRecord{
		StabilityKey(epCut):        {Key: StabilityKey(epCut), State: StabilityCut60s, LatencyMs: 50, GoogleClean: true},
		StabilityKey(epStableSlow): {Key: StabilityKey(epStableSlow), State: StabilityStable, LatencyMs: 140, GoogleClean: true},
		StabilityKey(epStableFast): {Key: StabilityKey(epStableFast), State: StabilityStable, LatencyMs: 60, GoogleClean: true},
	}

	ordered := OrderNodesByStability([]happ.Endpoint{epCut, epUnk, epStableSlow, epStableFast}, cache)
	if ordered[0].Server != "pl-waw.example" || ordered[1].Server != "ee-tll.example" || ordered[2].Server != "fr-cdg.example" || ordered[3].Server != "de-fra.example" {
		t.Fatalf("unexpected OrderNodesByStability order: %v, %v, %v, %v", ordered[0].Server, ordered[1].Server, ordered[2].Server, ordered[3].Server)
	}

	probes := []VlessProbeResult{
		{Endpoint: epCut, Reachable: true, GoogleClean: true, GeminiClean: true, NotebookOk: true, LatencyMs: 40},
		{Endpoint: epUnk, Reachable: true, GoogleClean: true, GeminiClean: true, NotebookOk: true, LatencyMs: 70},
		{Endpoint: epStableSlow, Reachable: true, GoogleClean: true, GeminiClean: true, NotebookOk: true, LatencyMs: 150},
		{Endpoint: epStableFast, Reachable: true, GoogleClean: true, GeminiClean: true, NotebookOk: true, LatencyMs: 90},
	}
	ApplyStabilityAndSort(probes, cache)
	if probes[0].Endpoint.Server != "pl-waw.example" || probes[0].Stability != StabilityStable {
		t.Fatalf("expected fastest stable clean node #1, got %+v", probes[0])
	}
	if probes[1].Endpoint.Server != "ee-tll.example" || probes[2].Endpoint.Server != "fr-cdg.example" || probes[3].Endpoint.Server != "de-fra.example" {
		t.Fatalf("unexpected ApplyStabilityAndSort order: %s, %s, %s, %s",
			probes[0].Endpoint.Server, probes[1].Endpoint.Server, probes[2].Endpoint.Server, probes[3].Endpoint.Server)
	}
}

func makeSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func startMockConnectProxy(t *testing.T, targetAddr string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				br := bufio.NewReader(client)
				line, err := br.ReadString('\n')
				if err != nil || !strings.HasPrefix(line, "CONNECT ") {
					return
				}
				for {
					h, err := br.ReadString('\n')
					if err != nil || h == "\r\n" || h == "\n" {
						break
					}
				}
				up, err := net.DialTimeout("tcp", targetAddr, 2*time.Second)
				if err != nil {
					return
				}
				defer up.Close()
				_, _ = client.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
				go func() {
					_, _ = io.Copy(up, br)
					_ = up.Close()
				}()
				_, _ = io.Copy(client, up)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startMockKeepAliveTLSServer(t *testing.T, cert tls.Certificate, closeAfter time.Duration) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				for i := 0; i < 2; i++ {
					if _, err := http.ReadRequest(br); err != nil {
						return
					}
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok")
					if i == 0 && closeAfter > 0 {
						time.Sleep(closeAfter)
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestProbeSingleIdleHoldStableVsCut(t *testing.T) {
	cert := makeSelfSignedCert(t)
	stableSrv := startMockKeepAliveTLSServer(t, cert, 0)
	cutSrv := startMockKeepAliveTLSServer(t, cert, 60*time.Millisecond)

	stableProxy := startMockConnectProxy(t, stableSrv)
	cutProxy := startMockConnectProxy(t, cutSrv)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	recStable := probeSingleIdleHold(ctx, stableProxy, stableSrv, true, 180*time.Millisecond)
	if recStable.State != StabilityStable {
		t.Fatalf("expected StabilityStable for keep-alive server, got %+v", recStable)
	}

	recCut := probeSingleIdleHold(ctx, cutProxy, cutSrv, true, 220*time.Millisecond)
	if recCut.State != StabilityCut60s {
		t.Fatalf("expected StabilityCut60s for early-closing server, got %+v", recCut)
	}
}
