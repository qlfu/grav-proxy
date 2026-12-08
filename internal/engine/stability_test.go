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
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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

func TestIdleHoldConnectionCloseReturnsUnknown(t *testing.T) {
	cert := makeSelfSignedCert(t)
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
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			}(c)
		}
	}()

	proxyAddr := startMockConnectProxy(t, ln.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rec := probeSingleIdleHold(ctx, proxyAddr, ln.Addr().String(), true, 150*time.Millisecond)
	if rec.State != StabilityUnknown {
		t.Fatalf("expected StabilityUnknown when server responds Connection: close, got %+v", rec)
	}
}

func TestIdleHoldSecondReadDataWithEOFIsStable(t *testing.T) {
	cert := makeSelfSignedCert(t)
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
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok")
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				// Send a tiny response immediately followed by TLS close_notify so Read may return (n>0, io.EOF).
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
			}(c)
		}
	}()

	proxyAddr := startMockConnectProxy(t, ln.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rec := probeSingleIdleHold(ctx, proxyAddr, ln.Addr().String(), true, 120*time.Millisecond)
	if rec.State != StabilityStable {
		t.Fatalf("expected StabilityStable when second response closes with EOF after bytes, got %+v", rec)
	}
	if !isValidProbeRead(16, io.EOF) {
		t.Fatal("expected (n > 0, io.EOF) to be accepted as a valid probe read")
	}
	if !isValidProbeRead(16, nil) {
		t.Fatal("expected (n > 0, nil) to be accepted as a valid probe read")
	}
	if isValidProbeRead(0, io.EOF) {
		t.Fatal("expected (0, io.EOF) to be rejected")
	}
	if isValidProbeRead(16, fmt.Errorf("wrapped: %w", io.ErrUnexpectedEOF)) {
		t.Fatal("expected (n > 0, ErrUnexpectedEOF) to be rejected")
	}
}

func TestIdleHoldContextCancelUnblocksPromptly(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	unblock := make(chan struct{})
	t.Cleanup(func() { close(unblock) })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 256)
				_, _ = conn.Read(buf)
				<-unblock
			}(c)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	rec := probeSingleIdleHold(ctx, ln.Addr().String(), "127.0.0.1:443", true, 5*time.Second)
	elapsed := time.Since(start)
	if rec.State != StabilityUnknown {
		t.Fatalf("expected StabilityUnknown on cancel, got %+v", rec)
	}
	if elapsed > 800*time.Millisecond {
		t.Fatalf("probeSingleIdleHold took %v on cancel; expected immediate unblock", elapsed)
	}
}

func TestBufferedConnPreservesPreReadBytes(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	go func() {
		_, _ = server.Write([]byte("HTTP/1.1 200 OK\r\n\r\nPREBUF-"))
		_, _ = server.Write([]byte("STREAM"))
		_ = server.Close()
	}()

	br := bufio.NewReader(client)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, " 200 ") {
		t.Fatalf("unexpected status line %q err=%v", status, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("header read failed: %v", err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	if br.Buffered() == 0 {
		t.Fatal("expected buffered bytes after CONNECT header")
	}

	wrapped := &bufferedConn{Conn: client, r: br}
	got, err := io.ReadAll(wrapped)
	if err != nil {
		t.Fatalf("bufferedConn ReadAll failed: %v", err)
	}
	if string(got) != "PREBUF-STREAM" {
		t.Fatalf("expected PREBUF-STREAM, got %q", string(got))
	}
}

func TestStabilityKeyDistinguishesSharedIPByTransportSNIPath(t *testing.T) {
	base := happ.Endpoint{Kind: happ.KindVLESS, Server: "104.16.1.1", Port: 443, UUID: "11111111-1111-1111-1111-111111111111", Security: "tls", Transport: "ws", SNI: "a.example.com", Path: "/ws1"}
	diffSNI := happ.Endpoint{Kind: happ.KindVLESS, Server: "104.16.1.1", Port: 443, UUID: "11111111-1111-1111-1111-111111111111", Security: "tls", Transport: "ws", SNI: "b.example.com", Path: "/ws1"}
	diffPath := happ.Endpoint{Kind: happ.KindVLESS, Server: "104.16.1.1", Port: 443, UUID: "11111111-1111-1111-1111-111111111111", Security: "tls", Transport: "ws", SNI: "a.example.com", Path: "/ws2"}
	diffTr := happ.Endpoint{Kind: happ.KindVLESS, Server: "104.16.1.1", Port: 443, UUID: "11111111-1111-1111-1111-111111111111", Security: "tls", Transport: "xhttp", SNI: "a.example.com", Path: "/ws1"}
	splitHTTP := happ.Endpoint{Kind: happ.KindVLESS, Server: "104.16.1.1", Port: 443, UUID: "11111111-1111-1111-1111-111111111111", Security: "TLS", Transport: "splithttp", SNI: "A.EXAMPLE.COM", Path: "ws1"}
	diffHost := happ.Endpoint{Kind: happ.KindVLESS, Server: "104.16.1.1", Port: 443, UUID: "11111111-1111-1111-1111-111111111111", Security: "tls", Transport: "ws", SNI: "a.example.com", Host: "cdn2.example.com", Path: "/ws1"}
	hostOnlySameVal := happ.Endpoint{Kind: happ.KindVLESS, Server: "104.16.1.1", Port: 443, UUID: "11111111-1111-1111-1111-111111111111", Security: "tls", Transport: "ws", SNI: "", Host: "a.example.com", Path: "/ws1"}
	bothSameVal := happ.Endpoint{Kind: happ.KindVLESS, Server: "104.16.1.1", Port: 443, UUID: "11111111-1111-1111-1111-111111111111", Security: "tls", Transport: "ws", SNI: "a.example.com", Host: "a.example.com", Path: "/ws1"}
	diffSec := happ.Endpoint{Kind: happ.KindVLESS, Server: "104.16.1.1", Port: 443, UUID: "11111111-1111-1111-1111-111111111111", Security: "reality", PBK: "AAA", Transport: "ws", SNI: "a.example.com", Path: "/ws1"}
	diffPBK := happ.Endpoint{Kind: happ.KindVLESS, Server: "104.16.1.1", Port: 443, UUID: "11111111-1111-1111-1111-111111111111", Security: "reality", PBK: "BBB", Transport: "ws", SNI: "a.example.com", Path: "/ws1"}
	diffUUID := happ.Endpoint{Kind: happ.KindVLESS, Server: "104.16.1.1", Port: 443, UUID: "22222222-2222-2222-2222-222222222222", Security: "tls", Transport: "ws", SNI: "a.example.com", Path: "/ws1"}

	keys := map[string]string{
		"base":            StabilityKey(base),
		"diffSNI":         StabilityKey(diffSNI),
		"diffPath":        StabilityKey(diffPath),
		"diffTr":          StabilityKey(diffTr),
		"diffHost":        StabilityKey(diffHost),
		"hostOnlySameVal": StabilityKey(hostOnlySameVal),
		"bothSameVal":     StabilityKey(bothSameVal),
		"diffSec":         StabilityKey(diffSec),
		"diffPBK":         StabilityKey(diffPBK),
		"diffUUID":        StabilityKey(diffUUID),
	}
	seen := make(map[string]string)
	for name, k := range keys {
		if prev, dup := seen[k]; dup {
			t.Fatalf("StabilityKey collision between %s and %s: %q", prev, name, k)
		}
		seen[k] = name
	}
	if StabilityKey(diffTr) != StabilityKey(splitHTTP) {
		t.Fatalf("expected xhttp and splithttp to normalize identically, got %q vs %q", StabilityKey(diffTr), StabilityKey(splitHTTP))
	}
}

func TestMergeStabilityCachePreservesAndUpdatesFlagsWhenLatencyZero(t *testing.T) {
	dir := t.TempDir()
	t1 := time.Now().Unix() - 60
	t2 := t1 + 30
	t3 := t2 + 30
	key := "vless|shared.example:443|ws|cdn.example|/v"

	_, err := MergeStabilityCache(dir, []NodeStabilityRecord{
		{
			Key:         key,
			State:       StabilityUnknown,
			GoogleClean: true,
			GeminiClean: true,
			NotebookOk:  true,
			LatencyMs:   0,
			CheckedAt:   t1,
		},
	})
	if err != nil {
		t.Fatalf("first merge failed: %v", err)
	}
	got := LoadStabilityCache(dir)[key]
	if !got.GoogleClean || !got.GeminiClean || !got.NotebookOk || got.CheckedAt != t1 {
		t.Fatalf("expected flags and CheckedAt saved with LatencyMs==0, got %+v", got)
	}

	_, err = MergeStabilityCache(dir, []NodeStabilityRecord{
		{
			Key:       key,
			State:     StabilityStable,
			HoldMs:    69000,
			RTT2Ms:    40,
			Detail:    "stable",
			CheckedAt: t2,
		},
	})
	if err != nil {
		t.Fatalf("stability-only merge failed: %v", err)
	}
	got = LoadStabilityCache(dir)[key]
	if got.State != StabilityStable || !got.GoogleClean || !got.GeminiClean || !got.NotebookOk || got.CheckedAt != t2 {
		t.Fatalf("expected stability-only merge to preserve flags and update state/CheckedAt, got %+v", got)
	}

	_, err = MergeStabilityCache(dir, []NodeStabilityRecord{
		{
			Key:         key,
			State:       StabilityUnknown,
			GoogleClean: false,
			GeminiClean: true,
			NotebookOk:  false,
			LatencyMs:   0,
			CheckedAt:   t3,
		},
	})
	if err != nil {
		t.Fatalf("third merge failed: %v", err)
	}
	got = LoadStabilityCache(dir)[key]
	if got.State != StabilityStable || got.GoogleClean || !got.GeminiClean || got.NotebookOk || got.CheckedAt != t2 {
		t.Fatalf("expected flags updated with LatencyMs==0 while preserving Stable state and CheckedAt, got %+v", got)
	}
}

func TestSaveStabilityCacheAtomicWrite(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Unix()

	first := map[string]NodeStabilityRecord{
		"k1": {Key: "k1", State: StabilityStable, HoldMs: 70000, CheckedAt: now, GoogleClean: true},
	}
	if err := SaveStabilityCache(dir, first); err != nil {
		t.Fatalf("SaveStabilityCache first write failed: %v", err)
	}

	second := map[string]NodeStabilityRecord{
		"k1": {Key: "k1", State: StabilityStable, HoldMs: 70000, CheckedAt: now, GoogleClean: true},
		"k2": {Key: "k2", State: StabilityCut60s, HoldMs: 61000, CheckedAt: now},
	}
	if err := SaveStabilityCache(dir, second); err != nil {
		t.Fatalf("SaveStabilityCache overwrite failed: %v", err)
	}

	loaded := LoadStabilityCache(dir)
	if len(loaded) != 2 || loaded["k2"].State != StabilityCut60s {
		t.Fatalf("unexpected loaded cache: %+v", loaded)
	}

	tmps, err := filepath.Glob(filepath.Join(dir, "node-stability-*.tmp*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(tmps) != 0 {
		t.Fatalf("expected no leftover temp files, found %v", tmps)
	}
	if _, err := os.Stat(filepath.Join(dir, StabilityFileName)); err != nil {
		t.Fatalf("expected final cache file to exist: %v", err)
	}
}

func TestProbeIdleStabilityBatchesSkipsMalformedAndSerializesProgress(t *testing.T) {
	var nodes []happ.Endpoint
	for i := 0; i < 45; i++ {
		nodes = append(nodes, happ.Endpoint{
			Kind:      happ.KindVLESS,
			Server:    fmt.Sprintf("node-%d.example.com", i),
			Port:      443,
			UUID:      "11111111-2222-3333-4444-555555555555",
			Security:  "tls",
			Transport: "tcp",
			Raw:       fmt.Sprintf("vless://11111111-2222-3333-4444-555555555555@node-%d.example.com:443?security=tls", i),
		})
	}
	nodes = append(nodes,
		happ.Endpoint{
			Kind:      happ.KindVLESS,
			Server:    "bad-reality.example.com",
			Port:      443,
			UUID:      "11111111-2222-3333-4444-555555555555",
			Security:  "reality",
			PBK:       "not-a-valid-32-byte-key",
			Transport: "tcp",
		},
		happ.Endpoint{
			Kind:      happ.KindVLESS,
			Server:    "empty-uuid.example.com",
			Port:      443,
			UUID:      "",
			Security:  "tls",
			Transport: "tcp",
		},
		happ.Endpoint{
			Kind:       happ.KindVLESS,
			Server:     "bad-xhttp.example.com",
			Port:       443,
			UUID:       "11111111-2222-3333-4444-555555555555",
			Security:   "tls",
			Transport:  "xhttp",
			XHTTPExtra: "{invalid-json",
		},
	)

	var batchSizes []int
	var inProgress atomic.Int32
	var progressSeq []int
	var maxConcurrentProgress atomic.Int32

	runner := func(
		_ context.Context,
		batch []happ.Endpoint,
		_ string,
		_ bool,
		_ time.Duration,
		report func(NodeStabilityRecord),
	) ([]NodeStabilityRecord, error) {
		batchSizes = append(batchSizes, len(batch))
		if len(batch) > stabilityBatchSize {
			t.Errorf("batch size %d exceeded max %d", len(batch), stabilityBatchSize)
		}
		out := make([]NodeStabilityRecord, len(batch))
		var wg sync.WaitGroup
		for i, ep := range batch {
			wg.Add(1)
			go func(idx int, endpoint happ.Endpoint) {
				defer wg.Done()
				rec := NodeStabilityRecord{
					Key:       StabilityKey(endpoint),
					State:     StabilityStable,
					CheckedAt: time.Now().Unix(),
				}
				out[idx] = rec
				report(rec)
			}(i, ep)
		}
		wg.Wait()
		return out, nil
	}

	recs, err := probeIdleStabilityWithRunner(
		context.Background(),
		nodes,
		"127.0.0.1:443",
		true,
		time.Second,
		func(done, total int, _ NodeStabilityRecord) {
			cur := inProgress.Add(1)
			if cur > maxConcurrentProgress.Load() {
				maxConcurrentProgress.Store(cur)
			}
			time.Sleep(time.Millisecond)
			if total != 45 {
				t.Errorf("expected total=45 after skipping 3 malformed nodes, got %d", total)
			}
			progressSeq = append(progressSeq, done)
			inProgress.Add(-1)
		},
		runner,
	)
	if err != nil {
		t.Fatalf("probeIdleStabilityWithRunner failed: %v", err)
	}
	if len(recs) != 45 {
		t.Fatalf("expected 45 results, got %d", len(recs))
	}
	if len(batchSizes) != 3 || batchSizes[0] != 20 || batchSizes[1] != 20 || batchSizes[2] != 5 {
		t.Fatalf("expected batches [20 20 5], got %v", batchSizes)
	}
	if maxConcurrentProgress.Load() != 1 {
		t.Fatalf("expected serialized onProgress (max concurrency 1), got %d", maxConcurrentProgress.Load())
	}
	if len(progressSeq) != 45 {
		t.Fatalf("expected 45 progress callbacks, got %d", len(progressSeq))
	}
	for i, v := range progressSeq {
		if v != i+1 {
			t.Fatalf("progress went out of order at index %d: got %d want %d", i, v, i+1)
		}
	}
}

func TestStabilityValidateAndBatchFallbackIsolatesPoisonNode(t *testing.T) {
	goodSB1 := happ.Endpoint{
		Kind:      happ.KindVLESS,
		Server:    "good-1.example.com",
		Port:      443,
		UUID:      "11111111-2222-3333-4444-555555555555",
		Security:  "tls",
		Transport: "tcp",
		Raw:       "vless://11111111-2222-3333-4444-555555555555@good-1.example.com:443?security=tls",
	}
	goodSB2 := happ.Endpoint{
		Kind:      happ.KindVLESS,
		Server:    "good-2.example.com",
		Port:      443,
		UUID:      "11111111-2222-3333-4444-555555555555",
		Security:  "tls",
		Transport: "tcp",
		Raw:       "vless://11111111-2222-3333-4444-555555555555@good-2.example.com:443?security=tls",
	}
	poisonReality := happ.Endpoint{
		Kind:      happ.KindVLESS,
		Server:    "poison-reality.example.com",
		Port:      443,
		UUID:      "11111111-2222-3333-4444-555555555555",
		Security:  "REALITY",
		PBK:       "",
		Transport: "tcp",
		Raw:       "vless://11111111-2222-3333-4444-555555555555@poison-reality.example.com:443?security=REALITY",
	}
	badUUID := happ.Endpoint{
		Kind:      happ.KindVLESS,
		Server:    "bad-uuid.example.com",
		Port:      443,
		UUID:      "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz",
		Security:  "tls",
		Transport: "tcp",
	}
	badXrayResolvedHost := happ.Endpoint{
		Kind:      happ.KindVLESS,
		Server:    "xhttp-host.example.com",
		Port:      443,
		UUID:      "11111111-2222-3333-4444-555555555555",
		Security:  "none",
		Transport: "xhttp",
		SNI:       "bad sni",
	}
	goodXray := happ.Endpoint{
		Kind:      happ.KindVLESS,
		Server:    "xhttp-good.example.com",
		Port:      443,
		UUID:      "11111111-2222-3333-4444-555555555555",
		Security:  "tls",
		Transport: "xhttp",
		SNI:       "xhttp-good.example.com",
	}

	if err := validateStabilityNode(poisonReality); err == nil {
		t.Fatal("expected validateStabilityNode to reject uppercase Security=REALITY with empty PBK")
	}
	if err := validateStabilityNode(badUUID); err == nil {
		t.Fatal("expected validateStabilityNode to reject invalid VLESS UUID")
	}
	if err := validateStabilityNode(badXrayResolvedHost); err == nil {
		t.Fatal("expected validateStabilityNode to reject Xray node failing resolved-IP SNI fallback Host validation")
	}
	if err := validateStabilityNode(goodSB1); err != nil {
		t.Fatalf("expected goodSB1 to pass validateStabilityNode, got: %v", err)
	}
	if err := validateStabilityNode(goodXray); err != nil {
		t.Fatalf("expected goodXray to pass validateStabilityNode, got: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var reported atomic.Int32
	var probedCount atomic.Int32
	mockProbe := func(pctx context.Context, proxyAddr, _ string, _ bool, _ time.Duration) NodeStabilityRecord {
		conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(pctx, "tcp", proxyAddr)
		if err != nil {
			return NodeStabilityRecord{State: StabilityUnknown, CheckedAt: time.Now().Unix(), Detail: "dial failed: " + err.Error()}
		}
		_ = conn.Close()
		probedCount.Add(1)
		return NodeStabilityRecord{State: StabilityStable, HoldMs: 50, CheckedAt: time.Now().Unix(), Detail: "ok"}
	}

	xrStarter := func(nodes []happ.Endpoint, ports []int) (func(), error) {
		return startXrayBatchWithResolved(nodes, ports, "", nil, true)
	}
	recs, err := runStabilityBatchWithDeps(
		ctx,
		[]happ.Endpoint{goodSB1, poisonReality, goodSB2},
		"127.0.0.1:443",
		true,
		50*time.Millisecond,
		func(NodeStabilityRecord) { reported.Add(1) },
		startSingBoxBatch,
		xrStarter,
		mockProbe,
	)
	if err != nil {
		t.Fatalf("runStabilityBatchWithDeps failed: %v", err)
	}
	if len(recs) != 3 {
		t.Fatalf("expected 3 records, got %d", len(recs))
	}
	if recs[0].State != StabilityStable || recs[2].State != StabilityStable {
		t.Fatalf("expected healthy nodes 0 and 2 to be probed as StabilityStable, got [0]=%+v [2]=%+v", recs[0], recs[2])
	}
	if recs[1].State != StabilityUnknown || !strings.Contains(recs[1].Detail, "sing-box init:") {
		t.Fatalf("expected poison node 1 to be isolated as StabilityUnknown with sing-box init error, got %+v", recs[1])
	}
	if probedCount.Load() != 2 || reported.Load() != 3 {
		t.Fatalf("expected 2 probed healthy nodes and 3 total reports, got probed=%d reported=%d", probedCount.Load(), reported.Load())
	}

	var startAttempts atomic.Int32
	retryStarter := func(nodes []happ.Endpoint, ports []int) (func(), error) {
		n := startAttempts.Add(1)
		if n == 1 {
			return nil, fmt.Errorf("listen tcp 127.0.0.1:%d: bind: address already in use", ports[0])
		}
		lns := make([]net.Listener, 0, len(ports))
		for _, p := range ports {
			ln, lErr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
			if lErr != nil {
				for _, prev := range lns {
					_ = prev.Close()
				}
				return nil, lErr
			}
			lns = append(lns, ln)
		}
		return func() {
			for _, ln := range lns {
				_ = ln.Close()
			}
		}, nil
	}

	retryRecs, err := runStabilityBatchWithDeps(
		ctx,
		[]happ.Endpoint{goodSB1, goodSB2},
		"127.0.0.1:443",
		true,
		50*time.Millisecond,
		nil,
		retryStarter,
		xrStarter,
		mockProbe,
	)
	if err != nil {
		t.Fatalf("expected addr-in-use retry to succeed, got %v", err)
	}
	if startAttempts.Load() != 2 {
		t.Fatalf("expected exactly 2 batch start attempts (1 addr-in-use retry without split), got %d", startAttempts.Load())
	}
	if len(retryRecs) != 2 || retryRecs[0].State != StabilityStable || retryRecs[1].State != StabilityStable {
		t.Fatalf("expected both nodes StabilityStable after retry, got %+v", retryRecs)
	}
}

func TestMergeStabilityCacheDoesNotExtendTTLOnUnknownUpdate(t *testing.T) {
	dir := t.TempDir()
	t1 := time.Now().Unix() - 3600
	t2 := t1 + 1800
	t3 := t2 + 600

	stableKey := "vless|stable.example:443|tcp|stable.example|"
	cutKey := "vless|cut.example:443|tcp|cut.example|"
	unkKey := "vless|unk.example:443|tcp|unk.example|"
	newKey := "vless|new.example:443|tcp|new.example|"

	_, err := MergeStabilityCache(dir, []NodeStabilityRecord{
		{Key: stableKey, State: StabilityStable, HoldMs: 70000, CheckedAt: t1},
		{Key: cutKey, State: StabilityCut60s, HoldMs: 60500, CheckedAt: t1},
		{Key: unkKey, State: StabilityUnknown, Detail: "dial proxy: timeout", CheckedAt: t1},
	})
	if err != nil {
		t.Fatalf("seed MergeStabilityCache failed: %v", err)
	}

	_, err = MergeStabilityCache(dir, []NodeStabilityRecord{
		{Key: stableKey, State: StabilityUnknown, Detail: "cancelled", CheckedAt: t2},
		{Key: cutKey, State: StabilityUnknown, Detail: "dial proxy: refused", CheckedAt: t2},
		{Key: unkKey, State: StabilityUnknown, Detail: "cancelled", CheckedAt: t2},
		{Key: newKey, State: StabilityUnknown, Detail: "cancelled", CheckedAt: t2},
	})
	if err != nil {
		t.Fatalf("unknown update MergeStabilityCache failed: %v", err)
	}

	got := LoadStabilityCache(dir)
	if got[stableKey].State != StabilityStable || got[stableKey].CheckedAt != t1 {
		t.Fatalf("expected StabilityStable CheckedAt to stay %d on Unknown update, got %+v", t1, got[stableKey])
	}
	if got[cutKey].State != StabilityCut60s || got[cutKey].CheckedAt != t1 {
		t.Fatalf("expected StabilityCut60s CheckedAt to stay %d on Unknown update, got %+v", t1, got[cutKey])
	}
	if got[unkKey].State != StabilityUnknown || got[unkKey].CheckedAt != t2 {
		t.Fatalf("expected existing StabilityUnknown CheckedAt to advance to %d, got %+v", t2, got[unkKey])
	}
	if got[newKey].State != StabilityUnknown || got[newKey].CheckedAt != t2 {
		t.Fatalf("expected new StabilityUnknown record CheckedAt=%d, got %+v", t2, got[newKey])
	}

	_, err = MergeStabilityCache(dir, []NodeStabilityRecord{
		{Key: cutKey, State: StabilityUnknown, Detail: "cancelled", CheckedAt: 0},
	})
	if err != nil {
		t.Fatalf("zero-timestamp unknown merge failed: %v", err)
	}
	got = LoadStabilityCache(dir)
	if got[cutKey].CheckedAt != t1 {
		t.Fatalf("expected StabilityCut60s CheckedAt to stay %d on zero-timestamp Unknown update, got %+v", t1, got[cutKey])
	}

	_, err = MergeStabilityCache(dir, []NodeStabilityRecord{
		{Key: stableKey, State: StabilityCut60s, HoldMs: 59000, CheckedAt: t3},
	})
	if err != nil {
		t.Fatalf("real-state update merge failed: %v", err)
	}
	got = LoadStabilityCache(dir)
	if got[stableKey].State != StabilityCut60s || got[stableKey].CheckedAt != t3 {
		t.Fatalf("expected real-state update to advance state and CheckedAt=%d, got %+v", t3, got[stableKey])
	}
}

func TestMergeStabilityCacheEmptyStateDoesNotExtendTTL(t *testing.T) {
	dir := t.TempDir()
	t1 := time.Now().Unix() - 3600
	t2 := t1 + 1800
	key := "vless|empty-state.example:443|tcp|tls||u|sni||"

	_, err := MergeStabilityCache(dir, []NodeStabilityRecord{
		{Key: key, State: StabilityStable, HoldMs: 70000, CheckedAt: t1, LatencyMs: 120},
	})
	if err != nil {
		t.Fatalf("seed merge failed: %v", err)
	}

	// Mirrors ProbeVlessNodesCached which merges records with State: "".
	_, err = MergeStabilityCache(dir, []NodeStabilityRecord{
		{Key: key, State: "", Country: "Germany", GoogleClean: true, LatencyMs: 85, CheckedAt: t2},
	})
	if err != nil {
		t.Fatalf("empty-state merge failed: %v", err)
	}
	got := LoadStabilityCache(dir)[key]
	if got.State != StabilityStable || got.CheckedAt != t1 || got.LatencyMs != 85 || !got.GoogleClean {
		t.Fatalf("expected empty-state merge to keep CheckedAt=%d and StabilityStable while updating probe fields, got %+v", t1, got)
	}
}

func TestIdleHoldReq1TruncatedBodyReturnsUnknownNotCut60s(t *testing.T) {
	cert := makeSelfSignedCert(t)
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
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: keep-alive\r\n\r\nshort")
			}(c)
		}
	}()

	proxyAddr := startMockConnectProxy(t, ln.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rec := probeSingleIdleHold(ctx, proxyAddr, ln.Addr().String(), true, 150*time.Millisecond)
	if rec.State != StabilityUnknown || !strings.Contains(rec.Detail, "req1 body:") {
		t.Fatalf("expected StabilityUnknown with req1 body error on truncated body, got %+v", rec)
	}
}

func TestProbeIdleStabilityCanceledCtxReturnsCtxErr(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ep := happ.Endpoint{
		Kind:      happ.KindVLESS,
		Server:    "198.51.100.10",
		Port:      443,
		UUID:      "11111111-2222-3333-4444-555555555555",
		Security:  "tls",
		Transport: "tcp",
		Raw:       "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443?security=tls",
	}
	called := false
	recs, err := probeIdleStabilityWithRunner(ctx, []happ.Endpoint{ep}, "127.0.0.1:443", true, time.Second, nil, func(
		context.Context, []happ.Endpoint, string, bool, time.Duration, func(NodeStabilityRecord),
	) ([]NodeStabilityRecord, error) {
		called = true
		return nil, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got recs=%v err=%v", recs, err)
	}
	if called {
		t.Fatal("runner must not be invoked when ctx is already cancelled")
	}
}
