package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCompareSemVer(t *testing.T) {
	if CompareSemVer("1.7.1", "v2.0.0") <= 0 {
		t.Fatal("expected v2.0.0 > 1.7.1")
	}
	if CompareSemVer("2.0.0", "v2.0.0") != 0 {
		t.Fatal("expected 2.0.0 == v2.0.0")
	}
	if CompareSemVer("2.1.0", "v2.0.9") >= 0 {
		t.Fatal("expected 2.1.0 > v2.0.9")
	}
}

func TestDownloadAndVerifyChunkedAndSHA(t *testing.T) {
	payload := append([]byte{'M', 'Z'}, bytes.Repeat([]byte{0x90}, 90000)...)
	sum := sha256.Sum256(payload)
	hexSHA := hex.EncodeToString(sum[:])

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v2.0.1",
				"html_url": srv.URL + "/rel",
				"body":     "release",
				"assets": []map[string]any{
					{
						"name":                 "GravProxy.exe",
						"browser_download_url": srv.URL + "/bin/GravProxy.exe",
						"digest":               "sha256:" + hexSHA,
					},
				},
			})
			return
		}
		if r.URL.Path == "/bin/GravProxy.exe" {
			w.Header().Set("Content-Length", "90002")
			_, _ = w.Write(payload)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	info, err := checkLatestWithURLs(context.Background(), "qlfu/grav-proxy", "2.0.0", srv.URL+"/api", srv.URL+"/web", "")
	if err != nil || !info.IsNewer || !strings.EqualFold(info.ExpectedSHA256, hexSHA) {
		t.Fatalf("unexpected CheckLatest result: %+v err=%v", info, err)
	}

	var calls int32
	outPath, err := DownloadAndVerify(context.Background(), info, "", 1024, func(p DownloadProgress) {
		atomic.AddInt32(&calls, 1)
	})
	if err != nil {
		t.Fatalf("DownloadAndVerify failed: %v", err)
	}
	defer os.Remove(outPath)
	if atomic.LoadInt32(&calls) == 0 {
		t.Fatal("expected progress callback to fire at least once")
	}

	info.ExpectedSHA256 = strings.Repeat("0", 64)
	if _, err := DownloadAndVerify(context.Background(), info, "", 1024, nil); err == nil {
		t.Fatal("expected SHA-256 mismatch error")
	}
}

func TestUpdaterPrefersLocalProxyAndFallsBackToDirect(t *testing.T) {
	payload := append([]byte{'M', 'Z'}, bytes.Repeat([]byte{0x41}, 16384)...)
	sum := sha256.Sum256(payload)
	hexSHA := hex.EncodeToString(sum[:])

	var origin *httptest.Server
	origin = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v2.0.8",
				"html_url": origin.URL + "/rel",
				"assets": []map[string]any{
					{
						"name":                 "GravProxy.exe",
						"browser_download_url": origin.URL + "/bin/GravProxy.exe",
						"digest":               "sha256:" + hexSHA,
					},
				},
			})
		case "/bin/GravProxy.exe":
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer origin.Close()

	var proxyHits int32
	var proxyFail int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&proxyHits, 1)
		if atomic.LoadInt32(&proxyFail) != 0 {
			http.Error(w, "upstream down", http.StatusBadGateway)
			return
		}
		resp, err := http.Get(r.URL.String())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer proxySrv.Close()

	info, err := checkLatestWithURLs(context.Background(), "qlfu/grav-proxy", "2.0.7", origin.URL+"/api", origin.URL+"/web", proxySrv.URL)
	if err != nil || !info.IsNewer {
		t.Fatalf("expected proxy CheckLatest success, got info=%+v err=%v", info, err)
	}
	if atomic.LoadInt32(&proxyHits) != 1 {
		t.Fatalf("expected CheckLatest to try proxy first (hits=1), got %d", proxyHits)
	}

	lastRoute := ""
	outPath, err := DownloadAndVerify(context.Background(), info, proxySrv.URL, 1024, func(p DownloadProgress) {
		lastRoute = p.Route
	})
	if err != nil {
		t.Fatalf("expected proxy DownloadAndVerify success: %v", err)
	}
	_ = os.Remove(outPath)
	if lastRoute != "proxy" || atomic.LoadInt32(&proxyHits) != 2 {
		t.Fatalf("expected download via proxy first (route=proxy, hits=2), got route=%q hits=%d", lastRoute, proxyHits)
	}

	// Simulate broken proxy (502) -> both CheckLatest and DownloadAndVerify must fall back to direct.
	atomic.StoreInt32(&proxyFail, 1)
	info2, err := checkLatestWithURLs(context.Background(), "qlfu/grav-proxy", "2.0.7", origin.URL+"/api", origin.URL+"/web", proxySrv.URL)
	if err != nil || !info2.IsNewer {
		t.Fatalf("expected direct fallback on CheckLatest when proxy returns 502, got info=%+v err=%v", info2, err)
	}
	lastRoute = ""
	outPath2, err := DownloadAndVerify(context.Background(), info2, proxySrv.URL, 1024, func(p DownloadProgress) {
		lastRoute = p.Route
	})
	if err != nil {
		t.Fatalf("expected direct fallback on DownloadAndVerify when proxy returns 502: %v", err)
	}
	_ = os.Remove(outPath2)
	if lastRoute != "direct" {
		t.Fatalf("expected direct fallback route, got %q", lastRoute)
	}
}

func TestStreamingSHA256BoundaryAndStatErrorNoPanic(t *testing.T) {
	// Split MZ header across 1-byte + remaining-byte chunks to verify streaming header capture and SHA-256.
	payload := append([]byte{'M', 'Z'}, bytes.Repeat([]byte{0xCC}, 4096)...)
	sum := sha256.Sum256(payload)
	hexSHA := hex.EncodeToString(sum[:])

	var badMagic atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data := payload
		if badMagic.Load() {
			data = append([]byte{'N', 'O'}, bytes.Repeat([]byte{0xCC}, 4096)...)
		}
		_, _ = w.Write(data[:1])
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		_, _ = w.Write(data[1:])
	}))
	defer srv.Close()

	info := &ReleaseInfo{
		Version:        "2.0.9-test",
		DownloadURL:    srv.URL + "/GravProxy.exe",
		ExpectedSHA256: hexSHA,
	}
	outPath, err := DownloadAndVerify(context.Background(), info, "", 1024, nil)
	if err != nil {
		t.Fatalf("DownloadAndVerify streaming SHA-256 failed: %v", err)
	}
	_ = os.Remove(outPath)

	badMagic.Store(true)
	infoNoSHA := &ReleaseInfo{
		Version:     "2.0.9-badmagic",
		DownloadURL: srv.URL + "/GravProxy.exe",
	}
	if _, err := DownloadAndVerify(context.Background(), infoNoSHA, "", 1024, nil); err == nil {
		t.Fatal("expected non-MZ payload error")
	}
	badMagic.Store(false)

	// Missing partPath must return an error without panicking on nil FileInfo.
	missingPart := filepath.Join(t.TempDir(), "nonexistent.exe.part")
	finalPath := filepath.Join(t.TempDir(), "final.exe")
	if _, err := finalizeDownloadedPart(missingPart, finalPath, info, 1024, hexSHA, [2]byte{'M', 'Z'}, 2); err == nil {
		t.Fatal("expected os.Stat error when part file is missing")
	}
}
