package tray

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/qlfu/grav-proxy/internal/config"
	"github.com/qlfu/grav-proxy/internal/engine"
	"github.com/qlfu/grav-proxy/internal/happ"
)

func TestCrossThreadPostCloseExitsMessageLoop(t *testing.T) {
	hwndCh := make(chan uintptr, 1)
	doneCh := make(chan error, 1)

	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		hInst, _, _ := procGetModuleHandleW.Call(0)
		clsName, _ := windows.UTF16PtrFromString(fmt.Sprintf("GravProxyTrayTest_%d", time.Now().UnixNano()))
		wndProc := syscall.NewCallback(func(hwnd uintptr, umsg uint32, wParam, lParam uintptr) uintptr {
			switch umsg {
			case wmClose:
				_, _, _ = procDestroyWindow.Call(hwnd)
				return 0
			case wmDestroy:
				_, _, _ = procPostQuitMessage.Call(0)
				return 0
			}
			ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(umsg), wParam, lParam)
			return ret
		})

		wc := wndClassExW{
			cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
			lpfnWndProc:   wndProc,
			hInstance:     hInst,
			lpszClassName: clsName,
		}
		_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

		hwnd, _, err := procCreateWindowExW.Call(
			0,
			uintptr(unsafe.Pointer(clsName)),
			uintptr(unsafe.Pointer(clsName)),
			0, 0, 0, 0, 0, 0, 0, hInst, 0,
		)
		if hwnd == 0 {
			doneCh <- fmt.Errorf("CreateWindowExW failed: %v", err)
			return
		}
		hwndCh <- hwnd

		var m msg
		for {
			ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(ret) <= 0 {
				break
			}
			_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}
		doneCh <- nil
	}()

	var hwnd uintptr
	select {
	case hwnd = <-hwndCh:
	case err := <-doneCh:
		t.Fatalf("message loop exited before window ready: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for test window creation")
	}

	ok, _, postErr := procPostMessageW.Call(hwnd, wmClose, 0, 0)
	if ok == 0 {
		t.Fatalf("PostMessageW(wmClose) failed: %v", postErr)
	}

	select {
	case err := <-doneCh:
		if err != nil {
			t.Fatalf("message loop failed: %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("cross-thread PostMessageW(wmClose) did not terminate message loop within 1s")
	}
}

func TestServiceShutdownStopOnceConcurrent(t *testing.T) {
	svc := &Service{stopCh: make(chan struct{})}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			svc.shutdown()
		}()
	}
	wg.Wait()

	select {
	case <-svc.stopCh:
	default:
		t.Fatal("expected stopCh to be closed after shutdown")
	}
	svc.shutdown()
}

func TestServiceFailedNodesTTLAndResolveSkipsDeadNodes(t *testing.T) {
	nodeA := "vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=tls"
	nodeB := "vless://11111111-2222-3333-4444-555555555555@b.example.com:443?security=tls"
	nodeC := "vless://11111111-2222-3333-4444-555555555555@c.example.com:443?security=tls"

	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "%s#A\n%s#B\n%s#C\n", nodeA, nodeB, nodeC)
	}))
	defer subSrv.Close()

	svc := &Service{
		dataDir: t.TempDir(),
		failedNodes: map[string]time.Time{
			nodeA: time.Now(),
			nodeC: time.Now().Add(-failedNodeTTL - time.Second),
		},
		findHappFn: func(...string) happ.HappDiscovery { return happ.HappDiscovery{} },
		probeVlessFn: func(_ context.Context, nodes []happ.Endpoint) ([]engine.VlessProbeResult, error) {
			res := make([]engine.VlessProbeResult, len(nodes))
			for i, n := range nodes {
				res[i] = engine.VlessProbeResult{Endpoint: n, Reachable: true}
			}
			return res, nil
		},
	}

	active := svc.activeFailedNodes()
	if !active[nodeA] {
		t.Fatal("expected fresh failed nodeA to remain active")
	}
	if active[nodeC] {
		t.Fatal("expected expired failed nodeC to be pruned")
	}

	cfg := config.Default()
	cfg.Mode = "vless"
	cfg.EndpointURL = nodeA
	cfg.SubscriptionURL = subSrv.URL

	ep, err := svc.resolveEndpointForConfig(cfg, nodeB)
	if err != nil {
		t.Fatalf("resolveEndpointForConfig failed: %v", err)
	}
	if ep.Raw != nodeC {
		t.Fatalf("expected nodeC (skipping failed nodeA and excluded nodeB), got %q", ep.Raw)
	}

	svc.markNodeFailed(nodeB)
	svc.markNodeFailed(nodeC)
	if _, err := svc.resolveEndpointForConfig(cfg, nodeC); err == nil {
		t.Fatal("expected error when all candidates are excluded/failed instead of reverting to dead EndpointURL")
	}
}

func TestRecoverBackoffSchedule(t *testing.T) {
	cases := []struct {
		fails int
		want  time.Duration
	}{
		{0, 0},
		{1, 15 * time.Second},
		{2, 30 * time.Second},
		{3, 60 * time.Second},
		{4, 120 * time.Second},
		{10, 120 * time.Second},
	}
	for _, tc := range cases {
		if got := recoverBackoff(tc.fails); got != tc.want {
			t.Fatalf("recoverBackoff(%d) = %v, want %v", tc.fails, got, tc.want)
		}
	}
}

func TestQuickProxyCheckFallbackAndNoRedirect(t *testing.T) {
	var primaryStatus int
	var fallbackStatus int
	var sawRedirectedPath bool

	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/primary":
			w.Header().Set("Location", "/should-not-follow")
			w.WriteHeader(primaryStatus)
		case "/should-not-follow":
			sawRedirectedPath = true
			w.WriteHeader(http.StatusOK)
		case "/generate_204":
			w.WriteHeader(fallbackStatus)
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

	primaryURL := proxySrv.URL + "/primary"
	fallbackURL := proxySrv.URL + "/generate_204"

	primaryStatus = http.StatusUnauthorized
	fallbackStatus = http.StatusServiceUnavailable
	if ok, _, _ := quickProxyCheckURLs(port, primaryURL, fallbackURL); !ok {
		t.Fatal("expected HTTP 401 on primary to succeed")
	}

	primaryStatus = http.StatusFound
	fallbackStatus = http.StatusNoContent
	if ok, _, detail := quickProxyCheckURLs(port, primaryURL, fallbackURL); !ok {
		t.Fatalf("expected fallback 204 to succeed after 302 primary, detail=%s", detail)
	}
	if sawRedirectedPath {
		t.Fatal("quickProxyCheck must not follow redirects")
	}

	primaryStatus = http.StatusServiceUnavailable
	fallbackStatus = http.StatusServiceUnavailable
	if ok, _, _ := quickProxyCheckURLs(port, primaryURL, fallbackURL); ok {
		t.Fatal("expected failure when both primary and fallback fail")
	}
}
