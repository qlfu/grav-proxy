package tray

import (
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func uniqueTestMutexName(tag string) string {
	return fmt.Sprintf(`Local\GravProxyTestMutex_%s_%d_%d`, tag, os.Getpid(), time.Now().UnixNano())
}

func TestAcquireTrayMutexAlreadyHeldNonReplace(t *testing.T) {
	name := uniqueTestMutexName("held")
	held, ok, err := acquireTrayMutex(name, false, 0)
	if err != nil || !ok || held == 0 {
		t.Fatalf("initial acquire failed: h=%v ok=%v err=%v", held, ok, err)
	}
	defer windows.CloseHandle(held)

	start := time.Now()
	h, acquired, err := acquireTrayMutex(name, false, 2*time.Second)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if acquired || h != 0 {
		if h != 0 {
			_ = windows.CloseHandle(h)
		}
		t.Fatalf("expected acquired=false, h=0; got acquired=%v h=%v", acquired, h)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("non-replace acquire should fail immediately, took %v", elapsed)
	}
}

func TestAcquireTrayMutexReplaceWaitsForRelease(t *testing.T) {
	name := uniqueTestMutexName("replace_ok")
	held, ok, err := acquireTrayMutex(name, false, 0)
	if err != nil || !ok || held == 0 {
		t.Fatalf("initial acquire failed: h=%v ok=%v err=%v", held, ok, err)
	}

	released := make(chan struct{})
	go func() {
		time.Sleep(250 * time.Millisecond)
		_ = windows.CloseHandle(held)
		close(released)
	}()

	start := time.Now()
	h, acquired, err := acquireTrayMutex(name, true, 3*time.Second)
	elapsed := time.Since(start)
	<-released
	if err != nil {
		t.Fatalf("unexpected error in replace mode: %v", err)
	}
	if !acquired || h == 0 {
		t.Fatalf("expected replace acquire to succeed, got acquired=%v h=%v", acquired, h)
	}
	defer windows.CloseHandle(h)

	if elapsed < 200*time.Millisecond {
		t.Fatalf("expected replace acquire to wait for release (~250ms), finished too early in %v", elapsed)
	}
}

func TestAcquireTrayMutexReplaceTimesOutWhenHeld(t *testing.T) {
	name := uniqueTestMutexName("replace_timeout")
	held, ok, err := acquireTrayMutex(name, false, 0)
	if err != nil || !ok || held == 0 {
		t.Fatalf("initial acquire failed: h=%v ok=%v err=%v", held, ok, err)
	}

	start := time.Now()
	h, acquired, err := acquireTrayMutex(name, true, 350*time.Millisecond)
	elapsed := time.Since(start)
	if err != nil {
		_ = windows.CloseHandle(held)
		t.Fatalf("unexpected error on timeout: %v", err)
	}
	if acquired || h != 0 {
		if h != 0 {
			_ = windows.CloseHandle(h)
		}
		_ = windows.CloseHandle(held)
		t.Fatalf("expected timeout to return acquired=false, h=0; got acquired=%v h=%v", acquired, h)
	}
	if elapsed < 300*time.Millisecond {
		_ = windows.CloseHandle(held)
		t.Fatalf("expected timeout to wait ~350ms, took %v", elapsed)
	}

	_ = windows.CloseHandle(held)

	fresh, freshOK, freshErr := acquireTrayMutex(name, false, 0)
	if freshErr != nil || !freshOK || fresh == 0 {
		t.Fatalf("expected mutex to be free after holder closed (no leaked retry handles), got h=%v ok=%v err=%v", fresh, freshOK, freshErr)
	}
	_ = windows.CloseHandle(fresh)
}

func TestAcquireTrayMutexAccessDeniedAndHandleCleanup(t *testing.T) {
	name := uniqueTestMutexName("denied")

	attempts := 0
	h, acquired, err := acquireTrayMutexWith(
		name,
		false,
		time.Second,
		10*time.Millisecond,
		func(*uint16) (windows.Handle, error) {
			attempts++
			return 0, windows.ERROR_ACCESS_DENIED
		},
		func(windows.Handle) error { return nil },
	)
	if err != nil || acquired || h != 0 || attempts != 1 {
		t.Fatalf("non-replace ERROR_ACCESS_DENIED: got h=%v ok=%v err=%v attempts=%d", h, acquired, err, attempts)
	}

	attempts = 0
	var closed []windows.Handle
	h, acquired, err = acquireTrayMutexWith(
		name,
		true,
		time.Second,
		10*time.Millisecond,
		func(*uint16) (windows.Handle, error) {
			attempts++
			switch attempts {
			case 1:
				return windows.Handle(101), windows.ERROR_ALREADY_EXISTS
			case 2:
				return 0, windows.ERROR_ACCESS_DENIED
			default:
				return windows.Handle(202), nil
			}
		},
		func(ch windows.Handle) error {
			closed = append(closed, ch)
			return nil
		},
	)
	if err != nil || !acquired || h != windows.Handle(202) {
		t.Fatalf("replace retry across ALREADY_EXISTS + ACCESS_DENIED failed: h=%v ok=%v err=%v", h, acquired, err)
	}
	if len(closed) != 1 || closed[0] != windows.Handle(101) {
		t.Fatalf("expected stale handle 101 from ERROR_ALREADY_EXISTS to be closed, closed=%v", closed)
	}
}

func TestTrayMutexReplaceTimeoutAtLeast25Seconds(t *testing.T) {
	if trayMutexReplaceTimeout < 25*time.Second {
		t.Fatalf("trayMutexReplaceTimeout = %v, want >= 25s", trayMutexReplaceTimeout)
	}
}
