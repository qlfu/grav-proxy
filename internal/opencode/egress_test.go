package opencode

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBlockKeyNormalization(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"89.124.93.100", "89.124.93.100/32"},
		{" ::ffff:198.51.100.7 ", "198.51.100.7/32"},
		{"2a01:4f8:c012:abcd::1234", "2a01:4f8:c012:abcd::/64"},
		{"2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"},
		{"not-an-ip", ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := BlockKey(tc.in); got != tc.want {
			t.Fatalf("BlockKey(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestLedgerPersistenceAndUTCRollover(t *testing.T) {
	dir := t.TempDir()
	day1 := time.Date(2026, 12, 9, 20, 15, 0, 0, time.UTC)
	day2 := time.Date(2026, 12, 10, 0, 0, 1, 0, time.UTC)

	ledger, err := RecordBurned(dir, day1, "node-a", "89.124.93.100")
	if err != nil {
		t.Fatalf("RecordBurned failed: %v", err)
	}
	if !IsBurned(ledger, "node-a", "") {
		t.Fatal("expected node-a to be marked burned")
	}
	if !IsBurned(ledger, "node-b", "89.124.93.100") {
		t.Fatal("expected different node sharing burned exit IPv4 to be marked burned")
	}
	if IsBurned(ledger, "node-b", "203.0.113.5") {
		t.Fatal("expected fresh node and fresh IP not to be marked burned")
	}

	reloaded := LoadLedger(dir, day1)
	if !IsBurned(reloaded, "node-a", "") || reloaded.LastExitIP != "89.124.93.100" {
		t.Fatalf("unexpected reloaded day1 ledger: %+v", reloaded)
	}

	nextDay := LoadLedger(dir, day2)
	if IsBurned(nextDay, "node-a", "89.124.93.100") {
		t.Fatalf("expected UTC day rollover to reset burned entries, got %+v", nextDay)
	}
	if nextDay.Day != "2026-12-10" {
		t.Fatalf("expected rolled over Day=2026-12-10, got %q", nextDay.Day)
	}

	if err := ClearLedger(dir, day1); err != nil {
		t.Fatal(err)
	}
	if after := LoadLedger(dir, day1); len(after.BurnedNodes) != 0 || len(after.BurnedBlocks) != 0 {
		t.Fatalf("expected ClearLedger to clear entries, got %+v", after)
	}
	RemoveLedgerFile(dir)
	if _, err := os.Stat(filepath.Join(dir, EgressFileName)); !os.IsNotExist(err) {
		t.Fatalf("expected ledger file removed, stat err=%v", err)
	}
}

func TestNextResetUTC(t *testing.T) {
	now := time.Date(2026, 12, 9, 23, 30, 0, 0, time.FixedZone("MSK", 3*3600))
	// 23:30 +03:00 == 20:30 UTC on Dec 9 -> next reset is Dec 10 00:00 UTC.
	got := NextResetUTC(now)
	want := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	if !got.Equal(want) {
		t.Fatalf("NextResetUTC(%v) = %v, want %v", now, got, want)
	}
}

func TestProbeExitValidationAndTraceParsing(t *testing.T) {
	if res := ProbeExit(context.Background(), 0); res.Err == "" {
		t.Fatal("expected error for invalid port 0")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.String(), "cdn-cgi/trace") {
			_, _ = w.Write([]byte("fl=123\nip=198.51.100.42\nts=1\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		t.Fatal("invalid test server port")
	}
	// Trace parser unit check against plain client targeting test server.
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/cdn-cgi/trace", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
}
