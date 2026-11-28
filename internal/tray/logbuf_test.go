package tray

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogBufferRingAndFile(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "gravproxy.log")
	lb := NewLogBuffer(logPath, 3)

	lb.Add("info", "one")
	lb.Add("ok", "two")
	lb.Add("warn", "three")
	lb.Add("net", "four")

	entries, seq := lb.Since(0)
	if seq != 4 || len(entries) != 3 {
		t.Fatalf("expected seq=4 len=3, got seq=%d len=%d", seq, len(entries))
	}
	if entries[0].Msg != "two" || entries[2].Msg != "four" || entries[2].Level != "NET" {
		t.Fatalf("unexpected ring contents: %+v", entries)
	}

	inc, seq2 := lb.Since(3)
	if seq2 != 4 || len(inc) != 1 || inc[0].Seq != 4 || inc[0].Msg != "four" {
		t.Fatalf("unexpected incremental read: seq=%d entries=%+v", seq2, inc)
	}

	empty, seq3 := lb.Since(4)
	if seq3 != 4 || len(empty) != 0 {
		t.Fatalf("expected empty incremental read, got seq=%d len=%d", seq3, len(empty))
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	txt := string(raw)
	if !strings.Contains(txt, "[INFO] one") || !strings.Contains(txt, "[NET] four") {
		t.Fatalf("unexpected log file contents: %s", txt)
	}
}
