package tray

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

func TestLogBufferConcurrentAddAndRotation(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "concurrent.log")
	lb := NewLogBuffer(logPath, 50)
	payload := strings.Repeat("x", 1024)

	const workers = 8
	const perWorker = 80
	var wg sync.WaitGroup
	wg.Add(workers)
	for g := 0; g < workers; g++ {
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				lb.Add("info", fmt.Sprintf("w%d-%d-%s", id, i, payload))
			}
		}(g)
	}
	wg.Wait()

	entries, seq := lb.Since(0)
	wantSeq := uint64(workers * perWorker)
	if seq != wantSeq {
		t.Fatalf("expected seq=%d, got %d", wantSeq, seq)
	}
	if len(entries) != 50 {
		t.Fatalf("expected ring size 50, got %d", len(entries))
	}
	for i := 1; i < len(entries); i++ {
		if entries[i].Seq != entries[i-1].Seq+1 {
			t.Fatalf("non-monotonic sequence at %d: %d -> %d", i, entries[i-1].Seq, entries[i].Seq)
		}
	}

	if _, err := os.Stat(logPath); err != nil {
		t.Fatalf("expected active log file: %v", err)
	}
	if st, err := os.Stat(logPath + ".prev"); err != nil || st.Size() == 0 {
		t.Fatalf("expected rotated .prev log file after >512KB writes, err=%v", err)
	}
}

func TestLogBufferZeroValueSafe(t *testing.T) {
	var lb LogBuffer
	for i := 0; i < defaultZeroLogCap+25; i++ {
		lb.Add("info", fmt.Sprintf("msg-%d", i))
	}
	entries, seq := lb.Since(0)
	if seq != uint64(defaultZeroLogCap+25) {
		t.Fatalf("expected seq=%d, got %d", defaultZeroLogCap+25, seq)
	}
	if len(entries) != defaultZeroLogCap {
		t.Fatalf("expected capped len=%d, got %d", defaultZeroLogCap, len(entries))
	}
	if entries[0].Msg != "msg-25" || entries[len(entries)-1].Msg != fmt.Sprintf("msg-%d", defaultZeroLogCap+24) {
		t.Fatalf("unexpected ring bounds: first=%q last=%q", entries[0].Msg, entries[len(entries)-1].Msg)
	}
}

func TestLogBufferNewlineSanitizationAndFileOrder(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "order.log")
	lb := NewLogBuffer(logPath, 200)

	lb.Add("warn\nfake", "line1\r\nline2\rline3\nline4")
	entries, _ := lb.Since(0)
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if strings.ContainsAny(entries[0].Msg, "\r\n") || strings.ContainsAny(entries[0].Level, "\r\n") {
		t.Fatalf("sanitization failed: %+v", entries[0])
	}
	if entries[0].Msg != "line1 line2 line3 line4" {
		t.Fatalf("unexpected sanitized msg: %q", entries[0].Msg)
	}

	const workers = 6
	const perWorker = 20
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				lb.Add("info", fmt.Sprintf("tag-%d-%d", id, i))
			}
		}(w)
	}
	wg.Wait()

	all, _ := lb.Since(0)
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(lines) != len(all) {
		t.Fatalf("expected %d file lines matching %d ring entries, got %d", len(all), len(all), len(lines))
	}
	for i, ent := range all {
		suffix := fmt.Sprintf("[%s] %s", ent.Level, ent.Msg)
		if !strings.HasSuffix(lines[i], suffix) {
			t.Fatalf("file/ring order mismatch at %d: line=%q want suffix=%q", i, lines[i], suffix)
		}
	}
}
