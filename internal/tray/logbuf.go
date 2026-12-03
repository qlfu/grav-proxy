package tray

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const maxLogFileBytes = 512 * 1024

type LogEntry struct {
	Seq   uint64 `json:"seq"`
	Time  string `json:"time"`
	Level string `json:"level"`
	Msg   string `json:"msg"`
}

type LogBuffer struct {
	mu         sync.Mutex
	fileMu     sync.Mutex
	maxEntries int
	filePath   string
	nextSeq    uint64
	entries    []LogEntry
}

func NewLogBuffer(filePath string, maxEntries int) *LogBuffer {
	if maxEntries <= 0 {
		maxEntries = 250
	}
	return &LogBuffer{
		maxEntries: maxEntries,
		filePath:   strings.TrimSpace(filePath),
		entries:    make([]LogEntry, 0, maxEntries),
	}
}

func (b *LogBuffer) Add(level, msg string) {
	now := time.Now()
	lvl := strings.ToUpper(strings.TrimSpace(level))
	if lvl == "" {
		lvl = "INFO"
	}
	text := strings.TrimSpace(msg)
	if text == "" {
		return
	}

	b.mu.Lock()
	b.nextSeq++
	ent := LogEntry{
		Seq:   b.nextSeq,
		Time:  now.Format("15:04:05"),
		Level: lvl,
		Msg:   text,
	}
	if len(b.entries) >= b.maxEntries {
		copy(b.entries, b.entries[1:])
		b.entries[len(b.entries)-1] = ent
	} else {
		b.entries = append(b.entries, ent)
	}
	fp := b.filePath
	b.mu.Unlock()

	if fp != "" {
		b.appendFile(fp, now.Format("2006-01-02 15:04:05"), lvl, text)
	}
}

func (b *LogBuffer) Since(since uint64) ([]LogEntry, uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	last := b.nextSeq
	if since >= last || len(b.entries) == 0 {
		return []LogEntry{}, last
	}
	var out []LogEntry
	for _, e := range b.entries {
		if e.Seq > since {
			out = append(out, e)
		}
	}
	if out == nil {
		out = []LogEntry{}
	}
	return out, last
}

func (b *LogBuffer) appendFile(fp, ts, lvl, msg string) {
	b.fileMu.Lock()
	defer b.fileMu.Unlock()

	_ = os.MkdirAll(filepath.Dir(fp), 0755)
	if st, err := os.Stat(fp); err == nil && st.Size() > maxLogFileBytes {
		_ = os.Rename(fp, fp+".prev")
	}
	f, err := os.OpenFile(fp, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(f, "[%s] [%s] %s\n", ts, lvl, msg)
	_ = f.Close()
}
