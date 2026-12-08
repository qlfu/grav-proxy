package engine

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

func buildTestSRSBytes(t *testing.T, version uint8, rules []option.HeadlessRule) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := srs.Write(&buf, option.PlainRuleSet{Rules: rules}, version); err != nil {
		t.Fatalf("srs.Write(v%d): %v", version, err)
	}
	return buf.Bytes()
}

func sampleValidSRSBytes(t *testing.T) []byte {
	t.Helper()
	return buildTestSRSBytes(t, C.RuleSetVersionCurrent, []option.HeadlessRule{
		{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultHeadlessRule{
				DomainSuffix: []string{"example.org", "example.com"},
				IPCIDR:       []string{"192.0.2.0/24", "198.51.100.0/24"},
			},
		},
	})
}

func TestValidateSRSBytesAndFile_ValidAndInvalid(t *testing.T) {
	validV2 := buildTestSRSBytes(t, C.RuleSetVersion2, []option.HeadlessRule{
		{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultHeadlessRule{
				DomainSuffix: []string{"instagram.com", "discord.com"},
			},
		},
	})
	validCurrent := sampleValidSRSBytes(t)

	versionZeroWithValidZlib := append([]byte(nil), validCurrent...)
	versionZeroWithValidZlib[3] = 0

	futureVersionWithValidZlib := append([]byte(nil), validCurrent...)
	futureVersionWithValidZlib[3] = 0x99

	nextVersionWithValidZlib := append([]byte(nil), validCurrent...)
	nextVersionWithValidZlib[3] = C.RuleSetVersionCurrent + 1

	badChecksumSRS := append([]byte(nil), validCurrent...)
	badChecksumSRS[len(badChecksumSRS)-1] ^= 0x01

	badRegexSRS := buildTestSRSBytes(t, C.RuleSetVersionCurrent, []option.HeadlessRule{
		{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultHeadlessRule{
				DomainRegex: []string{"[unclosed"},
			},
		},
	})

	cases := []struct {
		name    string
		data    []byte
		wantErr bool
	}{
		{name: "valid_v2", data: validV2, wantErr: false},
		{name: "valid_current_version", data: validCurrent, wantErr: false},
		{name: "empty", data: nil, wantErr: true},
		{name: "too_short", data: []byte("SRS\x02short"), wantErr: true},
		{name: "fake_header_v0_garbage", data: append([]byte("SRS\x00"), bytes.Repeat([]byte("A"), 64)...), wantErr: true},
		{name: "fake_header_v2_garbage", data: append([]byte("SRS\x02"), bytes.Repeat([]byte("B"), 64)...), wantErr: true},
		{name: "version_zero_valid_zlib", data: versionZeroWithValidZlib, wantErr: true},
		{name: "future_version_0x99", data: futureVersionWithValidZlib, wantErr: true},
		{name: "future_version_next", data: nextVersionWithValidZlib, wantErr: true},
		{name: "future_version_raw_garbage", data: append([]byte("SRS\x99"), bytes.Repeat([]byte("Z"), 64)...), wantErr: true},
		{name: "truncated_half", data: validCurrent[:len(validCurrent)/2], wantErr: true},
		{name: "truncated_tail", data: validCurrent[:len(validCurrent)-2], wantErr: true},
		{name: "corrupted_adler32", data: badChecksumSRS, wantErr: true},
		{name: "invalid_regex_rule", data: badRegexSRS, wantErr: true},
	}

	dir := t.TempDir()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateSRSBytes(tc.data)
			if tc.wantErr && err == nil {
				t.Fatalf("ValidateSRSBytes(%s): expected error, got nil", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("ValidateSRSBytes(%s): unexpected error: %v", tc.name, err)
			}

			p := filepath.Join(dir, tc.name+".srs")
			if err := os.WriteFile(p, tc.data, 0644); err != nil {
				t.Fatalf("write fixture: %v", err)
			}
			got := IsValidSRSFile(p)
			if got == tc.wantErr {
				t.Fatalf("IsValidSRSFile(%s) = %v, want %v", tc.name, got, !tc.wantErr)
			}
		})
	}
}

func TestSRSValidation_OversizedRejected(t *testing.T) {
	var domains []string
	for i := 0; i < 64; i++ {
		domains = append(domains, fmt.Sprintf("host-%03d.example.test", i))
	}
	valid := buildTestSRSBytes(t, C.RuleSetVersionCurrent, []option.HeadlessRule{
		{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultHeadlessRule{
				DomainSuffix: domains,
			},
		},
	})
	if len(valid) <= 64 {
		t.Fatalf("expected valid SRS > 64 bytes for limit test, got %d", len(valid))
	}

	origLimit := maxSRSSize
	maxSRSSize = int64(len(valid) - 1)
	t.Cleanup(func() { maxSRSSize = origLimit })

	if err := ValidateSRSBytes(valid); err == nil {
		t.Fatalf("expected ValidateSRSBytes to reject payload > maxSRSSize (%d > %d)", len(valid), maxSRSSize)
	}

	dir := t.TempDir()
	filePath := filepath.Join(dir, "oversized.srs")
	if err := os.WriteFile(filePath, valid, 0644); err != nil {
		t.Fatalf("write oversized fixture: %v", err)
	}
	if IsValidSRSFile(filePath) {
		t.Fatalf("expected IsValidSRSFile to reject file > maxSRSSize")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/known-length.srs":
			w.Header().Set("Content-Length", strconv.Itoa(len(valid)))
			_, _ = w.Write(valid)
		case "/chunked.srs":
			flusher, _ := w.(http.Flusher)
			_, _ = w.Write(valid[:len(valid)/2])
			if flusher != nil {
				flusher.Flush()
			}
			_, _ = w.Write(valid[len(valid)/2:])
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for _, ep := range []string{"/known-length.srs", "/chunked.srs"} {
		dst := filepath.Join(dir, "dl-"+filepath.Base(ep))
		if _, err := downloadSRSFile(ctx, srv.URL+ep, dst, "", false); err == nil {
			t.Fatalf("downloadSRSFile(%s): expected oversized error, got nil", ep)
		}
		if _, err := os.Stat(dst); !os.IsNotExist(err) {
			t.Fatalf("downloadSRSFile(%s): oversized file must not be written to cache", ep)
		}
	}
}

func TestDownloadSRSFile_ValidAndRejectionsPreserveCache(t *testing.T) {
	valid := sampleValidSRSBytes(t)
	fakeHeader := append([]byte("SRS\x00"), bytes.Repeat([]byte("X"), 64)...)
	futureVersion := append([]byte(nil), valid...)
	futureVersion[3] = 0x99
	truncatedHalf := valid[:len(valid)/2]

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/valid.srs":
			_, _ = w.Write(valid)
		case "/fake.srs":
			_, _ = w.Write(fakeHeader)
		case "/future.srs":
			_, _ = w.Write(futureVersion)
		case "/truncated.srs":
			_, _ = w.Write(truncatedHalf)
		case "/aborted.srs":
			w.Header().Set("Content-Length", strconv.Itoa(len(valid)+64))
			_, _ = w.Write(valid)
			if hj, ok := w.(http.Hijacker); ok {
				if conn, bw, err := hj.Hijack(); err == nil {
					_ = bw.Flush()
					_ = conn.Close()
				}
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	dst := filepath.Join(dir, "cached.srs")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sz, err := downloadSRSFile(ctx, srv.URL+"/valid.srs", dst, "", false)
	if err != nil {
		t.Fatalf("downloadSRSFile(/valid.srs): %v", err)
	}
	if sz != int64(len(valid)) {
		t.Fatalf("downloadSRSFile size = %d, want %d", sz, len(valid))
	}
	if !IsValidSRSFile(dst) {
		t.Fatalf("downloaded file failed IsValidSRSFile")
	}

	for _, badPath := range []string{"/fake.srs", "/future.srs", "/truncated.srs", "/aborted.srs"} {
		if _, err := downloadSRSFile(ctx, srv.URL+badPath, dst, "", false); err == nil {
			t.Fatalf("downloadSRSFile(%s): expected error, got nil", badPath)
		}
		gotBytes, err := os.ReadFile(dst)
		if err != nil {
			t.Fatalf("read preserved cache after %s: %v", badPath, err)
		}
		if !bytes.Equal(gotBytes, valid) {
			t.Fatalf("cache was modified or corrupted after rejected download %s", badPath)
		}
		if !IsValidSRSFile(dst) {
			t.Fatalf("preserved cache no longer valid after %s", badPath)
		}
	}
}

func TestEnsureRuleSets_RedownloadsCorruptCacheAndPreservesValidCache(t *testing.T) {
	valid := sampleValidSRSBytes(t)
	corruptFakeHeader := append([]byte("SRS\x02"), bytes.Repeat([]byte("corrupt"), 10)...)

	var serveCorrupt atomic.Bool
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if serveCorrupt.Load() {
			_, _ = w.Write(corruptFakeHeader)
			return
		}
		_, _ = w.Write(valid)
	}))
	defer srv.Close()

	dataDir := t.TempDir()
	rsDir := RuleSetsDir(dataDir)
	if err := os.MkdirAll(rsDir, 0755); err != nil {
		t.Fatalf("mkdir rulesets: %v", err)
	}
	dst := filepath.Join(rsDir, "refilter-domains.srs")
	if err := os.WriteFile(dst, corruptFakeHeader, 0644); err != nil {
		t.Fatalf("seed corrupt cache: %v", err)
	}

	specs := []RuleSetSpec{
		{Tag: RuleSetRefilterDomains, FileName: "refilter-domains.srs", URL: srv.URL + "/list.srs", Mode: "ru-blocked"},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if st := RuleSetsStatus(dataDir); st.Ready != 0 {
		t.Fatalf("RuleSetsStatus reported Ready=%d for corrupt SRS file, want 0", st.Ready)
	}
	if avail := AvailableRuleSets(dataDir); len(avail) != 0 {
		t.Fatalf("AvailableRuleSets accepted corrupt SRS file: %+v", avail)
	}

	serveCorrupt.Store(true)
	sumFail := ensureRuleSetsWithSpecs(ctx, dataDir, "", false, specs)
	if sumFail.Ready != 0 || sumFail.Updated != 0 || sumFail.UpdatedAt != "" || sumFail.Files[0].Error == "" {
		t.Fatalf("expected failed repair of corrupt cache (ready=0, updated=0, updatedAt='', error!=empty), got %+v", sumFail)
	}

	serveCorrupt.Store(false)
	hits.Store(0)
	sum := ensureRuleSetsWithSpecs(ctx, dataDir, "", false, specs)
	if sum.Ready != 1 || sum.Updated != 1 || hits.Load() != 1 {
		t.Fatalf("expected corrupt cache to trigger re-download (ready=1, updated=1, hits=1), got ready=%d updated=%d hits=%d files=%+v",
			sum.Ready, sum.Updated, hits.Load(), sum.Files)
	}
	if !IsValidSRSFile(dst) {
		t.Fatalf("repaired SRS file failed IsValidSRSFile")
	}

	serveCorrupt.Store(true)
	sum2 := ensureRuleSetsWithSpecs(ctx, dataDir, "", true, specs)
	if sum2.Ready != 1 || sum2.Updated != 0 || sum2.Files[0].Error == "" || !sum2.Files[0].Cached {
		t.Fatalf("expected valid cache preserved on corrupt upstream (ready=1, updated=0, cached=true, error!=empty), got %+v", sum2)
	}
	gotBytes, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read preserved cache: %v", err)
	}
	if !bytes.Equal(gotBytes, valid) {
		t.Fatalf("working cached SRS was overwritten by corrupt upstream response")
	}
}

func TestEnsureRuleSets_MkdirErrorConcurrentAndRenameRetry(t *testing.T) {
	t.Run("mkdir-error-reported", func(t *testing.T) {
		tmp := t.TempDir()
		blocker := filepath.Join(tmp, "not-a-dir")
		if err := os.WriteFile(blocker, []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
		specs := []RuleSetSpec{
			{Tag: RuleSetRefilterDomains, FileName: "refilter-domains.srs", URL: "http://127.0.0.1:1/x.srs", Mode: "ru-blocked"},
		}
		sum := ensureRuleSetsWithSpecs(context.Background(), blocker, "", true, specs)
		if sum.Ready != 0 || len(sum.Files) != 1 || !strings.Contains(sum.Files[0].Error, "create rulesets dir") {
			t.Fatalf("expected mkdir error in summary, got %+v", sum)
		}
	})

	t.Run("concurrent-writes-leave-no-temp-files", func(t *testing.T) {
		valid := sampleValidSRSBytes(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(valid)
		}))
		defer srv.Close()

		dataDir := t.TempDir()
		specs := []RuleSetSpec{
			{Tag: RuleSetRefilterDomains, FileName: "refilter-domains.srs", URL: srv.URL + "/a.srs", Mode: "ru-blocked"},
		}
		var wg sync.WaitGroup
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sum := ensureRuleSetsWithSpecs(context.Background(), dataDir, "", true, specs)
				if sum.Ready != 1 {
					t.Errorf("expected Ready=1, got %+v", sum)
				}
			}()
		}
		wg.Wait()

		entries, err := os.ReadDir(RuleSetsDir(dataDir))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.Contains(e.Name(), ".tmp-") {
				t.Fatalf("leftover temp file found: %s", e.Name())
			}
		}
	})

	t.Run("rename-retry-and-preserves-cache-on-failure", func(t *testing.T) {
		origRename := renameFileFn
		t.Cleanup(func() { renameFileFn = origRename })

		dir := t.TempDir()
		dst := filepath.Join(dir, "cached.srs")
		origData := sampleValidSRSBytes(t)
		if err := os.WriteFile(dst, origData, 0644); err != nil {
			t.Fatal(err)
		}

		var calls atomic.Int32
		renameFileFn = func(oldpath, newpath string) error {
			if calls.Add(1) <= 2 {
				return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: syscall.Errno(32)}
			}
			return os.Rename(oldpath, newpath)
		}
		newData := buildTestSRSBytes(t, C.RuleSetVersionCurrent, []option.HeadlessRule{
			{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultHeadlessRule{DomainSuffix: []string{"updated.example"}}},
		})
		if err := writeAtomicallyWithRetry(context.Background(), dst, newData); err != nil {
			t.Fatalf("expected transient sharing violation retry to succeed: %v", err)
		}
		if calls.Load() != 3 {
			t.Fatalf("expected 3 rename attempts, got %d", calls.Load())
		}
		got, err := os.ReadFile(dst)
		if err != nil || !bytes.Equal(got, newData) {
			t.Fatalf("expected updated data after retry, err=%v", err)
		}

		renameFileFn = func(oldpath, newpath string) error {
			return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: syscall.Errno(32)}
		}
		if err := writeAtomicallyWithRetry(context.Background(), dst, origData); err == nil {
			t.Fatal("expected permanent sharing violation to return error")
		}
		preserved, err := os.ReadFile(dst)
		if err != nil || !bytes.Equal(preserved, newData) {
			t.Fatalf("existing working cache must be preserved on rename failure, err=%v", err)
		}
	})
}

func TestEnsureRuleSets_CanceledCallerNotBlockedBySlowDownload(t *testing.T) {
	valid := sampleValidSRSBytes(t)
	started := make(chan struct{})
	release := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/slow.srs":
			select {
			case <-started:
			default:
				close(started)
			}
			select {
			case <-release:
				_, _ = w.Write(valid)
			case <-r.Context().Done():
			}
		case "/fast.srs":
			_, _ = w.Write(valid)
		default:
			http.NotFound(w, r)
		}
	}))
	dataDir1 := t.TempDir()
	slowSpecs := []RuleSetSpec{
		{Tag: RuleSetRefilterDomains, FileName: "refilter-domains.srs", URL: srv.URL + "/slow.srs", Mode: "ru-blocked"},
	}

	firstDone := make(chan RuleSetSummary, 1)
	go func() {
		firstDone <- ensureRuleSetsWithSpecs(context.Background(), dataDir1, "", true, slowSpecs)
	}()
	defer func() {
		close(release)
		<-firstDone
		srv.Close()
	}()

	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("first download did not reach server in time")
	}

	shortCtx, shortCancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer shortCancel()
	t0 := time.Now()
	sumCanceled := ensureRuleSetsWithSpecs(shortCtx, dataDir1, "", true, slowSpecs)
	elapsed := time.Since(t0)
	if elapsed > 600*time.Millisecond {
		t.Fatalf("second caller with 80ms timeout blocked behind slow download: elapsed=%v", elapsed)
	}
	if sumCanceled.Updated != 0 || len(sumCanceled.Files) != 1 || sumCanceled.Files[0].Error == "" {
		t.Fatalf("expected timeout/cancel error on second caller, got %+v", sumCanceled)
	}

	dataDir2 := t.TempDir()
	fastSpecs := []RuleSetSpec{
		{Tag: RuleSetRefilterDomains, FileName: "refilter-domains.srs", URL: srv.URL + "/fast.srs", Mode: "ru-blocked"},
	}
	t1 := time.Now()
	sumFast := ensureRuleSetsWithSpecs(context.Background(), dataDir2, "", true, fastSpecs)
	if time.Since(t1) > 600*time.Millisecond || sumFast.Ready != 1 || sumFast.Updated != 1 {
		t.Fatalf("fast caller blocked or failed while slow download active: elapsed=%v sum=%+v", time.Since(t1), sumFast)
	}

	select {
	case <-firstDone:
		t.Fatal("first download should still be blocked before release")
	default:
	}
}

func TestIsValidSRSFileCacheHitAndInvalidation(t *testing.T) {
	origValidate := validateSRSBytesFn
	var validateCalls atomic.Int32
	validateSRSBytesFn = func(data []byte) error {
		validateCalls.Add(1)
		return origValidate(data)
	}
	t.Cleanup(func() { validateSRSBytesFn = origValidate })

	dataDir := t.TempDir()
	rsDir := RuleSetsDir(dataDir)
	if err := os.MkdirAll(rsDir, 0755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(rsDir, "refilter-domains.srs")
	valid := sampleValidSRSBytes(t)
	if err := os.WriteFile(p, valid, 0644); err != nil {
		t.Fatal(err)
	}

	if !IsValidSRSFile(p) {
		t.Fatal("first IsValidSRSFile failed")
	}
	if got := validateCalls.Load(); got != 1 {
		t.Fatalf("expected 1 validation call on cold cache, got %d", got)
	}

	for i := 0; i < 3; i++ {
		if !IsValidSRSFile(p) {
			t.Fatal("cached IsValidSRSFile returned false")
		}
		if st := RuleSetsStatus(dataDir); st.Ready != 1 {
			t.Fatalf("RuleSetsStatus Ready=%d, want 1", st.Ready)
		}
	}
	if got := validateCalls.Load(); got != 1 {
		t.Fatalf("expected cache hits with 0 extra validations, got %d total calls", got)
	}

	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(p, future, future); err != nil {
		t.Fatal(err)
	}
	if !IsValidSRSFile(p) {
		t.Fatal("IsValidSRSFile after mtime bump failed")
	}
	if got := validateCalls.Load(); got != 2 {
		t.Fatalf("expected mtime change to invalidate cache (2 calls), got %d", got)
	}

	corrupt := append([]byte("SRS\x02"), bytes.Repeat([]byte("bad"), 12)...)
	if err := os.WriteFile(p, corrupt, 0644); err != nil {
		t.Fatal(err)
	}
	if IsValidSRSFile(p) {
		t.Fatal("expected size/content change to invalidate cache and reject corrupt file")
	}
	if got := validateCalls.Load(); got != 3 {
		t.Fatalf("expected content/size change to trigger 3rd validation, got %d", got)
	}

	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if IsValidSRSFile(p) {
		t.Fatal("expected removed file to return false")
	}
}
