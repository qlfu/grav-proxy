package opencode

import (
	"database/sql"
	"encoding/json"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func TestCleanDraftsFile(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "drafts.sqlite")

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`
		PRAGMA journal_mode = WAL;
		CREATE TABLE state (name TEXT NOT NULL, key TEXT NOT NULL, value TEXT, updated_at INTEGER);
		INSERT INTO state VALUES ('opencode.global.dat', 'free-limit', '{"resetAt":1795308414452}', 1);
		INSERT INTO state VALUES ('opencode.global.dat', 'go-upsell', '{"go_upsell_dont_show":1}', 1);
		INSERT INTO state VALUES ('opencode.global.dat', 'free_usage_limit', '{}', 1);
		INSERT INTO state VALUES ('opencode.global.dat', 'model', '{"user":[]}', 1);
	`)
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	_ = db.Close()

	n, err := CleanDraftsFile(dbPath)
	if err != nil {
		t.Fatalf("CleanDraftsFile failed: %v", err)
	}
	if n != 3 {
		t.Fatalf("expected 3 lockout rows deleted, got %d", n)
	}

	db, err = sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var remaining int
	if err := db.QueryRow("SELECT COUNT(*) FROM state").Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 1 {
		t.Fatalf("expected unrelated 'model' row preserved (count=1), got %d", remaining)
	}
}

func TestCleanOpenCodeDBFilePreservesHistoryAndClearsFreeLimit(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "opencode.db")

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`
		PRAGMA journal_mode = WAL;
		CREATE TABLE session_v2 (id TEXT PRIMARY KEY, idle_outcome TEXT);
		CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, type TEXT, data TEXT);
		CREATE TABLE session_inbox (id TEXT PRIMARY KEY, session_id TEXT, payload TEXT);
		INSERT INTO session_v2 VALUES ('ses_blocked', 'failed');
		INSERT INTO session_v2 VALUES ('ses_other_fail', 'failed');
		INSERT INTO session_message VALUES ('msg_user', 'ses_blocked', 'user', '{"text":"hello"}');
		INSERT INTO session_message VALUES ('msg_err_asst', 'ses_blocked', 'assistant', '{"agent":"build","content":[],"finish":"error","error":{"type":"provider.free-limit","status":429}}');
		INSERT INTO session_message VALUES ('msg_err_idle', 'ses_blocked', 'idle', '{"outcome":"failed","error":{"type":"provider.free-limit","status":429}}');
		INSERT INTO session_message VALUES ('msg_null_sid', NULL, 'idle', '{"outcome":"failed","error":{"type":"provider.free-limit","status":429}}');
		INSERT INTO session_message VALUES ('msg_other_err', 'ses_other_fail', 'assistant', '{"finish":"error","error":{"type":"provider.auth","status":401}}');
		INSERT INTO session_inbox VALUES ('inb_1', 'ses_blocked', '{"error":{"type":"provider.free-limit"}}');
		INSERT INTO session_inbox VALUES ('inb_2', 'ses_blocked', '{"msg":"keep-me"}');
	`)
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	_ = db.Close()

	msgs, inbox, sess, err := CleanOpenCodeDBFile(dbPath)
	if err != nil {
		t.Fatalf("CleanOpenCodeDBFile failed: %v", err)
	}
	if msgs != 3 || inbox != 1 || sess != 1 {
		t.Fatalf("unexpected cleanup counts: msgs=%d inbox=%d sess=%d", msgs, inbox, sess)
	}

	db, err = sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var blockedOutcome, otherOutcome string
	if err := db.QueryRow("SELECT idle_outcome FROM session_v2 WHERE id = 'ses_blocked'").Scan(&blockedOutcome); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow("SELECT idle_outcome FROM session_v2 WHERE id = 'ses_other_fail'").Scan(&otherOutcome); err != nil {
		t.Fatal(err)
	}
	if blockedOutcome != "succeeded" || otherOutcome != "failed" {
		t.Fatalf("unexpected idle_outcomes: blocked=%q other=%q", blockedOutcome, otherOutcome)
	}

	var rawAsst string
	if err := db.QueryRow("SELECT data FROM session_message WHERE id = 'msg_err_asst'").Scan(&rawAsst); err != nil {
		t.Fatal(err)
	}
	var asst map[string]any
	if err := json.Unmarshal([]byte(rawAsst), &asst); err != nil {
		t.Fatal(err)
	}
	if _, hasErr := asst["error"]; hasErr || asst["finish"] != "stop" {
		t.Fatalf("expected error stripped and finish=stop, got %s", rawAsst)
	}

	var rawOther string
	if err := db.QueryRow("SELECT data FROM session_message WHERE id = 'msg_other_err'").Scan(&rawOther); err != nil {
		t.Fatal(err)
	}
	if rawOther != `{"finish":"error","error":{"type":"provider.auth","status":401}}` {
		t.Fatalf("expected unrelated auth error untouched, got %s", rawOther)
	}

	var inboxCount int
	if err := db.QueryRow("SELECT COUNT(*) FROM session_inbox").Scan(&inboxCount); err != nil {
		t.Fatal(err)
	}
	if inboxCount != 1 {
		t.Fatalf("expected non-limit inbox row preserved, got count=%d", inboxCount)
	}
}
