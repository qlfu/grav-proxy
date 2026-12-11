package opencode

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

var lockoutDraftKeys = []string{
	"free-limit",
	"go-upsell",
	"free_usage_limit",
	"usage_limit",
	"quota_exceeded",
}

type CleanupResult struct {
	DraftsCleared   int64
	MessagesCleared int64
	InboxCleared    int64
	SessionsReset   int64
	Errors          []string
}

func userHomeDir() string {
	if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
		return h
	}
	return strings.TrimSpace(os.Getenv("USERPROFILE"))
}

func CandidateDraftsPaths() []string {
	var candidates []string
	appData := strings.TrimSpace(os.Getenv("APPDATA"))
	home := userHomeDir()
	if appData == "" && home != "" {
		appData = filepath.Join(home, "AppData", "Roaming")
	}
	if appData != "" {
		candidates = append(candidates, filepath.Join(appData, "ai.opencode.desktop", "drafts.sqlite"))
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		candidates = append(candidates, filepath.Join(xdg, "ai.opencode.desktop", "drafts.sqlite"))
	}
	if home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".config", "ai.opencode.desktop", "drafts.sqlite"),
			filepath.Join(home, ".local", "share", "opencode", "drafts.sqlite"),
		)
	}
	return existingRegularFiles(candidates)
}

func CandidateDBPaths() []string {
	if custom := strings.TrimSpace(os.Getenv("OPENCODE_DB")); custom != "" {
		return existingRegularFiles([]string{custom})
	}
	var candidates []string
	if xdgData := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); xdgData != "" {
		candidates = append(candidates, filepath.Join(xdgData, "opencode", "opencode.db"))
	}
	if home := userHomeDir(); home != "" {
		candidates = append(candidates, filepath.Join(home, ".local", "share", "opencode", "opencode.db"))
	}
	return existingRegularFiles(candidates)
}

func existingRegularFiles(paths []string) []string {
	seen := make(map[string]struct{}, len(paths))
	var out []string
	for _, p := range paths {
		clean := filepath.Clean(strings.TrimSpace(p))
		if clean == "" || clean == "." {
			continue
		}
		key := strings.ToLower(clean)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		st, err := os.Stat(clean)
		if err == nil && !st.IsDir() {
			out = append(out, clean)
		}
	}
	return out
}

func openSingleConnSQLite(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	// Keep one pooled connection so connection-level PRAGMA busy_timeout and wal_checkpoint stick cleanly.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA busy_timeout = 5000"); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func quoteIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

func listTables(db *sql.DB) (map[string]bool, error) {
	rows, err := db.Query("SELECT name FROM sqlite_master WHERE type = 'table'")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out[name] = true
	}
	return out, rows.Err()
}

func listColumns(db *sql.DB, table string) (map[string]bool, error) {
	rows, err := db.Query("PRAGMA table_info(" + quoteIdent(table) + ")")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		out[name] = true
	}
	return out, rows.Err()
}

func CleanDraftsFile(path string) (int64, error) {
	db, err := openSingleConnSQLite(path)
	if err != nil {
		return 0, err
	}
	defer db.Close()

	tables, err := listTables(db)
	if err != nil {
		return 0, err
	}
	if !tables["state"] {
		return 0, nil
	}
	cols, err := listColumns(db, "state")
	if err != nil {
		return 0, err
	}
	if !cols["key"] {
		return 0, nil
	}

	tx, err := db.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	placeholders := make([]string, len(lockoutDraftKeys))
	args := make([]any, len(lockoutDraftKeys))
	for i, k := range lockoutDraftKeys {
		placeholders[i] = "?"
		args[i] = k
	}
	res, err := tx.Exec("DELETE FROM state WHERE key IN ("+strings.Join(placeholders, ",")+")", args...)
	if err != nil {
		return 0, err
	}
	affected, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	_, _ = db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	return affected, nil
}

func CleanOpenCodeDBFile(path string) (messagesCleared, inboxCleared, sessionsReset int64, err error) {
	db, err := openSingleConnSQLite(path)
	if err != nil {
		return 0, 0, 0, err
	}
	defer db.Close()

	tables, err := listTables(db)
	if err != nil {
		return 0, 0, 0, err
	}

	var sessionTable string
	var sessionCols map[string]bool
	for _, cand := range []string{"session_v2", "session", "sessions"} {
		if !tables[cand] {
			continue
		}
		cols, cErr := listColumns(db, cand)
		if cErr == nil && cols["id"] {
			sessionTable = cand
			sessionCols = cols
			break
		}
	}

	var messageTable string
	var messageCols map[string]bool
	for _, cand := range []string{"session_message", "message", "messages"} {
		if !tables[cand] {
			continue
		}
		cols, cErr := listColumns(db, cand)
		if cErr == nil && cols["id"] && cols["session_id"] && cols["data"] {
			messageTable = cand
			messageCols = cols
			break
		}
	}
	if sessionTable == "" || messageTable == "" {
		return 0, 0, 0, nil
	}
	_ = messageCols

	type msgRow struct {
		id        string
		sessionID sql.NullString
		data      string
	}
	rows, err := db.Query("SELECT id, session_id, CAST(data AS TEXT) FROM " + quoteIdent(messageTable) + " WHERE CAST(data AS TEXT) LIKE '%provider.free-limit%'")
	if err != nil {
		return 0, 0, 0, err
	}
	var dirtyMsgs []msgRow
	for rows.Next() {
		var r msgRow
		if scanErr := rows.Scan(&r.id, &r.sessionID, &r.data); scanErr != nil {
			_ = rows.Close()
			return 0, 0, 0, scanErr
		}
		dirtyMsgs = append(dirtyMsgs, r)
	}
	if rErr := rows.Err(); rErr != nil {
		_ = rows.Close()
		return 0, 0, 0, rErr
	}
	_ = rows.Close()

	type inboxTarget struct {
		table  string
		rowIDs []int64
	}
	var inboxTargets []inboxTarget
	for _, qTable := range []string{"session_inbox", "session_pending"} {
		if !tables[qTable] {
			continue
		}
		cols, cErr := listColumns(db, qTable)
		if cErr != nil {
			continue
		}
		var dataCol string
		for _, candCol := range []string{"payload", "data"} {
			if cols[candCol] {
				dataCol = candCol
				break
			}
		}
		if dataCol == "" {
			continue
		}
		qRows, qErr := db.Query("SELECT rowid FROM " + quoteIdent(qTable) + " WHERE CAST(" + quoteIdent(dataCol) + " AS TEXT) LIKE '%provider.free-limit%'")
		if qErr != nil {
			continue
		}
		var ids []int64
		for qRows.Next() {
			var rid int64
			if qRows.Scan(&rid) == nil {
				ids = append(ids, rid)
			}
		}
		_ = qRows.Close()
		if len(ids) > 0 {
			inboxTargets = append(inboxTargets, inboxTarget{table: qTable, rowIDs: ids})
		}
	}

	tx, err := db.Begin()
	if err != nil {
		return 0, 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	updStmt, err := tx.Prepare("UPDATE " + quoteIdent(messageTable) + " SET data = ? WHERE id = ?")
	if err != nil {
		return 0, 0, 0, err
	}
	defer updStmt.Close()

	cleanedSessions := make(map[string]struct{})
	for _, r := range dirtyMsgs {
		cleanedJSON, ok := stripFreeLimitFromMessageJSON(r.data)
		if !ok {
			continue
		}
		if _, uErr := updStmt.Exec(cleanedJSON, r.id); uErr != nil {
			return 0, 0, 0, uErr
		}
		messagesCleared++
		if r.sessionID.Valid {
			if sid := strings.TrimSpace(r.sessionID.String); sid != "" {
				cleanedSessions[sid] = struct{}{}
			}
		}
	}

	for _, target := range inboxTargets {
		for _, rid := range target.rowIDs {
			res, dErr := tx.Exec("DELETE FROM "+quoteIdent(target.table)+" WHERE rowid = ?", rid)
			if dErr != nil {
				return 0, 0, 0, dErr
			}
			if n, _ := res.RowsAffected(); n > 0 {
				inboxCleared += n
			}
		}
	}

	if sessionCols["idle_outcome"] && len(cleanedSessions) > 0 {
		updSessStmt, pErr := tx.Prepare(
			"UPDATE " + quoteIdent(sessionTable) +
				" SET idle_outcome = 'succeeded' WHERE id = ? AND idle_outcome = 'failed'" +
				" AND NOT EXISTS (SELECT 1 FROM " + quoteIdent(messageTable) +
				" WHERE session_id = ? AND CAST(data AS TEXT) LIKE '%provider.free-limit%')",
		)
		if pErr != nil {
			return 0, 0, 0, pErr
		}
		defer updSessStmt.Close()

		for sid := range cleanedSessions {
			res, sErr := updSessStmt.Exec(sid, sid)
			if sErr != nil {
				return 0, 0, 0, sErr
			}
			if n, _ := res.RowsAffected(); n > 0 {
				sessionsReset += n
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, 0, 0, err
	}
	_, _ = db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	return messagesCleared, inboxCleared, sessionsReset, nil
}

func stripFreeLimitFromMessageJSON(raw string) (string, bool) {
	var payload map[string]any
	if err := json.Unmarshal([]byte(raw), &payload); err != nil || payload == nil {
		return "", false
	}
	errMap, ok := payload["error"].(map[string]any)
	if !ok || errMap == nil {
		return "", false
	}
	errType, _ := errMap["type"].(string)
	if errType != "provider.free-limit" {
		return "", false
	}
	delete(payload, "error")
	if outcome, ok := payload["outcome"].(string); ok && outcome == "failed" {
		payload["outcome"] = "succeeded"
	}
	if finish, ok := payload["finish"].(string); ok && finish == "error" {
		payload["finish"] = "stop"
	}
	if _, hasContent := payload["content"]; !hasContent {
		payload["content"] = []any{}
	}
	out, err := json.Marshal(payload)
	if err != nil {
		return "", false
	}
	return string(out), true
}

func CleanState(draftsPaths, dbPaths []string) CleanupResult {
	var res CleanupResult
	for _, p := range draftsPaths {
		n, err := CleanDraftsFile(p)
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", filepath.Base(p), err))
			continue
		}
		res.DraftsCleared += n
	}
	for _, p := range dbPaths {
		msgs, inbox, sess, err := CleanOpenCodeDBFile(p)
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", filepath.Base(p), err))
			continue
		}
		res.MessagesCleared += msgs
		res.InboxCleared += inbox
		res.SessionsReset += sess
	}
	return res
}

func CleanDefaultState() CleanupResult {
	return CleanState(CandidateDraftsPaths(), CandidateDBPaths())
}
