package audit

import (
	"bytes"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRecordPersistsImmediately(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "audit.db"), false, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	s.Record(Record{
		Time:      time.Now(),
		Principal: "ai",
		HostID:    "web-01",
		Command:   "uptime",
		ExitCode:  0,
	})

	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM exec_audit WHERE principal = ?`, "ai").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("got %d records, want 1", n)
	}
}

func TestRecordErrorAndCloseIdempotent(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "audit.db"), false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Record(Record{Time: time.Now(), Principal: "ai", HostID: "web-01"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if err := s.Record(Record{Time: time.Now(), Principal: "ai", HostID: "web-01"}); err == nil {
		t.Fatal("Record after Close should fail")
	}
	if err := s.Record(Record{Time: time.Now(), Principal: "ai", HostID: "web-01"}); err == nil {
		t.Fatal("Record after Close should fail")
	}
}

func TestPruneOnlyDropsOldRows(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "audit.db"), false, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	s.Record(Record{Time: time.Now().AddDate(0, 0, -30), Principal: "old", HostID: "h"})
	s.Record(Record{Time: time.Now(), Principal: "new", HostID: "h"})

	if err := s.prune(7); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM exec_audit`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("got %d rows after prune, want 1", n)
	}
	var principal string
	if err := s.db.QueryRow(`SELECT principal FROM exec_audit`).Scan(&principal); err != nil {
		t.Fatal(err)
	}
	if principal != "new" {
		t.Fatalf("kept %q, want new", principal)
	}
}

func TestTwoPhasePendingAndFinalize(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "audit.db"), false, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	r := Record{Time: time.Now(), Principal: "ai", HostID: "web-01", Mode: "action", Command: "uptime"}
	id, err := s.InsertPending(r)
	if err != nil {
		t.Fatal(err)
	}
	if id <= 0 {
		t.Fatalf("invalid pending id %d", id)
	}
	var phase string
	var exitCode int
	if err := s.db.QueryRow(`SELECT phase, exit_code FROM exec_audit WHERE id = ?`, id).Scan(&phase, &exitCode); err != nil {
		t.Fatal(err)
	}
	if phase != "pending" || exitCode != -1 {
		t.Fatalf("got phase=%q exit=%d, want pending/-1", phase, exitCode)
	}

	r.ExitCode = 0
	r.DurationMs = 12
	r.Stdout = "ok"
	if err := s.Finalize(id, r); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`SELECT phase, exit_code, duration_ms FROM exec_audit WHERE id = ?`, id).Scan(&phase, &exitCode, &r.DurationMs); err != nil {
		t.Fatal(err)
	}
	if phase != "final" || exitCode != 0 || r.DurationMs != 12 {
		t.Fatalf("got phase=%q exit=%d duration=%d", phase, exitCode, r.DurationMs)
	}
}

func TestFinalizeUnknownRow(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "audit.db"), false, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Finalize(9999, Record{Time: time.Now()}); err == nil {
		t.Fatal("finalize of unknown row should fail")
	}
}

func TestOpenAddsPhaseColumnToOldDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE exec_audit (
		id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
		principal TEXT NOT NULL, host_id TEXT NOT NULL,
		address TEXT NOT NULL DEFAULT '', mode TEXT NOT NULL DEFAULT '',
		action TEXT, command TEXT NOT NULL DEFAULT '',
		exit_code INTEGER NOT NULL DEFAULT -1, timed_out INTEGER NOT NULL DEFAULT 0,
		truncated INTEGER NOT NULL DEFAULT 0, denied INTEGER NOT NULL DEFAULT 0,
		reason TEXT, duration_ms INTEGER NOT NULL DEFAULT 0,
		stdout_bytes INTEGER, stderr_bytes INTEGER, stdout TEXT, stderr TEXT)`)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(path, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Record(Record{Time: time.Now(), Principal: "ai", HostID: "h"}); err != nil {
		t.Fatal(err)
	}
}

func TestCSVSafeguardsLeadingSpace(t *testing.T) {
	cases := map[string]string{
		"=HYPERLINK(\"x\")":  "'=HYPERLINK(\"x\")",
		" =HYPERLINK(\"x\")": "' =HYPERLINK(\"x\")",
		"\t+cmd":             "'" + "\t+cmd",
		"plain":              "plain",
		"":                   "",
	}
	for in, want := range cases {
		if got := csvSafe(in); got != want {
			t.Fatalf("csvSafe(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOpenStartsPruneLoop(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "audit.db"), false, 7)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.pruneDone:
		t.Fatal("prune loop stopped before Close")
	default:
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.pruneDone:
	default:
		t.Fatal("prune loop did not stop on Close")
	}
}

func TestIdempotencyClaimStates(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "audit.db"), false, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Fresh claim.
	if st, _, err := s.ClaimIdempotency("ai", "r1", "sess-A"); err != nil || st != IdemOurs {
		t.Fatalf("fresh claim = (%v, %v), want IdemOurs", st, err)
	}
	// Another session sees the slot as in progress while pending.
	if st, _, err := s.ClaimIdempotency("ai", "r1", "sess-B"); err != nil || st != IdemInProgress {
		t.Fatalf("concurrent claim = (%v, %v), want IdemInProgress", st, err)
	}
	// Finalize; the other session now gets the final result.
	rec := &IdemRecord{Status: 200, ExitCode: 0, Command: "uptime", Stdout: "ok"}
	if err := s.FinalizeIdempotency("ai", "r1", "sess-A", rec); err != nil {
		t.Fatal(err)
	}
	// A stale (non-owning) session cannot clobber the stored result.
	if err := s.FinalizeIdempotency("ai", "r1", "sess-Z", rec); err == nil {
		t.Fatal("finalize by a non-owning session must fail")
	}
	st, cached, err := s.ClaimIdempotency("ai", "r1", "sess-B")
	if err != nil || st != IdemFinal || cached == nil || cached.Status != 200 || cached.Stdout != "ok" {
		t.Fatalf("after finalize: (%v, %+v, %v)", st, cached, err)
	}

	// Release drops a pending claim so a later retry can re-claim.
	if st, _, err := s.ClaimIdempotency("ai", "r2", "sess-C"); err != nil || st != IdemOurs {
		t.Fatalf("r2 claim = (%v, %v), want IdemOurs", st, err)
	}
	if err := s.ReleaseIdempotency("ai", "r2", "sess-C"); err != nil {
		t.Fatal(err)
	}
	if st, _, err := s.ClaimIdempotency("ai", "r2", "sess-D"); err != nil || st != IdemOurs {
		t.Fatalf("re-claim after release = (%v, %v), want IdemOurs", st, err)
	}
}

func TestIdempotencyReclaimIsExclusive(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "audit.db"), false, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// Plant a stale pending row from a dead session.
	stale := time.Now().Add(-idempotencyReclaimAfter - time.Minute).UnixMilli()
	if _, err := s.db.Exec(`INSERT INTO exec_idempotency(principal, request_id, session_id, state, created_at)
		VALUES ('ai', 'r3', 'dead', 'pending', ?)`, stale); err != nil {
		t.Fatal(err)
	}
	// Two racers try to take over; exactly one may get IdemOurs.
	outcomes := make([]IdemState, 2)
	var wg sync.WaitGroup
	for i := range outcomes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			outcomes[i], _, _ = s.ClaimIdempotency("ai", "r3", string(rune('A'+i)))
		}(i)
	}
	wg.Wait()
	ours := 0
	for _, o := range outcomes {
		if o == IdemOurs {
			ours++
		}
	}
	if ours != 1 {
		t.Fatalf("reclaim racers: %d got IdemOurs, want exactly 1 (%v)", ours, outcomes)
	}
}

func TestIdempotencyPruneTTLs(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "audit.db"), false, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	now := time.Now().UnixMilli()
	// Stale pending claims and expired final results are pruned; a fresh
	// final result survives although it is older than the pending TTL.
	_, err = s.db.Exec(`INSERT INTO exec_idempotency(principal, request_id, session_id, state, created_at) VALUES
		('ai', 'old-p', 's', 'pending', ?),
		('ai', 'new-p', 's', 'pending', ?),
		('ai', 'old-f', 's', 'final', ?),
		('ai', 'new-f', 's', 'final', ?)`,
		now-int64(idempotencyPendingTTL.Milliseconds())-1000, now,
		now-int64(idempotencyFinalTTL.Milliseconds())-1000, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.pruneIdempotency(); err != nil {
		t.Fatal(err)
	}
	var nPending, nFinal int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM exec_idempotency WHERE state = 'pending'`).Scan(&nPending); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM exec_idempotency WHERE state = 'final'`).Scan(&nFinal); err != nil {
		t.Fatal(err)
	}
	if nPending != 1 || nFinal != 1 {
		t.Fatalf("after prune: pending=%d final=%d, want 1/1", nPending, nFinal)
	}
}

func TestFinalizeHonorsStoreOutput(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "audit.db"), false, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if st, _, err := s.ClaimIdempotency("ai", "r1", "sess-A"); err != nil || st != IdemOurs {
		t.Fatalf("claim = (%v, %v), want IdemOurs", st, err)
	}
	rec := &IdemRecord{Status: 200, ExitCode: 0, Stdout: "secret-out", Stderr: "secret-err"}
	if err := s.FinalizeIdempotency("ai", "r1", "sess-A", rec); err != nil {
		t.Fatal(err)
	}
	// The caller's record is not mutated; the live response is untouched.
	if rec.Stdout == "" {
		t.Fatal("finalize must not mutate the caller's record")
	}
	var raw string
	if err := s.db.QueryRow(`SELECT result_json FROM exec_idempotency
		WHERE principal = ? AND request_id = ?`, "ai", "r1").Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, "secret-out") || strings.Contains(raw, "secret-err") {
		t.Fatalf("replay cache stores output despite storeOutput=false: %s", raw)
	}
	st, cached, err := s.ClaimIdempotency("ai", "r1", "sess-B")
	if err != nil || st != IdemFinal || cached == nil {
		t.Fatalf("replay = (%v, %+v, %v), want IdemFinal", st, cached, err)
	}
	if cached.Stdout != "" || cached.Stderr != "" {
		t.Fatalf("replay carries output despite storeOutput=false: %q/%q", cached.Stdout, cached.Stderr)
	}
}

func TestBackupWritesConsistentCopy(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "audit.db"), false, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if err := s.Record(Record{Time: time.Now(), Principal: "ai", HostID: "web-01"}); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "backup.db")
	if err := s.Backup(dst); err != nil {
		t.Fatal(err)
	}

	// The backup must be a standalone, consistent copy with the same data,
	// and stay isolated from later writes to the source.
	if err := s.Record(Record{Time: time.Now(), Principal: "ai", HostID: "web-02"}); err != nil {
		t.Fatal(err)
	}
	other, err := Open(dst, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	var n int
	if err := other.db.QueryRow(`SELECT COUNT(*) FROM exec_audit`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("backup row count = %d, want 1", n)
	}
}

func TestExportCSVWritesAllRowsNewestFirst(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "audit.db"), false, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// More rows than one page (500) so the export must walk several pages.
	for i := 1; i <= 600; i++ {
		if err := s.Record(Record{Time: time.Now(), Principal: "ai", HostID: "web-01", Command: fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	n, err := s.ExportCSV(&buf, Filter{})
	if err != nil {
		t.Fatalf("ExportCSV: %v", err)
	}
	if n != 600 {
		t.Fatalf("export wrote %d rows, want 600", n)
	}
	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) != 601 {
		t.Fatalf("want 601 lines (header + 600 rows), got %d", len(lines))
	}
	// Newest first: the last inserted row (command 600) leads, the first
	// inserted row (command 1) ends the file.
	if !strings.Contains(lines[1], ",600,0") {
		t.Fatalf("first data row not newest: %q", lines[1])
	}
	if !strings.Contains(lines[600], ",1,0") {
		t.Fatalf("last data row not oldest: %q", lines[600])
	}
}
