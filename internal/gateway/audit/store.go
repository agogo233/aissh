package audit

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS exec_audit (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	ts           INTEGER NOT NULL,
	principal    TEXT    NOT NULL,
	host_id      TEXT    NOT NULL,
	address      TEXT    NOT NULL DEFAULT '',
	mode         TEXT    NOT NULL DEFAULT '',
	action       TEXT,
	command      TEXT    NOT NULL DEFAULT '',
	exit_code    INTEGER NOT NULL DEFAULT -1,
	timed_out    INTEGER NOT NULL DEFAULT 0,
	truncated    INTEGER NOT NULL DEFAULT 0,
	denied       INTEGER NOT NULL DEFAULT 0,
	reason       TEXT,
	duration_ms  INTEGER NOT NULL DEFAULT 0,
	stdout_bytes INTEGER,
	stderr_bytes INTEGER,
	stdout       TEXT,
	stderr       TEXT,
	phase        TEXT NOT NULL DEFAULT 'final',
	session_id   TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS exec_idempotency (
	principal   TEXT NOT NULL,
	request_id  TEXT NOT NULL,
	session_id  TEXT NOT NULL,
	state       TEXT NOT NULL DEFAULT 'pending',
	result_json TEXT,
	created_at  INTEGER NOT NULL,
	PRIMARY KEY (principal, request_id)
);
CREATE INDEX IF NOT EXISTS idx_idem_created ON exec_idempotency(created_at);
`

// indexes are created after the column migration so they also apply to
// databases that predate a given column.
const indexes = `
CREATE INDEX IF NOT EXISTS idx_audit_ts ON exec_audit(ts);
CREATE INDEX IF NOT EXISTS idx_audit_principal ON exec_audit(principal, ts);
CREATE INDEX IF NOT EXISTS idx_audit_session ON exec_audit(session_id);
`

// pruneInterval is how often old audit rows are removed while the gateway runs.
const pruneInterval = 24 * time.Hour

// idempotencyPruneInterval bounds how fast the idempotency table is kept
// under its TTLs at high request rates; it is decoupled from the audit
// retention prune above because pending claims expire within minutes.
const idempotencyPruneInterval = 10 * time.Minute

// idempotencyPendingTTL bounds how long a dead pending claim is kept before
// its slot is pruned; idempotencyFinalTTL bounds how long a completed result
// stays available for replay — after it, a retry of the same request id is
// a new request and re-executes the command. idempotencyReclaimAfter is how
// long a pending claim may block retries before a crashed claimant's slot
// can be taken over.
const (
	idempotencyPendingTTL   = 15 * time.Minute
	idempotencyFinalTTL     = 24 * time.Hour
	idempotencyReclaimAfter = 6 * time.Minute
)

// IdemState is the outcome of claiming an idempotency slot.
type IdemState int

const (
	// IdemOurs: the caller owns the slot (fresh claim or reclaim) and should
	// run the exec, then call FinalizeIdempotency.
	IdemOurs IdemState = iota
	// IdemInProgress: another exec with this request id is still running;
	// the caller should answer "request in progress".
	IdemInProgress
	// IdemFinal: a completed result is available and returned.
	IdemFinal
)

// IdemRecord is the cached outcome of one request id. When the store is
// opened with storeOutput disabled, the cache holds no stdout/stderr, so a
// replay returns the status but not the output.
type IdemRecord struct {
	Status    int    `json:"status"`
	Detail    string `json:"detail,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	Command   string `json:"command,omitempty"`
	ExitCode  int    `json:"exit_code"`
	Stdout    string `json:"stdout,omitempty"`
	Stderr    string `json:"stderr,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	TimedOut  bool   `json:"timed_out,omitempty"`
}

// Record is one audit entry. Stdout/Stderr are only persisted when the store
// was opened with storeOutput enabled.
type Record struct {
	Time        time.Time `json:"ts"`
	SessionID   string    `json:"session_id"`
	Principal   string    `json:"principal"`
	HostID      string    `json:"host_id"`
	Address     string    `json:"address"`
	Mode        string    `json:"mode"`
	Action      string    `json:"action"`
	Command     string    `json:"command"`
	ExitCode    int       `json:"exit_code"`
	TimedOut    bool      `json:"timed_out"`
	Truncated   bool      `json:"truncated"`
	Denied      bool      `json:"denied"`
	Reason      string    `json:"reason"`
	DurationMs  int64     `json:"duration_ms"`
	StdoutBytes int64     `json:"stdout_bytes"`
	StderrBytes int64     `json:"stderr_bytes"`
	Stdout      string    `json:"stdout,omitempty"`
	Stderr      string    `json:"stderr,omitempty"`
	// Phase is "pending" or "final"; populated by FindSession/Latest.
	Phase string `json:"phase"`
}

// Store persists audit records to SQLite. Records are written inline before
// the exec response is returned; a write error is reported so a successful
// exec is never left without an audit entry.
type Store struct {
	db          *sql.DB
	closeOnce   sync.Once
	closeErr    error
	storeOutput bool
	retention   int
	stopPrune   chan struct{}
	pruneDone   chan struct{}
}

// Open opens (and migrates) the SQLite audit database.
func Open(path string, storeOutput bool, retentionDays int) (*Store, error) {
	if path == "" {
		return nil, fmt.Errorf("audit db path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA synchronous=NORMAL;",
	} {
		if _, err := db.Exec(pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply %q: %w", pragma, err)
		}
	}
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate audit schema: %w", err)
	}
	// Databases created before two-phase audit need the column added in place.
	if _, err := db.Exec(`SELECT phase FROM exec_audit LIMIT 0`); err != nil {
		if _, err := db.Exec(`ALTER TABLE exec_audit ADD COLUMN phase TEXT NOT NULL DEFAULT 'final'`); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("add audit phase column: %w", err)
		}
	}
	if _, err := db.Exec(`SELECT session_id FROM exec_audit LIMIT 0`); err != nil {
		if _, err := db.Exec(`ALTER TABLE exec_audit ADD COLUMN session_id TEXT NOT NULL DEFAULT ''`); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("add audit session_id column: %w", err)
		}
	}
	if _, err := db.Exec(indexes); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("create audit indexes: %w", err)
	}

	s := &Store{
		db:          db,
		storeOutput: storeOutput,
		retention:   retentionDays,
		stopPrune:   make(chan struct{}),
		pruneDone:   make(chan struct{}),
	}
	go s.pruneLoop()
	if retentionDays > 0 {
		if err := s.prune(retentionDays); err != nil {
			log.Printf("audit: prune failed: %v", err)
		}
	}
	if err := s.pruneIdempotency(); err != nil {
		log.Printf("audit: idempotency prune failed: %v", err)
	}
	return s, nil
}

func (s *Store) pruneLoop() {
	defer close(s.pruneDone)
	pruneTicker := time.NewTicker(pruneInterval)
	defer pruneTicker.Stop()
	idemTicker := time.NewTicker(idempotencyPruneInterval)
	defer idemTicker.Stop()
	for {
		select {
		case <-pruneTicker.C:
			if s.retention > 0 {
				if err := s.prune(s.retention); err != nil {
					log.Printf("audit: prune failed: %v", err)
				}
			}
		case <-idemTicker.C:
			if err := s.pruneIdempotency(); err != nil {
				log.Printf("audit: idempotency prune failed: %v", err)
			}
		case <-s.stopPrune:
			return
		}
	}
}

// Record writes a final audit row inline and returns the insert error.
func (s *Store) Record(r Record) error {
	_, err := s.insert(r, "final")
	if err != nil {
		log.Printf("audit: insert failed for %s/%s: %v", r.Principal, r.HostID, err)
	}
	return err
}

// InsertPending writes a pre-execution row and returns its row id. If the
// process dies before Finalize, the row remains as evidence the exec started.
func (s *Store) InsertPending(r Record) (int64, error) {
	r.ExitCode = -1
	id, err := s.insert(r, "pending")
	if err != nil {
		log.Printf("audit: pending insert failed for %s/%s: %v", r.Principal, r.HostID, err)
	}
	return id, err
}

// Finalize fills a pending row with the exec result.
func (s *Store) Finalize(id int64, r Record) error {
	var stdout, stderr any
	if s.storeOutput {
		stdout = r.Stdout
		stderr = r.Stderr
	}
	res, err := s.db.Exec(`UPDATE exec_audit SET
		address=?, mode=?, action=?, command=?, exit_code=?, timed_out=?,
		truncated=?, denied=?, reason=?, duration_ms=?, stdout_bytes=?,
		stderr_bytes=?, stdout=?, stderr=?, phase='final'
		WHERE id=?`,
		r.Address, r.Mode, nullIfEmpty(r.Action), r.Command, r.ExitCode,
		boolInt(r.TimedOut), boolInt(r.Truncated), boolInt(r.Denied),
		nullIfEmpty(r.Reason), r.DurationMs, r.StdoutBytes, r.StderrBytes,
		stdout, stderr, id,
	)
	if err != nil {
		log.Printf("audit: finalize failed for id %d: %v", id, err)
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("audit: no pending row for id %d", id)
	}
	return nil
}

func (s *Store) insert(r Record, phase string) (int64, error) {
	var stdout, stderr any
	if s.storeOutput {
		stdout = r.Stdout
		stderr = r.Stderr
	}
	res, err := s.db.Exec(`INSERT INTO exec_audit
		(ts, principal, host_id, address, mode, action, command, exit_code,
		 timed_out, truncated, denied, reason, duration_ms,
		 stdout_bytes, stderr_bytes, stdout, stderr, phase, session_id)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.Time.UnixMilli(), r.Principal, r.HostID, r.Address, r.Mode,
		nullIfEmpty(r.Action), r.Command, r.ExitCode,
		boolInt(r.TimedOut), boolInt(r.Truncated), boolInt(r.Denied),
		nullIfEmpty(r.Reason), r.DurationMs,
		r.StdoutBytes, r.StderrBytes, stdout, stderr, phase, r.SessionID,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// FindSession returns the most recent audit row for a session id.
func (s *Store) FindSession(sessionID string) (*Record, bool) {
	var (
		r          Record
		ts         int64
		to, tr, dn int
		ph         string
	)
	err := s.db.QueryRow(`SELECT ts, principal, host_id, address, mode,
		COALESCE(action,''), command,
		exit_code, timed_out, truncated, denied,
		COALESCE(reason,''), duration_ms,
		stdout_bytes, stderr_bytes,
		COALESCE(stdout,''), COALESCE(stderr,''), phase, session_id
		FROM exec_audit WHERE session_id = ? ORDER BY id DESC LIMIT 1`, sessionID).
		Scan(&ts, &r.Principal, &r.HostID, &r.Address, &r.Mode, &r.Action, &r.Command,
			&r.ExitCode, &to, &tr, &dn,
			&r.Reason, &r.DurationMs,
			&r.StdoutBytes, &r.StderrBytes,
			&r.Stdout, &r.Stderr, &ph, &r.SessionID)
	if err != nil {
		return nil, false
	}
	r.Time = time.UnixMilli(ts)
	r.TimedOut = to != 0
	r.Truncated = tr != 0
	r.Denied = dn != 0
	r.Phase = ph
	return &r, true
}

// Latest returns the most recently inserted audit row, if any.
func (s *Store) Latest() (*Record, bool) {
	var (
		r          Record
		ts         int64
		to, tr, dn int
	)
	err := s.db.QueryRow(`SELECT ts, principal, host_id, address, mode,
		COALESCE(action,''), command, exit_code, timed_out, truncated, denied,
		COALESCE(reason,''), duration_ms, stdout_bytes, stderr_bytes,
		COALESCE(stdout,''), COALESCE(stderr,''), phase, session_id
		FROM exec_audit ORDER BY id DESC LIMIT 1`).
		Scan(&ts, &r.Principal, &r.HostID, &r.Address, &r.Mode, &r.Action, &r.Command,
			&r.ExitCode, &to, &tr, &dn, &r.Reason, &r.DurationMs,
			&r.StdoutBytes, &r.StderrBytes, &r.Stdout, &r.Stderr, &r.Phase, &r.SessionID)
	if err != nil {
		return nil, false
	}
	r.Time = time.UnixMilli(ts)
	r.TimedOut = to != 0
	r.Truncated = tr != 0
	r.Denied = dn != 0
	return &r, true
}

// ClaimIdempotency claims the (principal, requestID) slot for this session.
// It returns IdemOurs when the caller should execute, IdemInProgress when a
// live exec still owns the slot, or IdemFinal with the cached outcome. An
// error means the claim itself failed and the caller must not execute.
func (s *Store) ClaimIdempotency(principal, requestID, sessionID string) (IdemState, *IdemRecord, error) {
	now := time.Now().UnixMilli()
	if _, err := s.db.Exec(`INSERT OR IGNORE INTO exec_idempotency
		(principal, request_id, session_id, state, created_at) VALUES (?,?,?,'pending',?)`,
		principal, requestID, sessionID, now); err != nil {
		return 0, nil, fmt.Errorf("idempotency claim insert: %w", err)
	}
	var (
		session string
		state   string
		result  sql.NullString
		created int64
	)
	if err := s.db.QueryRow(`SELECT session_id, state, result_json, created_at
		FROM exec_idempotency WHERE principal = ? AND request_id = ?`, principal, requestID).
		Scan(&session, &state, &result, &created); err != nil {
		return 0, nil, fmt.Errorf("idempotency claim read: %w", err)
	}
	switch {
	case session == sessionID:
		return IdemOurs, nil, nil
	case state == "final":
		rec := new(IdemRecord)
		if result.Valid && result.String != "" {
			if err := json.Unmarshal([]byte(result.String), rec); err != nil {
				// Corrupted cache: report the inconsistent state instead of
				// pretending the request is still running.
				return IdemFinal, nil, nil
			}
		}
		return IdemFinal, rec, nil
	case time.Now().UnixMilli()-created > int64(idempotencyReclaimAfter.Milliseconds()):
		// The original claimant is gone (crashed); take over the slot. Only
		// the UPDATE that actually swaps the owner may proceed.
		res, err := s.db.Exec(`UPDATE exec_idempotency SET session_id = ?
			WHERE principal = ? AND request_id = ? AND state = 'pending' AND session_id = ?`,
			sessionID, principal, requestID, session)
		if err != nil {
			return 0, nil, fmt.Errorf("idempotency reclaim: %w", err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return IdemInProgress, nil, nil
		}
		return IdemOurs, nil, nil
	default:
		return IdemInProgress, nil, nil
	}
}

// FinalizeIdempotency stores the outcome of a claimed slot. Only the owning
// session may write the final result; a stale owner (e.g. after a reclaim)
// gets an error instead of clobbering the new outcome.
func (s *Store) FinalizeIdempotency(principal, requestID, sessionID string, rec *IdemRecord) error {
	if !s.storeOutput && rec != nil {
		// Keep the replay cache consistent with the store contract: outputs
		// are not persisted. The live caller already received the output.
		c := *rec
		c.Stdout, c.Stderr = "", ""
		rec = &c
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	res, err := s.db.Exec(`UPDATE exec_idempotency SET state = 'final', result_json = ?
		WHERE principal = ? AND request_id = ? AND session_id = ?`,
		string(data), principal, requestID, sessionID)
	if err != nil {
		return fmt.Errorf("idempotency finalize: %w", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("idempotency finalize: not the owning session for %s/%s", principal, requestID)
	}
	return nil
}

// ReleaseIdempotency discards the owning session's pending claim so a later
// retry can start fresh. It is used when the request is rejected before exec
// (e.g. a transient 429) and the outcome must not be replayed.
func (s *Store) ReleaseIdempotency(principal, requestID, sessionID string) error {
	_, err := s.db.Exec(`DELETE FROM exec_idempotency
		WHERE principal = ? AND request_id = ? AND session_id = ? AND state = 'pending'`,
		principal, requestID, sessionID)
	if err != nil {
		log.Printf("audit: idempotency release failed: %v", err)
	}
	return err
}

func (s *Store) pruneIdempotency() error {
	for _, q := range []struct {
		state string
		ttl   time.Duration
	}{
		{"pending", idempotencyPendingTTL},
		{"final", idempotencyFinalTTL},
	} {
		cutoff := time.Now().Add(-q.ttl).UnixMilli()
		if _, err := s.db.Exec(`DELETE FROM exec_idempotency
			WHERE state = ? AND created_at < ?`, q.state, cutoff); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) prune(retentionDays int) error {
	cutoff := time.Now().AddDate(0, 0, -retentionDays).UnixMilli()
	for {
		res, err := s.db.Exec(`DELETE FROM exec_audit
			WHERE id IN (SELECT id FROM exec_audit WHERE ts < ? LIMIT 1000)`, cutoff)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n < 1000 {
			return nil
		}
	}
}

// Close stops the prune loop and closes the database. It is idempotent.
func (s *Store) Close() error {
	s.closeOnce.Do(func() {
		close(s.stopPrune)
		<-s.pruneDone
		s.closeErr = s.db.Close()
	})
	return s.closeErr
}

// Backup writes a consistent copy of the audit database to dst using
// SQLite's online backup. It is safe while the gateway keeps running and is
// the supported way to archive or migrate audit data. dst must be a file that
// does not exist yet, in a writable directory: SQLite fails otherwise
// ("output file already exists" / "unable to open database").
func (s *Store) Backup(dst string) error {
	_, err := s.db.Exec(`VACUUM INTO ?`, dst)
	if err != nil {
		return fmt.Errorf("audit backup: %w", err)
	}
	return nil
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
