package audit

import (
	"encoding/csv"
	"fmt"
	"io"
	"strings"
	"time"
)

// Filter narrows List queries. Empty fields match everything; Denied is
// optional.
type Filter struct {
	Principal string
	HostID    string
	Phase     string
	Denied    *bool
	SinceMS   int64 // unix milli, 0 = no lower bound
	UntilMS   int64 // unix milli, 0 = no upper bound
}

// filterWhere builds the WHERE clause and args for audit queries.
func filterWhere(f Filter) (string, []any) {
	where, args := "1=1", []any{}
	add := func(col string, v any) {
		where += " AND " + col + " = ?"
		args = append(args, v)
	}
	if f.Principal != "" {
		add("principal", f.Principal)
	}
	if f.HostID != "" {
		add("host_id", f.HostID)
	}
	if f.Phase != "" {
		add("phase", f.Phase)
	}
	if f.Denied != nil {
		add("denied", boolInt(*f.Denied))
	}
	if f.SinceMS > 0 {
		where += " AND ts >= ?"
		args = append(args, f.SinceMS)
	}
	if f.UntilMS > 0 {
		where += " AND ts <= ?"
		args = append(args, f.UntilMS)
	}
	return where, args
}

// List returns audit rows matching f (newest first) with the total match
// count for pagination.
func (s *Store) List(f Filter, limit, offset int) ([]Record, int, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	if offset < 0 {
		offset = 0
	}
	where, args := filterWhere(f)

	var total int
	countArgs := make([]any, len(args))
	copy(countArgs, args)
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM exec_audit WHERE `+where, countArgs...).Scan(&total); err != nil {
		return nil, 0, err
	}

	rows, err := s.db.Query(`SELECT ts, principal, host_id, address, mode,
		COALESCE(action,''), command, exit_code, timed_out, truncated, denied,
		COALESCE(reason,''), duration_ms, stdout_bytes, stderr_bytes,
		COALESCE(stdout,''), COALESCE(stderr,''), phase, session_id
		FROM exec_audit WHERE `+where+`
		ORDER BY id DESC LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []Record
	for rows.Next() {
		var (
			r          Record
			ts         int64
			to, tr, dn int
		)
		if err := rows.Scan(&ts, &r.Principal, &r.HostID, &r.Address, &r.Mode,
			&r.Action, &r.Command, &r.ExitCode, &to, &tr, &dn,
			&r.Reason, &r.DurationMs, &r.StdoutBytes, &r.StderrBytes,
			&r.Stdout, &r.Stderr, &r.Phase, &r.SessionID); err != nil {
			return nil, 0, err
		}
		r.Time = time.UnixMilli(ts)
		r.TimedOut = to != 0
		r.Truncated = tr != 0
		r.Denied = dn != 0
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// ExportCSV writes all audit rows matching f to w as CSV. Cells that could
// be interpreted as spreadsheet formulas are neutralized with a leading
// quote. It returns the number of data rows written.
//
// Pages are walked newest-first by row id (id < last), not by OFFSET: an
// OFFSET window would shift when rows arrive mid-export (skipping or
// repeating rows); with keyset paging the export simply covers the rows
// that existed at the start, and later rows belong to a later export.
func (s *Store) ExportCSV(w io.Writer, f Filter) (int, error) {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"ts", "principal", "host_id", "address", "mode",
		"action", "command", "exit_code", "timed_out", "truncated", "denied",
		"reason", "duration_ms", "phase", "session_id"}); err != nil {
		return 0, err
	}
	where, baseArgs := filterWhere(f)
	written, lastID := 0, int64(0)
	for {
		q := `SELECT id, ts, principal, host_id, address, mode,
			COALESCE(action,''), command, exit_code, timed_out, truncated, denied,
			COALESCE(reason,''), duration_ms, stdout_bytes, stderr_bytes,
			COALESCE(stdout,''), COALESCE(stderr,''), phase, session_id
			FROM exec_audit WHERE ` + where
		args := baseArgs
		if lastID > 0 {
			q += ` AND id < ?`
			args = append(append([]any{}, args...), lastID)
		}
		q += ` ORDER BY id DESC LIMIT 500`
		rows, err := s.db.Query(q, args...)
		if err != nil {
			return written, err
		}
		got := 0
		for rows.Next() {
			var (
				r          Record
				id, ts     int64
				to, tr, dn int
			)
			if err := rows.Scan(&id, &ts, &r.Principal, &r.HostID, &r.Address, &r.Mode,
				&r.Action, &r.Command, &r.ExitCode, &to, &tr, &dn,
				&r.Reason, &r.DurationMs, &r.StdoutBytes, &r.StderrBytes,
				&r.Stdout, &r.Stderr, &r.Phase, &r.SessionID); err != nil {
				rows.Close()
				return written, err
			}
			r.Time = time.UnixMilli(ts)
			r.TimedOut = to != 0
			r.Truncated = tr != 0
			r.Denied = dn != 0
			row := []string{
				r.Time.UTC().Format(time.RFC3339), r.Principal, r.HostID,
				r.Address, r.Mode, r.Action, r.Command,
				fmt.Sprint(r.ExitCode), fmt.Sprint(r.TimedOut), fmt.Sprint(r.Truncated),
				fmt.Sprint(r.Denied), r.Reason, fmt.Sprint(r.DurationMs), r.Phase, r.SessionID,
			}
			if err := cw.Write(sanitizeRow(row)); err != nil {
				rows.Close()
				return written, err
			}
			lastID = id
			written++
			got++
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return written, err
		}
		rows.Close()
		if got < 500 {
			break
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		return written, err
	}
	return written, nil
}

func sanitizeRow(row []string) []string {
	out := make([]string, len(row))
	for i, c := range row {
		out[i] = csvSafe(c)
	}
	return out
}

// csvSafe prefixes formula-injection-prone cells so spreadsheet apps treat
// them as text. Spreadsheets strip leading spaces before interpreting a cell
// as a formula, so leading whitespace is ignored for the check.
func csvSafe(s string) string {
	if s == "" {
		return s
	}
	t := strings.TrimLeft(s, " \t")
	if t != "" && strings.ContainsRune("=+-@", rune(t[0])) {
		return "'" + s
	}
	return s
}
