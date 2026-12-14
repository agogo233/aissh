package audit

import (
	"fmt"
	"time"
)

// SeriesPoint is one time bucket of the audit dashboard.
type SeriesPoint struct {
	TS     int64 `json:"ts"`
	Total  int   `json:"total"`
	Denied int   `json:"denied"`
}

// TopRow is a key with its occurrence count, for the top-N breakdowns.
type TopRow struct {
	Key   string `json:"key"`
	Total int    `json:"total"`
}

// Stats is the aggregate view of the audit records matching f.
type Stats struct {
	Totals struct {
		Total     int   `json:"total"`
		Denied    int   `json:"denied"`
		Failed    int   `json:"failed"` // executed, exit_code > 0
		TimedOut  int   `json:"timed_out"`
		Truncated int   `json:"truncated"`
		AvgMs     int64 `json:"avg_ms"`
		P95Ms     int64 `json:"p95_ms"`
	} `json:"totals"`
	// Bucket is "hour" or "day"; Series is newest-first, at most 400 points.
	Bucket string        `json:"bucket"`
	Series []SeriesPoint `json:"series"`
	Top    struct {
		Principals []TopRow `json:"principals"`
		Hosts      []TopRow `json:"hosts"`
		Actions    []TopRow `json:"actions"`
		Reasons    []TopRow `json:"reasons"`
	} `json:"top"`
}

// Stats aggregates the audit rows matching f. All aggregates share one
// time window: without explicit since/until it defaults to the last 24h,
// so the KPI cards and the chart never mix different ranges. List and
// export remain unbounded (or use their own filters).
func (s *Store) Stats(f Filter) (*Stats, error) {
	if f.UntilMS == 0 {
		f.UntilMS = time.Now().UnixMilli()
	}
	if f.SinceMS == 0 {
		f.SinceMS = f.UntilMS - 24*3600*1000
	}
	where, args := filterWhere(f)
	out := &Stats{}
	out.Series = []SeriesPoint{}

	var failed, denied, to, tr int
	var total int
	var avg float64
	err := s.db.QueryRow(
		`SELECT COUNT(*),
			COALESCE(SUM(denied),0),
			COALESCE(SUM(denied = 0 AND exit_code > 0),0),
			COALESCE(SUM(timed_out),0),
			COALESCE(SUM(truncated),0),
			COALESCE(AVG(CASE WHEN denied = 0 THEN duration_ms END), 0)
		 FROM exec_audit WHERE `+where, args...).
		Scan(&total, &denied, &failed, &to, &tr, &avg)
	if err != nil {
		return nil, fmt.Errorf("stats totals: %w", err)
	}
	out.Totals.Total = total
	out.Totals.Denied = denied
	out.Totals.Failed = failed
	out.Totals.TimedOut = to
	out.Totals.Truncated = tr
	out.Totals.AvgMs = int64(avg)
	if total >= 1 {
		// p95 over executed (non-denied) rows only, to match AvgMs.
		var execTotal int
		if err := s.db.QueryRow(
			`SELECT COUNT(*) FROM exec_audit WHERE `+where+` AND denied = 0`, args...).
			Scan(&execTotal); err != nil {
			return nil, fmt.Errorf("stats exec total: %w", err)
		}
		if execTotal >= 1 {
			offset := (execTotal * 95) / 100
			if offset > execTotal-1 {
				offset = execTotal - 1
			}
			pargs := make([]any, 0, len(args)+1)
			pargs = append(pargs, args...)
			pargs = append(pargs, offset)
			var p95 int64
			if err := s.db.QueryRow(
				`SELECT duration_ms FROM exec_audit WHERE `+where+
					` AND denied = 0 ORDER BY duration_ms LIMIT 1 OFFSET ?`,
				pargs...).Scan(&p95); err != nil {
				return nil, fmt.Errorf("stats p95: %w", err)
			}
			out.Totals.P95Ms = p95
		}
	}

	// Series: pick the bucket size from the effective range (always set here).
	since, until := f.SinceMS, f.UntilMS
	bucket := "hour"
	const msHour, msDay = int64(3600 * 1000), int64(86400 * 1000)
	if until-since > 48*msHour {
		bucket = "day"
	}
	div := msHour
	if bucket == "day" {
		div = msDay
	}
	out.Bucket = bucket
	if err := s.series(since, until, div, where, args, out); err != nil {
		return nil, err
	}

	for col, top := range map[string]*[]TopRow{
		"principal": &out.Top.Principals,
		"host_id":   &out.Top.Hosts,
	} {
		if err := s.top(col, "", where, args, top); err != nil {
			return nil, err
		}
	}
	if err := s.top("action", "", where, args, &out.Top.Actions); err != nil {
		return nil, err
	}
	// Rejection reasons only.
	if err := s.top("reason", "denied = 1", where, args, &out.Top.Reasons); err != nil {
		return nil, err
	}
	return out, nil
}

// series fills out.Series (newest first, ≤400 buckets, zero-filled within
// the range).
func (s *Store) series(since, until int64, div int64, where string, args []any, out *Stats) error {
	bucketOf := func(col string) string {
		if div == 86400*1000 {
			return col + "/86400000*86400000"
		}
		return col + "/3600000*3600000"
	}
	all := make([]any, 0, len(args)+2)
	all = append(all, since, until)
	all = append(all, args...)
	rows, err := s.db.Query(
		`SELECT `+bucketOf("ts")+` AS b, COUNT(*), SUM(denied)
		 FROM exec_audit WHERE ts >= ? AND ts <= ? AND (`+where+`)
		 GROUP BY b ORDER BY b DESC LIMIT 400`, all...)
	if err != nil {
		return fmt.Errorf("stats series: %w", err)
	}
	defer rows.Close()
	type acc struct {
		total, denied int
	}
	byBucket := map[int64]acc{}
	for rows.Next() {
		var b int64
		var a acc
		if err := rows.Scan(&b, &a.total, &a.denied); err != nil {
			return err
		}
		byBucket[b] = a
	}
	if err := rows.Err(); err != nil {
		return err
	}
	// Zero-fill the whole range (including the partial first bucket) so
	// the chart's x-axis is continuous.
	for b := until / div * div; b >= alignDown(since, div); b -= div {
		if len(out.Series) >= 400 {
			break
		}
		a := byBucket[b]
		out.Series = append(out.Series, SeriesPoint{TS: b, Total: a.total, Denied: a.denied})
	}
	return nil
}

// alignDown floors x to the previous multiple of div (div > 0).
func alignDown(x, div int64) int64 {
	return x - x%div
}

// top fills dst with the top-5 values of col, optionally gated by extra.
func (s *Store) top(col, extra, where string, args []any, dst *[]TopRow) error {
	q := `SELECT ` + col + `, COUNT(*) FROM exec_audit WHERE ` + where
	if extra != "" {
		q += ` AND ` + extra
	}
	q += ` AND ` + col + ` != '' GROUP BY ` + col + ` ORDER BY COUNT(*) DESC, ` + col + ` LIMIT 5`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return fmt.Errorf("stats top %s: %w", col, err)
	}
	defer rows.Close()
	out := []TopRow{}
	for rows.Next() {
		var row TopRow
		if err := rows.Scan(&row.Key, &row.Total); err != nil {
			return err
		}
		out = append(out, row)
	}
	*dst = out
	return rows.Err()
}
