package audit

import (
	"path/filepath"
	"testing"
	"time"
)

func TestStatsTotalsAndSeries(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "audit.db"), false, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Empty store: all zeros, no crash on NULL sums.
	st, err := s.Stats(Filter{})
	if err != nil {
		t.Fatalf("Stats on empty store: %v", err)
	}
	if st.Totals.Total != 0 || len(st.Series) == 0 {
		t.Fatalf("empty stats: %+v / %d series points", st.Totals, len(st.Series))
	}

	now := time.Now().UnixMilli()
	recs := []Record{
		{Time: time.UnixMilli(now - 3*3600e3), Principal: "ai", HostID: "web-01", Action: "uptime",
			ExitCode: 0, DurationMs: 100},
		{Time: time.UnixMilli(now - 2*3600e3), Principal: "ai", HostID: "web-02", Action: "uptime",
			ExitCode: 1, DurationMs: 500},
		{Time: time.UnixMilli(now - 1*3600e3), Principal: "ops", HostID: "web-01", Action: "disk",
			Denied: true, Reason: "action not allowed"},
		{Time: time.UnixMilli(now - 1*3600e3), Principal: "ops", HostID: "web-01",
			TimedOut: true, ExitCode: -1, DurationMs: 60000},
	}
	for _, r := range recs {
		if err := s.Record(r); err != nil {
			t.Fatal(err)
		}
	}
	f := Filter{SinceMS: now - 24*3600e3, UntilMS: now}
	st, err = s.Stats(f)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	tot := st.Totals
	if tot.Total != 4 || tot.Denied != 1 || tot.Failed != 1 || tot.TimedOut != 1 {
		t.Fatalf("totals: %+v", tot)
	}
	if tot.P95Ms == 0 || tot.AvgMs == 0 {
		t.Fatalf("latency stats: %+v", tot)
	}
	// Hourly series over a 24h default range: zero-filled, newest first.
	if st.Bucket != "hour" || len(st.Series) == 0 {
		t.Fatalf("series: bucket=%s len=%d", st.Bucket, len(st.Series))
	}
	var exec, deny int
	for _, p := range st.Series {
		exec += p.Total - p.Denied
		deny += p.Denied
	}
	if exec != 3 || deny != 1 {
		t.Fatalf("series sums: exec=%d denied=%d (want 3/1)", exec, deny)
	}
	if st.Top.Principals[0].Key != "ai" || st.Top.Principals[0].Total != 2 {
		t.Fatalf("top principals: %+v", st.Top.Principals)
	}
	if len(st.Top.Reasons) != 1 || st.Top.Reasons[0].Key != "action not allowed" {
		t.Fatalf("top reasons: %+v", st.Top.Reasons)
	}

	// Wide range switches to day buckets.
	st2, err := s.Stats(Filter{SinceMS: now - 90*86400e3, UntilMS: now})
	if err != nil {
		t.Fatal(err)
	}
	if st2.Bucket != "day" {
		t.Fatalf("bucket for 90d range = %s, want day", st2.Bucket)
	}

	// Filters still narrow the aggregates.
	st3, err := s.Stats(Filter{Principal: "ai"})
	if err != nil {
		t.Fatal(err)
	}
	if st3.Totals.Total != 2 || st3.Top.Principals[0].Key != "ai" {
		t.Fatalf("principal-filtered stats: %+v", st3.Totals)
	}
}

func TestStatsP95EmptyStore(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "audit.db"), false, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Record(Record{Time: time.Now(), Principal: "ai", HostID: "h", DurationMs: 42}); err != nil {
		t.Fatal(err)
	}
	st, err := s.Stats(Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if st.Totals.P95Ms != 42 {
		t.Fatalf("single-row p95 = %d, want 42", st.Totals.P95Ms)
	}
}
