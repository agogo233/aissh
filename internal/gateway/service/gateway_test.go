package service

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/agogo233/aissh/internal/gateway/audit"
	"github.com/agogo233/aissh/internal/gateway/config"
)

func boolPtr(b bool) *bool { return &b }

func testGateway(t *testing.T, mutate func(*config.Config)) (*Gateway, *config.Config, *audit.Store) {
	gw, snap, store, _ := buildTestGateway(t, mutate, false)
	return gw, snap, store
}

// testGatewayPath is testGateway plus the audit db path (for row-count checks).
func testGatewayPath(t *testing.T, mutate func(*config.Config)) (*Gateway, *config.Config, *audit.Store, string) {
	return buildTestGateway(t, mutate, false)
}

func buildTestGateway(t *testing.T, mutate func(*config.Config), storeOutput bool) (*Gateway, *config.Config, *audit.Store, string) {
	t.Helper()
	raw := &config.Config{
		HostKeyPolicy: "strict",
		Exec:          config.ExecConfig{Allow: true},
		Hosts: []config.Host{{
			ID: "web-01", Address: "127.0.0.1:1", User: "root",
			Auth:    config.AuthConfig{Type: "key", KeyFile: "/nonexistent/id_rsa"},
			HostKey: "SHA256:" + strings.Repeat("a", 53),
		}, {
			ID: "web-02", Address: "127.0.0.1:1", User: "root",
			Auth:    config.AuthConfig{Type: "key", KeyFile: "/nonexistent/id_rsa"},
			HostKey: "SHA256:" + strings.Repeat("b", 53),
		}},
		Principals: map[string]config.Principal{
			"ai": {Hosts: []string{"web-*"}, Actions: []string{"*"}},
			"ro": {Hosts: []string{"web-*"}, Actions: []string{"*"}, AllowWrite: boolPtr(false)},
		},
		Tokens: []config.Token{{Hash: "sha256:" + strings.Repeat("0", 64), Principal: "ai"}},
	}
	if mutate != nil {
		mutate(raw)
	}
	snap, err := config.Build(raw)
	if err != nil {
		t.Fatalf("config.Build: %v", err)
	}
	dbPath := filepath.Join(t.TempDir(), "audit.db")
	store, err := audit.Open(dbPath, storeOutput, 0)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return New(snap, store), snap, store, dbPath
}

func actions() []config.ExecAction {
	return []config.ExecAction{
		{Name: "uptime", Argv: []string{"uptime"}, ReadOnly: true},
		{Name: "touch_file", Argv: []string{"touch", "/tmp/marker"}},
	}
}

func TestReadOnlyGate(t *testing.T) {
	gw, snap, _ := testGateway(t, func(c *config.Config) { c.Exec.Actions = actions() })
	p := snap.Principals["ro"]
	ctx := context.Background()

	// A readOnly action passes the gate and proceeds to SSH (dial fails).
	if _, eerr := gw.Exec(ctx, "ro", &p, ExecRequest{HostID: "web-01", Mode: "action", Action: "uptime"}); eerr == nil || eerr.Status != 502 {
		t.Fatalf("read-only action: got %+v, want 502 dial failure", eerr)
	}
	// A write action is refused before any SSH activity.
	if _, eerr := gw.Exec(ctx, "ro", &p, ExecRequest{HostID: "web-01", Mode: "action", Action: "touch_file"}); eerr == nil || eerr.Status != 403 {
		t.Fatalf("write action: got %+v, want 403", eerr)
	}
	// A write-capable principal passes the same write action.
	pw := snap.Principals["ai"]
	if _, eerr := gw.Exec(ctx, "ai", &pw, ExecRequest{HostID: "web-01", Mode: "action", Action: "touch_file"}); eerr == nil || eerr.Status != 502 {
		t.Fatalf("write principal: got %+v, want 502 dial failure", eerr)
	}
}

func TestRawIsTreatedAsWrite(t *testing.T) {
	gw, snap, _ := testGateway(t, func(c *config.Config) {
		c.Exec.Actions = actions()
		c.Exec.AllowRaw = true
		v := c.Principals["ro"]
		v.AllowRaw = true
		c.Principals["ro"] = v
	})
	p := snap.Principals["ro"]
	_, eerr := gw.Exec(context.Background(), "ro", &p, ExecRequest{HostID: "web-01", Mode: "raw", Raw: "uptime"})
	if eerr == nil || eerr.Status != 403 || !strings.Contains(eerr.Reason, "write") {
		t.Fatalf("raw as write: got %+v, want 403 write refusal", eerr)
	}
}

func TestSessionIDIsAudited(t *testing.T) {
	gw, snap, store := testGateway(t, func(c *config.Config) { c.Exec.Actions = actions() })
	p := snap.Principals["ai"]
	_, eerr := gw.Exec(context.Background(), "ai", &p, ExecRequest{HostID: "web-01", Mode: "action", Action: "uptime"})
	if eerr == nil || eerr.Status != 502 {
		t.Fatalf("expected 502 dial failure, got %+v", eerr)
	}
	rec, ok := store.Latest()
	if !ok {
		t.Fatal("no audit record written")
	}
	if rec.SessionID == "" {
		t.Fatal("audit record has no session id")
	}
	found, ok := store.FindSession(rec.SessionID)
	if !ok {
		t.Fatalf("FindSession(%q) not found", rec.SessionID)
	}
	if found.Principal != "ai" || found.HostID != "web-01" || found.Command == "" {
		t.Fatalf("unexpected audited record: %+v", found)
	}
}

func TestTwoPhaseFinalizesOnFailure(t *testing.T) {
	gw, snap, store := testGateway(t, func(c *config.Config) {
		c.Exec.Actions = actions()
		c.Audit.TwoPhase = true
	})
	p := snap.Principals["ai"]
	if _, eerr := gw.Exec(context.Background(), "ai", &p, ExecRequest{HostID: "web-01", Mode: "action", Action: "uptime"}); eerr == nil || eerr.Status != 502 {
		t.Fatalf("expected 502, got %+v", eerr)
	}
	rec, ok := store.Latest()
	if !ok {
		t.Fatal("no audit record")
	}
	if rec.Phase != "final" || rec.ExitCode != -1 {
		t.Fatalf("record not finalized: %+v", rec)
	}
}

func TestQuotaGlobalAndPerHost(t *testing.T) {
	// Global cap: only one exec across all principals and hosts.
	gw, snap, _ := testGateway(t, func(c *config.Config) {
		c.Exec.MaxTotalConcurrent = 1
		c.Exec.Actions = actions()
	})
	p := snap.Principals["ai"]
	ro := snap.Principals["ro"]
	rel, ok := gw.acquireQuota("ai", &p, "web-01", snap)
	if !ok {
		t.Fatal("first acquire should succeed")
	}
	if _, ok := gw.acquireQuota("ro", &ro, "web-02", snap); ok {
		t.Fatal("global cap should block a second exec")
	}
	rel()
	rel2, ok := gw.acquireQuota("ai", &p, "web-01", snap)
	if !ok {
		t.Fatal("acquire after release should succeed")
	}
	rel2()
}

func TestQuotaPerHost(t *testing.T) {
	gw, snap, _ := testGateway(t, func(c *config.Config) {
		c.Exec.MaxHostConcurrent = 1
		c.Exec.Actions = actions()
	})
	p := snap.Principals["ai"]
	ro := snap.Principals["ro"]
	rel, ok := gw.acquireQuota("ai", &p, "web-01", snap)
	if !ok {
		t.Fatal("first host acquire should succeed")
	}
	if _, ok := gw.acquireQuota("ro", &ro, "web-01", snap); ok {
		t.Fatal("second exec on the same host should be blocked")
	}
	relRO, ok := gw.acquireQuota("ro", &ro, "web-02", snap)
	if !ok {
		t.Fatal("a different host must not be blocked by web-01's quota")
	}
	relRO()
	rel()
}

func TestQuotaRateLimit(t *testing.T) {
	gw, snap, _ := testGateway(t, func(c *config.Config) {
		c.Exec.Actions = actions()
		ai := c.Principals["ai"]
		ai.RatePerMinute = 1
		c.Principals["ai"] = ai
	})
	p := snap.Principals["ai"]
	rel, ok := gw.acquireQuota("ai", &p, "web-01", snap)
	if !ok {
		t.Fatal("first request within burst should pass")
	}
	if _, ok := gw.acquireQuota("ai", &p, "web-01", snap); ok {
		t.Fatal("second request should hit the rate limit")
	}
	rel()
}

func TestReloadSwapsConfigWithoutDeadlock(t *testing.T) {
	rawA := baseServiceRaw("alpha", "ai")
	rawB := baseServiceRaw("beta", "ai")
	snapA, err := config.Build(rawA)
	if err != nil {
		t.Fatal(err)
	}
	snapB, err := config.Build(rawB)
	if err != nil {
		t.Fatal(err)
	}
	store, err := audit.Open(filepath.Join(t.TempDir(), "audit.db"), false, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	gw := New(snapA, store)
	pA := snapA.Principals["ai"]
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 20000; i++ {
			gw.Authenticate("token")
			gw.ListHosts(&pA)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			gw.Reload(snapA)
			gw.Reload(snapB)
		}
	}()
	wg.Wait()

	if gw.Config() != snapA && gw.Config() != snapB {
		t.Fatal("published config is not one of the built snapshots")
	}
}

func TestReloadAppliesNewQuotaLimits(t *testing.T) {
	// Start permissive (host cap 5), hold two slots on web-01, then reload
	// a tighter cap (1): the new cap must take effect without a cache clear.
	build := func(hostCap int) *config.Config {
		raw := &config.Config{
			HostKeyPolicy: "strict",
			Exec:          config.ExecConfig{Allow: true, MaxHostConcurrent: hostCap},
			Hosts: []config.Host{{
				ID: "web-01", Address: "127.0.0.1:1", User: "root",
				Auth:    config.AuthConfig{Type: "key", KeyFile: "/nonexistent"},
				HostKey: "SHA256:" + strings.Repeat("a", 53),
			}},
			Principals: map[string]config.Principal{"ai": {Hosts: []string{"*"}, Actions: []string{"*"}}},
			Tokens:     []config.Token{{Hash: "sha256:" + strings.Repeat("0", 64), Principal: "ai"}},
		}
		snap, err := config.Build(raw)
		if err != nil {
			t.Fatalf("Build(cap=%d): %v", hostCap, err)
		}
		return snap
	}
	loose, tight := build(5), build(1)
	store, err := audit.Open(filepath.Join(t.TempDir(), "audit.db"), false, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	gw := New(loose, store)
	p := loose.Principals["ai"]

	gw.Reload(tight)
	// An in-flight request that holds the old snapshot may lazily reseed the
	// cleared quota cache with the old (looser) limits.
	relStale, okStale := gw.acquireQuota("ai", &p, "web-01", loose)
	if !okStale {
		t.Fatal("stale-snapshot acquire should succeed under the old cap")
	}
	// New-snapshot requests must apply the new cap even with a stale entry cached.
	relNew, okNew := gw.acquireQuota("ai", &p, "web-01", tight)
	if !okNew {
		t.Fatal("first new-snapshot acquire should succeed")
	}
	if _, ok := gw.acquireQuota("ai", &p, "web-01", tight); ok {
		t.Fatal("second new-snapshot exec must be blocked by the new cap")
	}
	relNew()
	relStale()
}

func baseServiceRaw(name string, principal string) *config.Config {
	return &config.Config{
		HostKeyPolicy: "strict",
		Exec:          config.ExecConfig{Allow: true},
		Hosts: []config.Host{{
			ID: name, Address: "127.0.0.1:1", User: "root",
			Auth:    config.AuthConfig{Type: "key", KeyFile: "/nonexistent"},
			HostKey: "SHA256:" + strings.Repeat("a", 53),
		}},
		Principals: map[string]config.Principal{
			principal: {Hosts: []string{"*"}, Actions: []string{"*"}},
		},
		Tokens: []config.Token{{Hash: "sha256:" + strings.Repeat("0", 64), Principal: principal}},
	}
}

func TestExecRejectsMalformedRequestID(t *testing.T) {
	gw, snap, _ := testGateway(t, func(c *config.Config) { c.Exec.Actions = actions() })
	p := snap.Principals["ai"]
	_, eerr := gw.Exec(context.Background(), "ai", &p, ExecRequest{
		HostID: "web-01", Mode: "action", Action: "uptime", RequestID: "bad id with spaces",
	})
	if eerr == nil || eerr.Status != 400 {
		t.Fatalf("malformed request_id: got %+v, want 400", eerr)
	}
}

// TestIdempotentReplayReExecutesNothing: a retried request id must replay the
// first outcome without re-executing the command (no new audit row) and
// without re-evaluating policy.
func TestIdempotentReplayReExecutesNothing(t *testing.T) {
	gw, snap, _, dbPath := testGatewayPath(t, func(c *config.Config) { c.Exec.Actions = actions() })
	p := snap.Principals["ai"]
	ctx := context.Background()
	req := ExecRequest{HostID: "web-01", Mode: "action", Action: "uptime", RequestID: "req-1"}

	// First run reaches SSH and fails (127.0.0.1:1 refuses) -> 502, cached.
	if _, eerr := gw.Exec(ctx, "ai", &p, req); eerr == nil || eerr.Status != 502 {
		t.Fatalf("first run: got %+v, want 502", eerr)
	}
	if n := countAuditRows(t, dbPath); n != 1 {
		t.Fatalf("want 1 audit row after first run, got %d", n)
	}

	// Retry replays the cached 502: no new audit row, no SSH attempt.
	if _, eerr := gw.Exec(ctx, "ai", &p, req); eerr == nil || eerr.Status != 502 || eerr.Reason != "ssh connection or execution failed" {
		t.Fatalf("replay: got %+v, want cached 502", eerr)
	}
	if n := countAuditRows(t, dbPath); n != 1 {
		t.Fatalf("replay must not add an audit row, got %d total", n)
	}

	// A different request id executes again.
	req2 := req
	req2.RequestID = "req-2"
	if _, eerr := gw.Exec(ctx, "ai", &p, req2); eerr == nil || eerr.Status != 502 {
		t.Fatalf("second id: got %+v, want 502", eerr)
	}
	if n := countAuditRows(t, dbPath); n != 2 {
		t.Fatalf("want 2 audit rows after second id, got %d", n)
	}
}

func countAuditRows(t *testing.T, path string) int {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM exec_audit`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestExecInProgressReturns409: a claim held by another session must yield a
// transient 409 that is NOT recorded as a policy denial.
func TestExecInProgressReturns409(t *testing.T) {
	gw, snap, store, _ := testGatewayPath(t, func(c *config.Config) { c.Exec.Actions = actions() })
	p := snap.Principals["ai"]
	if st, _, err := store.ClaimIdempotency("ai", "r1", "other-session"); err != nil || st != audit.IdemOurs {
		t.Fatalf("seed claim = (%v, %v)", st, err)
	}
	_, eerr := gw.Exec(context.Background(), "ai", &p, ExecRequest{HostID: "web-01", Mode: "action", Action: "uptime", RequestID: "r1"})
	if eerr == nil || eerr.Status != 409 {
		t.Fatalf("got %+v, want 409", eerr)
	}
	rec, ok := store.Latest()
	if !ok || rec.Denied {
		t.Fatalf("409 must not be recorded as a policy denial: %+v", rec)
	}
}

// TestExecQuotaFailureReleasesIdempotency: a transient 429 must not cache, so
// a later retry re-evaluates instead of replaying the 429.
func TestExecQuotaFailureReleasesIdempotency(t *testing.T) {
	gw, snap, store, _ := testGatewayPath(t, func(c *config.Config) {
		c.Exec.Actions = actions()
		c.Exec.MaxHostConcurrent = 1
	})
	p := snap.Principals["ai"]
	rel, ok := gw.acquireQuota("ai", &p, "web-01", snap)
	if !ok {
		t.Fatal("holder acquire should succeed")
	}
	defer rel()

	_, eerr := gw.Exec(context.Background(), "ai", &p, ExecRequest{HostID: "web-01", Mode: "action", Action: "uptime", RequestID: "r9"})
	if eerr == nil || eerr.Status != 429 {
		t.Fatalf("got %+v, want 429", eerr)
	}
	// The failed exec must have released its pending claim.
	if st, _, err := store.ClaimIdempotency("ai", "r9", "fresh"); err != nil || st != audit.IdemOurs {
		t.Fatalf("429 must release the claim: (%v, %v)", st, err)
	}
}

// TestExecReplaysCachedSuccess: a stored 200 result is returned without
// re-executing or writing new audit rows.
func TestExecReplaysCachedSuccess(t *testing.T) {
	// storeOutput enabled so the cached record keeps its stdout.
	gw, snap, store, _ := buildTestGateway(t, func(c *config.Config) { c.Exec.Actions = actions() }, true)
	p := snap.Principals["ai"]
	if st, _, err := store.ClaimIdempotency("ai", "r1", "seed"); err != nil || st != audit.IdemOurs {
		t.Fatalf("seed claim = (%v, %v)", st, err)
	}
	if err := store.FinalizeIdempotency("ai", "r1", "seed", &audit.IdemRecord{
		Status: 200, ExitCode: 0, Command: "uptime", Stdout: "up 1 day", SessionID: "seed-session",
	}); err != nil {
		t.Fatal(err)
	}
	resp, eerr := gw.Exec(context.Background(), "ai", &p, ExecRequest{HostID: "web-01", Mode: "action", Action: "uptime", RequestID: "r1"})
	if eerr != nil {
		t.Fatalf("cached replay must succeed, got %+v", eerr)
	}
	if resp.ExitCode != 0 || resp.Stdout != "up 1 day" || resp.SessionID != "seed-session" {
		t.Fatalf("unexpected replay: %+v", resp)
	}
	if rec, ok := store.Latest(); ok {
		t.Fatalf("replay must not write a new audit row: %+v", rec)
	}
}
