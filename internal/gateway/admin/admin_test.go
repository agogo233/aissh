package admin

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/agogo233/aissh/internal/gateway/audit"
	"github.com/agogo233/aissh/internal/gateway/configdb"
	"github.com/agogo233/aissh/internal/gateway/service"
)

const fixture = `
hostKeyPolicy: strict
exec:
  allow: true
  actions:
    - name: uptime
      argv: ["uptime"]
      readOnly: true
hosts:
  - id: web-01
    address: 10.0.0.5
    user: root
    auth: {type: key, keyFile: /keys/web-01}
    hostKey: "SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
principals:
  ai:
    hosts: ["web-*"]
    actions: ["*"]
tokens:
  - hash: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
    principal: ai
`

type rig struct {
	srv *Server
	db  *configdb.DB
	gw  *service.Gateway
}

func newRig(t *testing.T) *rig {
	t.Helper()
	tmp := t.TempDir()
	cdb, err := configdb.Open(tmp + "/config.db")
	if err != nil {
		t.Fatal(err)
	}
	yamlPath := tmp + "/config.yaml"
	if err := os.WriteFile(yamlPath, []byte(fixture), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cdb.ImportFromYAML(yamlPath, "seed"); err != nil {
		t.Fatalf("ImportFromYAML: %v", err)
	}
	snap, err := cdb.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	astore, err := audit.Open(tmp+"/audit.db", false, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { astore.Close(); cdb.Close() })
	gw := service.New(snap, astore)
	return &rig{
		srv: New(cdb, astore, gw, NewAuth("secret-admin-token", "")),
		db:  cdb,
		gw:  gw,
	}
}

func doReq(t *testing.T, r *rig, method, path, auth, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if auth != "" {
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rr := httptest.NewRecorder()
	r.srv.Handler().ServeHTTP(rr, req)
	return rr
}

func TestAdminAuth(t *testing.T) {
	r := newRig(t)
	if rr := doReq(t, r, "GET", "/v1/admin/ping", "", ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("missing token: %d", rr.Code)
	}
	if rr := doReq(t, r, "GET", "/v1/admin/ping", "nope", ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", rr.Code)
	}
	if rr := doReq(t, r, "GET", "/v1/admin/ping", "secret-admin-token", ""); rr.Code != http.StatusOK {
		t.Fatalf("good token: %d", rr.Code)
	}
}

func TestAdminHostCRUDReloadsGateway(t *testing.T) {
	r := newRig(t)
	const tok = "secret-admin-token"
	body := `{"id":"db-01","address":"10.1.1.1:22","user":"root","auth":{"type":"key","key_file":"/keys/db"},"host_key":"SHA256:` + strings.Repeat("b", 53) + `"}`
	rr := doReq(t, r, "POST", "/v1/admin/hosts", tok, body)
	if rr.Code != http.StatusOK {
		t.Fatalf("upsert host: %d %s", rr.Code, rr.Body.String())
	}
	found := false
	for _, h := range r.gw.Config().Hosts {
		if h.ID == "db-01" {
			found = true
		}
	}
	if !found {
		t.Fatalf("gateway snapshot not reloaded with db-01")
	}
	rr = doReq(t, r, "DELETE", "/v1/admin/hosts/db-01", tok, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("delete host: %d %s", rr.Code, rr.Body.String())
	}
}

func TestAdminPrincipalGuardrail(t *testing.T) {
	r := newRig(t)
	const tok = "secret-admin-token"
	// The fixture has a single principal with one active token; deleting it
	// must be refused by the guardrails.
	if rr := doReq(t, r, "DELETE", "/v1/admin/principals/ai", tok, ""); rr.Code != http.StatusConflict {
		t.Fatalf("last principal delete: %d %s", rr.Code, rr.Body.String())
	}
	// Creating a second token must succeed and return the plaintext once.
	rr := doReq(t, r, "POST", "/v1/admin/tokens", tok, `{"principal":"ai","label":"ci"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("create token: %d %s", rr.Code, rr.Body.String())
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&out); err != nil || out.Token == "" {
		t.Fatalf("token body: %s", rr.Body.String())
	}
}

func TestAdminIfMatchConflict(t *testing.T) {
	r := newRig(t)
	const tok = "secret-admin-token"
	rr := doReq(t, r, "GET", "/v1/admin/hosts", tok, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("list hosts: %d", rr.Code)
	}
	var list struct {
		Hosts []struct {
			Updated int64 `json:"updated_at"`
		} `json:"hosts"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&list); err != nil || len(list.Hosts) == 0 {
		t.Fatalf("hosts list: %v", err)
	}
	stale := list.Hosts[0].Updated - 1
	body := `{"id":"web-01","address":"10.0.0.5:22","user":"root","auth":{"type":"key","key_file":"/keys/web-01"},"host_key":"SHA256:` + strings.Repeat("a", 53) + `"}`
	req := httptest.NewRequest("PUT", "/v1/admin/hosts/web-01", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("If-Match", fmt.Sprint(stale))
	rr2 := httptest.NewRecorder()
	r.srv.Handler().ServeHTTP(rr2, req)
	if rr2.Code != http.StatusConflict {
		t.Fatalf("stale If-Match: got %d %s, want 409", rr2.Code, rr2.Body.String())
	}
}

func TestAdminValidateRejectsBrokenCandidate(t *testing.T) {
	r := newRig(t)
	const tok = "secret-admin-token"
	// An action with an invalid param regex must be rejected by the dry-run.
	body := `{"action":{"name":"bad","argv":["x"],"params":{"p":{"regex":"[unclosed"}}}}`
	rr := doReq(t, r, "POST", "/v1/admin/validate", tok, body)
	if rr.Code != http.StatusOK {
		t.Fatalf("validate: %d", rr.Code)
	}
	var out struct {
		Valid bool `json:"valid"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out.Valid {
		t.Fatalf("expected invalid candidate, got %+v", out)
	}
}

func TestAdminAuditListAndExport(t *testing.T) {
	r := newRig(t)
	const tok = "secret-admin-token"
	rec := audit.Record{
		Time:      time.Now(),
		SessionID: "s1",
		Principal: "ai",
		HostID:    "web-01",
		Command:   "uptime",
		ExitCode:  0,
	}
	if err := r.srv.store.Record(rec); err != nil {
		t.Fatal(err)
	}
	rr := doReq(t, r, "GET", "/v1/admin/audit?principal=ai", tok, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("audit list: %d %s", rr.Code, rr.Body.String())
	}
	var out struct {
		Total   int            `json:"total"`
		Records []audit.Record `json:"records"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out.Total != 1 || len(out.Records) != 1 || out.Records[0].SessionID != "s1" {
		t.Fatalf("audit list: %+v", out)
	}
	rr = doReq(t, r, "GET", "/v1/admin/audit/export?principal=ai", tok, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("audit export: %d", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "session_id") {
		t.Fatalf("export missing header: %s", rr.Body.String())
	}

	// Time filters: a far-future since or a past until matches nothing.
	for _, q := range []string{
		"/v1/admin/audit?principal=ai&since=99999999999999",
		"/v1/admin/audit?principal=ai&until=1",
		"/v1/admin/audit/export?principal=ai&since=99999999999999",
	} {
		rr = doReq(t, r, http.MethodGet, q, tok, "")
		if rr.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", q, rr.Code, rr.Body.String())
		}
		if strings.Contains(rr.Body.String(), "s1") {
			t.Fatalf("%s ignored the time filter: %s", q, rr.Body.String())
		}
	}

	// Stats endpoint: 200 with totals and series (record is inside the
	// default 24h window).
	rr = doReq(t, r, "GET", "/v1/admin/audit/stats?principal=ai", tok, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("audit stats: %d %s", rr.Code, rr.Body.String())
	}
	body := rr.Body.String()
	for _, want := range []string{`"total":1`, `"series"`, `"bucket"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("audit stats missing %s: %s", want, body)
		}
	}
}

func TestAdminChangesLog(t *testing.T) {
	r := newRig(t)
	const tok = "secret-admin-token"
	body := `{"hosts":["web-*"],"actions":["uptime"]}`
	if rr := doReq(t, r, "POST", "/v1/admin/principals/ops", tok, body); rr.Code != http.StatusOK {
		t.Fatalf("upsert principal: %d %s", rr.Code, rr.Body.String())
	}
	rr := doReq(t, r, "GET", "/v1/admin/changes", tok, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("changes: %d", rr.Code)
	}
	data, _ := io.ReadAll(rr.Body)
	if !strings.Contains(string(data), `"entity":"principal"`) {
		t.Fatalf("changes missing principal entry: %s", data)
	}
}

func TestLimiterBoundedUnderIPFlood(t *testing.T) {
	l := newLimiter(20)
	// Flood with more distinct IPs than the eviction threshold; the per-IP
	// map must not grow without bound.
	for i := 0; i < 20000; i++ {
		l.allow(fmt.Sprintf("10.0.%d.%d", i/256, i%256))
	}
	l.mu.Lock()
	n := len(l.perIP)
	l.mu.Unlock()
	if n > 10000 {
		t.Fatalf("per-IP map grew to %d, want <= 10000", n)
	}
}

func TestLimiterFailsClosedWhenSaturated(t *testing.T) {
	l := newLimiter(20)
	l.cap = 3
	if !l.allow("1.1.1.1") || !l.allow("2.2.2.2") || !l.allow("3.3.3.3") {
		t.Fatal("tracked IPs should be allowed")
	}
	if l.allow("4.4.4.4") {
		t.Fatal("saturated limiter must reject new IPs (fail closed)")
	}
	// A reclaimed slot frees space for a new IP.
	l.perIP["1.1.1.1"].reset = time.Now().Add(-limiterWindow)
	if !l.allow("4.4.4.4") {
		t.Fatal("a reclaimed slot should accept a new IP again")
	}
}

func TestClientIPHonorsTrustedXFF(t *testing.T) {
	proxy := net.ParseIP("127.0.0.1")
	s := New(nil, nil, nil, nil)
	s.SetTrustedProxies([]net.IPNet{{IP: proxy, Mask: net.CIDRMask(32, 32)}})
	r := httptest.NewRequest("GET", "/v1/admin/ping", nil)
	r.RemoteAddr = "127.0.0.1:443"
	r.Header.Set("X-Forwarded-For", "9.9.9.9, 127.0.0.1")
	if got := s.clientIP(r); got != "9.9.9.9" {
		t.Fatalf("clientIP = %q, want 9.9.9.9", got)
	}
	// Without trusted proxies X-Forwarded-For is ignored.
	s2 := New(nil, nil, nil, nil)
	if got := s2.clientIP(r); got != "127.0.0.1" {
		t.Fatalf("clientIP without proxies = %q, want 127.0.0.1", got)
	}
	// A fully trusted chain falls back to the socket peer.
	r2 := httptest.NewRequest("GET", "/v1/admin/ping", nil)
	r2.RemoteAddr = "127.0.0.1:443"
	r2.Header.Set("X-Forwarded-For", "127.0.0.1")
	if got := s.clientIP(r2); got != "127.0.0.1" {
		t.Fatalf("all-trusted chain = %q, want socket peer", got)
	}
}

func TestWriteSavedShape(t *testing.T) {
	rr := httptest.NewRecorder()
	writeSaved(rr, map[string]any{"id": "web-01"}, "reload deferred: boom")
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	var out map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["status"] != "ok" || out["id"] != "web-01" {
		t.Fatalf("body = %v, want status=ok and id=web-01", out)
	}
	if !strings.Contains(fmt.Sprint(out["warning"]), "reload deferred") {
		t.Fatalf("warning = %v, want the deferred reload reason", out["warning"])
	}
}

func TestRevokeUnknownTokenIs404(t *testing.T) {
	r := newRig(t)
	// The fixture has one active token; create a second so the
	// last-token guard no longer shadows the not-found path.
	rr := doReq(t, r, "POST", "/v1/admin/tokens", "secret-admin-token", `{"principal":"ai"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("token create: status %d body %q", rr.Code, rr.Body.String())
	}
	rr = doReq(t, r, "DELETE", "/v1/admin/tokens/999", "secret-admin-token", "")
	if rr.Code != http.StatusNotFound {
		t.Fatalf("revoke unknown token: status %d body %q, want 404", rr.Code, rr.Body.String())
	}
}
