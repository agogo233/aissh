// Package admin implements the read/write management plane for the gateway:
// authenticated CRUD over the config store, dry-run validation, audit and
// change log, and hot reload of the running snapshot.
package admin

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/agogo233/aissh/internal/gateway/audit"
	"github.com/agogo233/aissh/internal/gateway/config"
	"github.com/agogo233/aissh/internal/gateway/configdb"
	"github.com/agogo233/aissh/internal/gateway/service"
	"github.com/agogo233/aissh/web"
)

// Server is the admin HTTP API.
type Server struct {
	db      *configdb.DB
	store   *audit.Store
	gw      *service.Gateway
	auth    *Auth
	limiter *limiter
	proxies []net.IPNet
}

// New wires an admin server over the config/audit stores and gateway.
// The per-IP limiter allows a 20-request burst per minute on the unauthenticated
// path, which is ample for a browser UI and slow enough to blunt brute force.
func New(db *configdb.DB, store *audit.Store, gw *service.Gateway, auth *Auth) *Server {
	return &Server{
		db:      db,
		store:   store,
		gw:      gw,
		auth:    auth,
		limiter: newLimiter(20),
	}
}

// SetTrustedProxies enables X-Forwarded-For based client identification for
// traffic arriving via these proxies. Without it the limiter keys on the
// socket peer, which behind a reverse proxy is the proxy itself and would
// rate-limit all operators as one IP.
func (s *Server) SetTrustedProxies(nets []net.IPNet) { s.proxies = nets }

// clientIP is the source address for rate limiting. When trusted proxies are
// configured, the right-most untrusted X-Forwarded-For entry wins; otherwise
// the socket peer is used and X-Forwarded-For is ignored.
func (s *Server) clientIP(r *http.Request) string {
	peer, _, _ := net.SplitHostPort(r.RemoteAddr)
	if len(s.proxies) == 0 {
		return peer
	}
	hops := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop := strings.TrimSpace(hops[i])
		if hop == "" {
			continue
		}
		if !s.isTrusted(hop) {
			return hop
		}
	}
	return peer
}

func (s *Server) isTrusted(addr string) bool {
	ip := net.ParseIP(addr)
	if ip == nil {
		return false
	}
	for _, n := range s.proxies {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// Handler builds the admin mux. All routes require a valid admin credential
// on every request and are rate limited per source IP.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	wrap := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			ip := s.clientIP(r)
			if !s.limiter.allow(ip) {
				writeErr(w, http.StatusTooManyRequests, "rate limit exceeded")
				return
			}
			if !s.auth.OK(r) {
				writeErr(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			// Bound the request body: a credential holder should not be able to
			// exhaust memory with a multi-gigabyte JSON payload.
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			h(w, r)
		}
	}
	mux.HandleFunc("GET /v1/admin/ping", wrap(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}))
	mux.HandleFunc("POST /v1/admin/login", wrap(func(w http.ResponseWriter, r *http.Request) {
		// A per-request token check is enough; this endpoint just reports the
		// credential was accepted. No session is issued.
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}))
	s.hostRoutes(mux, wrap)
	s.principalRoutes(mux, wrap)
	s.tokenRoutes(mux, wrap)
	s.actionRoutes(mux, wrap)
	mux.HandleFunc("GET /v1/admin/settings", wrap(s.handleGetSettings))
	mux.HandleFunc("PUT /v1/admin/settings", wrap(s.handlePutSettings))
	mux.HandleFunc("POST /v1/admin/validate", wrap(s.handleValidate))
	mux.HandleFunc("GET /v1/admin/audit", wrap(s.handleAuditList))
	mux.HandleFunc("GET /v1/admin/audit/export", wrap(s.handleAuditExport))
	mux.HandleFunc("GET /v1/admin/audit/stats", wrap(s.handleAuditStats))
	mux.HandleFunc("GET /v1/admin/changes", wrap(s.handleChanges))
	// The embedded management UI. Static assets are unauthenticated (they
	// contain no data); every API call still requires the admin credential.
	mux.Handle("/", web.Handler())
	return mux
}

// reload rebuilds a validated snapshot from the config DB and swaps it into
// the running gateway. A broken config keeps the last good snapshot.
func (s *Server) reload(actor string) error {
	snap, err := s.db.Load()
	if err != nil {
		log.Printf("admin: %s left an invalid config; keeping previous snapshot: %v", actor, err)
		return err
	}
	s.gw.Reload(snap)
	return nil
}

func ifMatch(h http.Header) *int64 {
	v := h.Get("If-Match")
	if v == "" {
		return nil
	}
	var ts int64
	if _, err := fmt.Sscanf(v, "%d", &ts); err != nil || ts == 0 {
		return nil
	}
	return &ts
}

// --- hosts -----------------------------------------------------------------

func (s *Server) hostRoutes(mux *http.ServeMux, wrap func(http.HandlerFunc) http.HandlerFunc) {
	mux.HandleFunc("GET /v1/admin/hosts", wrap(s.handleListHosts))
	mux.HandleFunc("POST /v1/admin/hosts", wrap(s.handleUpsertHost))
	mux.HandleFunc("PUT /v1/admin/hosts/{id}", wrap(s.handleUpsertHost))
	mux.HandleFunc("DELETE /v1/admin/hosts/{id}", wrap(s.handleDeleteHost))
}

func (s *Server) handleListHosts(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.Hosts()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	type hostView struct {
		config.Host
		Updated int64 `json:"updated_at"`
	}
	out := make([]hostView, len(rows))
	for i, hr := range rows {
		out[i] = hostView{Host: hr.Host, Updated: hr.Updated}
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": out})
}

func (s *Server) handleUpsertHost(w http.ResponseWriter, r *http.Request) {
	var h config.Host
	if err := json.NewDecoder(r.Body).Decode(&h); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	id := r.PathValue("id")
	if id != "" {
		h.ID = id
	}
	if h.ID == "" {
		writeErr(w, http.StatusBadRequest, "host id is required")
		return
	}
	// Dry-run validate the candidate before persisting.
	if err := s.db.CheckMutation(func(c *config.Config) error {
		c.Hosts = replaceByID(c.Hosts, h)
		return nil
	}); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid host: "+err.Error())
		return
	}
	if err := s.db.UpsertHost(h, ifMatch(r.Header), "admin"); err != nil {
		writeConflictOr500(w, err)
		return
	}
	if err := s.reload("host upsert"); err != nil {
		writeSaved(w, map[string]any{"id": h.ID}, "reload deferred: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "id": h.ID})
}

func (s *Server) handleDeleteHost(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.db.DeleteHost(id, ifMatch(r.Header), "admin"); err != nil {
		writeConflictOr500(w, err)
		return
	}
	if err := s.reload("host delete"); err != nil {
		writeSaved(w, map[string]any{"id": id}, "reload deferred: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "id": id})
}

func replaceByID(hs []config.Host, h config.Host) []config.Host {
	out := make([]config.Host, 0, len(hs)+1)
	found := false
	for _, x := range hs {
		if x.ID == h.ID {
			out = append(out, h)
			found = true
			continue
		}
		out = append(out, x)
	}
	if !found {
		out = append(out, h)
	}
	return out
}

// --- principals -----------------------------------------------------------

func (s *Server) principalRoutes(mux *http.ServeMux, wrap func(http.HandlerFunc) http.HandlerFunc) {
	mux.HandleFunc("GET /v1/admin/principals", wrap(s.handleListPrincipals))
	mux.HandleFunc("PUT /v1/admin/principals/{name}", wrap(s.handleUpsertPrincipal))
	mux.HandleFunc("POST /v1/admin/principals/{name}", wrap(s.handleUpsertPrincipal))
	mux.HandleFunc("DELETE /v1/admin/principals/{name}", wrap(s.handleDeletePrincipal))
}

func (s *Server) handleListPrincipals(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.Principals()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	type pv struct {
		Name string `json:"name"`
		config.Principal
		Updated int64 `json:"updated_at"`
	}
	out := make([]pv, len(rows))
	for i, pr := range rows {
		out[i] = pv{Name: pr.Name, Principal: pr.P, Updated: pr.Updated}
	}
	writeJSON(w, http.StatusOK, map[string]any{"principals": out})
}

func (s *Server) handleUpsertPrincipal(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var p config.Principal
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	if name == "" {
		writeErr(w, http.StatusBadRequest, "principal name is required")
		return
	}
	if err := s.db.CheckMutation(func(c *config.Config) error {
		c.Principals[name] = p
		return nil
	}); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid principal: "+err.Error())
		return
	}
	if err := s.db.UpsertPrincipal(name, p, ifMatch(r.Header), "admin"); err != nil {
		writeConflictOr500(w, err)
		return
	}
	if err := s.reload("principal upsert"); err != nil {
		writeSaved(w, map[string]any{"name": name}, "reload deferred: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "name": name})
}

func (s *Server) handleDeletePrincipal(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := s.db.DeletePrincipal(name, "admin"); err != nil {
		writeConflictOr500(w, err)
		return
	}
	if err := s.reload("principal delete"); err != nil {
		writeSaved(w, map[string]any{"name": name}, "reload deferred: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "name": name})
}

// --- tokens ----------------------------------------------------------------

func (s *Server) tokenRoutes(mux *http.ServeMux, wrap func(http.HandlerFunc) http.HandlerFunc) {
	mux.HandleFunc("GET /v1/admin/tokens", wrap(s.handleListTokens))
	mux.HandleFunc("POST /v1/admin/tokens", wrap(s.handleCreateToken))
	mux.HandleFunc("DELETE /v1/admin/tokens/{id}", wrap(s.handleRevokeToken))
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	toks, err := s.db.Tokens()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": toks})
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Principal string `json:"principal"`
		Label     string `json:"label"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Principal == "" {
		writeErr(w, http.StatusBadRequest, "principal is required")
		return
	}
	plaintext, err := s.db.CreateToken(in.Principal, in.Label, "admin")
	if err != nil {
		writeConflictOr500(w, err)
		return
	}
	if err := s.reload("token create"); err != nil {
		log.Printf("admin: token create reload deferred: %v", err)
		writeSaved(w, map[string]any{"token": plaintext, "principal": in.Principal}, "reload deferred: "+err.Error())
		return
	}
	// The plaintext is returned exactly once; only its hash is stored.
	writeJSON(w, http.StatusOK, map[string]string{"token": plaintext, "principal": in.Principal})
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	var id int64
	if _, err := fmt.Sscanf(r.PathValue("id"), "%d", &id); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid token id")
		return
	}
	if err := s.db.RevokeToken(id, "admin"); err != nil {
		writeConflictOr500(w, err)
		return
	}
	if err := s.reload("token revoke"); err != nil {
		writeSaved(w, nil, "reload deferred: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// --- actions ---------------------------------------------------------------

func (s *Server) actionRoutes(mux *http.ServeMux, wrap func(http.HandlerFunc) http.HandlerFunc) {
	mux.HandleFunc("GET /v1/admin/actions", wrap(s.handleListActions))
	mux.HandleFunc("POST /v1/admin/actions", wrap(s.handleUpsertAction))
	mux.HandleFunc("PUT /v1/admin/actions/{name}", wrap(s.handleUpsertAction))
	mux.HandleFunc("DELETE /v1/admin/actions/{name}", wrap(s.handleDeleteAction))
}

func (s *Server) handleListActions(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.Actions()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	avs := make([]map[string]any, len(rows))
	for i, ar := range rows {
		avs[i] = map[string]any{"action": ar.Action, "updated_at": ar.Updated}
	}
	writeJSON(w, http.StatusOK, map[string]any{"actions": avs})
}

func (s *Server) handleUpsertAction(w http.ResponseWriter, r *http.Request) {
	var a config.ExecAction
	if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	name := r.PathValue("name")
	if name != "" {
		a.Name = name
	}
	if a.Name == "" {
		writeErr(w, http.StatusBadRequest, "action name is required")
		return
	}
	if err := s.db.CheckMutation(func(c *config.Config) error {
		c.Exec.Actions = replaceByName(c.Exec.Actions, a)
		return nil
	}); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid action: "+err.Error())
		return
	}
	if err := s.db.UpsertAction(a, "admin"); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.reload("action upsert"); err != nil {
		writeSaved(w, map[string]any{"name": a.Name}, "reload deferred: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "name": a.Name})
}

func (s *Server) handleDeleteAction(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := s.db.DeleteAction(name, "admin"); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.reload("action delete"); err != nil {
		writeSaved(w, map[string]any{"name": name}, "reload deferred: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "name": name})
}

func replaceByName(as []config.ExecAction, a config.ExecAction) []config.ExecAction {
	out := make([]config.ExecAction, 0, len(as)+1)
	found := false
	for _, x := range as {
		if x.Name == a.Name {
			out = append(out, a)
			found = true
			continue
		}
		out = append(out, x)
	}
	if !found {
		out = append(out, a)
	}
	return out
}

func removeByID(hs []config.Host, id string) []config.Host {
	out := hs[:0]
	for _, h := range hs {
		if h.ID != id {
			out = append(out, h)
		}
	}
	return out
}

func removeByName(as []config.ExecAction, name string) []config.ExecAction {
	out := as[:0]
	for _, a := range as {
		if a.Name != name {
			out = append(out, a)
		}
	}
	return out
}

// --- settings --------------------------------------------------------------

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	sm, err := s.db.Settings()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": sm})
}

func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	var updates map[string]string
	if err := json.NewDecoder(r.Body).Decode(&updates); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	if len(updates) == 0 {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}
	// Dry-run the whole candidate first so an invalid value is rejected with
	// 4xx and the store is never left half-updated.
	if err := s.db.CheckMutation(func(c *config.Config) error {
		return config.ApplySettings(c, updates)
	}); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid settings: "+err.Error())
		return
	}
	if err := s.db.SetSettings(updates, "admin"); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.reload("settings update"); err != nil {
		writeSaved(w, nil, "reload deferred: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// --- validate ---------------------------------------------------------------

func (s *Server) handleValidate(w http.ResponseWriter, r *http.Request) {
	// Dry-run: validate the current DB state, optionally with the caller's
	// candidate change applied in memory. Nothing is persisted.
	var cand struct {
		Host       *config.Host `json:"host"`
		DeleteHost *string      `json:"deleteHost"`
		Principal  *struct {
			Name string
			config.Principal
		} `json:"principal"`
		DeletePrincipal *string            `json:"deletePrincipal"`
		Action          *config.ExecAction `json:"action"`
		DeleteAction    *string            `json:"deleteAction"`
		Settings        map[string]string  `json:"settings"`
	}
	if err := json.NewDecoder(r.Body).Decode(&cand); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	err := s.db.CheckMutation(func(c *config.Config) error {
		if cand.Host != nil {
			c.Hosts = replaceByID(c.Hosts, *cand.Host)
		}
		if cand.DeleteHost != nil {
			c.Hosts = removeByID(c.Hosts, *cand.DeleteHost)
		}
		if cand.Principal != nil {
			c.Principals[cand.Principal.Name] = cand.Principal.Principal
		}
		if cand.DeletePrincipal != nil {
			delete(c.Principals, *cand.DeletePrincipal)
		}
		if cand.Action != nil {
			c.Exec.Actions = replaceByName(c.Exec.Actions, *cand.Action)
		}
		if cand.DeleteAction != nil {
			c.Exec.Actions = removeByName(c.Exec.Actions, *cand.DeleteAction)
		}
		if cand.Settings != nil {
			return config.ApplySettings(c, cand.Settings)
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"valid": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": true})
}

// --- audit / changes --------------------------------------------------------

// parseAuditFilter builds an audit filter from list/export query params.
// since/until are unix milliseconds; 0 (or absent) means unbounded.
func parseAuditFilter(q url.Values) audit.Filter {
	f := audit.Filter{
		Principal: q.Get("principal"),
		HostID:    q.Get("host_id"),
		Phase:     q.Get("phase"),
	}
	if d := q.Get("denied"); d != "" {
		b := d == "true"
		f.Denied = &b
	}
	for key, field := range map[string]*int64{"since": &f.SinceMS, "until": &f.UntilMS} {
		if v := q.Get(key); v != "" {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
				*field = n
			}
		}
	}
	return f
}

func (s *Server) handleAuditList(w http.ResponseWriter, r *http.Request) {
	f := parseAuditFilter(r.URL.Query())
	limit, offset := 50, 0
	if v := r.URL.Query().Get("limit"); v != "" {
		if _, err := fmt.Sscanf(v, "%d", &limit); err != nil {
			limit = 50
		}
	}
	if v := r.URL.Query().Get("offset"); v != "" {
		if _, err := fmt.Sscanf(v, "%d", &offset); err != nil {
			offset = 0
		}
	}
	recs, total, err := s.store.List(f, limit, offset)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"total": total, "records": recs})
}

func (s *Server) handleAuditExport(w http.ResponseWriter, r *http.Request) {
	// Export honours the same filters as the list view, so a download always
	// matches what the operator is looking at.
	f := parseAuditFilter(r.URL.Query())
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="audit.csv"`)
	if _, err := s.store.ExportCSV(w, f); err != nil {
		// Header may already be sent; just log.
		log.Printf("admin: audit export failed: %v", err)
	}
}

func (s *Server) handleAuditStats(w http.ResponseWriter, r *http.Request) {
	f := parseAuditFilter(r.URL.Query())
	st, err := s.store.Stats(f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleChanges(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		if _, err := fmt.Sscanf(v, "%d", &limit); err != nil {
			limit = 50
		}
	}
	changes, err := s.db.RecentChanges(limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"changes": changes})
}

// --- http helpers -----------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// writeSaved reports that the write was persisted even though the hot reload
// did not take effect; the client should surface the warning to the operator.
func writeSaved(w http.ResponseWriter, extra map[string]any, warn string) {
	body := map[string]any{"status": "ok", "warning": warn}
	for k, v := range extra {
		body[k] = v
	}
	writeJSON(w, http.StatusOK, body)
}

func writeConflictOr500(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, configdb.ErrConflict):
		writeErr(w, http.StatusConflict, "conflict: stale If-Match")
	case errors.Is(err, configdb.ErrLastPrincipal),
		errors.Is(err, configdb.ErrActiveTokens),
		errors.Is(err, configdb.ErrUnknownPrincipal),
		errors.Is(err, configdb.ErrLastToken):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, configdb.ErrTokenNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

// --- auth -------------------------------------------------------------------

// Auth validates the admin credential on each request.
type Auth struct {
	mu    sync.Mutex
	plain string // plaintext admin token, if configured
	hash  string // "sha256:<hex>", if configured
}

// NewAuth builds an admin authenticator. Provide either a plaintext token or a
// "sha256:<hex>" hash. The plaintext form is for local dev; prefer the hash.
func NewAuth(plain, hash string) *Auth {
	if plain != "" {
		sum := sha256.Sum256([]byte(plain))
		hash = "sha256:" + hex.EncodeToString(sum[:])
	}
	return &Auth{hash: strings.ToLower(hash)}
}

// OK reports whether the request carries a valid admin bearer token.
func (a *Auth) OK(r *http.Request) bool {
	if a.hash == "" {
		return false
	}
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	if len(h) < len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return false
	}
	token := h[len(prefix):]
	sum := sha256.Sum256([]byte(token))
	want := a.hash
	if !strings.HasPrefix(want, "sha256:") {
		return false
	}
	got := "sha256:" + hex.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// --- limiter ----------------------------------------------------------------

type limiter struct {
	mu    sync.Mutex
	burst int
	cap   int
	perIP map[string]*bucket
}

type bucket struct {
	count int
	reset time.Time
}

const limiterWindow = time.Minute

func newLimiter(burst int) *limiter {
	return &limiter{burst: burst, cap: 10000, perIP: map[string]*bucket{}}
}

// allow is a burst-style per-IP limiter: at most burst requests per minute
// window per source IP. It blunts credential brute force from a fixed source.
// The set of tracked IPs is bounded; when the cap is reached and no expired
// bucket can be reclaimed, new source IPs are rejected (fail-closed) instead
// of tracked unbounded, so a flood of rotating IPs is denied rather than
// silently allowed through.
func (l *limiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if b, ok := l.perIP[ip]; ok {
		if now.After(b.reset) {
			b.count = 0
			b.reset = now.Add(limiterWindow)
		}
		if b.count >= l.burst {
			return false
		}
		b.count++
		return true
	}
	if len(l.perIP) >= l.cap {
		for k, bkt := range l.perIP {
			if now.After(bkt.reset) {
				delete(l.perIP, k)
			}
		}
		if len(l.perIP) >= l.cap {
			return false // fail closed: reject untracked new sources
		}
	}
	l.perIP[ip] = &bucket{count: 1, reset: now.Add(limiterWindow)}
	return true
}
