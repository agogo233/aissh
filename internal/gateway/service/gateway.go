package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"log"
	"path"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/agogo233/aissh/internal/gateway/audit"
	"github.com/agogo233/aissh/internal/gateway/config"
	"github.com/agogo233/aissh/internal/gateway/policy"
	sshx "github.com/agogo233/aissh/internal/gateway/ssh"
)

const execTimeoutCap = 300 * time.Second

// requestIDRe bounds the caller-supplied idempotency key.
var requestIDRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// ExecRequest is the POST /v1/exec body.
type ExecRequest struct {
	HostID  string            `json:"host_id"`
	Mode    string            `json:"mode"`
	Action  string            `json:"action"`
	Params  map[string]string `json:"params"`
	Raw     string            `json:"raw"`
	Command string            `json:"command"` // alias for raw, for older clients
	Timeout int               `json:"timeout"`
	// RequestID enables idempotent retries: the same non-empty id returns the
	// first outcome instead of re-running the command.
	RequestID string `json:"request_id"`
}

// ExecResponse is the POST /v1/exec success body.
type ExecResponse struct {
	SessionID string `json:"session_id"`
	Command   string `json:"command"`
	Stdout    string `json:"stdout,omitempty"`
	Stderr    string `json:"stderr,omitempty"`
	ExitCode  int    `json:"exit_code"`
	Truncated bool   `json:"truncated,omitempty"`
	TimedOut  bool   `json:"timed_out,omitempty"`
}

// HostView is the safe, credential-free projection returned by /v1/hosts.
type HostView struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Address   string   `json:"address,omitempty"`
	Protocols []string `json:"protocols,omitempty"`
}

// ExecError carries an HTTP status and a client-facing reason.
type ExecError struct {
	Status int
	Reason string
}

func (e *ExecError) Error() string { return e.Reason }

// Gateway orchestrates authentication, authorization, policy, execution and audit.
// The configuration is held as an immutable snapshot behind an atomic pointer
// so a hot reload can be swapped without tearing down in-flight requests.
type Gateway struct {
	cfg   atomic.Pointer[config.Config]
	audit *audit.Store

	mu        sync.Mutex
	globalSem *semaphore
	hostSems  map[string]*semaphore
	princSems map[string]*semaphore
	rates     map[string]*rateLimiter
}

// New creates a gateway around a validated config snapshot (see
// config.Build). The snapshot must not be mutated after handover.
func New(cfg *config.Config, store *audit.Store) *Gateway {
	g := &Gateway{
		audit:     store,
		hostSems:  map[string]*semaphore{},
		princSems: map[string]*semaphore{},
		rates:     map[string]*rateLimiter{},
		globalSem: newGlobalSemaphore(cfg.Exec.MaxTotalConcurrent),
	}
	g.cfg.Store(cfg)
	return g
}

// Reload atomically swaps in a new validated config snapshot and resets the
// per-request quota caches so new limits apply. In-flight requests keep the
// snapshot and semaphores they already hold.
func (g *Gateway) Reload(newCfg *config.Config) {
	g.mu.Lock()
	g.globalSem = newGlobalSemaphore(newCfg.Exec.MaxTotalConcurrent)
	g.hostSems = map[string]*semaphore{}
	g.princSems = map[string]*semaphore{}
	g.rates = map[string]*rateLimiter{}
	g.mu.Unlock()
	g.cfg.Store(newCfg)
}

// Config returns the current snapshot.
func (g *Gateway) Config() *config.Config { return g.cfg.Load() }

// Authenticate resolves a raw bearer token to a principal name and definition.
func (g *Gateway) Authenticate(token string) (string, *config.Principal, bool) {
	cfg := g.cfg.Load()
	if token == "" {
		return "", nil, false
	}
	sum := sha256.Sum256([]byte(token))
	want := "sha256:" + hex.EncodeToString(sum[:])
	for i := range cfg.Tokens {
		t := &cfg.Tokens[i]
		if subtle.ConstantTimeCompare([]byte(t.Hash), []byte(want)) != 1 {
			continue
		}
		p, ok := cfg.Principals[t.Principal]
		if !ok {
			return "", nil, false
		}
		return t.Principal, &p, true
	}
	return "", nil, false
}

// ListHosts returns the hosts a principal may access, without credentials.
func (g *Gateway) ListHosts(p *config.Principal) []HostView {
	cfg := g.cfg.Load()
	out := make([]HostView, 0, len(cfg.Hosts))
	for i := range cfg.Hosts {
		h := &cfg.Hosts[i]
		if !matchAny(p.Hosts, h.ID) {
			continue
		}
		out = append(out, HostView{ID: h.ID, Name: h.Name, Address: h.Address, Protocols: []string{"ssh"}})
	}
	return out
}

// Exec runs a single command after policy and quota checks.
func (g *Gateway) Exec(ctx context.Context, principalName string, p *config.Principal, req ExecRequest) (*ExecResponse, *ExecError) {
	cfg := g.cfg.Load()
	start := time.Now()
	sessionID := newSessionID()
	rec := audit.Record{
		Time:      start,
		SessionID: sessionID,
		Principal: principalName,
		HostID:    req.HostID,
		Mode:      req.Mode,
	}
	// auditOut writes a terminal (non-exec) outcome to the audit log. Denied
	// marks a policy refusal; transient conflicts (409) must not pollute
	// denial metrics, so they are written with Denied=false.
	auditOut := func(status int, reason string, denied bool) (*ExecResponse, *ExecError) {
		reason = policy.Redact(reason, cfg.Exec.RedactMode)
		rec.Denied = denied
		rec.Reason = reason
		rec.ExitCode = -1
		rec.DurationMs = time.Since(start).Milliseconds()
		if err := g.audit.Record(rec); err != nil {
			return nil, &ExecError{Status: 500, Reason: "audit persistence failed"}
		}
		return nil, &ExecError{Status: status, Reason: reason}
	}
	deny := func(status int, reason string) (*ExecResponse, *ExecError) {
		return auditOut(status, reason, true)
	}

	if !cfg.Exec.Allow {
		return deny(403, "exec is disabled")
	}

	if req.RequestID != "" && !requestIDRe.MatchString(req.RequestID) {
		return deny(400, "invalid request_id")
	}

	host, ok := g.findHost(cfg, p, req.HostID)
	if !ok {
		return deny(403, "host not found or not authorized")
	}
	rec.Address = host.Address

	raw := req.Raw
	if raw == "" {
		raw = req.Command
	}
	mode := req.Mode
	if mode == "" {
		if raw != "" {
			mode = "raw"
		} else {
			mode = "action"
		}
	}
	rec.Mode = mode

	rec.Action = req.Action
	var rendered *policy.RenderedExec
	switch mode {
	case "action":
		if !actionAllowed(p, req.Action) {
			return deny(403, "action not allowed")
		}
		r, err := policy.RenderExecAction(cfg.Exec, req.Action, req.Params)
		if err != nil {
			return deny(400, err.Error())
		}
		rendered = r
	case "raw":
		if !p.AllowRaw || !cfg.Exec.AllowRaw {
			return deny(403, "raw mode is disabled")
		}
		r, err := policy.ValidateRawCommandUnrestricted(cfg.Exec, raw)
		if err != nil {
			return deny(400, err.Error())
		}
		rendered = r
	default:
		return deny(400, "unknown mode")
	}
	// The rendered command may embed caller-supplied values (e.g. a
	// password); mask it the same way as outputs before it is persisted.
	rec.Command = policy.Redact(rendered.Command, cfg.Exec.RedactMode)

	// Read-only gate: raw commands are always writes, and so are non-readOnly
	// actions. Principals without write capability are refused before any
	// quota is consumed.
	if !rendered.ReadOnly && !p.AllowsWrite() {
		return deny(403, "write operations are not allowed for this principal")
	}

	// Idempotency: with a caller-supplied request id, a retry replays the
	// first outcome instead of re-executing the command.
	var finalizeIdem func(status int, detail string, resp *ExecResponse)
	if req.RequestID != "" {
		state, cached, claimErr := g.audit.ClaimIdempotency(principalName, req.RequestID, sessionID)
		if claimErr != nil {
			// Fail closed: without a reliable claim the same request id could
			// be executed twice.
			return deny(503, "idempotency store unavailable")
		}
		switch state {
		case audit.IdemInProgress:
			return auditOut(409, "request in progress", false)
		case audit.IdemFinal:
			if cached == nil || cached.Status == 0 {
				return deny(500, "idempotency state inconsistent")
			}
			if cached.Status == 200 {
				return &ExecResponse{
					SessionID: cached.SessionID,
					Command:   cached.Command,
					Stdout:    cached.Stdout,
					Stderr:    cached.Stderr,
					ExitCode:  cached.ExitCode,
					Truncated: cached.Truncated,
					TimedOut:  cached.TimedOut,
				}, nil
			}
			return nil, &ExecError{Status: cached.Status, Reason: cached.Detail}
		}
		// IdemOurs: run the exec, then store the outcome for replays. Only
		// the owning session may finalize, so a stale owner cannot clobber a
		// result written after a reclaim.
		finalizeIdem = func(status int, detail string, resp *ExecResponse) {
			ir := &audit.IdemRecord{Status: status, Detail: detail}
			if resp != nil {
				ir.SessionID = resp.SessionID
				ir.Command = policy.Redact(resp.Command, cfg.Exec.RedactMode)
				ir.ExitCode = resp.ExitCode
				ir.Stdout = resp.Stdout
				ir.Stderr = resp.Stderr
				ir.Truncated = resp.Truncated
				ir.TimedOut = resp.TimedOut
			}
			if err := g.audit.FinalizeIdempotency(principalName, req.RequestID, sessionID, ir); err != nil {
				log.Printf("exec: idempotency finalize failed: %v", err)
			}
		}
	}

	release, ok := g.acquireQuota(principalName, p, host.ID, cfg)
	if !ok {
		if req.RequestID != "" {
			// A transient 429 is not cached: drop the pending claim so a
			// later retry re-evaluates the quota instead of replaying 429.
			_ = g.audit.ReleaseIdempotency(principalName, req.RequestID, sessionID)
		}
		// A capacity rejection is not a policy denial: keep it out of
		// "denied" metrics so alerts stay about real refusals.
		return auditOut(429, "rate or concurrency limit reached", false)
	}
	defer release()

	timeout := g.resolveTimeout(p, req.Timeout, cfg)
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var pendingID int64
	if cfg.Audit.TwoPhase {
		var err error
		pendingID, err = g.audit.InsertPending(rec)
		if err != nil {
			if finalizeIdem != nil {
				finalizeIdem(500, "audit persistence failed", nil)
			}
			return nil, &ExecError{Status: 500, Reason: "audit persistence failed"}
		}
	}
	finish := func() error {
		if cfg.Audit.TwoPhase {
			return g.audit.Finalize(pendingID, rec)
		}
		return g.audit.Record(rec)
	}

	res, execErr := sshx.Exec(execCtx, *host, rendered.Command, cfg.Exec.MaxOutput, cfg.HostKeyPolicy, cfg.KnownHosts)
	rec.DurationMs = time.Since(start).Milliseconds()
	if execErr != nil {
		log.Printf("exec: ssh failed for principal=%s host=%s: %v", principalName, host.ID, execErr)
		rec.ExitCode = -1
		rec.Reason = policy.Redact(execErr.Error(), cfg.Exec.RedactMode)
		rec.TimedOut = execCtx.Err() == context.DeadlineExceeded
		if err := finish(); err != nil {
			return nil, &ExecError{Status: 500, Reason: "audit persistence failed"}
		}
		if finalizeIdem != nil {
			finalizeIdem(502, "ssh connection or execution failed", nil)
		}
		return nil, &ExecError{Status: 502, Reason: "ssh connection or execution failed"}
	}

	stdout := policy.Redact(string(res.Stdout), cfg.Exec.RedactMode)
	stderr := policy.Redact(string(res.Stderr), cfg.Exec.RedactMode)

	rec.ExitCode = res.ExitCode
	rec.TimedOut = res.TimedOut
	rec.Truncated = res.Truncated
	rec.StdoutBytes = int64(len(stdout))
	rec.StderrBytes = int64(len(stderr))
	rec.Stdout = stdout
	rec.Stderr = stderr
	if err := finish(); err != nil {
		if finalizeIdem != nil {
			finalizeIdem(500, "audit persistence failed", nil)
		}
		return nil, &ExecError{Status: 500, Reason: "audit persistence failed"}
	}

	resp := &ExecResponse{
		SessionID: sessionID,
		Command:   rendered.Command,
		Stdout:    stdout,
		Stderr:    stderr,
		ExitCode:  res.ExitCode,
		Truncated: res.Truncated,
		TimedOut:  res.TimedOut,
	}
	if finalizeIdem != nil {
		finalizeIdem(200, "", resp)
	}
	return resp, nil
}

func (g *Gateway) findHost(cfg *config.Config, p *config.Principal, hostID string) (*config.Host, bool) {
	if hostID == "" || !matchAny(p.Hosts, hostID) {
		return nil, false
	}
	for i := range cfg.Hosts {
		if cfg.Hosts[i].ID == hostID {
			return &cfg.Hosts[i], true
		}
	}
	return nil, false
}

func (g *Gateway) resolveTimeout(p *config.Principal, reqTimeout int, cfg *config.Config) time.Duration {
	secs := cfg.Exec.Timeout
	if p.Timeout > 0 {
		secs = p.Timeout
	}
	if secs <= 0 {
		secs = 60
	}
	// A request may shorten, but never extend, the principal limit.
	if reqTimeout > 0 && reqTimeout < secs {
		secs = reqTimeout
	}
	if maxSecs := int(execTimeoutCap / time.Second); secs > maxSecs {
		secs = maxSecs
	}
	return time.Duration(secs) * time.Second
}

// acquireQuota enforces the rate limit and the three-level concurrency caps
// (global, per-host, per-principal). It returns a release function; on
// failure the slots already taken are returned and the caller may retry later.
func (g *Gateway) acquireQuota(name string, p *config.Principal, hostID string, cfg *config.Config) (func(), bool) {
	g.mu.Lock()
	defer g.mu.Unlock()

	var sems []*semaphore
	if g.globalSem != nil {
		sems = append(sems, g.globalSem)
	}
	if cfg.Exec.MaxHostConcurrent > 0 {
		hsem := g.hostSemForLocked(hostID, cfg)
		sems = append(sems, hsem)
	}
	sems = append(sems, g.principalSemForLocked(name, p, cfg))

	acquired := 0
	for _, s := range sems {
		if !s.tryAcquire() {
			break
		}
		acquired++
	}
	if acquired < len(sems) {
		for i := acquired - 1; i >= 0; i-- {
			sems[i].release()
		}
		return nil, false
	}
	// The rate token is only spent once every concurrency slot was taken, so
	// a busy system does not burn the caller's rate budget; a rejection here
	// gives the slots back.
	if rl := g.rateLimiterForLocked(name, p, cfg); rl != nil && !rl.allow() {
		for i := acquired - 1; i >= 0; i-- {
			sems[i].release()
		}
		return nil, false
	}
	return func() {
		for i := len(sems) - 1; i >= 0; i-- {
			sems[i].release()
		}
	}, true
}

// The *ForLocked helpers assume g.mu is held. Each cached quota object records
// the limit it was built with so a config change (hot reload) is applied
// without waiting for the cache to be cleared.

func (g *Gateway) hostSemForLocked(hostID string, cfg *config.Config) *semaphore {
	limit := cfg.Exec.MaxHostConcurrent
	if s, ok := g.hostSems[hostID]; ok && s.limit == limit {
		return s
	}
	s := newSemaphore(limit)
	g.hostSems[hostID] = s
	return s
}

func (g *Gateway) principalSemForLocked(name string, p *config.Principal, cfg *config.Config) *semaphore {
	limit := p.MaxConcurrent
	if limit <= 0 {
		limit = cfg.Exec.MaxConcurrent
	}
	if limit <= 0 {
		limit = 5
	}
	if s, ok := g.princSems[name]; ok && s.limit == limit {
		return s
	}
	s := newSemaphore(limit)
	g.princSems[name] = s
	return s
}

func (g *Gateway) rateLimiterForLocked(name string, p *config.Principal, cfg *config.Config) *rateLimiter {
	perMin := p.RatePerMinute
	if perMin <= 0 {
		perMin = cfg.Exec.RatePerMinute
	}
	if r, ok := g.rates[name]; ok && r != nil && r.perMin == perMin {
		return r
	}
	var r *rateLimiter
	if perMin > 0 {
		r = newRateLimiter(perMin)
	}
	g.rates[name] = r
	return r
}

func newGlobalSemaphore(limit int) *semaphore {
	if limit <= 0 {
		return nil
	}
	return newSemaphore(limit)
}

func matchAny(patterns []string, id string) bool {
	for _, p := range patterns {
		if p == "*" || p == id {
			return true
		}
		if ok, err := path.Match(p, id); err == nil && ok {
			return true
		}
	}
	return false
}

func actionAllowed(p *config.Principal, action string) bool {
	if action == "" {
		return false
	}
	for _, a := range p.Actions {
		if a == "*" || a == action {
			return true
		}
	}
	return false
}

func newSessionID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "session"
	}
	return hex.EncodeToString(b[:])
}

type semaphore struct {
	limit int
	ch    chan struct{}
}

func newSemaphore(limit int) *semaphore {
	return &semaphore{limit: limit, ch: make(chan struct{}, limit)}
}

func (s *semaphore) tryAcquire() bool {
	select {
	case s.ch <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *semaphore) release() {
	<-s.ch
}

type rateLimiter struct {
	perMin int
	mu     sync.Mutex
	tokens float64
	last   time.Time
	rate   float64
	burst  float64
}

func newRateLimiter(perMin int) *rateLimiter {
	return &rateLimiter{
		perMin: perMin,
		tokens: float64(perMin),
		last:   time.Now(),
		rate:   float64(perMin) / 60.0,
		burst:  float64(perMin),
	}
}

func (r *rateLimiter) allow() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	r.tokens += now.Sub(r.last).Seconds() * r.rate
	if r.tokens > r.burst {
		r.tokens = r.burst
	}
	r.last = now
	if r.tokens < 1 {
		return false
	}
	r.tokens--
	return true
}
