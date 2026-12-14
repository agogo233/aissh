// Package server builds the MCP HTTP (SSE) layer of aigate. It is started
// by cmd/aigate next to the data plane and talks to it over loopback, so
// principal identity, policy and audit stay on the gateway side.
package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/agogo233/aissh/internal/mcp/config"
	"github.com/agogo233/aissh/internal/mcp/gateway"
	"github.com/agogo233/aissh/internal/mcp/tools"
)

// New builds the MCP HTTP server (SSE transport, Bearer auth). The caller
// owns its lifecycle (ListenAndServe / Shutdown).
func New(cfg *config.Config) *http.Server {
	client := gateway.New(cfg)
	mcpSrv := mcp.NewServer(&mcp.Implementation{
		Name:        "aigate",
		Description: "Access managed servers: run vetted commands, list hosts.",
	}, nil)

	mcp.AddTool(mcpSrv, &mcp.Tool{
		Name: "ssh_exec",
		Description: "Execute a single command on a managed server and return its " +
			"stdout/stderr and exit code. Prefer an 'action' with 'params' when one fits; " +
			"use 'raw' only if the deployment enables raw mode. All executions are " +
			"policy-checked and recorded.",
	}, tools.SSHExec(client, cfg))

	mcp.AddTool(mcpSrv, &mcp.Tool{
		Name:        "list_hosts",
		Description: "List the servers this credential can access, with the ids needed by ssh_exec.",
	}, tools.ListHosts(client))

	handler := mcp.NewSSEHandler(func(*http.Request) *mcp.Server { return mcpSrv }, nil)
	return &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           requireBearer(cfg.Token, (&sseGate{max: maxSSEConnections}).guard(handler)),
		ReadHeaderTimeout: 10 * time.Second,
		// SSE sessions are long-lived; idle keepalive between MCP calls may
		// exceed the default 2m, so give idle connections a generous window.
		IdleTimeout: 3600 * time.Second,
	}
}

// maxSSEConnections bounds how many concurrent SSE sessions one process holds
// for authenticated clients; beyond it new /sse connections get 503 until
// one closes. Short-lived POST traffic is not counted.
const maxSSEConnections = 64

// sseGate counts in-flight long-lived connections through next.
type sseGate struct {
	mu  sync.Mutex
	n   int
	max int
}

func (g *sseGate) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/sse" {
			next.ServeHTTP(w, r)
			return
		}
		g.mu.Lock()
		if g.n >= g.max {
			g.mu.Unlock()
			http.Error(w, "too many SSE sessions", http.StatusServiceUnavailable)
			return
		}
		g.n++
		g.mu.Unlock()
		defer func() {
			g.mu.Lock()
			g.n--
			g.mu.Unlock()
		}()
		next.ServeHTTP(w, r)
	})
}

// requireBearer enforces the shared Bearer token on every MCP request. The
// whole header is hashed before the comparison so neither a wrong value nor
// a wrong length leaks timing, matching the data/admin planes.
func requireBearer(token string, next http.Handler) http.Handler {
	wantSum := sha256.Sum256([]byte("Bearer " + token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSum := sha256.Sum256([]byte(r.Header.Get("Authorization")))
		if subtle.ConstantTimeCompare(gotSum[:], wantSum[:]) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
