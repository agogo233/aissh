package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/agogo233/aissh/internal/gateway/config"
	"github.com/agogo233/aissh/internal/gateway/service"
)

// Handler holds the dependencies for the gateway HTTP API.
type Handler struct {
	gw *service.Gateway
}

// New builds the HTTP handler with routing and bearer authentication.
func New(gw *service.Gateway) http.Handler {
	h := &Handler{gw: gw}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", h.healthz)
	mux.Handle("/v1/hosts", h.authenticate(http.HandlerFunc(h.listHosts)))
	mux.Handle("/v1/exec", h.authenticate(http.HandlerFunc(h.exec)))
	return mux
}

type principalCtx struct {
	name string
	p    *config.Principal
}

type ctxKey struct{}

func (h *Handler) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, p, ok := h.gw.Authenticate(bearerToken(r))
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		ctx := context.WithValue(r.Context(), ctxKey{}, principalCtx{name: name, p: p})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func principalFrom(ctx context.Context) principalCtx {
	pc, _ := ctx.Value(ctxKey{}).(principalCtx)
	return pc
}

func bearerToken(r *http.Request) string {
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	if len(h) > len(prefix) && strings.EqualFold(h[:len(prefix)], prefix) {
		return h[len(prefix):]
	}
	return ""
}

func (h *Handler) healthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
