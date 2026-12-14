package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRequireBearer(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := requireBearer("secret", inner)

	rr := func(auth string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/sse", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if got := rr("Bearer secret").Code; got != http.StatusOK {
		t.Fatalf("valid token: status %d, want 200", got)
	}
	if got := rr("Bearer wrong").Code; got != http.StatusUnauthorized {
		t.Fatalf("wrong token: status %d, want 401", got)
	}
	if got := rr("Bearer").Code; got != http.StatusUnauthorized {
		t.Fatalf("prefix without token: status %d, want 401", got)
	}
	if got := rr("").Code; got != http.StatusUnauthorized {
		t.Fatalf("missing header: status %d, want 401", got)
	}
}

func TestSSEGateBoundsSessions(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	// A saturated gate refuses new /sse connections and passes other
	// traffic through untouched.
	full := sseGate{max: 2, n: 2}
	h := full.guard(inner)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/sse", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("saturated gate: status %d, want 503", rr.Code)
	}
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("POST", "/messages", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("non-SSE request: status %d, want 200", rr.Code)
	}

	// A fresh gate counts in-flight sessions.
	g := sseGate{max: 2}
	seen := 0
	h2 := g.guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = g.n
	}))
	rr = httptest.NewRecorder()
	h2.ServeHTTP(rr, httptest.NewRequest("GET", "/sse", nil))
	if rr.Code != http.StatusOK || seen != 1 {
		t.Fatalf("in-session count = %d, want 1 (status %d)", seen, rr.Code)
	}
}
