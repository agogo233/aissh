package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestServesUI(t *testing.T) {
	h := Handler()

	// Index at root.
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/", nil))
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "aigate") {
		t.Fatalf("root: %d %q", rr.Code, rr.Body.String())
	}
	if csp := rr.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("missing CSP: %q", csp)
	}

	// Static asset.
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/app.js", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("app.js: %d", rr.Code)
	}

	// SPA fallback for an unknown client-side route.
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/principals/42", nil))
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "aigate") {
		t.Fatalf("spa fallback: %d", rr.Code)
	}

	// Unknown /v1 paths must 404, not the shell.
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/v1/none", nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("/v1 unknown: %d, want 404", rr.Code)
	}
}
