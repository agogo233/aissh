package api

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/agogo233/aissh/internal/gateway/service"
)

func (h *Handler) listHosts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	pc := principalFrom(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"hosts": h.gw.ListHosts(pc.p)})
}

func (h *Handler) exec(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req service.ExecRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	pc := principalFrom(r.Context())
	resp, eerr := h.gw.Exec(r.Context(), pc.name, pc.p, req)
	if eerr != nil {
		writeError(w, eerr.Status, eerr.Reason)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}
