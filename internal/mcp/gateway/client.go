package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/agogo233/aissh/internal/mcp/backend"
	"github.com/agogo233/aissh/internal/mcp/config"
)

// Client talks to the lightweight ssh-gateway over its bearer-authenticated API.
type Client struct {
	cfg  *config.Config
	http *http.Client
}

// New creates a gateway client.
func New(cfg *config.Config) *Client {
	return &Client{cfg: cfg, http: cfg.HTTPClient()}
}

// Exec runs a single command through the gateway.
func (c *Client) Exec(ctx context.Context, body map[string]any) (*backend.ExecResult, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	var out backend.ExecResult
	if err := c.do(ctx, http.MethodPost, "/v1/exec", payload, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListHosts returns the hosts available to this gateway token.
func (c *Client) ListHosts(ctx context.Context) ([]backend.Host, error) {
	var page struct {
		Hosts []backend.Host `json:"hosts"`
	}
	if err := c.do(ctx, http.MethodGet, "/v1/hosts", nil, &page); err != nil {
		return nil, err
	}
	return page.Hosts, nil
}

func (c *Client) do(ctx context.Context, method, path string, body []byte, out any) error {
	u := strings.TrimRight(c.cfg.GatewayURL, "/") + path
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.GatewayToken)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	r, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("request %s %s: %w", method, path, err)
	}
	defer r.Body.Close()
	data, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if r.StatusCode < 200 || r.StatusCode >= 300 {
		snippet := string(data)
		if len(snippet) > 300 {
			snippet = snippet[:300] + "..."
		}
		return fmt.Errorf("ssh-gateway %s %s: %s: %s", method, path, r.Status, snippet)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("parse response: %w", err)
		}
	}
	return nil
}
