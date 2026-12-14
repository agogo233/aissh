package config

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"
)

// Config holds the MCP layer configuration, read from the environment.
// The layer is disabled when Token is empty; the embedding process
// (cmd/aigate) enables it by setting MCP_TOKEN.
type Config struct {
	// GatewayURL is the ssh-gateway base, e.g. http://127.0.0.1:9090.
	// May be empty when the MCP layer runs in-process: the caller derives
	// it from the gateway's data listen address via LoopbackBase.
	GatewayURL string
	// GatewayToken is the bearer token used against the gateway (a principal
	// token). Required when the MCP layer is enabled.
	GatewayToken string
	// DefaultTimeout is the default exec command timeout in seconds.
	DefaultTimeout int
	// ListenAddr is the HTTP listen address for the MCP SSE endpoint.
	ListenAddr string
	// Token is the Bearer token MCP clients must present. Empty = the MCP
	// layer is off.
	Token string
}

// Load reads MCP settings from the environment. Nothing here is fatal: an
// empty MCP_TOKEN simply disables the layer, and GATEWAY_URL is filled in
// by the embedding process when it runs the data plane in the same binary.
func Load() *Config {
	c := &Config{
		GatewayURL:     os.Getenv("GATEWAY_URL"),
		GatewayToken:   os.Getenv("GATEWAY_TOKEN"),
		DefaultTimeout: envInt("MCP_DEFAULT_TIMEOUT", 60),
		ListenAddr:     envOr("MCP_ADDR", "127.0.0.1:8080"),
		Token:          os.Getenv("MCP_TOKEN"),
	}
	if c.DefaultTimeout <= 0 {
		c.DefaultTimeout = 60
	}
	if c.DefaultTimeout > 300 {
		c.DefaultTimeout = 300
	}
	return c
}

// Enabled reports whether the MCP layer should start.
func (c *Config) Enabled() bool {
	return c.Token != ""
}

// Validate checks the settings that matter when the MCP layer is on.
func (c *Config) Validate() error {
	if !c.Enabled() {
		return nil
	}
	if c.GatewayURL == "" {
		return fmt.Errorf("GATEWAY_URL is required (or run inside aigate so it is derived from the data listener)")
	}
	if _, uerr := url.Parse(c.GatewayURL); uerr != nil {
		return fmt.Errorf("GATEWAY_URL %q is not a valid URL: %v", c.GatewayURL, uerr)
	}
	if c.GatewayToken == "" {
		return fmt.Errorf("GATEWAY_TOKEN is required")
	}
	return nil
}

// LoopbackBase maps a gateway listen address to the base URL an in-process
// MCP client should use. Wildcard and unspecified hosts become 127.0.0.1.
func LoopbackBase(dataListen string) (string, error) {
	host, port, err := net.SplitHostPort(dataListen)
	if err != nil {
		return "", fmt.Errorf("bad data listen address %q: %w", dataListen, err)
	}
	switch host {
	case "", "0.0.0.0", "::":
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port), nil
}

// HTTPClient returns an HTTP client sized so the overall timeout never undercuts
// a single exec request (which is bounded by the 300s server cap).
func (c *Config) HTTPClient() *http.Client {
	return &http.Client{Timeout: 330 * time.Second}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	v := os.Getenv(k)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return def
	}
	return n
}
