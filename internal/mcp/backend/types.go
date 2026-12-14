package backend

import "context"

// ExecResult is the normalized outcome of a single command execution.
type ExecResult struct {
	SessionID string `json:"session_id"`
	Command   string `json:"command"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	ExitCode  int    `json:"exit_code"`
	Truncated bool   `json:"truncated"`
	TimedOut  bool   `json:"timed_out"`
}

// Host is a concise, credential-free view of a reachable server.
type Host struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Address   string   `json:"address,omitempty"`
	Protocols []string `json:"protocols,omitempty"`
}

// Client is the execution backend used by the MCP tools.
type Client interface {
	Exec(ctx context.Context, body map[string]any) (*ExecResult, error)
	ListHosts(ctx context.Context) ([]Host, error)
}
