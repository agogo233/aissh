package tools

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/agogo233/aissh/internal/mcp/backend"
	"github.com/agogo233/aissh/internal/mcp/config"
)

// SshExecInput is the tool input for ssh_exec.
type SshExecInput struct {
	HostID  string            `json:"host_id,omitempty"`
	Mode    string            `json:"mode,omitempty"` // action | raw
	Action  string            `json:"action,omitempty"`
	Params  map[string]string `json:"params,omitempty"`
	Raw     string            `json:"raw,omitempty"`
	Timeout int               `json:"timeout,omitempty"`
	// RequestID makes retries idempotent: the same id replays the first
	// outcome instead of re-executing.
	RequestID string `json:"request_id,omitempty"`
}

// SSHExec returns the tool handler that runs a command through the backend.
func SSHExec(client backend.Client, cfg *config.Config) mcp.ToolHandlerFor[SshExecInput, any] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in SshExecInput) (*mcp.CallToolResult, any, error) {
		mode := in.Mode
		if mode == "" {
			if in.Raw != "" {
				mode = "raw"
			} else {
				mode = "action"
			}
		}
		body := map[string]any{"mode": mode}
		if in.HostID != "" {
			body["host_id"] = in.HostID
		}
		switch mode {
		case "raw":
			body["raw"] = in.Raw
			// The gateway also accepts "command" as an alias for raw clients.
			body["command"] = in.Raw
		default:
			body["action"] = in.Action
			if len(in.Params) > 0 {
				body["params"] = in.Params
			}
		}
		if in.RequestID != "" {
			body["request_id"] = in.RequestID
		}
		timeout := in.Timeout
		if timeout <= 0 {
			timeout = cfg.DefaultTimeout
		}
		body["timeout"] = timeout
		// Size the request deadline to this run's timeout so a long command
		// does not hit a too-early client-side cutoff.
		runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout+30)*time.Second)
		defer cancel()
		res, err := client.Exec(runCtx, body)
		if err != nil {
			return errorResult(fmt.Sprintf("exec failed: %v", err)), nil, nil
		}
		return &mcp.CallToolResult{Content: []mcp.Content{
			&mcp.TextContent{Text: formatExecResult(res)},
		}}, nil, nil
	}
}

// ListHostsInput is the tool input for list_hosts (empty).
type ListHostsInput struct{}

// ListHosts returns the tool handler that lists accessible servers.
func ListHosts(client backend.Client) mcp.ToolHandlerFor[ListHostsInput, any] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, _ ListHostsInput) (*mcp.CallToolResult, any, error) {
		hosts, err := client.ListHosts(ctx)
		if err != nil {
			return errorResult(fmt.Sprintf("list hosts failed: %v", err)), nil, nil
		}
		if len(hosts) == 0 {
			return &mcp.CallToolResult{Content: []mcp.Content{
				&mcp.TextContent{Text: "no hosts accessible"},
			}}, nil, nil
		}
		var sb strings.Builder
		for _, h := range hosts {
			fmt.Fprintf(&sb, "id=%s name=%q address=%s protocols=%s\n", h.ID, h.Name, h.Address, strings.Join(h.Protocols, ","))
		}
		return &mcp.CallToolResult{Content: []mcp.Content{
			&mcp.TextContent{Text: sb.String()},
		}}, nil, nil
	}
}

func formatExecResult(r *backend.ExecResult) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "exit_code=%d session=%s command=%q\n", r.ExitCode, r.SessionID, r.Command)
	if r.TimedOut {
		sb.WriteString("note: command timed out (partial output)\n")
	}
	if r.Truncated {
		sb.WriteString("note: output truncated at server limit\n")
	}
	if strings.TrimSpace(r.Stdout) != "" {
		sb.WriteString("stdout:\n" + r.Stdout)
	}
	if strings.TrimSpace(r.Stderr) != "" {
		sb.WriteString("stderr:\n" + r.Stderr)
	}
	return sb.String()
}

func errorResult(msg string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{&mcp.TextContent{Text: msg}},
	}
}
