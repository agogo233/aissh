package policy

import (
	"fmt"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// execMaxRawCommandLen caps the raw command length accepted by L2 parsing.
const execMaxRawCommandLen = 4096

// parseRawCommand parses a raw command with a strict POSIX shell parser and
// returns its normalized argv. It fails closed on anything that is not a
// single simple command built from literal words only:
//
//   - no pipes, lists, subshells, loops, or other compound commands
//   - no redirections
//   - no variable or command substitution
//   - no glob characters (* ? [) in any argument
//   - no environment variable assignments (a=b cmd)
//
// The caller re-quotes the returned argv, so the original string is never
// the one executed.
func parseRawCommand(command string) ([]string, error) {
	if len(command) > execMaxRawCommandLen {
		return nil, fmt.Errorf("command too long (max %d)", execMaxRawCommandLen)
	}
	if strings.TrimSpace(command) == "" {
		return nil, fmt.Errorf("empty command")
	}
	f, err := syntax.NewParser().Parse(strings.NewReader(command), "")
	if err != nil {
		return nil, fmt.Errorf("unparseable command: %w", err)
	}
	if len(f.Stmts) != 1 {
		return nil, fmt.Errorf("only a single simple command is allowed")
	}
	stmt := f.Stmts[0]
	if stmt.Negated || stmt.Background {
		return nil, fmt.Errorf("negated or background commands are not allowed")
	}
	if len(stmt.Redirs) > 0 {
		return nil, fmt.Errorf("redirections are not allowed")
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok {
		return nil, fmt.Errorf("only simple commands are allowed, not %T", stmt.Cmd)
	}
	if len(call.Assigns) > 0 {
		return nil, fmt.Errorf("environment variable assignments are not allowed")
	}
	if len(call.Args) == 0 {
		return nil, fmt.Errorf("empty command")
	}
	argv := make([]string, 0, len(call.Args))
	for _, w := range call.Args {
		val, ok := literalValue(w)
		if !ok {
			return nil, fmt.Errorf("variables, command substitution, or quoting expansions are not allowed")
		}
		if strings.ContainsAny(val, "*?[") {
			return nil, fmt.Errorf("glob characters are not allowed in %q", val)
		}
		argv = append(argv, val)
	}
	return argv, nil
}

// literalValue reports whether word is composed solely of literal text
// (unquoted literals and single-quoted strings), and returns that text.
func literalValue(w *syntax.Word) (string, bool) {
	var sb strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			sb.WriteString(p.Value)
		case *syntax.SglQuoted:
			if p.Dollar {
				return "", false // $'...' ANSI-C quoting interprets escapes
			}
			sb.WriteString(p.Value)
		default:
			return "", false // ParamExp, CmdSubst, DblQuoted, ArithmExp, ...
		}
	}
	return sb.String(), true
}
