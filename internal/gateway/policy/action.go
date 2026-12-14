package policy

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/agogo233/aissh/internal/gateway/config"
)

const execDefaultParamMaxLen = 128

// execSafeValue is the allowed character set for action parameter values.
// A single source of truth so that both L1 validation and template rendering
// enforce the same boundary.
var execSafeValueRe = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)

// RenderedExec holds a validated, execution-ready command.
type RenderedExec struct {
	// Command is the shell-safe single command line to run on the target.
	Command string
	// RenderedArgv is the normalized argv (unquoted) for audit logging.
	RenderedArgv []string
	// ReadOnly reports whether the action is a pure inspection action.
	ReadOnly bool
}

// FindExecAction returns the configured action template with the given name.
func FindExecAction(cfg config.ExecConfig, name string) (*config.ExecAction, error) {
	for i := range cfg.Actions {
		if cfg.Actions[i].Name == name {
			return &cfg.Actions[i], nil
		}
	}
	return nil, fmt.Errorf("unknown exec action %q", name)
}

// RenderExecAction renders an L1 action template with the given params.
// It fails closed: unknown actions, unknown params, unconstrained params,
// or values outside the safe character set all result in an error.
func RenderExecAction(cfg config.ExecConfig, name string, params map[string]string) (*RenderedExec, error) {
	act, err := FindExecAction(cfg, name)
	if err != nil {
		return nil, err
	}
	if len(act.Argv) == 0 {
		return nil, fmt.Errorf("exec action %q has empty argv", name)
	}
	for _, v := range params {
		if v == "" {
			return nil, fmt.Errorf("exec action %q: empty parameter value", name)
		}
		if !execSafeValueRe.MatchString(v) {
			return nil, fmt.Errorf("exec action %q: parameter value %q contains disallowed characters", name, v)
		}
		if strings.HasPrefix(v, "-") {
			return nil, fmt.Errorf("exec action %q: parameter value must not start with '-'", name)
		}
	}
	for pname, spec := range act.Params {
		maxLen := spec.MaxLen
		if maxLen <= 0 {
			maxLen = execDefaultParamMaxLen
		}
		v, ok := params[pname]
		if ok {
			if len(v) > maxLen {
				return nil, fmt.Errorf("exec action %q: parameter %q exceeds max length %d", name, pname, maxLen)
			}
			continue
		}
		// Missing parameter: only allowed when it is not constrained at all,
		// in which case the placeholder is dropped from the command line.
		if len(spec.Enum) == 0 && spec.Regex == "" {
			continue
		}
		return nil, fmt.Errorf("exec action %q: missing required parameter %q", name, pname)
	}
	for pname := range params {
		if _, ok := act.Params[pname]; !ok {
			return nil, fmt.Errorf("exec action %q: unknown parameter %q", name, pname)
		}
	}

	argv := make([]string, 0, len(act.Argv))
	for _, tok := range act.Argv {
		if strings.Contains(tok, "{{") || strings.Contains(tok, "}}") {
			pname := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(tok, "{{"), "}}"))
			if pname == "" || !strings.HasPrefix(tok, "{{") || !strings.HasSuffix(tok, "}}") {
				return nil, fmt.Errorf("exec action %q: malformed placeholder %q", name, tok)
			}
			v, ok := params[pname]
			if !ok {
				if len(act.Params[pname].Enum) > 0 || act.Params[pname].Regex != "" {
					return nil, fmt.Errorf("exec action %q: missing required parameter %q", name, pname)
				}
				continue
			}
			if !matchParamSpec(act.Params[pname], v) {
				return nil, fmt.Errorf("exec action %q: parameter %q does not match its spec", name, pname)
			}
			// A free-form parameter (no enum/regex) must not carry a path,
			// so a caller cannot reach past its intended directory; an
			// action that needs a path should constrain it with an enum
			// allowlist instead, which matchParamSpec above already enforces.
			if spec := act.Params[pname]; len(spec.Enum) == 0 && spec.Regex == "" {
				if strings.Contains(v, "..") || strings.HasPrefix(v, "/") || strings.HasPrefix(v, "~") {
					return nil, fmt.Errorf("exec action %q: parameter %q must not be a path; use an enum allowlist", name, pname)
				}
			}
			argv = append(argv, v)
			continue
		}
		if !execSafeValueRe.MatchString(tok) {
			return nil, fmt.Errorf("exec action %q: static argument %q contains disallowed characters", name, tok)
		}
		argv = append(argv, tok)
	}

	cmd := make([]string, 0, len(argv))
	for _, a := range argv {
		cmd = append(cmd, shellQuote(a))
	}
	return &RenderedExec{
		Command:      strings.Join(cmd, " "),
		RenderedArgv: argv,
		ReadOnly:     act.ReadOnly,
	}, nil
}

func matchParamSpec(spec config.ExecParamSpec, v string) bool {
	if len(spec.Enum) > 0 {
		for _, e := range spec.Enum {
			if e == v {
				return true
			}
		}
		return false
	}
	if spec.Regex != "" {
		re, err := regexp.Compile(fmt.Sprintf("^(?:%s)$", spec.Regex))
		if err != nil {
			return false
		}
		return re.MatchString(v)
	}
	return true
}

// shellQuote wraps v in POSIX single quotes, escaping embedded single quotes.
func shellQuote(v string) string {
	if v == "" {
		return "''"
	}
	if execSafeValueRe.MatchString(v) {
		return v
	}
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}
