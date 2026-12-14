package config

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	// DefaultListen is the HTTP listen address when none is configured.
	DefaultListen = "0.0.0.0:9090"
	// DefaultAuditDB is the default SQLite audit path.
	DefaultAuditDB = "/var/lib/ssh-gateway/audit.db"
	// DefaultConfigDB is the default SQLite config (policy) path.
	DefaultConfigDB = "/var/lib/ssh-gateway/config.db"
	// DefaultRetentionDays is the default audit retention window.
	DefaultRetentionDays = 90

	HostKeyPolicyStrict = "strict"
	HostKeyPolicyTOFU   = "tofu"

	RedactOn  = "on"
	RedactOff = "off"
)

// Load reads a gateway configuration file and returns a validated, fully
// normalized immutable snapshot.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	return Build(&c)
}

// Build validates and normalizes a raw config into an immutable snapshot.
// The input is never mutated; all normalization happens on a deep copy that
// is safe to publish and shared by concurrent readers.
func Build(raw *Config) (*Config, error) {
	if raw == nil {
		return nil, fmt.Errorf("config is nil")
	}
	c := cloneConfig(raw)
	c.applyDefaults()
	NormalizeExec(&c.Exec)
	if err := c.validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// LoadInfra reads a config file and normalizes the infrastructure fields
// without validating the policy (hosts/principals/tokens). It is used to
// bootstrap the configStore switch when the policy lives in the database
// rather than in the YAML file.
func LoadInfra(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	c.applyDefaults()
	NormalizeExec(&c.Exec)
	return &c, nil
}

// NormalizeExec fills unset exec settings with safe defaults.
func NormalizeExec(e *ExecConfig) {
	if e.Timeout <= 0 {
		e.Timeout = 60
	}
	if e.MaxOutput <= 0 {
		e.MaxOutput = 8 << 20 // 8 MiB
	}
	if e.MaxConcurrent <= 0 {
		e.MaxConcurrent = 5
	}
	e.RedactMode = strings.ToLower(strings.TrimSpace(e.RedactMode))
	if e.RedactMode == "" {
		e.RedactMode = RedactOn
	}
}

func (c *Config) applyDefaults() {
	if c.Listen == "" {
		c.Listen = DefaultListen
	}
	if c.HostKeyPolicy == "" {
		c.HostKeyPolicy = HostKeyPolicyStrict
	}
	c.HostKeyPolicy = strings.ToLower(strings.TrimSpace(c.HostKeyPolicy))
	if c.Audit.DB == "" {
		c.Audit.DB = DefaultAuditDB
	}
	if c.Audit.RetentionDays <= 0 {
		c.Audit.RetentionDays = DefaultRetentionDays
	}
}

func (c *Config) validate() error {
	if c.HostKeyPolicy != HostKeyPolicyStrict && c.HostKeyPolicy != HostKeyPolicyTOFU {
		return fmt.Errorf("hostKeyPolicy must be %q or %q", HostKeyPolicyStrict, HostKeyPolicyTOFU)
	}
	if c.Exec.RedactMode != RedactOn && c.Exec.RedactMode != RedactOff {
		return fmt.Errorf("exec.redactMode must be %q or %q", RedactOn, RedactOff)
	}
	if len(c.Tokens) == 0 {
		return fmt.Errorf("at least one token is required")
	}
	if len(c.Principals) == 0 {
		return fmt.Errorf("at least one principal is required")
	}
	// A malformed glob (e.g. an unclosed "[") never matches and would be
	// refused silently at request time; catch it at validation time.
	for name := range c.Principals {
		p := c.Principals[name]
		for _, pat := range append(append([]string{}, p.Hosts...), p.Actions...) {
			if _, err := path.Match(pat, ""); err != nil {
				return fmt.Errorf("principal %q pattern %q: %v", name, pat, err)
			}
		}
	}

	seenHosts := map[string]bool{}
	for i := range c.Hosts {
		h := &c.Hosts[i]
		if h.ID == "" {
			return fmt.Errorf("hosts[%d]: missing id", i)
		}
		if seenHosts[h.ID] {
			return fmt.Errorf("duplicate host id %q", h.ID)
		}
		seenHosts[h.ID] = true
		if h.Address == "" {
			return fmt.Errorf("host %q: missing address", h.ID)
		}
		if _, _, err := net.SplitHostPort(h.Address); err != nil {
			h.Address = net.JoinHostPort(h.Address, "22")
		}
		if h.User == "" {
			return fmt.Errorf("host %q: missing user", h.ID)
		}
		if h.Auth.Type == "" {
			h.Auth.Type = "key"
		}
		switch h.Auth.Type {
		case "key":
			if h.Auth.KeyFile == "" {
				return fmt.Errorf("host %q: missing auth.keyFile", h.ID)
			}
		case "password":
			if h.Auth.PasswordEnv == "" {
				return fmt.Errorf("host %q: missing auth.passwordEnv", h.ID)
			}
		default:
			return fmt.Errorf("host %q: unsupported auth.type %q", h.ID, h.Auth.Type)
		}
		if h.HostKey != "" && !strings.HasPrefix(h.HostKey, "SHA256:") {
			return fmt.Errorf("host %q: hostKey must be a SHA256: fingerprint", h.ID)
		}
	}

	if c.KnownHosts == "" {
		for i := range c.Hosts {
			h := &c.Hosts[i]
			if h.HostKey == "" && h.KnownHosts == "" {
				return fmt.Errorf("host %q: set a global knownHosts, a per-host knownHosts, or a hostKey pin", h.ID)
			}
		}
	}

	seenActions := map[string]bool{}
	for i := range c.Exec.Actions {
		a := &c.Exec.Actions[i]
		if a.Name == "" {
			return fmt.Errorf("actions[%d]: missing name", i)
		}
		if seenActions[a.Name] {
			return fmt.Errorf("duplicate action name %q", a.Name)
		}
		seenActions[a.Name] = true
		if len(a.Argv) == 0 {
			return fmt.Errorf("action %q: empty argv", a.Name)
		}
		// Fail fast on parameter regexes so a broken template cannot be
		// discovered only at request time.
		for pname, spec := range a.Params {
			if spec.Regex != "" {
				if _, err := regexp.Compile("^(?:" + spec.Regex + ")$"); err != nil {
					return fmt.Errorf("action %q param %q: invalid regex: %v", a.Name, pname, err)
				}
			}
		}
	}

	for i := range c.Tokens {
		t := &c.Tokens[i]
		if !strings.HasPrefix(t.Hash, "sha256:") {
			return fmt.Errorf("tokens[%d]: hash must be \"sha256:<hex>\"", i)
		}
		t.Hash = "sha256:" + strings.ToLower(strings.TrimPrefix(t.Hash, "sha256:"))
		if _, err := hex.DecodeString(strings.TrimPrefix(t.Hash, "sha256:")); err != nil {
			return fmt.Errorf("tokens[%d]: invalid hash: %w", i, err)
		}
		if _, ok := c.Principals[t.Principal]; !ok {
			return fmt.Errorf("tokens[%d]: unknown principal %q", i, t.Principal)
		}
	}
	return nil
}

// cloneConfig deep-copies c so the returned value can be normalized without
// touching the caller's data.
func cloneConfig(c *Config) *Config {
	out := *c
	out.Hosts = make([]Host, len(c.Hosts))
	copy(out.Hosts, c.Hosts)
	out.Tokens = append([]Token(nil), c.Tokens...)
	out.Exec = cloneExecConfig(c.Exec)
	out.Principals = make(map[string]Principal, len(c.Principals))
	for name, p := range c.Principals {
		p.Hosts = append([]string(nil), p.Hosts...)
		p.Actions = append([]string(nil), p.Actions...)
		if p.AllowWrite != nil {
			b := *p.AllowWrite
			p.AllowWrite = &b
		}
		out.Principals[name] = p
	}
	return &out
}

func cloneExecConfig(e ExecConfig) ExecConfig {
	out := e
	out.AllowedCommands = append([]string(nil), e.AllowedCommands...)
	out.Actions = make([]ExecAction, len(e.Actions))
	for i, a := range e.Actions {
		a.Argv = append([]string(nil), a.Argv...)
		a.Params = make(map[string]ExecParamSpec, len(e.Actions[i].Params))
		for pname, spec := range e.Actions[i].Params {
			spec.Enum = append([]string(nil), spec.Enum...)
			a.Params[pname] = spec
		}
		out.Actions[i] = a
	}
	return out
}
