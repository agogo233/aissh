package config

import (
	"strings"
	"testing"
)

func boolPtr(b bool) *bool { return &b }

func baseRaw() *Config {
	return &Config{
		HostKeyPolicy: "strict",
		Exec:          ExecConfig{Allow: true},
		Hosts: []Host{{
			ID: "web-01", Address: "10.0.0.5", User: "root",
			Auth:    AuthConfig{Type: "key", KeyFile: "/keys/web-01"},
			HostKey: "SHA256:" + strings.Repeat("a", 53),
		}},
		Principals: map[string]Principal{
			"ai": {Hosts: []string{"web-01"}, Actions: []string{"*"}},
		},
		Tokens: []Token{{Hash: "sha256:" + strings.Repeat("0", 64), Principal: "ai"}},
	}
}

func mustBuild(t *testing.T, raw *Config) *Config {
	t.Helper()
	snap, err := Build(raw)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return snap
}

func TestBuildFillsDefaults(t *testing.T) {
	snap := mustBuild(t, baseRaw())
	if snap.Listen != DefaultListen {
		t.Fatalf("listen = %q, want default %q", snap.Listen, DefaultListen)
	}
	if snap.Exec.Timeout != 60 || snap.Exec.MaxOutput <= 0 || snap.Exec.MaxConcurrent != 5 {
		t.Fatalf("exec defaults not filled: %+v", snap.Exec)
	}
	if snap.Exec.RedactMode != RedactOn {
		t.Fatalf("redactMode = %q, want %q", snap.Exec.RedactMode, RedactOn)
	}
	if snap.Audit.RetentionDays != DefaultRetentionDays {
		t.Fatalf("retention = %d, want %d", snap.Audit.RetentionDays, DefaultRetentionDays)
	}
}

func TestBuildNormalizesHostAddress(t *testing.T) {
	snap := mustBuild(t, baseRaw())
	if got := snap.Hosts[0].Address; got != "10.0.0.5:22" {
		t.Fatalf("address = %q, want 10.0.0.5:22", got)
	}
}

func TestBuildIsDeepCopy(t *testing.T) {
	raw := baseRaw()
	snap := mustBuild(t, raw)

	// Mutate the input after Build: the snapshot must be unaffected.
	raw.Hosts[0].Name = "mutated"
	v := raw.Principals["ai"]
	v.Hosts[0] = "other-*"
	v.Actions = []string{"none"}
	raw.Principals["ai"] = v
	raw.Exec.Actions = append(raw.Exec.Actions, ExecAction{Name: "ghost"})
	raw.Tokens = append(raw.Tokens, Token{})

	if snap.Hosts[0].Name != "" {
		t.Fatalf("snapshot host mutated: %q", snap.Hosts[0].Name)
	}
	if snap.Principals["ai"].Hosts[0] != "web-01" {
		t.Fatalf("snapshot principal hosts mutated: %v", snap.Principals["ai"].Hosts)
	}
	if snap.Principals["ai"].Actions[0] != "*" {
		t.Fatalf("snapshot principal actions mutated: %v", snap.Principals["ai"].Actions)
	}
	if len(snap.Tokens) != 1 || len(snap.Exec.Actions) != 0 {
		t.Fatalf("snapshot slices aliased: tokens=%d actions=%d", len(snap.Tokens), len(snap.Exec.Actions))
	}
}

func TestBuildCopiesActionParams(t *testing.T) {
	raw := baseRaw()
	raw.Exec.Actions = []ExecAction{{
		Name:   "disk",
		Argv:   []string{"df", "-h", "{{mount}}"},
		Params: map[string]ExecParamSpec{"mount": {Enum: []string{"/", "/data"}}},
	}}
	snap := mustBuild(t, raw)
	if len(snap.Exec.Actions[0].Params) != 1 {
		t.Fatalf("action params lost in snapshot: %+v", snap.Exec.Actions[0].Params)
	}
	raw.Exec.Actions[0].Params["mount"].Enum[0] = "zzz"
	if got := snap.Exec.Actions[0].Params["mount"].Enum[0]; got != "/" {
		t.Fatalf("snapshot enum aliased input: %q", got)
	}
}

func TestBuildRejectsInvalidParamRegex(t *testing.T) {
	raw := baseRaw()
	raw.Exec.Actions = []ExecAction{{
		Name:   "disk",
		Argv:   []string{"df", "-h", "{{mount}}"},
		Params: map[string]ExecParamSpec{"mount": {Regex: "[unclosed"}},
	}}
	if _, err := Build(raw); err == nil || !strings.Contains(err.Error(), "invalid regex") {
		t.Fatalf("expected invalid regex error, got %v", err)
	}
}

func TestBuildRejectsDuplicateActionName(t *testing.T) {
	raw := baseRaw()
	raw.Exec.Actions = []ExecAction{
		{Name: "uptime", Argv: []string{"uptime"}},
		{Name: "uptime", Argv: []string{"uptime2"}},
	}
	if _, err := Build(raw); err == nil || !strings.Contains(err.Error(), "duplicate action") {
		t.Fatalf("expected duplicate action error, got %v", err)
	}
}

func TestBuildRejectsUnknownPrincipalToken(t *testing.T) {
	raw := baseRaw()
	raw.Tokens[0].Principal = "ghost"
	if _, err := Build(raw); err == nil || !strings.Contains(err.Error(), "unknown principal") {
		t.Fatalf("expected unknown principal error, got %v", err)
	}
}

func TestBuildRejectsBadGlob(t *testing.T) {
	raw := baseRaw()
	p := raw.Principals["ai"]
	p.Hosts = []string{"web-["}
	raw.Principals["ai"] = p
	_, err := Build(raw)
	if err == nil {
		t.Fatal("an unclosed glob must fail validation")
	}
	if !strings.Contains(err.Error(), "pattern") {
		t.Fatalf("error should name the bad pattern: %v", err)
	}
	// A well-formed glob still passes.
	p.Hosts = []string{"web-*"}
	raw.Principals["ai"] = p
	if _, err := Build(raw); err != nil {
		t.Fatalf("good glob: %v", err)
	}
}

func TestAllowsWrite(t *testing.T) {
	cases := []struct {
		in  *bool
		out bool
	}{
		{nil, true},
		{boolPtr(true), true},
		{boolPtr(false), false},
	}
	for _, c := range cases {
		p := Principal{AllowWrite: c.in}
		if p.AllowsWrite() != c.out {
			t.Fatalf("AllowsWrite(%v) = %v, want %v", c.in, p.AllowsWrite(), c.out)
		}
	}
}
