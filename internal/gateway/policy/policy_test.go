package policy

import (
	"strings"
	"testing"

	"github.com/agogo233/aissh/internal/gateway/config"
)

func baseExec() config.ExecConfig {
	return config.ExecConfig{
		Allow: true,
		Actions: []config.ExecAction{
			{Name: "uptime", Argv: []string{"uptime"}, ReadOnly: true},
			{
				Name:     "disk",
				Argv:     []string{"df", "-h", "{{mount}}"},
				ReadOnly: true,
				Params:   map[string]config.ExecParamSpec{"mount": {Enum: []string{"/", "/data"}}},
			},
			{
				Name:     "ps",
				Argv:     []string{"docker", "ps", "--format", "{{format}}"},
				ReadOnly: true,
				Params:   map[string]config.ExecParamSpec{"format": {Regex: `^[a-z.{}0-9 -]+$`, MaxLen: 64}},
			},
			{
				Name:     "tail",
				Argv:     []string{"tail", "-n", "50", "{{file}}"},
				ReadOnly: true,
				// Only a length bound: the value is free-form, so path-like
				// values must be rejected by the path rule.
				Params: map[string]config.ExecParamSpec{"file": {MaxLen: 64}},
			},
		},
	}
}

func TestRenderExecAction(t *testing.T) {
	cfg := baseExec()

	r, err := RenderExecAction(cfg, "uptime", nil)
	if err != nil {
		t.Fatalf("uptime: %v", err)
	}
	if r.Command != "uptime" || !r.ReadOnly {
		t.Fatalf("unexpected render: %+v", r)
	}

	r, err = RenderExecAction(cfg, "disk", map[string]string{"mount": "/data"})
	if err != nil {
		t.Fatalf("disk: %v", err)
	}
	if r.Command != "df -h /data" {
		t.Fatalf("unexpected command: %q", r.Command)
	}
}

func TestRenderExecActionRejects(t *testing.T) {
	cfg := baseExec()
	cases := []struct {
		name   string
		action string
		params map[string]string
	}{
		{"unknown action", "nope", nil},
		{"missing required param", "disk", nil},
		{"injection chars", "disk", map[string]string{"mount": "'; rm -rf /"}},
		{"leading dash", "disk", map[string]string{"mount": "-rf"}},
		{"enum mismatch", "disk", map[string]string{"mount": "/etc"}},
		{"unknown param", "uptime", map[string]string{"x": "y"}},
		{"free-form path traversal", "tail", map[string]string{"file": "../../etc/shadow"}},
		{"free-form absolute path", "tail", map[string]string{"file": "/etc/shadow"}},
		{"free-form home path", "tail", map[string]string{"file": "~/x"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := RenderExecAction(cfg, tc.action, tc.params); err == nil {
				t.Fatalf("expected error, got nil")
			}
		})
	}
}

func TestFreeFormSafeValueAllowed(t *testing.T) {
	cfg := baseExec()
	r, err := RenderExecAction(cfg, "tail", map[string]string{"file": "app.log"})
	if err != nil {
		t.Fatalf("plain filename should be allowed: %v", err)
	}
	if r.Command != "tail -n 50 app.log" {
		t.Fatalf("unexpected command: %q", r.Command)
	}
}

func TestEnumPathParamAllowed(t *testing.T) {
	cfg := baseExec()
	// The enum allowlist keeps path values legitimate: /data renders as-is.
	r, err := RenderExecAction(cfg, "disk", map[string]string{"mount": "/data"})
	if err != nil {
		t.Fatalf("enum path value should be allowed: %v", err)
	}
	if r.Command != "df -h /data" {
		t.Fatalf("unexpected command: %q", r.Command)
	}
}

func TestRawDisabled(t *testing.T) {
	cfg := baseExec()
	if _, err := ValidateRawCommandUnrestricted(cfg, "uptime"); err == nil {
		t.Fatal("expected raw to be rejected when disabled")
	}
}

func TestRawEnabled(t *testing.T) {
	cfg := baseExec()
	cfg.AllowRaw = true

	r, err := ValidateRawCommandUnrestricted(cfg, "uptime")
	if err != nil {
		t.Fatalf("uptime: %v", err)
	}
	if r.Command != "uptime" {
		t.Fatalf("unexpected command: %q", r.Command)
	}

	bad := []string{
		"uptime | cat",
		"rm --no-preserve-root /",
		"mkfs.ext4 /dev/sda",
		"echo $(whoami)",
		"cat /etc/passwd > /tmp/x",
		"FOO=bar uptime",
		"exec rm -rf /",
		"eval rm -rf /",
		"env python3 x",
		"bash -c id",
		"dash -c id",
		"xargs rm -rf",
		"trap done EXIT",
		"sfdisk -d /dev/sda",
		"blockdev --flushbufs /dev/sda",
		"hdparm -P /dev/sda",
	}
	for _, cmd := range bad {
		t.Run(cmd, func(t *testing.T) {
			if _, err := ValidateRawCommandUnrestricted(cfg, cmd); err == nil {
				t.Fatalf("expected %q to be rejected", cmd)
			}
		})
	}
}

func TestRawFlagValueTargets(t *testing.T) {
	cfg := baseExec()
	cfg.AllowRaw = true

	// A catastrophic target hidden in a value-bearing flag is refused.
	for _, cmd := range []string{
		"cp --target-directory=/etc /tmp/x",
		"mv --target-directory=/boot a b",
		"tee --append=/etc/hostname",
	} {
		t.Run(cmd, func(t *testing.T) {
			if _, err := ValidateRawCommandUnrestricted(cfg, cmd); err == nil {
				t.Fatalf("expected %q to be rejected", cmd)
			}
		})
	}
	// Harmless flag values and plain flag forms still pass.
	for _, cmd := range []string{
		"cp --preserve=mode /tmp/a /tmp/b",
		"rm -f /tmp/scratch",
		"cp -a /data/a /data/b",
	} {
		t.Run(cmd, func(t *testing.T) {
			if _, err := ValidateRawCommandUnrestricted(cfg, cmd); err != nil {
				t.Fatalf("%q: %v", cmd, err)
			}
		})
	}
}

func TestShellQuote(t *testing.T) {
	if got := shellQuote("safe-1.2_3/x"); got != "safe-1.2_3/x" {
		t.Fatalf("safe value should be unquoted: %q", got)
	}
	got := shellQuote("a'b c")
	if !strings.HasPrefix(got, "'") || !strings.HasSuffix(got, "'") {
		t.Fatalf("unsafe value should be quoted: %q", got)
	}
}
