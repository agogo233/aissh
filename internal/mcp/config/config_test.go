package config

import (
	"os"
	"testing"
)

func setEnv(t *testing.T, kv map[string]string) {
	t.Helper()
	for k, v := range kv {
		if v == "" {
			os.Unsetenv(k)
			continue
		}
		t.Setenv(k, v)
	}
}

func TestLoadDisabledByDefault(t *testing.T) {
	setEnv(t, map[string]string{
		"MCP_TOKEN": "", "GATEWAY_URL": "", "GATEWAY_TOKEN": "", "MCP_DEFAULT_TIMEOUT": "",
	})
	c := Load()
	if c.Enabled() {
		t.Fatal("MCP must be disabled when MCP_TOKEN is empty")
	}
	if c.Validate() != nil {
		t.Fatalf("disabled layer must pass Validate: %v", c.Validate())
	}
	if c.DefaultTimeout != 60 {
		t.Fatalf("default timeout = %d, want 60", c.DefaultTimeout)
	}
	if c.ListenAddr != "127.0.0.1:8080" {
		t.Fatalf("listen addr = %q", c.ListenAddr)
	}
}

func TestLoadClampsTimeout(t *testing.T) {
	setEnv(t, map[string]string{"MCP_DEFAULT_TIMEOUT": "9999"})
	if got := Load().DefaultTimeout; got != 300 {
		t.Fatalf("timeout not clamped: %d", got)
	}
	setEnv(t, map[string]string{"MCP_DEFAULT_TIMEOUT": "0"})
	if got := Load().DefaultTimeout; got != 60 {
		t.Fatalf("zero timeout not defaulted: %d", got)
	}
	setEnv(t, map[string]string{"MCP_DEFAULT_TIMEOUT": "bogus"})
	if got := Load().DefaultTimeout; got != 60 {
		t.Fatalf("bad timeout not defaulted: %d", got)
	}
}

func TestValidateRequiresGateway(t *testing.T) {
	setEnv(t, map[string]string{"MCP_TOKEN": "x", "GATEWAY_URL": "", "GATEWAY_TOKEN": ""})
	if err := Load().Validate(); err == nil {
		t.Fatal("expected error for missing GATEWAY_URL")
	}
	setEnv(t, map[string]string{"MCP_TOKEN": "x", "GATEWAY_URL": "http://127.0.0.1:9090", "GATEWAY_TOKEN": ""})
	if err := Load().Validate(); err == nil {
		t.Fatal("expected error for missing GATEWAY_TOKEN")
	}
	setEnv(t, map[string]string{"MCP_TOKEN": "x", "GATEWAY_URL": "://broken", "GATEWAY_TOKEN": "g"})
	if err := Load().Validate(); err == nil {
		t.Fatal("expected error for a malformed GATEWAY_URL")
	}
	setEnv(t, map[string]string{"MCP_TOKEN": "x", "GATEWAY_URL": "http://127.0.0.1:9090", "GATEWAY_TOKEN": "g"})
	if err := Load().Validate(); err != nil {
		t.Fatalf("complete config rejected: %v", err)
	}
}

func TestLoopbackBase(t *testing.T) {
	for listen, want := range map[string]string{
		"0.0.0.0:9090": "http://127.0.0.1:9090",
		"[::]:9090":    "http://127.0.0.1:9090",
		":9090":        "http://127.0.0.1:9090",
		"127.0.0.1:99": "http://127.0.0.1:99",
		"db-host:9090": "http://db-host:9090",
		"[::1]:9090":   "http://[::1]:9090",
	} {
		got, err := LoopbackBase(listen)
		if err != nil {
			t.Fatalf("%s: %v", listen, err)
		}
		if got != want {
			t.Fatalf("%s -> %s, want %s", listen, got, want)
		}
	}
	if _, err := LoopbackBase("garbage"); err == nil {
		t.Fatal("expected error for hostless listen address")
	}
}
