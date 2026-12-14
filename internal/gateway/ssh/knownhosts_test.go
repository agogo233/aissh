package ssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func testKey(t *testing.T) gossh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := gossh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func testCallback(t *testing.T, path, policy, pinned, address string) func(gossh.PublicKey) error {
	t.Helper()
	cb, err := HostKeyCallback(path, policy, pinned, address)
	if err != nil {
		t.Fatalf("HostKeyCallback: %v", err)
	}
	// The callback ignores the network/addr arguments (the lookup key is
	// fixed at construction); only the presented key matters here.
	return func(key gossh.PublicKey) error { return cb("", nil, key) }
}

func TestHostKeyStrictRejectsUnknown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known_hosts")
	check := testCallback(t, path, "strict", "", "10.0.0.5:2222")

	if err := check(testKey(t)); err == nil {
		t.Fatal("strict mode must refuse an unknown host key")
	}
	// And a strict check never writes to the file.
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(content)) != "" {
		t.Fatalf("strict mode must not append, file got: %q", content)
	}
}

func TestHostKeyTofuAppendsFirstUse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known_hosts")
	check := testCallback(t, path, "tofu", "", "10.0.0.5:2222")
	key1, key2 := testKey(t), testKey(t)

	if err := check(key1); err != nil {
		t.Fatalf("tofu first use must record the key: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "10.0.0.5") {
		t.Fatalf("tofu did not append to known_hosts: %q", content)
	}
	// Re-presenting the recorded key verifies.
	if err := check(key1); err != nil {
		t.Fatalf("recorded key must verify: %v", err)
	}
	// A different key for the same host is the MITM signal: refused even in
	// tofu mode.
	if err := check(key2); err == nil {
		t.Fatal("a mismatched host key must be refused even in tofu mode")
	}
}

func TestHostKeyMismatchAlwaysRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known_hosts")
	key1, key2 := testKey(t), testKey(t)
	lookup := knownhosts.Normalize("10.0.0.5:2222")
	line := knownhosts.Line([]string{lookup}, key1)
	if err := os.WriteFile(path, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check := testCallback(t, path, "strict", "", "10.0.0.5:2222")

	if err := check(key2); err == nil {
		t.Fatal("a key that differs from the recorded entry must be refused")
	}
	if err := check(key1); err != nil {
		t.Fatalf("the recorded key must verify: %v", err)
	}
}

func TestHostKeyPinned(t *testing.T) {
	key := testKey(t)
	check := testCallback(t, "", "strict", gossh.FingerprintSHA256(key), "10.0.0.5:2222")
	if err := check(key); err != nil {
		t.Fatalf("pinned key must verify: %v", err)
	}
	if err := check(testKey(t)); err == nil {
		t.Fatal("a different key must not match the pin")
	}
	// A non-SHA256 pin is rejected at construction time.
	if _, err := HostKeyCallback("", "strict", "MD5:zzzz", "10.0.0.5:2222"); err == nil {
		t.Fatal("a non-SHA256 pin must be rejected")
	}
	// No pin and no known_hosts path is a configuration error.
	if _, err := HostKeyCallback("", "strict", "", "10.0.0.5:2222"); err == nil {
		t.Fatal("empty known_hosts path without a pin must fail")
	}
}
