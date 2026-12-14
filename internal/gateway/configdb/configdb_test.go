package configdb

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agogo233/aissh/internal/gateway/config"
)

const validYAML = `
listen: 127.0.0.1:9090
hostKeyPolicy: strict
exec:
  allow: true
  redactMode: on
  actions:
    - name: uptime
      argv: ["uptime"]
      readOnly: true
hosts:
  - id: web-01
    name: Web 01
    address: 10.0.0.5
    user: root
    auth:
      type: key
      keyFile: /etc/ssh-gateway/keys/web-01
    hostKey: "SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
principals:
  ai:
    hosts: ["web-*"]
    actions: ["*"]
tokens:
  - hash: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
    principal: ai
`

func openTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "config.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func writeYAML(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFreshDBIsEmpty(t *testing.T) {
	db := openTestDB(t)
	if !db.Empty() {
		t.Fatal("fresh db should be empty")
	}
}

func TestImportFromYAMLAndLoad(t *testing.T) {
	db := openTestDB(t)
	if err := db.ImportFromYAML(writeYAML(t), "tester"); err != nil {
		t.Fatalf("ImportFromYAML: %v", err)
	}
	if db.Empty() {
		t.Fatal("db should not be empty after import")
	}
	snap, err := db.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(snap.Hosts) != 1 || snap.Hosts[0].ID != "web-01" {
		t.Fatalf("hosts: %+v", snap.Hosts)
	}
	if snap.Hosts[0].Address != "10.0.0.5:22" {
		t.Fatalf("address not normalized: %q", snap.Hosts[0].Address)
	}
	if len(snap.Tokens) != 1 || snap.Tokens[0].Principal != "ai" {
		t.Fatalf("tokens: %+v", snap.Tokens)
	}
	if p, ok := snap.Principals["ai"]; !ok {
		t.Fatalf("principal ai missing: %+v", snap.Principals)
	} else if p.AllowWrite != nil || !p.AllowsWrite() {
		t.Fatalf("legacy principal must default to write-capable: %+v", p)
	}
	if len(snap.Exec.Actions) != 1 || snap.Exec.Actions[0].Name != "uptime" || !snap.Exec.Actions[0].ReadOnly {
		t.Fatalf("actions: %+v", snap.Exec.Actions)
	}
}

func TestCreateAndRevokeToken(t *testing.T) {
	db := openTestDB(t)
	if err := db.ImportFromYAML(writeYAML(t), "seed"); err != nil {
		t.Fatal(err)
	}
	plaintext, err := db.CreateToken("ai", "ci key", "tester")
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	if len(plaintext) != 64 {
		t.Fatalf("unexpected token length %d", len(plaintext))
	}
	// The hash of the plaintext must be what Load exposes.
	snap, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Tokens) != 2 {
		t.Fatalf("want 2 tokens, got %d", len(snap.Tokens))
	}
	sum := sha256.Sum256([]byte(plaintext))
	want := "sha256:" + hex.EncodeToString(sum[:])
	found := false
	for _, tk := range snap.Tokens {
		if tk.Hash == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("created token hash %q not in loaded tokens", want)
	}
	// The plaintext must never be stored.
	var stored string
	if err := db.db.QueryRow(`SELECT GROUP_CONCAT(hash) FROM tokens`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, plaintext) {
		t.Fatal("token plaintext leaked into the store")
	}

	// The last active token cannot be revoked... but now there are two.
	var id int64
	if err := db.db.QueryRow(`SELECT id FROM tokens WHERE hash = ?`, want).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if err := db.RevokeToken(id, "tester"); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	snap, err = db.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Tokens) != 1 {
		t.Fatalf("want 1 active token after revoke, got %d", len(snap.Tokens))
	}
	// Now the last one is protected.
	var lastID int64
	if err := db.db.QueryRow(`SELECT id FROM tokens WHERE revoked_at IS NULL`).Scan(&lastID); err != nil {
		t.Fatal(err)
	}
	if err := db.RevokeToken(lastID, "tester"); err == nil {
		t.Fatal("revoking the last active token must fail")
	}
}

func TestDeleteLastPrincipalRefused(t *testing.T) {
	db := openTestDB(t)
	if err := db.ImportFromYAML(writeYAML(t), "seed"); err != nil {
		t.Fatal(err)
	}
	if err := db.DeletePrincipal("ai", "tester"); err == nil {
		t.Fatal("deleting the last principal must fail")
	}
	// Two principals: the one with tokens cannot be deleted either.
	p := config.Principal{Hosts: []string{"web-*"}, Actions: []string{"*"}}
	if err := db.UpsertPrincipal("ops", p, nil, "tester"); err != nil {
		t.Fatal(err)
	}
	if err := db.DeletePrincipal("ai", "tester"); err == nil {
		t.Fatal("principal with active tokens must not be deletable")
	}
}

func TestSettingsRoundTrip(t *testing.T) {
	db := openTestDB(t)
	if err := db.ImportFromYAML(writeYAML(t), "seed"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("exec.maxTotalConcurrent", "32", "tester"); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
	snap, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	if snap.Exec.MaxTotalConcurrent != 32 {
		t.Fatalf("MaxTotalConcurrent = %d, want 32", snap.Exec.MaxTotalConcurrent)
	}
}

func TestSetSettingsStrict(t *testing.T) {
	db := openTestDB(t)
	if err := db.ImportFromYAML(writeYAML(t), "seed"); err != nil {
		t.Fatal(err)
	}
	// Unknown keys and values that do not parse must fail the dry-run.
	for _, bad := range []map[string]string{
		{"nope": "1"},
		{"exec.timeout": "abc"},
		{"exec.timeout": "-5"},
	} {
		err := db.CheckMutation(func(c *config.Config) error {
			return config.ApplySettings(c, bad)
		})
		if err == nil {
			t.Fatalf("%v: expected a validation error", bad)
		}
	}
	// Good keys land in one transaction with a single change-log row.
	if err := db.SetSettings(map[string]string{"exec.ratePerMinute": "5", "exec.timeout": "120"}, "tester"); err != nil {
		t.Fatalf("SetSettings: %v", err)
	}
	snap, err := db.Load()
	if err != nil {
		t.Fatal(err)
	}
	if snap.Exec.RatePerMinute != 5 || snap.Exec.Timeout != 120 {
		t.Fatalf("settings not applied: %+v", snap.Exec)
	}
	changes, err := db.RecentChanges(10)
	if err != nil {
		t.Fatal(err)
	}
	sets := 0
	for _, c := range changes {
		if c.Entity == "settings" {
			sets++
		}
	}
	if sets != 1 {
		t.Fatalf("expected one settings change row, got %d", sets)
	}
}

func TestRecentChanges(t *testing.T) {
	db := openTestDB(t)
	if err := db.ImportFromYAML(writeYAML(t), "seed"); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertHost(config.Host{ID: "db-01", Name: "DB", Address: "10.0.0.9:22", User: "root",
		Auth: config.AuthConfig{Type: "key", KeyFile: "/keys/db"}, HostKey: "SHA256:" + strings.Repeat("c", 53)}, nil, "tester"); err != nil {
		t.Fatal(err)
	}
	changes, err := db.RecentChanges(10)
	if err != nil {
		t.Fatalf("RecentChanges: %v", err)
	}
	if len(changes) < 2 {
		t.Fatalf("want at least 2 changes, got %d", len(changes))
	}
	if changes[0].Entity != "host" || changes[0].EntityID != "db-01" {
		t.Fatalf("newest change = %+v", changes[0])
	}
}

func TestBackupProducesUsableCopy(t *testing.T) {
	db := openTestDB(t)
	if err := db.ImportFromYAML(writeYAML(t), "seed"); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "backup.db")
	if err := db.Backup(dst); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	backup, err := Open(dst)
	if err != nil {
		t.Fatalf("Open backup: %v", err)
	}
	defer backup.Close()
	snap, err := backup.Load()
	if err != nil {
		t.Fatalf("Load from backup: %v", err)
	}
	if len(snap.Hosts) != 1 {
		t.Fatalf("backup hosts: %+v", snap.Hosts)
	}
}

func TestDBFilePermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.db")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("db file mode = %o, want 600", perm)
	}
}

func TestUpsertRecordsBeforeSnapshot(t *testing.T) {
	db := openTestDB(t)
	if err := db.ImportFromYAML(writeYAML(t), "seed"); err != nil {
		t.Fatal(err)
	}
	// The seed created web-01 with keyFile /etc/ssh-gateway/keys/web-01.
	// Upsert it with a new key file; the change log must keep the old value.
	changed := config.Host{
		ID: "web-01", Name: "Web 01", Address: "10.0.0.5", User: "root",
		Auth:    config.AuthConfig{Type: "key", KeyFile: "/keys/rotated"},
		HostKey: "SHA256:" + strings.Repeat("e", 53),
	}
	if err := db.UpsertHost(changed, nil, "tester"); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}
	changes, err := db.RecentChanges(10)
	if err != nil {
		t.Fatal(err)
	}
	var up *Change
	for i := range changes {
		if changes[i].Entity == "host" && changes[i].EntityID == "web-01" && changes[i].Action == "upsert" {
			up = &changes[i]
		}
	}
	if up == nil {
		t.Fatalf("host upsert change row missing: %+v", changes)
	}
	if !strings.Contains(up.BeforeJSON, "/etc/ssh-gateway/keys/web-01") {
		t.Fatalf("before_json lost the previous value: %q", up.BeforeJSON)
	}
	if !strings.Contains(up.AfterJSON, "/keys/rotated") {
		t.Fatalf("after_json missing the new value: %q", up.AfterJSON)
	}
}

func TestRevokeUnknownToken(t *testing.T) {
	db := openTestDB(t)
	if err := db.ImportFromYAML(writeYAML(t), "seed"); err != nil {
		t.Fatal(err)
	}
	// The seed leaves one active token; the last-token guard would shadow the
	// not-found path, so create a second token first.
	if _, err := db.CreateToken("ai", "second", "tester"); err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	if err := db.RevokeToken(999999, "tester"); !errors.Is(err, ErrTokenNotFound) {
		t.Fatalf("revoke unknown token = %v, want ErrTokenNotFound", err)
	}
}

func TestDeleteOrphanPrincipal(t *testing.T) {
	db := openTestDB(t)
	if err := db.ImportFromYAML(writeYAML(t), "seed"); err != nil {
		t.Fatal(err)
	}
	// A second principal so the last-principal guard does not shadow the
	// orphan-token guard.
	if err := db.UpsertPrincipal("ops", config.Principal{Hosts: []string{"web-*"}, Actions: []string{"*"}}, nil, "tester"); err != nil {
		t.Fatalf("UpsertPrincipal: %v", err)
	}
	// ai has an active token, so deleting it must surface ErrActiveTokens.
	if err := db.DeletePrincipal("ai", "tester"); !errors.Is(err, ErrActiveTokens) {
		t.Fatalf("delete principal with tokens = %v, want ErrActiveTokens", err)
	}
}

func TestCreateTokenUnknownPrincipal(t *testing.T) {
	db := openTestDB(t)
	if err := db.ImportFromYAML(writeYAML(t), "seed"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateToken("ghost", "label", "tester"); !errors.Is(err, ErrUnknownPrincipal) {
		t.Fatalf("create token for unknown principal = %v, want ErrUnknownPrincipal", err)
	}
}

func TestSetSettingsRecordsBeforeSnapshot(t *testing.T) {
	db := openTestDB(t)
	if err := db.ImportFromYAML(writeYAML(t), "seed"); err != nil {
		t.Fatal(err)
	}
	// Seed wrote exec.redactMode=on into settings; changing it must keep
	// the previous value in before_json.
	if err := db.SetSettings(map[string]string{"exec.redactMode": "off"}, "tester"); err != nil {
		t.Fatalf("SetSettings: %v", err)
	}
	changes, err := db.RecentChanges(10)
	if err != nil {
		t.Fatal(err)
	}
	var set *Change
	for i := range changes {
		if changes[i].Entity == "settings" && changes[i].Action == "set" {
			set = &changes[i]
		}
	}
	if set == nil {
		t.Fatalf("settings change row missing: %+v", changes)
	}
	if !strings.Contains(set.BeforeJSON, "exec.redactMode") || !strings.Contains(set.BeforeJSON, "on") {
		t.Fatalf("before_json lost the previous value: %q", set.BeforeJSON)
	}
	if !strings.Contains(set.AfterJSON, "off") {
		t.Fatalf("after_json missing the new value: %q", set.AfterJSON)
	}
}
