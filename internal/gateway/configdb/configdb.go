// Package configdb persists the mutable gateway policy (hosts, principals,
// tokens, actions, settings) to SQLite and produces validated, immutable
// config snapshots. Audit/execution logs live in a separate audit database;
// this file is only re-read on apply, so it can use a durable write strategy.
package configdb

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/agogo233/aissh/internal/gateway/config"
)

// schemaVersion is the current config schema. Bump and add a migration step
// when the layout changes; older DBs are upgraded in Open.
const schemaVersion = 1

// changesRetention bounds how long config_changes history is kept.
const changesRetention = 90 * 24 * time.Hour

const schema = `
CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);

CREATE TABLE IF NOT EXISTS hosts (
	id          TEXT PRIMARY KEY,
	name        TEXT NOT NULL DEFAULT '',
	address     TEXT NOT NULL,
	user        TEXT NOT NULL,
	auth_type   TEXT NOT NULL DEFAULT 'key',
	key_file    TEXT NOT NULL DEFAULT '',
	password_env TEXT NOT NULL DEFAULT '',
	host_key    TEXT NOT NULL DEFAULT '',
	known_hosts TEXT NOT NULL DEFAULT '',
	updated_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS principals (
	name             TEXT PRIMARY KEY,
	allow_raw        INTEGER NOT NULL DEFAULT 0,
	allow_write      INTEGER,
	timeout          INTEGER NOT NULL DEFAULT 0,
	max_concurrent   INTEGER NOT NULL DEFAULT 0,
	rate_per_minute  INTEGER NOT NULL DEFAULT 0,
	hosts_json       TEXT NOT NULL DEFAULT '[]',
	actions_json     TEXT NOT NULL DEFAULT '[]',
	updated_at       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tokens (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	hash         TEXT NOT NULL UNIQUE,
	principal    TEXT NOT NULL,
	label         TEXT NOT NULL DEFAULT '',
	created_at   INTEGER NOT NULL,
	last_used_at INTEGER,
	revoked_at   INTEGER
);
CREATE INDEX IF NOT EXISTS idx_tokens_principal ON tokens(principal);

CREATE TABLE IF NOT EXISTS actions (
	name       TEXT PRIMARY KEY,
	argv_json  TEXT NOT NULL,
	params_json TEXT NOT NULL DEFAULT '{}',
	read_only  INTEGER NOT NULL DEFAULT 0,
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS config_changes (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	ts         INTEGER NOT NULL,
	actor      TEXT NOT NULL,
	action     TEXT NOT NULL,
	entity     TEXT NOT NULL,
	entity_id  TEXT NOT NULL,
	before_json TEXT,
	after_json  TEXT
);
CREATE INDEX IF NOT EXISTS idx_changes_ts ON config_changes(ts);
`

// DB is a handle on the config database.
type DB struct {
	db *sql.DB
}

// Change is one recorded mutation.
type Change struct {
	TS         time.Time `json:"ts"`
	Actor      string    `json:"actor"`
	Action     string    `json:"action"`
	Entity     string    `json:"entity"`
	EntityID   string    `json:"entity_id"`
	BeforeJSON string    `json:"before_json,omitempty"`
	AfterJSON  string    `json:"after_json,omitempty"`
}

// Open opens (and migrates) the config database. The directory is created
// 0700 and the file 0600 so policy and token hashes are not world-readable.
func Open(path string) (*DB, error) {
	if path == "" {
		return nil, fmt.Errorf("config db path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA synchronous=FULL;",
	} {
		if _, err := db.Exec(pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply %q: %w", pragma, err)
		}
	}
	if err := os.Chmod(path, 0o600); err != nil {
		log.Printf("configdb: chmod %s: %v", path, err)
	}
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate config schema: %w", err)
	}
	if err := migrate(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	// Bound the change log on every open; it is a compliance aid, not
	// durable state, so a startup prune is enough.
	if _, err := db.Exec(`DELETE FROM config_changes WHERE ts < ?`, time.Now().Add(-changesRetention).UnixMilli()); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("prune config_changes: %w", err)
	}
	return &DB{db: db}, nil
}

func migrate(db *sql.DB) error {
	var cur int
	if err := db.QueryRow(`SELECT version FROM schema_version LIMIT 1`).Scan(&cur); err != nil {
		cur = 0
	}
	if cur >= schemaVersion {
		return nil
	}
	// v1: record the schema version.
	if _, err := db.Exec(`INSERT OR REPLACE INTO schema_version(version) VALUES (?)`, schemaVersion); err != nil {
		return fmt.Errorf("set schema version: %w", err)
	}
	return nil
}

// Close closes the database.
func (d *DB) Close() error { return d.db.Close() }

// Empty reports whether the database holds no principals or tokens yet, i.e.
// it is a fresh store that still needs a YAML import.
func (d *DB) Empty() bool {
	var n int
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM principals`).Scan(&n); err != nil {
		return true
	}
	return n == 0
}

// --- read helpers for the admin API -----------------------------------------

// Host is one stored host row with its updated_at stamp.
type HostRow struct {
	Host    config.Host
	Updated int64
}

// Principal is one stored principal row with its updated_at stamp.
type PrincipalRow struct {
	Name    string
	P       config.Principal
	Updated int64
}

// ActionRow is one stored action template with its updated_at stamp.
type ActionRow struct {
	Action  config.ExecAction
	Updated int64
}

// TokenRow is one stored token. Only its hash is kept; the plaintext exists
// only in the moment it was created. RevokedAt is 0 for active tokens.
type TokenRow struct {
	ID        int64  `json:"id"`
	Hash      string `json:"hash"`
	Principal string `json:"principal"`
	Label     string `json:"label,omitempty"`
	CreatedAt int64  `json:"created_at"`
	RevokedAt int64  `json:"revoked_at,omitempty"`
}

func (d *DB) Hosts() ([]HostRow, error) {
	rows, err := d.db.Query(`SELECT id, name, address, user, auth_type, key_file,
		password_env, host_key, known_hosts, updated_at FROM hosts ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HostRow
	for rows.Next() {
		var r HostRow
		if err := rows.Scan(&r.Host.ID, &r.Host.Name, &r.Host.Address, &r.Host.User,
			&r.Host.Auth.Type, &r.Host.Auth.KeyFile, &r.Host.Auth.PasswordEnv,
			&r.Host.HostKey, &r.Host.KnownHosts, &r.Updated); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) Principals() ([]PrincipalRow, error) {
	rows, err := d.db.Query(`SELECT name, allow_raw, allow_write, timeout, max_concurrent,
		rate_per_minute, hosts_json, actions_json, updated_at FROM principals ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PrincipalRow
	for rows.Next() {
		var (
			r              PrincipalRow
			allowWrite     sql.NullInt64
			hosts, actions []byte
			raw            int
		)
		if err := rows.Scan(&r.Name, &raw, &allowWrite, &r.P.Timeout, &r.P.MaxConcurrent,
			&r.P.RatePerMinute, &hosts, &actions, &r.Updated); err != nil {
			return nil, err
		}
		r.P.AllowRaw = raw == 1
		if allowWrite.Valid {
			b := allowWrite.Int64 == 1
			r.P.AllowWrite = &b
		}
		_ = json.Unmarshal(hosts, &r.P.Hosts)
		_ = json.Unmarshal(actions, &r.P.Actions)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) Actions() ([]ActionRow, error) {
	rows, err := d.db.Query(`SELECT name, argv_json, params_json, read_only, updated_at
		FROM actions ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ActionRow
	for rows.Next() {
		var (
			r            ActionRow
			argv, params []byte
			ro           int
		)
		if err := rows.Scan(&r.Action.Name, &argv, &params, &ro, &r.Updated); err != nil {
			return nil, err
		}
		r.Action.ReadOnly = ro == 1
		_ = json.Unmarshal(argv, &r.Action.Argv)
		_ = json.Unmarshal(params, &r.Action.Params)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) Tokens() ([]TokenRow, error) {
	rows, err := d.db.Query(`SELECT id, hash, principal, label, created_at, revoked_at
		FROM tokens ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TokenRow
	for rows.Next() {
		var (
			r       TokenRow
			revoked sql.NullInt64
		)
		if err := rows.Scan(&r.ID, &r.Hash, &r.Principal, &r.Label, &r.CreatedAt, &revoked); err != nil {
			return nil, err
		}
		if revoked.Valid {
			r.RevokedAt = revoked.Int64
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) Settings() (map[string]string, error) {
	rows, err := d.db.Query(`SELECT key, value FROM settings ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// Load assembles a validated, immutable snapshot from the database.
func (d *DB) Load() (*config.Config, error) {
	raw, err := d.Raw()
	if err != nil {
		return nil, err
	}
	return config.Build(raw)
}

// Raw assembles the current policy from the database without validation.
func (d *DB) Raw() (*config.Config, error) {
	var c config.Config
	if err := d.loadHosts(&c); err != nil {
		return nil, err
	}
	if err := d.loadPrincipals(&c); err != nil {
		return nil, err
	}
	if err := d.loadTokens(&c); err != nil {
		return nil, err
	}
	if err := d.loadActions(&c); err != nil {
		return nil, err
	}
	if err := d.loadSettings(&c); err != nil {
		return nil, err
	}
	return &c, nil
}

// CheckMutation reports whether the database state, with mutate applied in
// memory, would pass validation. It is the dry-run used before persisting
// admin changes. mutate may return an error (e.g. a settings value that does
// not parse), which aborts validation.
func (d *DB) CheckMutation(mutate func(*config.Config) error) error {
	raw, err := d.Raw()
	if err != nil {
		return err
	}
	if mutate != nil {
		if err := mutate(raw); err != nil {
			return err
		}
	}
	_, err = config.Build(raw)
	return err
}

func (d *DB) loadHosts(c *config.Config) error {
	rows, err := d.db.Query(`SELECT id, name, address, user, auth_type, key_file,
		password_env, host_key, known_hosts FROM hosts ORDER BY id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var h config.Host
		if err := rows.Scan(&h.ID, &h.Name, &h.Address, &h.User, &h.Auth.Type,
			&h.Auth.KeyFile, &h.Auth.PasswordEnv, &h.HostKey, &h.KnownHosts); err != nil {
			return err
		}
		c.Hosts = append(c.Hosts, h)
	}
	return rows.Err()
}

func (d *DB) loadPrincipals(c *config.Config) error {
	rows, err := d.db.Query(`SELECT name, allow_raw, allow_write, timeout, max_concurrent,
		rate_per_minute, hosts_json, actions_json FROM principals ORDER BY name`)
	if err != nil {
		return err
	}
	defer rows.Close()
	c.Principals = map[string]config.Principal{}
	for rows.Next() {
		var (
			name           string
			p              config.Principal
			allowWrite     sql.NullInt64
			hosts, actions []byte
		)
		var raw int
		if err := rows.Scan(&name, &raw, &allowWrite, &p.Timeout, &p.MaxConcurrent,
			&p.RatePerMinute, &hosts, &actions); err != nil {
			return err
		}
		p.AllowRaw = raw == 1
		if allowWrite.Valid {
			b := allowWrite.Int64 == 1
			p.AllowWrite = &b
		}
		if err := json.Unmarshal(hosts, &p.Hosts); err != nil {
			return fmt.Errorf("principal %q hosts_json: %w", name, err)
		}
		if err := json.Unmarshal(actions, &p.Actions); err != nil {
			return fmt.Errorf("principal %q actions_json: %w", name, err)
		}
		c.Principals[name] = p
	}
	return rows.Err()
}

func (d *DB) loadTokens(c *config.Config) error {
	rows, err := d.db.Query(`SELECT hash, principal FROM tokens WHERE revoked_at IS NULL ORDER BY id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var t config.Token
		if err := rows.Scan(&t.Hash, &t.Principal); err != nil {
			return err
		}
		c.Tokens = append(c.Tokens, t)
	}
	return rows.Err()
}

func (d *DB) loadActions(c *config.Config) error {
	rows, err := d.db.Query(`SELECT name, argv_json, params_json, read_only FROM actions ORDER BY name`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			a            config.ExecAction
			argv, params []byte
			ro           int
		)
		if err := rows.Scan(&a.Name, &argv, &params, &ro); err != nil {
			return err
		}
		a.ReadOnly = ro == 1
		if err := json.Unmarshal(argv, &a.Argv); err != nil {
			return fmt.Errorf("action %q argv_json: %w", a.Name, err)
		}
		if err := json.Unmarshal(params, &a.Params); err != nil {
			return fmt.Errorf("action %q params_json: %w", a.Name, err)
		}
		c.Exec.Actions = append(c.Exec.Actions, a)
	}
	return rows.Err()
}

func (d *DB) loadSettings(c *config.Config) error {
	rows, err := d.db.Query(`SELECT key, value FROM settings`)
	if err != nil {
		return err
	}
	defer rows.Close()
	kv := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return err
		}
		kv[k] = v
	}
	if err := rows.Err(); err != nil {
		return err
	}
	// Unknown keys are a load error (fail closed): the store is only written
	// through validated paths, so a foreign key means a corrupted DB.
	return config.ApplySettings(c, kv)
}

// --- mutation helpers ------------------------------------------------------

// ErrConflict means an If-Match timestamp no longer matches the stored row.
var ErrConflict = errors.New("configdb: conflict")

// Sentinel business-rule errors; the admin layer classifies them with
// errors.Is: ErrLastPrincipal/ErrActiveTokens/ErrUnknownPrincipal/ErrLastToken
// map to 409, ErrTokenNotFound to 404.
var (
	ErrLastPrincipal    = errors.New("cannot delete the last principal")
	ErrActiveTokens     = errors.New("revoke the principal's active tokens first")
	ErrUnknownPrincipal = errors.New("unknown principal")
	ErrLastToken        = errors.New("cannot revoke the last active token")
	ErrTokenNotFound    = errors.New("token not found or already revoked")
)

func (d *DB) now() int64 { return time.Now().UnixMilli() }

// recordChange writes a config_changes row using the caller's transaction.
func recordChange(tx *sql.Tx, actor, action, entity, entityID, beforeJSON, afterJSON string) error {
	bj, aj := nullJSON(beforeJSON), nullJSON(afterJSON)
	_, err := tx.Exec(`INSERT INTO config_changes(ts, actor, action, entity, entity_id, before_json, after_json)
		VALUES (?,?,?,?,?,?,?)`, time.Now().UnixMilli(), actor, action, entity, entityID, bj, aj)
	return err
}

func nullJSON(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// The *BeforeJSONTx helpers read the row that is about to change, inside the
// caller's transaction, so config_changes.before_json captures what the value
// was before the mutation. All of them return "" when the row is absent or
// unreadable: the change log is advisory and must never block a write.
func (d *DB) hostBeforeJSONTx(tx *sql.Tx, id string) string {
	var h config.Host
	err := tx.QueryRow(`SELECT id, name, address, user, auth_type, key_file,
		password_env, host_key, known_hosts FROM hosts WHERE id = ?`, id).
		Scan(&h.ID, &h.Name, &h.Address, &h.User, &h.Auth.Type,
			&h.Auth.KeyFile, &h.Auth.PasswordEnv, &h.HostKey, &h.KnownHosts)
	if err != nil {
		return ""
	}
	return jsonOf(h)
}

func (d *DB) principalBeforeJSONTx(tx *sql.Tx, name string) string {
	var (
		p              config.Principal
		allowWrite     sql.NullInt64
		hosts, actions []byte
		raw            int
	)
	err := tx.QueryRow(`SELECT allow_raw, allow_write, timeout, max_concurrent,
		rate_per_minute, hosts_json, actions_json FROM principals WHERE name = ?`, name).
		Scan(&raw, &allowWrite, &p.Timeout, &p.MaxConcurrent,
			&p.RatePerMinute, &hosts, &actions)
	if err != nil {
		return ""
	}
	p.AllowRaw = raw == 1
	if allowWrite.Valid {
		b := allowWrite.Int64 == 1
		p.AllowWrite = &b
	}
	if err := json.Unmarshal(hosts, &p.Hosts); err != nil {
		return ""
	}
	if err := json.Unmarshal(actions, &p.Actions); err != nil {
		return ""
	}
	return jsonOf(p)
}

func (d *DB) actionBeforeJSONTx(tx *sql.Tx, name string) string {
	var (
		a            config.ExecAction
		argv, params []byte
		ro           int
	)
	err := tx.QueryRow(`SELECT argv_json, params_json, read_only FROM actions WHERE name = ?`, name).
		Scan(&argv, &params, &ro)
	if err != nil {
		return ""
	}
	a.Name = name
	a.ReadOnly = ro == 1
	if err := json.Unmarshal(argv, &a.Argv); err != nil {
		return ""
	}
	_ = json.Unmarshal(params, &a.Params)
	return jsonOf(a)
}

func (d *DB) tokenBeforeJSONTx(tx *sql.Tx, id int64) string {
	var (
		hash, principal, label string
		created, revoked       sql.NullInt64
	)
	err := tx.QueryRow(`SELECT hash, principal, label, created_at, revoked_at
		FROM tokens WHERE id = ?`, id).
		Scan(&hash, &principal, &label, &created, &revoked)
	if err != nil {
		return ""
	}
	tok := map[string]any{"hash": hash, "principal": principal, "label": label, "created_at": created.Int64}
	if revoked.Valid {
		tok["revoked_at"] = revoked.Int64
	}
	return jsonOf(tok)
}

func (d *DB) settingsBeforeJSONTx(tx *sql.Tx, keys []string) string {
	if len(keys) == 0 {
		return ""
	}
	args := make([]any, len(keys))
	for i, k := range keys {
		args[i] = k
	}
	q := `SELECT key, value FROM settings WHERE key IN (` + strings.Repeat("?,", len(keys)-1) + `?)`
	rows, err := tx.Query(q, args...)
	if err != nil {
		return ""
	}
	defer rows.Close()
	prev := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return ""
		}
		prev[k] = v
	}
	if len(prev) == 0 {
		return ""
	}
	b, err := json.Marshal(prev)
	if err != nil {
		return ""
	}
	return string(b)
}

// checkUpdatedAtTx enforces an If-Match within the caller's open transaction.
// A missing row is treated as a fresh insert (no conflict).
func (d *DB) checkUpdatedAtTx(tx *sql.Tx, table, keyName, key string, ifMatch *int64) error {
	if ifMatch == nil {
		return nil
	}
	var cur int64
	err := tx.QueryRow(`SELECT updated_at FROM `+table+` WHERE `+keyName+` = ?`, key).Scan(&cur)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	if cur != *ifMatch {
		return ErrConflict
	}
	return nil
}

// --- hosts ----------------------------------------------------------------

// UpsertHost inserts or updates a host and records the change. If ifMatch is
// non-nil, the stored row's updated_at must equal *ifMatch (ErrConflict
// otherwise); a missing row (new insert) is unaffected.
func (d *DB) UpsertHost(h config.Host, ifMatch *int64, actor string) error {
	// A host needs some host-key material or a global known_hosts to be
	// usable; that is validated at Load time, so we only enforce non-empty
	// identity here.
	if h.ID == "" {
		return fmt.Errorf("host id is empty")
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	if ifMatch != nil {
		var cur int64
		if err := tx.QueryRow(`SELECT updated_at FROM hosts WHERE id = ?`, h.ID).Scan(&cur); err == nil {
			if cur != *ifMatch {
				tx.Rollback()
				return ErrConflict
			}
		}
	}
	before := d.hostBeforeJSONTx(tx, h.ID)
	if _, err := tx.Exec(`INSERT INTO hosts(id, name, address, user, auth_type, key_file,
		password_env, host_key, known_hosts, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
		name=excluded.name, address=excluded.address, user=excluded.user,
		auth_type=excluded.auth_type, key_file=excluded.key_file,
		password_env=excluded.password_env, host_key=excluded.host_key,
		known_hosts=excluded.known_hosts, updated_at=excluded.updated_at`,
		h.ID, h.Name, h.Address, h.User, orKey(h.Auth.Type), h.Auth.KeyFile,
		h.Auth.PasswordEnv, h.HostKey, h.KnownHosts, d.now()); err != nil {
		tx.Rollback()
		return err
	}
	if err := recordChange(tx, actor, "upsert", "host", h.ID, before, jsonOf(h)); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func orKey(t string) string {
	if t == "" {
		return "key"
	}
	return t
}

// DeleteHost removes a host and records the change. If ifMatch is non-nil the
// stored updated_at must match (ErrConflict otherwise).
func (d *DB) DeleteHost(id string, ifMatch *int64, actor string) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	if ifMatch != nil {
		var cur int64
		if err := tx.QueryRow(`SELECT updated_at FROM hosts WHERE id = ?`, id).Scan(&cur); err == nil {
			if cur != *ifMatch {
				tx.Rollback()
				return ErrConflict
			}
		}
	}
	before := d.hostBeforeJSONTx(tx, id)
	if _, err := tx.Exec(`DELETE FROM hosts WHERE id = ?`, id); err != nil {
		tx.Rollback()
		return err
	}
	if err := recordChange(tx, actor, "delete", "host", id, before, ""); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// --- principals -----------------------------------------------------------

// UpsertPrincipal inserts or updates a principal and records the change. An
// optional ifMatch enforces optimistic concurrency on the stored updated_at.
func (d *DB) UpsertPrincipal(name string, p config.Principal, ifMatch *int64, actor string) error {
	if name == "" {
		return fmt.Errorf("principal name is empty")
	}
	hostsJSON, err := json.Marshal(p.Hosts)
	if err != nil {
		return err
	}
	actionsJSON, err := json.Marshal(p.Actions)
	if err != nil {
		return err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	if ifMatch != nil {
		if err := d.checkUpdatedAtTx(tx, "principals", "name", name, ifMatch); err != nil {
			tx.Rollback()
			return err
		}
	}
	aw := any(sql.NullInt64{})
	if p.AllowWrite != nil {
		if *p.AllowWrite {
			aw = 1
		} else {
			aw = 0
		}
	}
	before := d.principalBeforeJSONTx(tx, name)
	_, err = tx.Exec(`INSERT INTO principals(name, allow_raw, allow_write, timeout, max_concurrent,
		rate_per_minute, hosts_json, actions_json, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?)
		ON CONFLICT(name) DO UPDATE SET
		allow_raw=excluded.allow_raw, allow_write=excluded.allow_write,
		timeout=excluded.timeout, max_concurrent=excluded.max_concurrent,
		rate_per_minute=excluded.rate_per_minute, hosts_json=excluded.hosts_json,
		actions_json=excluded.actions_json, updated_at=excluded.updated_at`,
		name, boolInt(p.AllowRaw), aw, p.Timeout, p.MaxConcurrent, p.RatePerMinute,
		string(hostsJSON), string(actionsJSON), d.now())
	if err != nil {
		tx.Rollback()
		return err
	}
	if err := recordChange(tx, actor, "upsert", "principal", name, before, jsonOf(p)); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// DeletePrincipal removes a principal. It refuses to delete the last
// principal and to leave active tokens orphaned (revoke them first). The
// checks run inside the transaction so concurrent deletions cannot race past
// them.
func (d *DB) DeletePrincipal(name, actor string) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	var total, withTokens int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM principals`).Scan(&total); err != nil {
		tx.Rollback()
		return err
	}
	if total <= 1 {
		tx.Rollback()
		return ErrLastPrincipal
	}
	if err := tx.QueryRow(`SELECT COUNT(*) FROM tokens WHERE principal = ? AND revoked_at IS NULL`, name).Scan(&withTokens); err != nil {
		tx.Rollback()
		return err
	}
	if withTokens > 0 {
		tx.Rollback()
		return fmt.Errorf("principal %q: %w", name, ErrActiveTokens)
	}
	before := d.principalBeforeJSONTx(tx, name)
	if _, err := tx.Exec(`DELETE FROM principals WHERE name = ?`, name); err != nil {
		tx.Rollback()
		return err
	}
	if err := recordChange(tx, actor, "delete", "principal", name, before, ""); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// --- tokens ---------------------------------------------------------------

// CreateToken mints a bearer token for a principal. The plaintext is returned
// exactly once; only its sha256 hash is stored.
func (d *DB) CreateToken(principal, label, actor string) (string, error) {
	var exists int
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM principals WHERE name = ?`, principal).Scan(&exists); err != nil {
		return "", err
	}
	if exists == 0 {
		return "", fmt.Errorf("principal %q: %w", principal, ErrUnknownPrincipal)
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	plaintext := hex.EncodeToString(raw)
	sum := sha256hex(plaintext)
	tx, err := d.db.Begin()
	if err != nil {
		return "", err
	}
	if _, err := tx.Exec(`INSERT INTO tokens(hash, principal, label, created_at) VALUES (?,?,?,?)`,
		"sha256:"+sum, principal, label, d.now()); err != nil {
		tx.Rollback()
		return "", err
	}
	if err := recordChange(tx, actor, "create", "token", principal, "", jsonOf(map[string]string{"principal": principal, "label": label})); err != nil {
		tx.Rollback()
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return plaintext, nil
}

// RevokeToken revokes a token by id. It refuses to revoke the last active
// token, which would lock every caller out; the check runs inside the
// transaction so concurrent revocations cannot race past it.
func (d *DB) RevokeToken(id int64, actor string) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	var active int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM tokens WHERE revoked_at IS NULL`).Scan(&active); err != nil {
		tx.Rollback()
		return err
	}
	if active <= 1 {
		tx.Rollback()
		return ErrLastToken
	}
	before := d.tokenBeforeJSONTx(tx, id)
	res, err := tx.Exec(`UPDATE tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`, d.now(), id)
	if err != nil {
		tx.Rollback()
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		tx.Rollback()
		return ErrTokenNotFound
	}
	if err := recordChange(tx, actor, "revoke", "token", fmt.Sprint(id), before, ""); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// --- actions --------------------------------------------------------------

// UpsertAction inserts or updates an action template and records the change.
func (d *DB) UpsertAction(a config.ExecAction, actor string) error {
	if a.Name == "" {
		return fmt.Errorf("action name is empty")
	}
	argvJSON, err := json.Marshal(a.Argv)
	if err != nil {
		return err
	}
	paramsJSON, err := json.Marshal(a.Params)
	if err != nil {
		paramsJSON = []byte("{}")
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	before := d.actionBeforeJSONTx(tx, a.Name)
	_, err = tx.Exec(`INSERT INTO actions(name, argv_json, params_json, read_only, updated_at)
		VALUES (?,?,?,?,?)
		ON CONFLICT(name) DO UPDATE SET
		argv_json=excluded.argv_json, params_json=excluded.params_json,
		read_only=excluded.read_only, updated_at=excluded.updated_at`,
		a.Name, string(argvJSON), string(paramsJSON), boolInt(a.ReadOnly), d.now())
	if err != nil {
		tx.Rollback()
		return err
	}
	if err := recordChange(tx, actor, "upsert", "action", a.Name, before, jsonOf(a)); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// DeleteAction removes an action template and records the change.
func (d *DB) DeleteAction(name, actor string) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	before := d.actionBeforeJSONTx(tx, name)
	if _, err := tx.Exec(`DELETE FROM actions WHERE name = ?`, name); err != nil {
		tx.Rollback()
		return err
	}
	if err := recordChange(tx, actor, "delete", "action", name, before, ""); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// --- settings -------------------------------------------------------------

// SetSetting upserts a single settings key.
func (d *DB) SetSetting(key, value, actor string) error {
	return d.SetSettings(map[string]string{key: value}, actor)
}

// SetSettings upserts every key in one transaction and records a single
// change-log row, so a failed update cannot leave the store half-written.
// Keys are validated by the caller (config.ApplySettings) before this runs.
func (d *DB) SetSettings(kv map[string]string, actor string) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	keys := make([]string, 0, len(kv))
	for k := range kv {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	before := d.settingsBeforeJSONTx(tx, keys)
	for _, k := range keys {
		if _, err := tx.Exec(`INSERT INTO settings(key, value) VALUES (?,?)
			ON CONFLICT(key) DO UPDATE SET value=excluded.value`, k, kv[k]); err != nil {
			tx.Rollback()
			return err
		}
	}
	after, _ := json.Marshal(kv)
	if err := recordChange(tx, actor, "set", "settings", strings.Join(keys, ","), before, string(after)); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// --- change log -----------------------------------------------------------

// RecentChanges returns the newest config mutations, newest first.
func (d *DB) RecentChanges(limit int) ([]Change, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := d.db.Query(`SELECT ts, actor, action, entity, entity_id, before_json, after_json
		FROM config_changes ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Change
	for rows.Next() {
		var c Change
		var ts int64
		var b, a sql.NullString
		if err := rows.Scan(&ts, &c.Actor, &c.Action, &c.Entity, &c.EntityID, &b, &a); err != nil {
			return nil, err
		}
		c.TS = time.UnixMilli(ts)
		if b.Valid {
			c.BeforeJSON = b.String
		}
		if a.Valid {
			c.AfterJSON = a.String
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// --- import / export ------------------------------------------------------

// ImportFromYAML loads a YAML config file and replaces the stored policy.
// It is used to seed a fresh database and to round-trip a YAML backup.
func (d *DB) ImportFromYAML(path, actor string) error {
	raw, err := config.Load(path)
	if err != nil {
		return err
	}
	// raw is already a validated snapshot; hand it to the generic import.
	return d.Import(raw, actor)
}

// Import replaces the stored policy with the contents of a validated config
// snapshot, recording a single change entry.
func (d *DB) Import(c *config.Config, actor string) error {
	return d.replaceFrom(c, actor)
}

func (d *DB) replaceFrom(c *config.Config, actor string) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`DELETE FROM hosts`); err != nil {
		return err
	}
	for _, h := range c.Hosts {
		if _, err := tx.Exec(`INSERT INTO hosts(id, name, address, user, auth_type, key_file,
			password_env, host_key, known_hosts, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)`,
			h.ID, h.Name, h.Address, h.User, orKey(h.Auth.Type), h.Auth.KeyFile,
			h.Auth.PasswordEnv, h.HostKey, h.KnownHosts, d.now()); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM principals`); err != nil {
		return err
	}
	for name, p := range c.Principals {
		if err := d.insertPrincipalTx(tx, name, p); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM tokens`); err != nil {
		return err
	}
	for _, t := range c.Tokens {
		if _, err := tx.Exec(`INSERT INTO tokens(hash, principal, label, created_at) VALUES (?,?,?,?)`,
			t.Hash, t.Principal, "", d.now()); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM actions`); err != nil {
		return err
	}
	for _, a := range c.Exec.Actions {
		argvJSON, _ := json.Marshal(a.Argv)
		paramsJSON, _ := json.Marshal(a.Params)
		if _, err := tx.Exec(`INSERT INTO actions(name, argv_json, params_json, read_only, updated_at)
			VALUES (?,?,?,?,?)`, a.Name, string(argvJSON), string(paramsJSON), boolInt(a.ReadOnly), d.now()); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM settings`); err != nil {
		return err
	}
	for _, s := range settingsOf(c) {
		if _, err := tx.Exec(`INSERT INTO settings(key, value) VALUES (?,?)`, s.k, s.v); err != nil {
			return err
		}
	}
	if err := recordChange(tx, actor, "import", "all", "", "", `{"hosts":`+fmt.Sprint(len(c.Hosts))+`,"principals":`+fmt.Sprint(len(c.Principals))+`}`); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) insertPrincipalTx(tx *sql.Tx, name string, p config.Principal) error {
	hostsJSON, _ := json.Marshal(p.Hosts)
	actionsJSON, _ := json.Marshal(p.Actions)
	aw := any(sql.NullInt64{})
	if p.AllowWrite != nil {
		if *p.AllowWrite {
			aw = 1
		} else {
			aw = 0
		}
	}
	_, err := tx.Exec(`INSERT INTO principals(name, allow_raw, allow_write, timeout, max_concurrent,
		rate_per_minute, hosts_json, actions_json, updated_at) VALUES (?,?,?,?,?,?,?,?,?)`,
		name, boolInt(p.AllowRaw), aw, p.Timeout, p.MaxConcurrent, p.RatePerMinute,
		string(hostsJSON), string(actionsJSON), d.now())
	return err
}

type kv struct{ k, v string }

func settingsOf(c *config.Config) []kv {
	return []kv{
		{"hostKeyPolicy", c.HostKeyPolicy},
		{"knownHosts", c.KnownHosts},
		{"exec.allow", fmt.Sprint(c.Exec.Allow)},
		{"exec.allowRaw", fmt.Sprint(c.Exec.AllowRaw)},
		{"exec.timeout", fmt.Sprint(c.Exec.Timeout)},
		{"exec.maxOutput", fmt.Sprint(c.Exec.MaxOutput)},
		{"exec.maxConcurrent", fmt.Sprint(c.Exec.MaxConcurrent)},
		{"exec.maxTotalConcurrent", fmt.Sprint(c.Exec.MaxTotalConcurrent)},
		{"exec.maxHostConcurrent", fmt.Sprint(c.Exec.MaxHostConcurrent)},
		{"exec.ratePerMinute", fmt.Sprint(c.Exec.RatePerMinute)},
		{"exec.redactMode", c.Exec.RedactMode},
	}
}

// --- backup ----------------------------------------------------------------

// Backup writes a consistent copy of the database to dst using SQLite's
// online backup, which is safe while the gateway keeps running. dst must not
// exist yet and its parent directory must be writable.
func (d *DB) Backup(dst string) error {
	_, err := d.db.Exec(`VACUUM INTO ?`, dst)
	return err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func jsonOf(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

func sha256hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
