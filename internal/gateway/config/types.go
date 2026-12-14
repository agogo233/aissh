package config

// ExecParamSpec constrains the value of a single action parameter.
type ExecParamSpec struct {
	Enum   []string `yaml:"enum" json:"enum,omitempty"`
	Regex  string   `yaml:"regex" json:"regex,omitempty"`
	MaxLen int      `yaml:"maxLen" json:"max_len,omitempty"`
}

// ExecAction is a fixed argv template: callers only fill in the declared params.
type ExecAction struct {
	Name     string                   `yaml:"name" json:"name"`
	Argv     []string                 `yaml:"argv" json:"argv"`
	Params   map[string]ExecParamSpec `yaml:"params" json:"params,omitempty"`
	ReadOnly bool                     `yaml:"readOnly" json:"read_only"`
}

// ExecConfig controls the non-interactive SSH exec endpoint.
type ExecConfig struct {
	Allow         bool  `yaml:"allow"`
	AllowRaw      bool  `yaml:"allowRaw"`
	Timeout       int   `yaml:"timeout"`
	MaxOutput     int64 `yaml:"maxOutput"`
	MaxConcurrent int   `yaml:"maxConcurrent"`
	RatePerMinute int   `yaml:"ratePerMinute"`
	// MaxTotalConcurrent caps concurrent execs across all principals; 0 = no cap.
	MaxTotalConcurrent int `yaml:"maxTotalConcurrent"`
	// MaxHostConcurrent caps concurrent execs against a single host; 0 = no cap.
	MaxHostConcurrent int          `yaml:"maxHostConcurrent"`
	AllowedCommands   []string     `yaml:"allowedCommands"`
	Actions           []ExecAction `yaml:"actions"`
	RedactMode        string       `yaml:"redactMode"`
}

// AuthConfig describes how the gateway authenticates to one target host.
type AuthConfig struct {
	// Type is "key" (default) or "password".
	Type string `yaml:"type" json:"type"`
	// KeyFile is the private key path, used when Type is "key".
	KeyFile string `yaml:"keyFile" json:"key_file,omitempty"`
	// PasswordEnv names the environment variable holding the password.
	PasswordEnv string `yaml:"passwordEnv" json:"password_env,omitempty"`
}

// Host is one managed SSH target.
type Host struct {
	ID         string     `yaml:"id" json:"id"`
	Name       string     `yaml:"name" json:"name,omitempty"`
	Address    string     `yaml:"address" json:"address"`
	User       string     `yaml:"user" json:"user"`
	Auth       AuthConfig `yaml:"auth" json:"auth"`
	HostKey    string     `yaml:"hostKey" json:"host_key,omitempty"`
	KnownHosts string     `yaml:"knownHosts" json:"known_hosts,omitempty"`
}

// Principal is one AI caller identity, bound to a token.
type Principal struct {
	// Hosts is a list of host id patterns (exact or shell glob).
	Hosts []string `yaml:"hosts" json:"hosts"`
	// Actions is the list of allowed action names, or ["*"] for all.
	Actions  []string `yaml:"actions" json:"actions"`
	AllowRaw bool     `yaml:"allowRaw" json:"allow_raw"`
	// AllowWrite gates write operations. A nil value means "legacy/unset" and
	// is treated as true so existing configs keep their behavior; an explicit
	// false makes the principal read-only (only actions marked readOnly).
	// Raw mode is always a write.
	AllowWrite *bool `yaml:"allowWrite" json:"allow_write"`
	// Per-principal overrides; zero means "use the global exec defaults".
	Timeout       int `yaml:"timeout" json:"timeout"`
	MaxConcurrent int `yaml:"maxConcurrent" json:"max_concurrent"`
	RatePerMinute int `yaml:"ratePerMinute" json:"rate_per_minute"`
}

// AllowsWrite reports whether the principal may run write operations.
func (p Principal) AllowsWrite() bool {
	return p.AllowWrite == nil || *p.AllowWrite
}

// Token maps a hashed bearer token to a principal.
type Token struct {
	// Hash is "sha256:<hex>" of the raw token.
	Hash      string `yaml:"hash"`
	Principal string `yaml:"principal"`
}

// AuditConfig controls the SQLite audit store.
type AuditConfig struct {
	DB            string `yaml:"db"`
	RetentionDays int    `yaml:"retentionDays"`
	StoreOutput   bool   `yaml:"storeOutput"`
	TwoPhase      bool   `yaml:"twoPhase"`
}

// Config is the root gateway configuration.
type Config struct {
	Listen        string               `yaml:"listen"`
	HostKeyPolicy string               `yaml:"hostKeyPolicy"`
	KnownHosts    string               `yaml:"knownHosts"`
	Exec          ExecConfig           `yaml:"exec"`
	Audit         AuditConfig          `yaml:"audit"`
	Hosts         []Host               `yaml:"hosts"`
	Principals    map[string]Principal `yaml:"principals"`
	Tokens        []Token              `yaml:"tokens"`
	// Store selects where policy is read from: "yaml" (default) or "db".
	Store string `yaml:"configStore"`
	// ConfigDB is the SQLite config database path, used when Store == "db".
	ConfigDB string `yaml:"configDB"`
	// AdminListen enables the management API on a separate listener. Empty
	// (default) disables it; it is only available when Store == "db".
	AdminListen string `yaml:"adminListen"`
	// AdminTokenHash ("sha256:<hex>") or dev-only AdminToken authenticate the
	// management API on every request.
	AdminTokenHash string `yaml:"adminTokenHash"`
	AdminToken     string `yaml:"adminToken"`
	// AdminTrustedProxies lists the CIDRs/IPs of reverse proxies in front of
	// the admin listener. When set, the per-IP limiter keys on the first
	// untrusted X-Forwarded-For hop; when empty (default) the socket's
	// RemoteAddr is used and X-Forwarded-For is ignored.
	AdminTrustedProxies []string `yaml:"adminTrustedProxies"`
}
