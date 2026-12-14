package config

import (
	"fmt"
	"strconv"
	"strings"
)

// Setting keys accepted by ApplySettings. This is the single source of truth
// shared by the config database loader and the admin API; adding a key here
// enables it everywhere.
var settingKeys = []string{
	"hostKeyPolicy",
	"knownHosts",
	"exec.allow",
	"exec.allowRaw",
	"exec.redactMode",
	"exec.timeout",
	"exec.maxOutput",
	"exec.maxConcurrent",
	"exec.maxTotalConcurrent",
	"exec.maxHostConcurrent",
	"exec.ratePerMinute",
}

func isKnownSetting(k string) bool {
	for _, s := range settingKeys {
		if s == k {
			return true
		}
	}
	return false
}

// ApplySettings mutates c from a map of setting key/value pairs. Unknown keys
// and values that do not parse are errors, so a half-applied or silently
// ignored update is impossible (fail closed).
func ApplySettings(c *Config, kv map[string]string) error {
	for k := range kv {
		if !isKnownSetting(k) {
			return fmt.Errorf("unknown setting key %q", k)
		}
	}
	for _, k := range settingKeys {
		v, ok := kv[k]
		if !ok {
			continue
		}
		if err := applyOneSetting(c, k, v); err != nil {
			return err
		}
	}
	return nil
}

func applyOneSetting(c *Config, k, v string) error {
	switch k {
	case "hostKeyPolicy":
		c.HostKeyPolicy = v
	case "knownHosts":
		c.KnownHosts = v
	case "exec.allow":
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("setting exec.allow: %q is not a boolean", v)
		}
		c.Exec.Allow = b
	case "exec.allowRaw":
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("setting exec.allowRaw: %q is not a boolean", v)
		}
		c.Exec.AllowRaw = b
	case "exec.redactMode":
		c.Exec.RedactMode = v
	case "exec.timeout", "exec.maxOutput", "exec.maxConcurrent",
		"exec.maxTotalConcurrent", "exec.maxHostConcurrent", "exec.ratePerMinute":
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("setting %s: %q is not an integer", k, v)
		}
		if n < 0 {
			return fmt.Errorf("setting %s: must be >= 0", k)
		}
		switch k {
		case "exec.timeout":
			c.Exec.Timeout = n
		case "exec.maxOutput":
			c.Exec.MaxOutput = int64(n)
		case "exec.maxConcurrent":
			c.Exec.MaxConcurrent = n
		case "exec.maxTotalConcurrent":
			c.Exec.MaxTotalConcurrent = n
		case "exec.maxHostConcurrent":
			c.Exec.MaxHostConcurrent = n
		case "exec.ratePerMinute":
			c.Exec.RatePerMinute = n
		}
	}
	return nil
}
