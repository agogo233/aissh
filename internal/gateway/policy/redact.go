package policy

import "regexp"

// Output redaction modes. Redaction is on by default so a misconfigured
// deployment cannot expose credentials to the AI caller.
const (
	RedactOn  = "on"
	RedactOff = "off"
)

type redaction struct {
	pattern *regexp.Regexp
	replace string
}

var redactions = []redaction{
	// Private key blocks are multi-line and must be replaced as a whole.
	{
		pattern: regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)`),
		replace: `[REDACTED PRIVATE KEY]`,
	},
	// Bearer tokens in HTTP-style output.
	{
		pattern: regexp.MustCompile(`(?i)\b(Bearer|Basic)(\s+)(\S+)`),
		replace: `${1}${2}[REDACTED]`,
	},
	// KEY=value / "key": "value" pairs whose key looks like a credential.
	{
		pattern: regexp.MustCompile(`(?i)("?)([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL)[A-Z0-9_]*)("?)(\s*[:=]\s*)("(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s,;}\]]+)`),
		replace: `${1}${2}${3}${4}[REDACTED]`,
	},
	// Credentials embedded in URLs: scheme://user:password@host.
	{
		pattern: regexp.MustCompile(`(?i)(://[^/\s:@]+:)[^@\s/]+(@)`),
		replace: `${1}[REDACTED]${2}`,
	},
}

// Redact masks credential-like fragments in command output. Any mode other
// than RedactOff enables redaction, including the empty (unset) value.
func Redact(s, mode string) string {
	if mode == RedactOff {
		return s
	}
	for _, r := range redactions {
		s = r.pattern.ReplaceAllString(s, r.replace)
	}
	return s
}
