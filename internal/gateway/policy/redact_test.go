package policy

import (
	"strings"
	"testing"
)

func TestRedactModes(t *testing.T) {
	input := "PASSWORD=hunter2\nall good\n"
	if got := Redact(input, RedactOff); got != input {
		t.Fatalf("off: got %q, want unchanged", got)
	}
	if got := Redact(input, ""); got != "PASSWORD=[REDACTED]\nall good\n" {
		t.Fatalf("default: got %q", got)
	}
}

func TestRedact(t *testing.T) {
	privKey := "-----BEGIN OPENSSH PRIVATE KEY-----\nsecretline\n-----END OPENSSH PRIVATE KEY-----"
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "assignment and json key",
			in:   "export API_TOKEN=abc123\n{\"password\":\"s3cr3t\"}\n",
			want: "export API_TOKEN=[REDACTED]\n{\"password\":[REDACTED]}\n",
		},
		{
			name: "quoted values with spaces",
			in:   "PASSWORD=\"abc def\"\ntoken: 'a b'\n",
			want: "PASSWORD=[REDACTED]\ntoken: [REDACTED]\n",
		},
		{
			name: "escaped quotes in values",
			in:   "PASSWORD=\"pa\\\"ss w0rd\"\ntoken: 'a\\'b c'\n",
			want: "PASSWORD=[REDACTED]\ntoken: [REDACTED]\n",
		},
		{
			name: "bearer and basic tokens",
			in:   "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc\nAuthorization: Basic dXNlcjpwYXNz\n",
			want: "Authorization: Bearer [REDACTED]\nAuthorization: Basic [REDACTED]\n",
		},
		{
			name: "truncated private key",
			in:   "-----BEGIN RSA PRIVATE KEY-----\nQUJDREVGRw==",
			want: "[REDACTED PRIVATE KEY]",
		},
		{
			name: "private key block",
			in:   "key:\n" + privKey + "\nend",
			want: "key:\n[REDACTED PRIVATE KEY]\nend",
		},
		{
			name: "url credentials",
			in:   "postgres://admin:pw@db:5432/app\n",
			want: "postgres://admin:[REDACTED]@db:5432/app\n",
		},
		{
			name: "normal output untouched",
			in:   "uptime: 1 day, load average: 0.12\n",
			want: "uptime: 1 day, load average: 0.12\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Redact(tc.in, RedactOn)
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			if strings.Contains(got, "s3cr3t") || strings.Contains(got, "abc123") || strings.Contains(got, "secretline") {
				t.Fatalf("secret leaked: %q", got)
			}
		})
	}
}
