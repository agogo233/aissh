package policy

import (
	"fmt"
	"path"
	"strings"

	"github.com/agogo233/aissh/internal/gateway/config"
)

// ValidateRawCommandUnrestricted is the "unrestricted" mode policy.
//
// Raw mode is only reachable when explicitly enabled by both the gateway
// config and the caller's principal. It still parses the command with a real
// shell parser (so pipes/redirections/subshells and other compound syntax are
// rejected), re-quotes the normalized argv, and refuses a small set of
// catastrophic operations. The original raw string is never executed.
func ValidateRawCommandUnrestricted(cfg config.ExecConfig, command string) (*RenderedExec, error) {
	if !cfg.AllowRaw {
		return nil, fmt.Errorf("raw command mode is disabled")
	}
	normalized, err := parseRawCommand(command)
	if err != nil {
		return nil, err
	}
	if len(normalized) == 0 {
		return nil, fmt.Errorf("empty command")
	}
	argv0 := baseName(normalized[0])
	if rawWrapperCommands[argv0] {
		return nil, fmt.Errorf("wrapper command %q is not allowed", argv0)
	}
	if len(cfg.AllowedCommands) > 0 && !containsString(cfg.AllowedCommands, argv0) {
		return nil, fmt.Errorf("command %q is not in allowedCommands", argv0)
	}
	if err := rejectDangerousArgs(argv0, normalized); err != nil {
		return nil, err
	}
	if err := rejectCatastrophic(argv0, normalized); err != nil {
		return nil, err
	}
	cmd := make([]string, 0, len(normalized))
	for _, a := range normalized {
		cmd = append(cmd, shellQuote(a))
	}
	return &RenderedExec{
		Command:      strings.Join(cmd, " "),
		RenderedArgv: normalized,
	}, nil
}

func baseName(p string) string {
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

// rawWrapperCommands can spawn, delegate to, or re-interpret another program,
// which would bypass the argv0-based command policy. They are always refused in
// raw mode. Shell builtins are included because the command is executed by the
// remote login shell, not passed to execve directly.
var rawWrapperCommands = map[string]bool{
	"env": true, "command": true, "nice": true, "nohup": true, "timeout": true,
	"setsid": true, "stdbuf": true, "sudo": true, "doas": true, "busybox": true,
	"su": true, "chroot": true, "runuser": true,
	// shell builtins / evaluators
	"exec": true, "eval": true, "trap": true, "builtin": true, "source": true,
	".": true,
	// process launchers / interpreters of other programs
	"xargs": true, "flock": true, "watch": true, "script": true, "ionice": true,
	"chrt": true, "taskset": true, "strace": true, "gdb": true, "tmux": true,
	"screen": true, "unshare": true, "nsenter": true,
}

func containsString(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// dangerousFlagPatterns blocks flag/argument combinations that let a binary
// spawn a sub-shell or run arbitrary code on the target.
var dangerousFlagPatterns = map[string][]string{
	"find":      {"-exec", "-execdir", "-ok", "-okdir", "-fexec", "-fexecdir", "-delete"},
	"tar":       {"--to-command", "--ifunc", "--checkpoint-action"},
	"git":       {"-c", "--exec-path", "--git-dir", "config", "alias"},
	"ssh":       {"-o", "-E", "ProxyCommand", "LocalCommand", "PerSession"},
	"python":    {"-c", "-m", "-c "},
	"python3":   {"-c", "-m"},
	"perl":      {"-e", "-m"},
	"ruby":      {"-e", "-r"},
	"node":      {"-e", "--eval", "--require"},
	"php":       {"-r", "-d", "-e"},
	"awk":       {"system(", "getline"},
	"sed":       {"-e", "-i", "-f"},
	"xargs":     {"-I", "-i", "-l", "-a"},
	"curl":      {"--form", "--upload-file", "--cookie", "-o", "-F", "-T"},
	"wget":      {"--post-data", "--post-file", "--no-check-certificate"},
	"docker":    {"run", "exec", "build", "cp", "import"},
	"kubectl":   {"apply", "exec", "create", "delete", "cp"},
	"env":       {"-i", "--ignore-environment"},
	"bash":      {"-c"},
	"sh":        {"-c"},
	"dash":      {"-c"},
	"zsh":       {"-c"},
	"ksh":       {"-c"},
	"csh":       {"-c"},
	"tcsh":      {"-c"},
	"ash":       {"-c"},
	"fish":      {"-c"},
	"systemctl": {"reboot", "poweroff", "halt", "suspend", "hibernate", "isolate", "emergency", "rescue"},
}

func rejectDangerousArgs(argv0 string, argv []string) error {
	patterns, ok := dangerousFlagPatterns[argv0]
	if !ok {
		return nil
	}
	for _, arg := range argv[1:] {
		for _, p := range patterns {
			if strings.Contains(arg, p) {
				return fmt.Errorf("argument %q is not allowed for %q", arg, argv0)
			}
		}
	}
	return nil
}

// catastrophicPrefixes are system trees that must never be the target of a
// recursive destructive command issued by an AI caller.
var catastrophicPrefixes = []string{
	"/etc", "/boot", "/bin", "/sbin", "/lib", "/lib64", "/dev", "/proc", "/sys",
	"/usr", "/root", "/home", "/var", "/opt", "/srv", "/mnt", "/media", "/run",
}

// cleanTarget normalizes a path argument and reports whether it points at a
// catastrophic location. Relative paths are treated as if rooted so that
// "etc" is checked like "/etc"; parent traversal and the current directory are
// always rejected.
func cleanTarget(p string) (string, bool) {
	clean := path.Clean(p)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return clean, true
	}
	abs := clean
	if !strings.HasPrefix(abs, "/") {
		abs = "/" + abs
	}
	if abs == "/" {
		return clean, true
	}
	for _, c := range catastrophicPrefixes {
		if abs == c || strings.HasPrefix(abs, c+"/") {
			return clean, true
		}
	}
	return clean, false
}

func rejectCatastrophic(argv0 string, argv []string) error {
	// Any mkfs.* and disk tools are always refused.
	if strings.HasPrefix(argv0, "mkfs") || argv0 == "wipefs" || argv0 == "mke2fs" ||
		argv0 == "fdisk" || argv0 == "parted" || argv0 == "sgdisk" ||
		argv0 == "sfdisk" || argv0 == "blockdev" || argv0 == "hdparm" ||
		argv0 == "mkswap" || argv0 == "blkdiscard" {
		return fmt.Errorf("refusing disk formatting command %q", argv0)
	}

	switch argv0 {
	case "rm":
		for _, a := range argv[1:] {
			if a == "--no-preserve-root" {
				return fmt.Errorf("refusing destructive rm: --no-preserve-root")
			}
			if _, bad := cleanTarget(a); bad {
				return fmt.Errorf("refusing destructive rm on %q", a)
			}
		}
	case "dd":
		for _, a := range argv[1:] {
			if strings.HasPrefix(a, "of=") {
				target := strings.TrimPrefix(a, "of=")
				if !strings.HasPrefix(target, "/") {
					return fmt.Errorf("refusing dd to relative path %q", target)
				}
				if _, bad := cleanTarget(target); bad {
					return fmt.Errorf("refusing dd to system path %q", target)
				}
			}
		}
	case "cp", "mv", "install", "ln", "tee", "truncate", "shred":
		for _, a := range argv[1:] {
			if strings.HasPrefix(a, "-") {
				// A value-bearing flag such as --target-directory=/etc hides
				// the target after '='; check that value too.
				if i := strings.IndexByte(a, '='); i >= 0 {
					if _, bad := cleanTarget(a[i+1:]); bad {
						return fmt.Errorf("refusing destructive %q on system path in flag %q", argv0, a)
					}
				}
				continue
			}
			if _, bad := cleanTarget(a); bad {
				return fmt.Errorf("refusing destructive %q on system path %q", argv0, a)
			}
		}
	case "shutdown", "reboot", "poweroff", "halt", "init", "telinit":
		return fmt.Errorf("refusing power command %q", argv0)
	case "chmod", "chown":
		recursive, critical := false, false
		for _, a := range argv[1:] {
			switch a {
			case "-R", "-r", "--recursive":
				recursive = true
			}
			if _, bad := cleanTarget(a); bad {
				critical = true
			}
		}
		if recursive && critical {
			return fmt.Errorf("refusing recursive %q on a system path", argv0)
		}
	}
	return nil
}
