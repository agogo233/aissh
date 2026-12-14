package ssh

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// HostKeyCallback builds a host key verifier for one exec call.
//
// pinned, when non-empty, is a "SHA256:..." fingerprint that must match the
// presented key exactly. Otherwise the key is checked against knownHostsPath:
// in "strict" mode an unknown key is rejected; in "tofu" mode it is appended
// on first use.
func HostKeyCallback(knownHostsPath, policy, pinned, address string) (gossh.HostKeyCallback, error) {
	if pinned != "" {
		if !strings.HasPrefix(pinned, "SHA256:") {
			return nil, fmt.Errorf("hostKey must be a SHA256: fingerprint")
		}
		return func(_ string, _ net.Addr, key gossh.PublicKey) error {
			if got := gossh.FingerprintSHA256(key); got != pinned {
				return fmt.Errorf("host key mismatch: got %s want %s", got, pinned)
			}
			return nil
		}, nil
	}

	if knownHostsPath == "" {
		return nil, fmt.Errorf("known_hosts path is empty and no hostKey pin is set")
	}
	if err := os.MkdirAll(filepath.Dir(knownHostsPath), 0o700); err != nil {
		return nil, err
	}
	if _, err := os.Stat(knownHostsPath); os.IsNotExist(err) {
		f, cerr := os.OpenFile(knownHostsPath, os.O_CREATE|os.O_WRONLY, 0o600)
		if cerr != nil {
			return nil, cerr
		}
		_ = f.Close()
	}

	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	raw := net.JoinHostPort(host, port)
	lookup := knownhosts.Normalize(raw)

	v := &knownHostsVerifier{
		path: knownHostsPath,
		tofu: policy == "tofu",
	}
	return func(_ string, _ net.Addr, key gossh.PublicKey) error {
		v.mu.Lock()
		defer v.mu.Unlock()
		if err := v.refresh(); err != nil {
			return err
		}
		// knownhosts requires a "host:port" remote, even for the default port.
		err := v.check(raw, &staticAddr{raw}, key)
		if err == nil {
			return nil
		}
		var mismatch *knownhosts.KeyError
		if !errors.As(err, &mismatch) {
			return err
		}
		// A key that differs from a recorded entry is always refused, even in
		// tofu mode, because that is the actual MITM signal.
		if len(mismatch.Want) != 0 {
			return err
		}
		if !v.tofu {
			return fmt.Errorf("unknown host key for %s (strict mode)", lookup)
		}
		return v.append(lookup, key)
	}, nil
}

type knownHostsVerifier struct {
	mu    sync.Mutex
	path  string
	tofu  bool
	check gossh.HostKeyCallback
	stamp time.Time
	size  int64
}

func (v *knownHostsVerifier) refresh() error {
	stat, err := os.Stat(v.path)
	if err != nil {
		return err
	}
	if v.check == nil || !v.stamp.Equal(stat.ModTime()) || v.size != stat.Size() {
		c, err := knownhosts.New(v.path)
		if err != nil {
			return err
		}
		v.check = c
		v.stamp = stat.ModTime()
		v.size = stat.Size()
	}
	return nil
}

func (v *knownHostsVerifier) append(host string, key gossh.PublicKey) error {
	f, err := os.OpenFile(v.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.WriteString(knownhosts.Line([]string{host}, key) + "\n"); err != nil {
		return err
	}
	v.check = nil
	return nil
}

type staticAddr struct{ s string }

func (a *staticAddr) Network() string { return "tcp" }
func (a *staticAddr) String() string  { return a.s }
