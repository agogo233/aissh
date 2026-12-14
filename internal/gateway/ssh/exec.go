package ssh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/agogo233/aissh/internal/gateway/config"
)

// Result is the outcome of a non-interactive SSH command execution.
type Result struct {
	Stdout    []byte
	Stderr    []byte
	ExitCode  int
	Truncated bool
	TimedOut  bool
	Command   string
}

// Exec runs a single command on the target host. The ctx deadline bounds the
// whole run: when it expires the connection is torn down and the command is
// cancelled. A non-zero remote exit status is a normal result, not an error.
func Exec(ctx context.Context, host config.Host, command string, maxOutput int64, hostKeyPolicy, knownHostsPath string) (*Result, error) {
	res := &Result{ExitCode: -1, Command: command}

	auth, err := buildAuth(host)
	if err != nil {
		return res, err
	}

	addr := host.Address
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "22")
	}
	hostKeyPath := host.KnownHosts
	if hostKeyPath == "" {
		hostKeyPath = knownHostsPath
	}

	cb, err := HostKeyCallback(hostKeyPath, hostKeyPolicy, host.HostKey, addr)
	if err != nil {
		return res, err
	}

	const dialTimeout = 10 * time.Second
	cfg := &gossh.ClientConfig{
		User:            host.User,
		Auth:            auth,
		HostKeyCallback: cb,
		Timeout:         dialTimeout,
	}
	client, err := dial(ctx, addr, cfg, dialTimeout)
	if err != nil {
		return res, err
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return res, err
	}
	defer sess.Close()

	stdout := &limitedBuffer{limit: maxOutput}
	stderr := &limitedBuffer{limit: maxOutput}
	sess.Stdout = stdout
	sess.Stderr = stderr

	// Abort the run when the deadline expires by tearing down the connection.
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()

	startErr := sess.Start(command)
	if startErr == nil {
		startErr = sess.Wait()
	}

	res.Stdout = stdout.Bytes()
	res.Stderr = stderr.Bytes()
	res.Truncated = stdout.IsTruncated() || stderr.IsTruncated()
	res.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
	if startErr == nil {
		res.ExitCode = 0
	}
	var exitErr *gossh.ExitError
	if errors.As(startErr, &exitErr) {
		res.ExitCode = exitErr.ExitStatus()
	}
	if startErr != nil && res.ExitCode == -1 && !res.TimedOut {
		// ExitMissingError means the command finished but the remote did not
		// report its status: keep it a result (unknown exit code), not a failure.
		var missing *gossh.ExitMissingError
		if !errors.As(startErr, &missing) {
			return res, startErr
		}
	}
	return res, nil
}

func buildAuth(host config.Host) ([]gossh.AuthMethod, error) {
	switch host.Auth.Type {
	case "key", "":
		if host.Auth.KeyFile == "" {
			return nil, fmt.Errorf("host %q: keyFile is empty", host.ID)
		}
		data, err := os.ReadFile(host.Auth.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("host %q: read key: %w", host.ID, err)
		}
		signer, err := gossh.ParsePrivateKey(data)
		if err != nil {
			return nil, fmt.Errorf("host %q: parse key: %w", host.ID, err)
		}
		return []gossh.AuthMethod{gossh.PublicKeys(signer)}, nil
	case "password":
		if host.Auth.PasswordEnv == "" {
			return nil, fmt.Errorf("host %q: passwordEnv is empty", host.ID)
		}
		pw := os.Getenv(host.Auth.PasswordEnv)
		if pw == "" {
			return nil, fmt.Errorf("host %q: password env %q is empty", host.ID, host.Auth.PasswordEnv)
		}
		return []gossh.AuthMethod{
			gossh.Password(pw),
			gossh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range answers {
					answers[i] = pw
				}
				return answers, nil
			}),
		}, nil
	default:
		return nil, fmt.Errorf("host %q: unsupported auth type %q", host.ID, host.Auth.Type)
	}
}

func dial(ctx context.Context, address string, cfg *gossh.ClientConfig, timeout time.Duration) (*gossh.Client, error) {
	connection, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = connection.Close() })
	_ = connection.SetDeadline(time.Now().Add(timeout))
	transport, channels, requests, err := gossh.NewClientConn(connection, address, cfg)
	if err != nil {
		stop()
		_ = connection.Close()
		return nil, err
	}
	_ = connection.SetDeadline(time.Time{})
	stop()
	return gossh.NewClient(transport, channels, requests), nil
}

// limitedBuffer captures output up to limit bytes, silently dropping (and
// marking) the overflow. It must consume every write so the remote stream is
// never blocked by a full local buffer.
type limitedBuffer struct {
	mu        sync.Mutex
	buf       []byte
	limit     int64
	Truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limit <= 0 {
		b.buf = append(b.buf, p...)
		return len(p), nil
	}
	remain := b.limit - int64(len(b.buf))
	if remain <= 0 {
		b.Truncated = true
		return len(p), nil
	}
	n := len(p)
	if int64(n) > remain {
		n = int(remain)
		b.Truncated = true
	}
	b.buf = append(b.buf, p[:n]...)
	return len(p), nil
}

func (b *limitedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]byte, len(b.buf))
	copy(out, b.buf)
	return out
}

// IsTruncated reports whether the buffer dropped any overflow bytes.
func (b *limitedBuffer) IsTruncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.Truncated
}
