package sshx

import (
	"context"
	"errors"
	"net"
	"strconv"

	"golang.org/x/crypto/ssh"
)

// DiscoverHostFingerprint stops SSH key exchange at the host-key callback.
// It has no client's authentication methods, credential material, or sessions.
func DiscoverHostFingerprint(ctx context.Context, address string, port int) (string, error) {
	target := net.JoinHostPort(address, strconv.Itoa(port))
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", target)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	var fingerprint string
	observed := errors.New("stop before SSH authentication for host key review")
	transport, _, _, err := ssh.NewClientConn(conn, target, &ssh.ClientConfig{
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fingerprint = ssh.FingerprintSHA256(key)
			return observed
		},
	})
	if transport != nil {
		_ = transport.Close()
	}
	if errors.Is(err, observed) && fingerprint != "" {
		return fingerprint, nil
	}
	return "", errors.New("SSH host key could not be detected")
}
