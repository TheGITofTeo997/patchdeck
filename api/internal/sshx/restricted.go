package sshx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"patchdeck/api/internal/crypto"
	"patchdeck/api/internal/models"
	"patchdeck/api/internal/restricted"
)

var errRestrictedSetup = errors.New("Restricted setup is pending; Standard SSH is disabled for this host")

// ProbeRestricted speaks only the version probe to a freshly pinned connection.
// It neither claims that host policy is safe nor changes the persisted host.
func (c *Client) ProbeRestricted(ctx context.Context, host models.Host, seal *crypto.SealBox) error {
	_, err := c.restrictedExchange(ctx, host, seal, restricted.Status, "")
	return err
}

// ProbeRestrictedSetup asks only for installation readiness over pinned SSH.
func (c *Client) ProbeRestrictedSetup(ctx context.Context, host models.Host, seal *crypto.SealBox, installer *restricted.Installer) error {
	response, err := c.restrictedExchange(ctx, host, seal, restricted.Status, "")
	if err != nil {
		return err
	}
	if installer == nil || !installer.MatchesHelperDigest(response.HelperSHA256) {
		return errors.New("Restricted host does not match the verified installer")
	}
	return nil
}

// RestrictedExchange is the key-only transport for verified Restricted hosts.
// The caller must persist a run ID before dispatch, and use status to reconcile
// a missing acknowledgement rather than resubmitting the operation.
func (c *Client) RestrictedExchange(ctx context.Context, host models.Host, seal *crypto.SealBox, verb restricted.Verb, runID string) (restricted.Response, error) {
	if host.SetupMode != models.HostModeRestricted || runID == "" {
		return restricted.Response{}, errRestrictedSetup
	}
	return c.restrictedExchange(ctx, host, seal, verb, runID)
}

func (c *Client) restrictedExchange(ctx context.Context, host models.Host, seal *crypto.SealBox, verb restricted.Verb, runID string) (restricted.Response, error) {
	request, err := json.Marshal(restricted.Request{Version: restricted.Version, RunID: runID})
	if err != nil {
		return restricted.Response{}, err
	}
	if _, _, err := restricted.ParseRequest(string(verb), bytes.NewReader(request)); err != nil {
		return restricted.Response{}, err
	}
	if host.SSHUser != "patchdeck" || (host.AuthType != "key" && host.AuthType != models.AuthAppKey) {
		return restricted.Response{}, errors.New("Restricted requires the patchdeck SSH user and key authentication")
	}
	if !host.HostKeyRequired || host.HostKeyTrustMode != "pinned" ||
		!strings.HasPrefix(host.HostKeyPinned, "SHA256:") || host.HostKeyPending != "" {
		return restricted.Response{}, errors.New("Restricted requires an approved pinned SSH host key")
	}
	sec, err := decodeSecrets(host.SecretCipher, seal)
	if err != nil {
		return restricted.Response{}, errors.New("Restricted SSH credentials unavailable")
	}
	methods, _, err := c.authMethods(host, sec)
	if err != nil {
		return restricted.Response{}, errors.New("Restricted SSH key unavailable")
	}
	deadline := c.timeout
	if verb == restricted.Apply || verb == restricted.Scan {
		deadline = c.execTimeout
	}
	if deadline <= 0 {
		deadline = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	client, closeClient, err := dialRestrictedPinned(ctx, host, methods)
	if err != nil {
		return restricted.Response{}, err
	}
	defer closeClient()
	session, err := client.NewSession()
	if err != nil {
		return restricted.Response{}, errors.New("Restricted SSH session unavailable")
	}
	defer session.Close()
	var response restrictedProbeBuffer
	session.Stdin = bytes.NewReader(request)
	session.Stdout = &response
	if err := session.Run(string(verb)); err != nil || response.overflow {
		return restricted.Response{}, errors.New("Restricted host did not complete the request")
	}
	return restricted.ReadResponse(verb, runID, &response.data)
}

// dialRestrictedPinned can select a second host-key algorithm if OpenSSH offers
// several keys and its preferred key is not the fingerprint the operator pinned.
// Every handshake checks the same pin before sending authentication credentials.
func dialRestrictedPinned(ctx context.Context, host models.Host, auth []ssh.AuthMethod) (*ssh.Client, func(), error) {
	mismatch := errors.New("Restricted SSH host key mismatch")
	target := net.JoinHostPort(host.Address, strconv.Itoa(host.Port))
	preferences := [][]string{
		nil,
		{ssh.KeyAlgoED25519},
		{ssh.KeyAlgoECDSA256},
		{ssh.KeyAlgoECDSA384},
		{ssh.KeyAlgoECDSA521},
		{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512},
	}
	for _, algorithms := range preferences {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", target)
		if err != nil {
			return nil, nil, errors.New("Restricted SSH connection failed")
		}
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		cfg := &ssh.ClientConfig{
			User: host.SSHUser, Auth: auth, HostKeyAlgorithms: algorithms,
			HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
				if ssh.FingerprintSHA256(key) != host.HostKeyPinned {
					return mismatch
				}
				return nil
			},
		}
		transport, channels, requests, err := ssh.NewClientConn(conn, target, cfg)
		if err == nil {
			client := ssh.NewClient(transport, channels, requests)
			return client, func() { stop(); _ = client.Close() }, nil
		}
		stop()
		_ = conn.Close()
		var negotiation *ssh.AlgorithmNegotiationError
		if !errors.Is(err, mismatch) && (!errors.As(err, &negotiation) || negotiation.What != "host key") {
			return nil, nil, errors.New("Restricted SSH authentication or handshake failed")
		}
	}
	return nil, nil, mismatch
}

type restrictedProbeBuffer struct {
	data     bytes.Buffer
	overflow bool
}

func (b *restrictedProbeBuffer) Write(p []byte) (int, error) {
	if b.overflow || len(p) > restricted.MaxResponse-b.data.Len() {
		b.overflow = true
		return len(p), nil
	}
	return b.data.Write(p)
}
