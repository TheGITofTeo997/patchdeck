package sshx

import (
	"bytes"
	"strings"
	"testing"

	"patchdeck/api/internal/restricted"
)

func TestRestrictedProbeUsesPinnedKeyAndNoCredentialsOnWire(t *testing.T) {
	key := newSigner(t)
	server := newFakeSSH(t, key)
	host, seal := appKeyHost(t, server, "SUDO_SECRET_MUST_NOT_BE_SENT")
	host.SSHUser = "patchdeck"
	host.HostKeyRequired = true
	host.HostKeyTrustMode = "pinned"
	host.HostKeyPinned = server.hostFingerprint
	client := testClient(key)
	server.handler = func(command, input string) (string, uint32) {
		var output bytes.Buffer
		if err := restricted.Dispatch(t.Context(), nil, command, strings.NewReader(input), &output); err != nil {
			return "", 1
		}
		return output.String(), 0
	}
	if err := client.ProbeRestricted(t.Context(), host, seal); err != nil {
		t.Fatal(err)
	}
	host.HostKeyPinned = "SHA256:wrong"
	if err := client.ProbeRestricted(t.Context(), host, seal); err == nil {
		t.Fatal("probe accepted a different SSH host key")
	}
	host.HostKeyPinned = server.hostFingerprint
	host.HostKeyPending = "SHA256:needs-review"
	if err := client.ProbeRestricted(t.Context(), host, seal); err == nil {
		t.Fatal("probe accepted pending host key verification")
	}
	commands, inputs := server.commands()
	if len(commands) != 1 || commands[0] != "status" || strings.TrimSpace(inputs[0]) != `{"version":1}` {
		t.Fatal("probe sent something other than the fixed status exchange")
	}
}

func TestPendingSetupNeverDialsStandardSSH(t *testing.T) {
	key := newSigner(t)
	server := newFakeSSH(t, key)
	host, seal := appKeyHost(t, server, "not-sent")
	host.SetupMode = "restricted_pending"
	client := testClient(key)
	if _, err := client.ScanHost(host, seal); err == nil {
		t.Fatal("pending host accepted a Standard scan")
	}
	if err := client.CheckAppKey(host, key); err == nil {
		t.Fatal("pending host accepted a Standard rotation probe")
	}
	if server.conns.Load() != 0 {
		t.Fatal("pending host reached the SSH server")
	}
}
