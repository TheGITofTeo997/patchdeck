package db

import (
	"database/sql"
	"errors"
	"testing"

	"patchdeck/api/internal/models"
)

func TestRestrictedConversionCompareAndSwap(t *testing.T) {
	conn, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetMaxOpenConns(1)
	if err := Migrate(conn); err != nil {
		t.Fatal(err)
	}
	id, err := CreateHost(conn, models.Host{
		Name: "test", Address: "example.test", Port: 22, SSHUser: "patchdeck",
		AuthType: "key", SecretCipher: "initial-ciphertext",
		HostKeyRequired: true, HostKeyTrustMode: "pinned", HostKeyPinned: "SHA256:fixture",
		SkipScheduledApply: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := UpdateHostTags(conn, id, []string{"fixture"}); err != nil {
		t.Fatal(err)
	}
	read := func() models.Host {
		t.Helper()
		host, err := GetHost(conn, id)
		if err != nil {
			t.Fatal(err)
		}
		return host
	}
	if err := BeginRestrictedSetup(t.Context(), conn, read()); err != nil {
		t.Fatal(err)
	}
	pending := read()
	if pending.SetupMode != models.HostModeRestrictedPending || pending.SecretCipher != "initial-ciphertext" || pending.AllowsStandardSSH() {
		t.Fatal("staging changed credentials or permits Standard SSH")
	}
	if err := SetHostKeyPendingFingerprint(conn, id, "SHA256:changed"); err != nil {
		t.Fatal(err)
	}
	if err := CommitRestrictedVerification(t.Context(), conn, pending, "new-ciphertext"); !errors.Is(err, ErrRestrictedSetupChanged) {
		t.Fatalf("changed host was accepted: %v", err)
	}
	if current := read(); current.SecretCipher != "initial-ciphertext" || current.SetupMode != models.HostModeRestrictedPending {
		t.Fatal("failed verification altered state")
	}
	if err := ClearHostKeyPendingFingerprint(conn, id); err != nil {
		t.Fatal(err)
	}
	if err := CommitRestrictedVerification(t.Context(), conn, pending, "key-only-ciphertext"); err != nil {
		t.Fatal(err)
	}
	host := read()
	if host.SetupMode != models.HostModeRestricted || host.AllowsStandardSSH() ||
		host.SecretCipher != "key-only-ciphertext" || !host.SkipScheduledApply ||
		len(host.Tags) != 1 || host.Tags[0] != "fixture" {
		t.Fatalf("incorrect converted state: %+v", host)
	}
}
