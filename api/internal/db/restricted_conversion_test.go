package db

import (
	"database/sql"
	"errors"
	"testing"

	"patchdeck/api/internal/models"
)

func TestRestrictedConversionKeepsOriginalUntilCandidateVerified(t *testing.T) {
	conn, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetMaxOpenConns(1)
	if err := Migrate(conn); err != nil {
		t.Fatal(err)
	}
	id, err := CreateHost(conn, models.Host{Name: "existing", Address: "example.test", Port: 22,
		SSHUser: "root", AuthType: "password", SecretCipher: "original-cipher", SkipScheduledApply: true})
	if err != nil {
		t.Fatal(err)
	}
	read := func() models.Host {
		t.Helper()
		h, err := GetHost(conn, id)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	if err := UpdateHostTags(conn, id, []string{"existing-fleet"}); err != nil {
		t.Fatal(err)
	}
	candidate := RestrictedCandidate{AuthType: "key", SecretCipher: "candidate-cipher", HostKeyPinned: "SHA256:fixture"}
	if err := StageRestrictedConversion(t.Context(), conn, read(), candidate); err != nil {
		t.Fatal(err)
	}
	original := read()
	if original.AllowsStandardSSH() || original.SSHUser != "root" || original.AuthType != "password" || original.SecretCipher != "original-cipher" {
		t.Fatal("pending conversion changed original credentials")
	}
	target, conversion, err := RestrictedVerificationTarget(t.Context(), conn, original)
	if err != nil || !conversion || target.SSHUser != "patchdeck" || target.AuthType != "key" || target.SecretCipher != "candidate-cipher" {
		t.Fatal("verification did not select the staged credential")
	}
	wrong := target
	wrong.SecretCipher = "different-candidate"
	if err := CommitRestrictedConversion(t.Context(), conn, original, wrong, "key-only-cipher"); !errors.Is(err, ErrRestrictedSetupChanged) {
		t.Fatalf("changed candidate accepted: %v", err)
	}
	if err := CommitRestrictedConversion(t.Context(), conn, original, target, "key-only-cipher"); err != nil {
		t.Fatal(err)
	}
	h := read()
	if h.SetupMode != models.HostModeRestricted || h.SSHUser != "patchdeck" || h.SecretCipher != "key-only-cipher" ||
		h.HostKeyTrusted != candidate.HostKeyPinned || !h.SkipScheduledApply || len(h.Tags) != 1 || h.Tags[0] != "existing-fleet" {
		t.Fatal("successful conversion did not preserve settings and commit the verified connection")
	}
}
