package db

import (
	"database/sql"
	"errors"
	"testing"

	"patchdeck/api/internal/models"
	"patchdeck/api/internal/restricted"
)

func TestRestrictedRunAcknowledgementIsCorrelated(t *testing.T) {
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
		AuthType: "key", SecretCipher: "fixture",
		HostKeyRequired: true, HostKeyTrustMode: "pinned", HostKeyPinned: "SHA256:fixture",
	})
	if err != nil {
		t.Fatal(err)
	}
	host, err := GetHost(conn, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := BeginRestrictedSetup(t.Context(), conn, host); err != nil {
		t.Fatal(err)
	}
	host.SetupMode = models.HostModeRestrictedPending
	if err := CommitRestrictedVerification(t.Context(), conn, host, "key-only"); err != nil {
		t.Fatal(err)
	}
	host.SetupMode, host.SecretCipher = models.HostModeRestricted, "key-only"
	run, err := ReserveRestrictedRun(t.Context(), conn, host, restricted.Apply)
	if err != nil || len(run.ID) != 32 {
		t.Fatalf("reserve: %v", err)
	}
	if _, err := ReserveRestrictedRun(t.Context(), conn, host, restricted.Scan); !errors.Is(err, ErrRestrictedRunActive) {
		t.Fatalf("reserved a second run: %v", err)
	}
	response := restricted.Response{Version: restricted.Version, RunID: "previous", Action: restricted.Apply, State: restricted.Succeeded}
	if err := CompleteRestrictedRun(t.Context(), conn, id, run, response); !errors.Is(err, restricted.ErrProtocol) {
		t.Fatalf("wrong acknowledgement accepted: %v", err)
	}
	response.RunID, response.State = run.ID, restricted.Unknown
	if err := CompleteRestrictedRun(t.Context(), conn, id, run, response); !errors.Is(err, ErrRestrictedRunActive) {
		t.Fatalf("unknown result accepted: %v", err)
	}
	recovered, err := GetRestrictedRun(t.Context(), conn, id)
	if err != nil || recovered != run {
		t.Fatalf("reservation lost: %v", err)
	}
	response.State = restricted.Succeeded
	if err := CompleteRestrictedRun(t.Context(), conn, id, run, response); err != nil {
		t.Fatal(err)
	}
	next, err := ReserveRestrictedRun(t.Context(), conn, host, restricted.Scan)
	if err != nil || next.ID == run.ID {
		t.Fatalf("new run was not independent: %v", err)
	}
}
