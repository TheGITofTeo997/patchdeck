package main

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"patchdeck/api/internal/db"
	"patchdeck/api/internal/models"
	"patchdeck/api/internal/restricted"
)

func TestRestrictedJobReconcilesOnReconnectWithoutResubmitting(t *testing.T) {
	conn, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetMaxOpenConns(1)
	if err := db.Migrate(conn); err != nil {
		t.Fatal(err)
	}
	id, err := db.CreateHost(conn, models.Host{
		Name: "test", Address: "example.test", Port: 22, SSHUser: "patchdeck",
		AuthType: "key", SecretCipher: "fixture",
		HostKeyRequired: true, HostKeyTrustMode: "pinned", HostKeyPinned: "SHA256:fixture",
	})
	if err != nil {
		t.Fatal(err)
	}
	host, err := db.GetHost(conn, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.BeginRestrictedSetup(t.Context(), conn, host); err != nil {
		t.Fatal(err)
	}
	host.SetupMode = models.HostModeRestrictedPending
	if err := db.CommitRestrictedVerification(t.Context(), conn, host, "key-only"); err != nil {
		t.Fatal(err)
	}
	host.SetupMode, host.SecretCipher = models.HostModeRestricted, "key-only"
	lost := errors.New("connection lost")
	var runID string
	start := func(ctx context.Context, _ models.Host, verb restricted.Verb, id string) (restricted.Response, error) {
		saved, err := db.GetRestrictedRun(ctx, conn, host.ID)
		if verb != restricted.Apply || err != nil || saved.ID != id {
			t.Fatal("run ID was not persisted before dispatch")
		}
		runID = id
		return restricted.Response{}, lost
	}
	commit := func(restricted.Response) error {
		t.Fatal("an unacknowledged operation was treated as complete")
		return nil
	}
	if _, err := reconcileRestrictedJob(t.Context(), conn, host, restricted.Apply, start, commit); !errors.Is(err, lost) {
		t.Fatal(err)
	}
	lookup := func(_ context.Context, _ models.Host, verb restricted.Verb, id string) (restricted.Response, error) {
		if verb != restricted.Status || id != runID {
			t.Fatal("reconnection did not query the original run ID")
		}
		return restricted.Response{Version: restricted.Version, RunID: id, Action: restricted.Apply, State: restricted.Succeeded}, nil
	}
	writeFailure := errors.New("result storage unavailable")
	if _, err := reconcileRestrictedJob(t.Context(), conn, host, restricted.Apply, lookup, func(restricted.Response) error { return writeFailure }); !errors.Is(err, writeFailure) {
		t.Fatal(err)
	}
	commitCount := 0
	if _, err := reconcileRestrictedJob(t.Context(), conn, host, restricted.Apply, lookup, func(restricted.Response) error { commitCount++; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetRestrictedRun(t.Context(), conn, host.ID); !errors.Is(err, sql.ErrNoRows) || commitCount != 1 {
		t.Fatal("terminal result was not committed and released")
	}
	if _, err := db.ReserveRestrictedTaskRun(t.Context(), conn, host, restricted.Apply, "missing-task"); err == nil {
		t.Fatal("a task that does not exist received a reservation")
	}
	if _, err := db.GetRestrictedRun(t.Context(), conn, host.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("failed task binding left a reservation")
	}
	task := restrictedTask{ID: "old-task", Ref: db.RestrictedTaskRefPrefix + runID}
	if _, err := reconcileRestrictedTask(t.Context(), conn, host, restricted.Apply, task, lookup, func(restricted.Response) error {
		t.Fatal("completed task attempted to record the same outcome again")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetRestrictedRun(t.Context(), conn, host.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("resuming a completed task reserved a new apply")
	}
}
