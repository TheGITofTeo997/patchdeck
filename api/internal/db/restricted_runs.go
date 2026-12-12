package db

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"

	"patchdeck/api/internal/models"
	"patchdeck/api/internal/restricted"
)

var ErrRestrictedRunActive = errors.New("a Restricted operation awaits reconciliation")

type RestrictedRun struct {
	ID     string
	Action restricted.Verb
}

// RestrictedTaskRefPrefix distinguishes a worker run from a Standard apply ref.
const RestrictedTaskRefPrefix = "restricted/"

type restrictedRunWriter interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

// ReserveRestrictedRun persists the correlation ID before the first SSH
// request. A lost acknowledgement leaves this reservation intact.
func ReserveRestrictedRun(ctx context.Context, conn *sql.DB, host models.Host, verb restricted.Verb) (RestrictedRun, error) {
	return reserveRestrictedRun(ctx, conn, host, verb)
}

// ReserveRestrictedTaskRun atomically links the task and run before dispatch.
func ReserveRestrictedTaskRun(ctx context.Context, conn *sql.DB, host models.Host, verb restricted.Verb, taskID string) (RestrictedRun, error) {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return RestrictedRun{}, err
	}
	defer tx.Rollback()
	run, err := reserveRestrictedRun(ctx, tx, host, verb)
	if err != nil {
		return RestrictedRun{}, err
	}
	if err := bindRestrictedTaskRun(ctx, tx, taskID, host.ID, run.ID); err != nil {
		return RestrictedRun{}, err
	}
	return run, tx.Commit()
}

func AttachRestrictedTaskRun(ctx context.Context, conn *sql.DB, taskID, hostID, runID string) error {
	return bindRestrictedTaskRun(ctx, conn, taskID, hostID, runID)
}

func bindRestrictedTaskRun(ctx context.Context, writer restrictedRunWriter, taskID, hostID, runID string) error {
	ref := RestrictedTaskRefPrefix + runID
	result, err := writer.ExecContext(ctx, `UPDATE task_hosts SET ref=?
		WHERE task_id=? AND host_id=? AND status='running' AND (ref='' OR ref=?)`, ref, taskID, hostID, ref)
	return checkSetupUpdate(result, err)
}

func reserveRestrictedRun(ctx context.Context, conn restrictedRunWriter, host models.Host, verb restricted.Verb) (RestrictedRun, error) {
	if host.SetupMode != models.HostModeRestricted || (verb != restricted.Scan && verb != restricted.Apply) {
		return RestrictedRun{}, ErrRestrictedSetupChanged
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return RestrictedRun{}, err
	}
	run := RestrictedRun{ID: hex.EncodeToString(nonce[:]), Action: verb}
	result, err := conn.ExecContext(ctx, `INSERT INTO restricted_runs(host_id, run_id, action)
		SELECT id, ?, ? FROM hosts WHERE id=? AND setup_mode=? AND address=? AND port=?
		AND ssh_user=? AND auth_type=? AND secret_cipher=? AND host_key_required=1
		AND host_key_trust_mode='pinned' AND host_key_pinned_fingerprint=? AND host_key_pending_fingerprint=''
		ON CONFLICT(host_id) DO NOTHING`,
		run.ID, run.Action, host.ID, models.HostModeRestricted, host.Address, host.Port,
		host.SSHUser, host.AuthType, host.SecretCipher, host.HostKeyPinned)
	if err != nil {
		return RestrictedRun{}, err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return RestrictedRun{}, err
	}
	if count != 1 {
		return RestrictedRun{}, ErrRestrictedRunActive
	}
	return run, nil
}

func GetRestrictedRun(ctx context.Context, conn *sql.DB, hostID string) (RestrictedRun, error) {
	var run RestrictedRun
	err := conn.QueryRowContext(ctx, `SELECT run_id, action FROM restricted_runs WHERE host_id=?`,
		hostID).Scan(&run.ID, &run.Action)
	return run, err
}

// CompleteRestrictedRun is only valid for a correlated terminal response.
// The caller must commit its result before releasing the reservation.
func CompleteRestrictedRun(ctx context.Context, conn *sql.DB, hostID string, run RestrictedRun, response restricted.Response) error {
	if run.ID == "" || response.RunID != run.ID || response.Action != run.Action ||
		response.Version != restricted.Version {
		return restricted.ErrProtocol
	}
	switch response.State {
	case restricted.Succeeded, restricted.Failed, restricted.Interrupted, restricted.Busy:
	default:
		return ErrRestrictedRunActive
	}
	result, err := conn.ExecContext(ctx, `DELETE FROM restricted_runs WHERE host_id=? AND run_id=? AND action=?`,
		hostID, run.ID, run.Action)
	return checkSetupUpdate(result, err)
}
