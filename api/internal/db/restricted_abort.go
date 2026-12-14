package db

import (
	"context"
	"database/sql"

	"patchdeck/api/internal/models"
)

// AbortRestrictedSetup compares both the pending host and its staged candidate.
// The action cannot switch from "restore" to "discard" if verification wins a race.
func AbortRestrictedSetup(ctx context.Context, conn *sql.DB, original, target models.Host, conversion bool) error {
	if original.SetupMode != models.HostModeRestrictedPending || target.ID != original.ID {
		return ErrRestrictedSetupChanged
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	const guard = ` WHERE id=? AND setup_mode=? AND address=? AND port=? AND ssh_user=? AND auth_type=?
        AND secret_cipher=? AND host_key_trust_mode=? AND host_key_pinned_fingerprint=? AND host_key_trusted_fingerprint=?
        AND host_key_pending_fingerprint=? AND NOT EXISTS (SELECT 1 FROM restricted_runs WHERE host_id=hosts.id)`
	args := []any{original.ID, models.HostModeRestrictedPending, original.Address, original.Port, original.SSHUser,
		original.AuthType, original.SecretCipher, original.HostKeyTrustMode, original.HostKeyPinned, original.HostKeyTrusted, original.HostKeyPending}
	if conversion {
		if original.HostKeyPending != "" {
			return ErrRestrictedSetupChanged
		}
		// Staging only changed setup_mode. Never rewrite the original credential or history.
		if err := checkSetupUpdate(tx.ExecContext(ctx, `DELETE FROM restricted_conversions
            WHERE host_id=? AND auth_type=? AND secret_cipher=? AND pinned_fingerprint=?`,
			original.ID, target.AuthType, target.SecretCipher, target.HostKeyPinned)); err != nil {
			return err
		}
		if err := checkSetupUpdate(tx.ExecContext(ctx, `UPDATE hosts SET setup_mode='standard'`+guard, args...)); err != nil {
			return err
		}
		return tx.Commit()
	}

	// Only an unused new host can be discarded. Don't silently remove scans or schedules.
	if err := checkSetupUpdate(tx.ExecContext(ctx, `DELETE FROM hosts`+guard+`
        AND ssh_user='patchdeck' AND host_key_required=1 AND host_key_trust_mode='pinned'
        AND NOT EXISTS (SELECT 1 FROM restricted_conversions WHERE host_id=hosts.id)
        AND NOT EXISTS (SELECT 1 FROM scans WHERE host_id=hosts.id)
        AND NOT EXISTS (SELECT 1 FROM scan_history WHERE host_id=hosts.id)
        AND NOT EXISTS (SELECT 1 FROM jobs WHERE host_id=hosts.id OR instr(host_ids_json,hosts.id)>0)`, args...)); err != nil {
		return err
	}
	return finishHostDeletion(tx, original.ID)
}
