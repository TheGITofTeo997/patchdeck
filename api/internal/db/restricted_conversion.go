package db

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"patchdeck/api/internal/models"
)

type RestrictedCandidate struct {
	AuthType, SecretCipher, HostKeyPinned string
}

// StageRestrictedConversion leaves the original Standard connection and
// credentials in place while preventing operations against either account.
func StageRestrictedConversion(ctx context.Context, conn *sql.DB, original models.Host, candidate RestrictedCandidate) error {
	if !original.AllowsStandardSSH() || original.HostKeyPending != "" ||
		(candidate.AuthType != "key" && candidate.AuthType != models.AuthAppKey) || candidate.SecretCipher == "" ||
		!strings.HasPrefix(candidate.HostKeyPinned, "SHA256:") {
		return ErrRestrictedSetupChanged
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE hosts SET setup_mode=? WHERE id=? AND setup_mode IN ('standard','')
		AND address=? AND port=? AND ssh_user=? AND auth_type=? AND secret_cipher=?
		AND host_key_trust_mode=? AND host_key_pinned_fingerprint=? AND host_key_trusted_fingerprint=?
		AND host_key_pending_fingerprint='' AND NOT EXISTS (
			SELECT 1 FROM hosts AS duplicate WHERE duplicate.address=hosts.address AND duplicate.port=hosts.port
			AND duplicate.ssh_user='patchdeck' AND duplicate.id<>hosts.id
		)`, models.HostModeRestrictedPending, original.ID, original.Address, original.Port, original.SSHUser,
		original.AuthType, original.SecretCipher, original.HostKeyTrustMode, original.HostKeyPinned, original.HostKeyTrusted)
	if err := checkSetupUpdate(result, err); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO restricted_conversions(host_id, auth_type, secret_cipher, pinned_fingerprint)
		VALUES(?,?,?,?)`, original.ID, candidate.AuthType, candidate.SecretCipher, candidate.HostKeyPinned); err != nil {
		return err
	}
	return tx.Commit()
}

func RestrictedVerificationTarget(ctx context.Context, conn *sql.DB, stored models.Host) (models.Host, bool, error) {
	if stored.SetupMode != models.HostModeRestrictedPending {
		return models.Host{}, false, ErrRestrictedSetupChanged
	}
	var candidate RestrictedCandidate
	err := conn.QueryRowContext(ctx, `SELECT auth_type, secret_cipher, pinned_fingerprint
		FROM restricted_conversions WHERE host_id=?`, stored.ID).Scan(&candidate.AuthType, &candidate.SecretCipher, &candidate.HostKeyPinned)
	if errors.Is(err, sql.ErrNoRows) {
		return stored, false, nil
	}
	if err != nil {
		return models.Host{}, false, err
	}
	stored.SSHUser, stored.AuthType, stored.SecretCipher = "patchdeck", candidate.AuthType, candidate.SecretCipher
	stored.HostKeyRequired, stored.HostKeyTrustMode, stored.HostKeyPinned = true, "pinned", candidate.HostKeyPinned
	return stored, true, nil
}

func CommitRestrictedConversion(ctx context.Context, conn *sql.DB, original, verified models.Host, keyOnlyCipher string) error {
	if original.ID != verified.ID || original.SetupMode != models.HostModeRestrictedPending ||
		verified.SSHUser != "patchdeck" || !verified.HostKeyRequired || verified.HostKeyTrustMode != "pinned" ||
		verified.HostKeyPending != "" || keyOnlyCipher == "" {
		return ErrRestrictedSetupChanged
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE hosts SET setup_mode=?, ssh_user='patchdeck', auth_type=?, secret_cipher=?,
		host_key_required=1, host_key_trust_mode='pinned', host_key_pinned_fingerprint=?,
		host_key_trusted_fingerprint=?, host_key_last_verified_at=?
		WHERE id=? AND setup_mode=? AND address=? AND port=? AND ssh_user=? AND auth_type=? AND secret_cipher=?
		AND host_key_pending_fingerprint='' AND host_key_trust_mode=? AND host_key_pinned_fingerprint=? AND host_key_trusted_fingerprint=?
		AND EXISTS (SELECT 1 FROM restricted_conversions WHERE host_id=hosts.id
			AND auth_type=? AND secret_cipher=? AND pinned_fingerprint=?)`,
		models.HostModeRestricted, verified.AuthType, keyOnlyCipher, verified.HostKeyPinned, verified.HostKeyPinned, time.Now().UTC(),
		original.ID, models.HostModeRestrictedPending, original.Address, original.Port, original.SSHUser, original.AuthType,
		original.SecretCipher, original.HostKeyTrustMode, original.HostKeyPinned, original.HostKeyTrusted,
		verified.AuthType, verified.SecretCipher, verified.HostKeyPinned)
	if err := checkSetupUpdate(result, err); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM restricted_conversions WHERE host_id=?`, original.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM scans WHERE host_id=?`, original.ID); err != nil {
		return err
	}
	return tx.Commit()
}
