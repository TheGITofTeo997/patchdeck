package db

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"patchdeck/api/internal/models"
)

var ErrRestrictedSetupChanged = errors.New("host setup or credentials changed")

func CanBeginRestrictedSetup(host models.Host) bool {
	return host.AllowsStandardSSH() && host.SSHUser == "patchdeck" &&
		(host.AuthType == "key" || host.AuthType == models.AuthAppKey) &&
		host.HostKeyRequired && host.HostKeyPending == "" && strings.HasPrefix(restrictedSetupPin(host), "SHA256:")
}

func restrictedSetupPin(host models.Host) string {
	if host.HostKeyPinned != "" {
		return host.HostKeyPinned
	}
	return host.HostKeyTrusted
}

// BeginRestrictedSetup disables ordinary SSH without changing the saved host
// credentials. The caller must hold the host operation lock before starting.
// The comparison prevents a concurrent host edit from invalidating the plan.
func BeginRestrictedSetup(ctx context.Context, conn *sql.DB, host models.Host) error {
	if !CanBeginRestrictedSetup(host) {
		return ErrRestrictedSetupChanged
	}
	result, err := conn.ExecContext(ctx, `UPDATE hosts SET setup_mode=?, host_key_trust_mode='pinned', host_key_pinned_fingerprint=?
		WHERE id=? AND setup_mode IN ('standard','')
		AND address=? AND port=? AND ssh_user=? AND auth_type=? AND secret_cipher=?
		AND host_key_required=? AND host_key_trust_mode=? AND host_key_pinned_fingerprint=?
		AND host_key_pending_fingerprint=? AND host_key_trusted_fingerprint=?`,
		models.HostModeRestrictedPending, restrictedSetupPin(host), host.ID, host.Address, host.Port,
		host.SSHUser, host.AuthType, host.SecretCipher, boolToInt(host.HostKeyRequired),
		host.HostKeyTrustMode, host.HostKeyPinned, host.HostKeyPending, host.HostKeyTrusted)
	return checkSetupUpdate(result, err)
}

// CommitRestrictedVerification is a compare-and-swap boundary. Only call it
// after the application has verified the pinned host and the host policy. It
// replaces the credential ciphertext and setup state in the same statement.
func CommitRestrictedVerification(ctx context.Context, conn *sql.DB, verified models.Host, keyOnlyCipher string) error {
	if verified.SetupMode != models.HostModeRestrictedPending || !verified.HostKeyRequired ||
		verified.HostKeyTrustMode != "pinned" || !strings.HasPrefix(verified.HostKeyPinned, "SHA256:") ||
		verified.HostKeyPending != "" || verified.SSHUser != "patchdeck" ||
		(verified.AuthType != "key" && verified.AuthType != models.AuthAppKey) ||
		keyOnlyCipher == "" || keyOnlyCipher == verified.SecretCipher {
		return ErrRestrictedSetupChanged
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE hosts SET setup_mode=?, secret_cipher=?,
		host_key_trusted_fingerprint=?, host_key_last_verified_at=?
		WHERE id=? AND setup_mode=? AND address=? AND port=? AND ssh_user=? AND auth_type=?
		AND secret_cipher=? AND host_key_required=1 AND host_key_trust_mode='pinned'
		AND host_key_pinned_fingerprint=? AND host_key_pending_fingerprint=''`,
		models.HostModeRestricted, keyOnlyCipher, verified.HostKeyPinned, time.Now().UTC(), verified.ID, models.HostModeRestrictedPending,
		verified.Address, verified.Port, verified.SSHUser, verified.AuthType,
		verified.SecretCipher, verified.HostKeyPinned)
	if err := checkSetupUpdate(result, err); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM scans WHERE host_id=?`, verified.ID); err != nil {
		return err
	}
	return tx.Commit()
}

func checkSetupUpdate(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrRestrictedSetupChanged
	}
	return nil
}

// SaveNewRestrictedPendingFingerprint never changes a trusted/pinned value or
// replaces a key already awaiting review. Compare the endpoint and setup state
// so a stale handshake cannot attach a key to another configuration.
func SaveNewRestrictedPendingFingerprint(ctx context.Context, conn *sql.DB, host models.Host, fp string) error {
	if !strings.HasPrefix(fp, "SHA256:") {
		return ErrRestrictedSetupChanged
	}
	return checkSetupUpdate(conn.ExecContext(ctx, `
		UPDATE hosts SET host_key_pending_fingerprint=?
		WHERE id=? AND address=? AND port=? AND setup_mode=? AND ssh_user='patchdeck'
		AND host_key_required=1 AND host_key_trust_mode='pinned'
		AND host_key_pinned_fingerprint='' AND host_key_trusted_fingerprint='' AND host_key_pending_fingerprint=''
		AND NOT EXISTS (SELECT 1 FROM restricted_conversions WHERE host_id=hosts.id)`,
		fp, host.ID, host.Address, host.Port, models.HostModeRestrictedPending))
}
