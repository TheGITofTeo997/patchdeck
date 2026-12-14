package main

import (
	"context"
	"time"

	"patchdeck/api/internal/db"
	"patchdeck/api/internal/models"
	"patchdeck/api/internal/sshx"
)

// Discovery is only for previously unpinned new Restricted hosts. It never uses
// the stored login key, and never enables a host or overwrites a pending key.
func (a *app) captureRestrictedHostKey(ctx context.Context, h models.Host) {
	if h.SetupMode != models.HostModeRestrictedPending || h.HostKeyPinned != "" ||
		h.HostKeyTrusted != "" || h.HostKeyPending != "" {
		return
	}
	timeout := a.cfg.ConnectivityTimeout
	if timeout <= 0 || timeout > 5*time.Second {
		timeout = 5 * time.Second
	}
	probe, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	fp, err := sshx.DiscoverHostFingerprint(probe, h.Address, h.Port)
	if err != nil {
		return // Keep the host pending; the operator can retry after fixing reachability.
	}
	if err := db.SaveNewRestrictedPendingFingerprint(ctx, a.db, h, fp); err == nil {
		_ = db.RecordHostKeyAudit(a.db, h.ID, "host_key_review_required", "", fp, "SSH key exchange only; no login attempted")
	}
}
