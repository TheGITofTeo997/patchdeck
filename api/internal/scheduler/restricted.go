package scheduler

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"patchdeck/api/internal/db"
	"patchdeck/api/internal/models"
	"patchdeck/api/internal/notify"
	"patchdeck/api/internal/restricted"
)

func (e *Engine) SetRestrictedOperations(scan func(context.Context, models.Host) (models.ScanResult, error), apply func(context.Context, models.Host) error) {
	e.restrictedScan, e.restrictedApply = scan, apply
}

func (e *Engine) runRestricted(ctx context.Context, host models.Host, mode string, notes *runNotes) bool {
	if e.restrictedScan == nil || e.restrictedApply == nil {
		_ = db.RecordActivity(e.db, host.ID, host.Name, "scan_fail", "Restricted operations unavailable")
		return false
	}
	pending, err := db.GetRestrictedRun(ctx, e.db, host.ID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false
	}
	if mode == "apply" || (mode == "scan_apply" && pending.Action == restricted.Apply) {
		return e.restrictedApplyAndRefresh(ctx, host, notes)
	}
	prev, _, _ := db.GetScanSnapshot(e.db, host.ID)
	res, err := e.restrictedScan(ctx, host)
	if err != nil {
		e.noteScanFailure(notes, host, fmt.Sprintf("PatchDeck scheduled Restricted scan failed: %s (%v)", host.Name, err), err.Error())
		_ = db.RecordActivity(e.db, host.ID, host.Name, "scan_fail", fmt.Sprintf("Scheduled Restricted scan failed: %v", err))
		return false
	}
	_ = db.RecordActivity(e.db, host.ID, host.Name, "scan_ok", fmt.Sprintf("Scheduled Restricted scan completed: %d packages available", len(res.Packages)))
	if mode == "scan" {
		e.notePending(notes, host, prev.Packages, res)
		return true
	}
	if len(res.Packages) == 0 {
		if !notes.perHost {
			notes.digest.UpToDate++
		}
		return true
	}
	return e.restrictedApplyAndRefresh(ctx, host, notes)
}

func (e *Engine) restrictedApplyAndRefresh(ctx context.Context, host models.Host, notes *runNotes) bool {
	if err := e.restrictedApply(ctx, host); err != nil {
		e.note(notes, host.ID, "auto_apply_failure", fmt.Sprintf("PatchDeck scheduled Restricted apply failed: %s (%v)", host.Name, err), func(d *notify.Digest) {
			d.Failed = append(d.Failed, notify.FailedHost{Name: host.Name, Phase: "apply", Err: err.Error()})
		})
		return false
	}
	if _, err := e.restrictedScan(ctx, host); err != nil {
		_ = db.RecordActivity(e.db, host.ID, host.Name, "scan_fail", fmt.Sprintf("Refresh after Restricted apply failed: %v", err))
		e.noteScanFailure(notes, host, "PatchDeck applied updates but could not refresh the Restricted scan for "+host.Name, err.Error())
	}
	return true
}
