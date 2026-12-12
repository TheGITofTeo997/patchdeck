package notify

import (
	"database/sql"
	"strings"

	"patchdeck/api/internal/db"
	"patchdeck/api/internal/models"
)

// SendFleetDigest is called only after the run's usual delivery gates.
// Snapshot context cannot trigger a message, widen non-Telegram delivery,
// or turn a failure-only, apply-only or all-clear report into an update.
func (d *Dispatcher) SendFleetDigest(conn *sql.DB, target string, dg Digest) error {
	if IsTelegram(target) && len(dg.Pending) > 0 && conn != nil {
		dg.addFleetContext(conn)
	}
	return d.SendDigest(target, dg)
}

// addFleetContext appends saved actionable scans, never live SSH checks.
// On read errors keep the original run; never assume missing permissions.
func (d *Digest) addFleetContext(conn *sql.DB) {
	settings, err := db.GetNotificationSettings(conn)
	if err != nil || !settings.UpdatesAvailable || settings.Delivery == models.DeliveryPerHost {
		return
	}
	hosts, err := db.ListHosts(conn)
	if err != nil {
		return
	}
	snapshots, err := db.ListScanSnapshots(conn)
	if err != nil {
		return
	}
	seen := map[string]bool{}
	for _, p := range d.Pending {
		seen[p.HostID] = true
	}
	// Legacy apply/failure records have names only: err on the side of
	// excluding a saved result rather than contradicting this run.
	skipName := map[string]bool{}
	for _, a := range d.Applied {
		skipName[a.Name] = true
	}
	for _, f := range d.Failed {
		skipName[f.Name] = true
	}
	eligible := make(map[string]models.Host)
	for _, h := range hosts {
		if seen[h.ID] || d.current[h.ID] || skipName[h.Name] || !h.ChecksEnabled || (!h.AllowsStandardSSH() && h.SetupMode != models.HostModeRestricted) {
			continue
		}
		if h.HostKeyPending != "" || (strings.EqualFold(h.HostKeyTrustMode, "pinned") && h.HostKeyTrusted == "") {
			continue
		}
		eligible[h.ID] = h
	}
	for _, s := range snapshots {
		h, ok := eligible[s.HostID]
		if !ok || len(s.Packages) == 0 || s.UpdatedAt.IsZero() {
			continue
		}
		prefs, err := db.GetHostNotificationPrefs(conn, h.ID)
		if err != nil || !prefs.UpdatesAvailable {
			continue
		}
		d.RecordScan(h, models.ScanResult{Packages: s.Packages, NeedsReboot: s.NeedsReboot, NeedsRestart: s.NeedsRestart}, false)
		d.Pending[len(d.Pending)-1].SnapshotAt = s.UpdatedAt
	}
}
