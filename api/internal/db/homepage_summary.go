package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// HomepageSummary contains only fleet aggregates, never host identities or secrets.
type HomepageSummary struct {
	HostsTotal          int        `json:"hosts_total"`
	HostsNeedingPatches int        `json:"hosts_needing_patches"`
	HostsNeedingReboot  int        `json:"hosts_needing_reboot"`
	HostsNeedingReview  int        `json:"hosts_needing_review"`
	OldestSnapshotAt    *time.Time `json:"oldest_snapshot_at"`
	LatestSnapshotAt    *time.Time `json:"latest_snapshot_at"`
	GeneratedAt         time.Time  `json:"generated_at"`
}

// GetHomepageSummary reads one row per registered host, plus an indexed lookup of
// its latest retained scan event. It fetches only timestamps and derived scalar
// values, never credentials, host identities, or raw payloads. It starts no SSH
// operations and performs no database writes.
func GetHomepageSummary(ctx context.Context, conn *sql.DB, now time.Time, maxAge time.Duration) (HomepageSummary, error) {
	out := HomepageSummary{GeneratedAt: now.UTC()}
	if conn == nil {
		return out, errors.New("database unavailable")
	}
	rows, err := conn.QueryContext(ctx, `SELECT
		s.updated_at, s.needs_reboot,
		CASE WHEN json_valid(s.packages_json) THEN
			CASE WHEN json_type(s.packages_json) IN ('array','null') THEN json_array_length(s.packages_json) END END,
		CASE WHEN json_valid(s.reboot_services_json) THEN
			CASE WHEN json_type(s.reboot_services_json) IN ('array','null') THEN json_array_length(s.reboot_services_json) END END,
		CASE WHEN s.host_id IS NULL THEN 0 ELSE instr(s.raw_output, '__APT_UPDATE_FAILED__') END,
		a.event_type, a.created_at, h.setup_mode NOT IN ('','standard','restricted')
		FROM hosts h
		LEFT JOIN scans s ON s.host_id=h.id
		LEFT JOIN activity_log a ON a.id=(SELECT id FROM activity_log
			WHERE host_id=h.id AND event_type IN ('scan_ok','scan_fail') ORDER BY id DESC LIMIT 1)`)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var snapshotAt, eventAt sql.NullTime
		var reboot, packages, rebootServices, aptFailed sql.NullInt64
		var event sql.NullString
		var setupPending bool
		if err := rows.Scan(&snapshotAt, &reboot, &packages, &rebootServices, &aptFailed, &event, &eventAt, &setupPending); err != nil {
			return HomepageSummary{}, err
		}
		out.HostsTotal++
		if setupPending || !snapshotAt.Valid || snapshotAt.Time.IsZero() {
			out.HostsNeedingReview++
			continue
		}
		// Positive findings remain visible when old or followed by a failed scan.
		if packages.Valid && packages.Int64 > 0 {
			out.HostsNeedingPatches++
		}
		if reboot.Int64 == 1 || (rebootServices.Valid && rebootServices.Int64 > 0) {
			out.HostsNeedingReboot++
		}
		valid := packages.Valid && rebootServices.Valid && reboot.Valid && (reboot.Int64 == 0 || reboot.Int64 == 1)
		review := !valid || aptFailed.Int64 != 0 || snapshotAt.Time.After(now) || now.Sub(snapshotAt.Time) >= maxAge
		if event.String == "scan_fail" && (!eventAt.Valid || !eventAt.Time.Before(snapshotAt.Time)) {
			review = true
		}
		if review {
			out.HostsNeedingReview++
		}
		if valid && aptFailed.Int64 == 0 && !snapshotAt.Time.After(now) {
			timestamp := snapshotAt.Time.UTC()
			if out.OldestSnapshotAt == nil || timestamp.Before(*out.OldestSnapshotAt) {
				value := timestamp
				out.OldestSnapshotAt = &value
			}
			if out.LatestSnapshotAt == nil || timestamp.After(*out.LatestSnapshotAt) {
				value := timestamp
				out.LatestSnapshotAt = &value
			}
		}
	}
	if err := rows.Err(); err != nil {
		return HomepageSummary{}, err
	}
	return out, nil
}
