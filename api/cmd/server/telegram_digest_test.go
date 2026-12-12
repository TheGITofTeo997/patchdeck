package main

import (
	"testing"
	"time"

	"patchdeck/api/internal/db"
	"patchdeck/api/internal/models"
	"patchdeck/api/internal/notify"
	"patchdeck/api/internal/tasks"
)

func TestTelegramManualScanGrouping(t *testing.T) {
	a, h, conn := newHostKeyTestApp(t, "tofu", "", "")
	defer conn.Close()
	if err := db.UpsertNotificationSettings(conn, models.NotificationSettings{AppriseURL: "tgram://123:fake/987", UpdatesAvailable: true, Delivery: models.DeliveryDigest}); err != nil {
		t.Fatal(err)
	}
	sent := make(chan notify.Digest, 2)
	a.coalescer = notify.NewCoalescer(100*time.Millisecond, time.Second, func(d notify.Digest) { sent <- d })
	res := models.ScanResult{Packages: []models.PackageInfo{{Name: "apt"}}}
	a.notifyIfNewUpdates(&tasks.Run{Kind: tasks.KindScan, TaskID: "a", Hosts: 1}, h, nil, res)
	other := models.Host{ID: "other", Name: "second"}
	a.notifyIfNewUpdates(&tasks.Run{Kind: tasks.KindScan, TaskID: "b", Hosts: 1}, other, res.Packages, res)
	if len(a.taskDigests) != 0 {
		t.Fatal("single clicks would send individual digests")
	}
	select {
	case dg := <-sent:
		if len(dg.Pending) != 2 || !dg.Notable() || dg.Pending[1].New {
			t.Fatalf("invalid manual batch: %+v", dg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no batch")
	}
	r := &tasks.Run{Kind: tasks.KindScan, TaskID: "all", Hosts: 2}
	a.notifyIfNewUpdates(r, h, nil, res)
	a.notifyIfNewUpdates(r, other, res.Packages, res)
	if d := a.taskDigests["all"]; d == nil || len(d.Pending) != 2 || !d.Notable() {
		t.Fatalf("bulk scan lost hosts: %+v", d)
	}
}
