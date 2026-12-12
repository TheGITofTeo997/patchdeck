package main

import (
	"strings"
	"testing"

	"patchdeck/api/internal/models"
)

func TestPendingSetupCardWithPriorScan(t *testing.T) {
	view := nextHostView{ID: "pending", HasScan: true, UpdateCount: 1}
	setHostMeta(&view, models.Host{SetupMode: models.HostModeRestrictedPending})
	(&app{}).finishView(&view)
	page := exec(t, "card", view)
	if !view.Attn || view.Fits != "" || !strings.Contains(page, "Pending Setup") ||
		!strings.Contains(page, `data-locked="1"`) || strings.Contains(page, "data-pdbulk") {
		t.Fatal("pending host remained actionable or lost its pending status")
	}
}
