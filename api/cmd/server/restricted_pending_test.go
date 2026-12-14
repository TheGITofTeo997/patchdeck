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

func TestRestrictedOnboardingCommands(t *testing.T) {
	for _, pending := range []bool{false, true} {
		page := exec(t, "detail.html", map[string]any{
			"V": nextHostView{ID: "host", SetupPending: pending}, "Host": models.Host{AuthType: "key"},
			"Prefs": models.HostNotificationPrefs{}, "Snap": models.ScanSnapshot{}, "InstallerAvailable": true, "CanBeginRestricted": !pending,
		})
		if strings.Count(page, `id="source-command"`) != 1 || !strings.Contains(page, "sudo journalctl -u ssh --no-pager | grep -E 'Accepted .* for patchdeck from ' | tail -5") ||
			!strings.Contains(page, "function pdCopy(") || strings.Contains(page, `id="conversion-key"`) == pending ||
			strings.Contains(page, `class="mono setup-command" id="dry-run-command"`) != pending {
			t.Fatalf("incorrect Restricted onboarding controls (pending=%v)", pending)
		}
	}
}

func TestRestrictedRemovalShowsHostUninstall(t *testing.T) {
	for _, restricted := range []bool{false, true} {
		page := exec(t, "deleteconfirm", map[string]any{"ID": "fixture", "Name": "test", "Restricted": restricted})
		mustContain(t, "Removal warning", page, "It does not change the remote machine.")
		for _, command := range []string{"uninstall-restricted --dry-run", "uninstall-restricted --confirm", "--restore-sudo"} {
			if restricted {
				mustContain(t, "Restricted deletion", page, command)
			} else {
				mustNotContain(t, "Standard deletion", page, command)
			}
		}
	}
}
