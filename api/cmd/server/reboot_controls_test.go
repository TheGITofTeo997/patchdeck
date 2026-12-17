package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"patchdeck/api/internal/models"
)

func TestFleetCountsReportNeedsNotPermissions(t *testing.T) {
	views := []nextHostView{
		{ID: "restricted", Name: "Restricted", Restricted: true, RebootAny: true},
		{ID: "self", IsSelf: true, RebootAny: true},
		{ID: "protected", ExcludeFromBulk: true, RestartOnly: true},
		{ID: "pending", SetupPending: true, RebootAny: true},
	}
	sum, _, _ := buildSummary(views)
	if sum.PendingReboots != 2 || sum.PendingRestarts != 1 {
		t.Fatalf("unexpected fleet needs: %+v", sum)
	}
	out := exec(t, "dashboard.html", map[string]any{
		"Summary": sum, "AllHosts": views, "BulkConcurrency": 1, "ApplyStagger": 0,
	})
	mustContain(t, "dashboard", out, "need a host reboot")
	mustNotContain(t, "dashboard", out, "rebootAllBtn")
	mustNotContain(t, "dashboard", out, "data-k="+string(rune(34))+"reboot")
	mustNotContain(t, "dashboard", out, "/reboot-confirm")
}

func TestRebootControlOnlyForEligibleHostDetails(t *testing.T) {
	for _, tc := range []struct {
		name string
		v    nextHostView
		want bool
	}{
		{"required", nextHostView{RebootAny: true}, true},
		{"healthy", nextHostView{}, false},
		{"restricted", nextHostView{RebootAny: true, Restricted: true}, false},
		{"busy", nextHostView{RebootAny: true, Busy: true}, false},
		{"pending key", nextHostView{RebootAny: true, PendingKey: true}, false},
		{"self", nextHostView{RebootAny: true, IsSelf: true}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.v.ID = "test-host"
			out := exec(t, "detail.html", map[string]any{
				"V": tc.v, "Host": models.Host{AuthType: "key"}, "Snap": models.ScanSnapshot{},
				"Prefs": models.HostNotificationPrefs{},
			})
			if strings.Contains(out, "/hosts/test-host/reboot-confirm") != tc.want {
				t.Fatal("incorrect reboot button visibility")
			}
			if tc.v.Restricted {
				mustContain(t, "Restricted", out, "Reboot it manually as an administrator")
			}
		})
	}
}

func TestBulkRebootRequestsRejectedWithoutDispatch(t *testing.T) {
	for _, scope := range []string{"all", "selected"} {
		r := httptest.NewRequest(http.MethodPost, "/tasks?kind=reboot&scope="+scope, nil)
		w := httptest.NewRecorder()
		(&app{}).nextTaskStart(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("scope %s returned %d", scope, w.Code)
		}
	}
}
