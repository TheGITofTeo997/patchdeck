package main

import (
	"testing"

	"patchdeck/api/internal/models"
)

func TestRestrictedCardBadge(t *testing.T) {
	const label = `aria-label="Restricted mode"`
	view := nextHostView{ID: "dns", Name: "dns"}
	setHostMeta(&view, models.Host{SetupMode: models.HostModeRestricted, HostKeyTrustMode: "pinned", HostKeyTrusted: "trusted"})
	mustContain(t, "active", exec(t, "card", view), label+` title="Restricted mode"><svg`)
	for name, host := range map[string]models.Host{
		"standard":   {},
		"pending":    {SetupMode: models.HostModeRestrictedPending},
		"unverified": {SetupMode: models.HostModeRestricted, HostKeyTrustMode: "pinned"},
		"rotated":    {SetupMode: models.HostModeRestricted, HostKeyPending: "new"},
	} {
		setHostMeta(&view, host)
		mustNotContain(t, name, exec(t, "card", view), label)
	}
}
