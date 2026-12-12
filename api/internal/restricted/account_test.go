package restricted

import "testing"

func TestAccountPlanPreservesExistingAccountsAndRequiresReview(t *testing.T) {
	const existing = "patchdeck:x:1100:1100::/home/patchdeck:/bin/bash"
	if got, err := PlanPatchdeckAccount(RestrictedProfile, "", ""); err != nil || !got.Create {
		t.Fatal("fresh account plan failed")
	}
	if got, err := PlanPatchdeckAccount(StandardProfile, existing, "patchdeck sudo"); err != nil || got != (AccountPlan{}) {
		t.Fatal("existing Standard membership would change")
	}
	if got, err := PlanPatchdeckAccount(RestrictedProfile, existing, "patchdeck sudo"); err != nil || got.Create || !got.RemoveSudoGroup {
		t.Fatal("Restricted conversion did not isolate the sudo membership change")
	}
	for _, groups := range []string{"root", "patchdeck docker", "patchdeck sudo adm"} {
		if _, err := PlanPatchdeckAccount(RestrictedProfile, existing, groups); err == nil {
			t.Fatal("ambiguous privilege group was accepted")
		}
	}
	if _, err := PlanPatchdeckAccount(RestrictedProfile, "patchdeck:x:0:0::/home/patchdeck:/bin/bash", "patchdeck"); err == nil {
		t.Fatal("root-equivalent identity was accepted")
	}
}
