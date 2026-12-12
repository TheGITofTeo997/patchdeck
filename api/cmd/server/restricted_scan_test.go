package main

import (
	"testing"

	"patchdeck/api/internal/restricted"
)

func TestRestrictedScanReportDoesNotCountHeldPackagesAsActionable(t *testing.T) {
	report := &restricted.ScanReport{Upgradable: []string{"openssl"}, HeldBack: []string{"linux-image-amd64"}, NeedsReboot: true}
	result, err := restrictedScanResult("test-host", report)
	if err != nil {
		t.Fatal(err)
	}
	if result.HostID != "test-host" || len(result.Packages) != 1 || result.Packages[0].Name != "openssl" ||
		len(result.DeferredPackages) != 1 || result.DeferredPackages[0].Name != "linux-image-amd64" ||
		result.DeferredPackages[0].DeferReason != "held" || !result.NeedsReboot {
		t.Fatalf("incorrect scan mapping: %+v", result)
	}
	if _, err := restrictedScanResult("test-host", nil); err == nil {
		t.Fatal("missing scan report appeared healthy")
	}
}
