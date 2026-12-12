package main

import (
	"context"
	"errors"
	"fmt"

	"patchdeck/api/internal/db"
	"patchdeck/api/internal/models"
	"patchdeck/api/internal/restricted"
)

var errHostSetupPending = errors.New("Restricted setup is pending")

// scanConfiguredHost selects the transport using the saved mode only.
func (a *app) scanConfiguredHost(ctx context.Context, host models.Host, onLine func(string)) (models.ScanResult, error) {
	if host.SetupMode == models.HostModeRestricted {
		return a.scanRestricted(ctx, host)
	}
	if !host.AllowsStandardSSH() {
		return models.ScanResult{}, errHostSetupPending
	}
	var result models.ScanResult
	var err error
	if onLine == nil {
		result, err = a.sshClient.ScanHost(host, a.secrets)
	} else {
		result, err = a.sshClient.ScanHostStreaming(ctx, host, a.secrets, onLine)
	}
	if err != nil {
		return result, err
	}
	_ = db.UpsertScanResult(a.db, host.ID, result)
	return result, nil
}

func restrictedScanResult(hostID string, report *restricted.ScanReport) (models.ScanResult, error) {
	if report == nil {
		return models.ScanResult{}, errors.New("Restricted scan did not return a package report")
	}
	result := models.ScanResult{HostID: hostID, NeedsReboot: report.NeedsReboot}
	if report.NeedsReboot {
		result.RebootReason = "reboot-required marker"
	}
	for _, name := range report.Upgradable {
		result.Packages = append(result.Packages, models.PackageInfo{Name: name})
	}
	for _, name := range report.HeldBack {
		result.DeferredPackages = append(result.DeferredPackages, models.PackageInfo{Name: name, DeferReason: "held"})
	}
	return result, nil
}

func (a *app) scanRestricted(ctx context.Context, host models.Host) (models.ScanResult, error) {
	var result models.ScanResult
	response, err := a.waitRestrictedJob(ctx, host, restricted.Scan, func(response restricted.Response) error {
		if response.State != restricted.Succeeded {
			return nil
		}
		report, err := restrictedScanResult(host.ID, response.Scan)
		if err != nil {
			return err
		}
		if err := db.UpsertScanResult(a.db, host.ID, report); err != nil {
			return err
		}
		result = report
		return nil
	})
	if err != nil {
		return models.ScanResult{}, err
	}
	if response.State != restricted.Succeeded {
		return models.ScanResult{}, fmt.Errorf("Restricted scan ended with status %s", response.State)
	}
	return result, nil
}
