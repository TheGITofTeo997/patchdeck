package restricted

import (
	"bufio"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
)

const MaxScanPackages = 512

var packageName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,127}(:[a-z0-9-]{1,32})?$`)
var scanTotals = regexp.MustCompile(`^([0-9]+) upgraded, ([0-9]+) newly installed, ([0-9]+) to remove and ([0-9]+) not upgraded\.$`)

// ScanReport is a complete conservative-upgrade plan and independent of Log.
// NeedsReboot reflects only the host reboot-required marker.
type ScanReport struct {
	Upgradable  []string `json:"upgradable"`
	HeldBack    []string `json:"held_back"`
	NeedsReboot bool     `json:"needs_reboot"`
}

func (s ScanReport) valid() bool {
	if s.Upgradable == nil || s.HeldBack == nil || len(s.Upgradable)+len(s.HeldBack) > MaxScanPackages {
		return false
	}
	seen := map[string]bool{}
	for _, list := range [][]string{s.Upgradable, s.HeldBack} {
		for _, name := range list {
			if seen[name] || !packageName.MatchString(name) {
				return false
			}
			seen[name] = true
		}
	}
	return true
}

// ParseAPTSimulation reads only LC_ALL=C apt-get --simulate upgrade output.
// It verifies the summary against the parsed package records. Unknown,
// partial or unexpected output is an error, never a successful empty scan.
func ParseAPTSimulation(input io.Reader) (*ScanReport, error) {
	const maxOutput = 1024 * 1024
	source := &io.LimitedReader{R: input, N: maxOutput + 1}
	scanner := bufio.NewScanner(source)
	report := &ScanReport{Upgradable: []string{}, HeldBack: []string{}}
	held := false
	totalSeen := false
	expectedUpgrades, expectedHeld := -1, -1
	invalid := errors.New("APT simulation did not produce a complete conservative upgrade plan")
	for scanner.Scan() {
		line := scanner.Text()
		if line == "The following packages have been kept back:" ||
			line == "The following upgrades have been deferred due to phasing:" ||
			line == "Not upgrading:" || line == "Deferred due to phasing:" {
			held = true
			continue
		}
		if !strings.HasPrefix(line, "  ") {
			held = false
		}
		if held {
			report.HeldBack = append(report.HeldBack, strings.Fields(line)...)
		}
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == "Inst" {
			if len(fields) < 3 || !strings.HasPrefix(fields[2], "[") {
				return nil, invalid
			}
			report.Upgradable = append(report.Upgradable, fields[1])
		}
		if len(fields) > 0 && (fields[0] == "Remv" || fields[0] == "Purg") {
			return nil, invalid
		}
		if totals := scanTotals.FindStringSubmatch(line); totals != nil {
			if totalSeen || totals[2] != "0" || totals[3] != "0" {
				return nil, invalid
			}
			totalSeen = true
			expectedUpgrades, _ = strconv.Atoi(totals[1])
			expectedHeld, _ = strconv.Atoi(totals[4])
		}
		if len(report.Upgradable)+len(report.HeldBack) > MaxScanPackages {
			return nil, invalid
		}
	}
	if scanner.Err() != nil || source.N == 0 || !totalSeen || !report.valid() ||
		expectedUpgrades != len(report.Upgradable) || expectedHeld != len(report.HeldBack) {
		return nil, invalid
	}
	return report, nil
}
