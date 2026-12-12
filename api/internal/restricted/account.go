package restricted

import (
	"errors"
	"strconv"
	"strings"
)

type AccountPlan struct {
	Create          bool
	RemoveSudoGroup bool
	PreviousShell   string
}

// PlanPatchdeckAccount takes a local passwd record and resolved group names for
// the fixed service user. Other groups require administrator review. This plan
// does not treat group names as a complete picture of effective sudo privileges.
func PlanPatchdeckAccount(profile Profile, passwdRecord, groups string) (AccountPlan, error) {
	if profile != StandardProfile && profile != RestrictedProfile {
		return AccountPlan{}, errors.New("unrecognized setup profile")
	}
	if passwdRecord == "" && groups == "" {
		return AccountPlan{Create: true}, nil
	}
	line := strings.TrimSuffix(passwdRecord, "\n")
	if strings.ContainsAny(line, "\r\n\x00") {
		return AccountPlan{}, errors.New("ambiguous local patchdeck account")
	}
	record := strings.Split(line, ":")
	if len(record) != 7 || record[0] != "patchdeck" || record[1] != "x" ||
		record[5] != "/home/patchdeck" || (record[6] != "/bin/bash" && record[6] != "/bin/sh") {
		return AccountPlan{}, errors.New("local patchdeck account differs from the supported layout")
	}
	uid, uidErr := strconv.ParseUint(record[2], 10, 32)
	gid, gidErr := strconv.ParseUint(record[3], 10, 32)
	if uidErr != nil || gidErr != nil || uid < 1000 || gid < 1000 || uid >= 65534 || gid >= 65534 {
		return AccountPlan{}, errors.New("unexpected patchdeck UID or primary GID")
	}
	membership := strings.Fields(groups)
	// Linux id lists the primary group first. Reusing an account with a
	// different primary group changes both file ownership and effective rights.
	if len(membership) == 0 || membership[0] != "patchdeck" {
		return AccountPlan{}, errors.New("patchdeck must have its own primary group")
	}
	if profile == StandardProfile {
		return AccountPlan{}, nil
	}
	plan := AccountPlan{}
	if record[6] != "/bin/sh" {
		plan.PreviousShell = record[6]
	}
	for _, group := range membership[1:] {
		if group != "sudo" {
			return AccountPlan{}, errors.New("unexpected supplementary group needs administrator review")
		}
		plan.RemoveSudoGroup = true
	}
	return plan, nil
}
