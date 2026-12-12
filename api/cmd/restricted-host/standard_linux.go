package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"patchdeck/api/internal/restricted"
)

const standardDir = "/etc/patchdeck-standard"

type standardBaseline struct {
	Declaration  restricted.HostDeclaration
	UID, GID     int
	NewAccount   bool
	HomeCreated  bool
	SSHCreated   bool
	SudoAdded    bool
	KeyChanged   bool
	Removing     bool
	Before       *standardKey
	InstalledKey *standardKey
}

func standardPlatform() error {
	if os.Geteuid() != 0 {
		return errors.New("Standard setup requires a local administrator")
	}
	if err := supportedLinux(); err != nil {
		return err
	}
	for _, dir := range []string{"/etc", "/home"} {
		if err := verifyRootDirectory(dir); err != nil {
			return err
		}
	}
	if _, err := os.Lstat(installDir); !errors.Is(err, os.ErrNotExist) {
		return errors.New("review or remove the existing Restricted setup first")
	}
	return nil
}

func standardAccount(ctx context.Context) (restricted.AccountPlan, bool, error) {
	plan, err := inspectLocalAccount(ctx, restricted.StandardProfile)
	if err != nil || plan.Create {
		return plan, false, err
	}
	data, err := localCommand(ctx, "/usr/bin/id", "-Gn", "patchdeck").Output()
	if err != nil || len(data) > 4096 {
		return plan, false, errors.New("could not read Standard account groups")
	}
	groups := strings.Fields(string(data))
	for _, group := range groups {
		if group != "patchdeck" && group != "sudo" {
			return plan, false, errors.New("supplementary group needs administrator review")
		}
	}
	return plan, len(groups) == 2, nil
}

func installStandard(ctx context.Context, dryRun bool, in io.Reader, out io.Writer) (err error) {
	if err := standardPlatform(); err != nil {
		return err
	}
	decl, err := restricted.ParseHostDeclaration(in)
	if err != nil {
		return err
	}
	if decl.Profile != restricted.StandardProfile {
		return errors.New("select the Standard profile in the host declaration")
	}
	installer, err := lockInstaller()
	if err != nil {
		return err
	}
	defer installer.Close()
	if base, err := readStandardBaseline(); err == nil {
		if base.Declaration != decl || base.InstalledKey == nil || base.Removing {
			return errors.New("existing Standard installation needs review")
		}
		if err := verifyStandard(ctx, base); err != nil {
			return err
		}
		fmt.Fprintln(out, "Existing Standard installation matches. No changes.")
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	plan, sudo, err := standardAccount(ctx)
	if err != nil {
		return err
	}
	base := standardBaseline{Declaration: decl}
	var keyPlan restricted.AuthorizedKeyPlan
	var sshExists bool
	if plan.Create {
		if _, err := os.Lstat("/home/patchdeck"); !errors.Is(err, os.ErrNotExist) {
			return errors.New("unmanaged patchdeck home needs administrator review")
		}
	} else {
		base.UID, base.GID, err = accountIDs(ctx)
		if err != nil {
			return err
		}
		base.Before, sshExists, err = inspectStandardKey(base.UID, base.GID)
		if err != nil {
			return err
		}
		if sudo {
			if err := verifyStandardSudo(ctx); err != nil {
				return err
			}
		}
	}
	var old []byte
	if base.Before != nil {
		old = base.Before.Data
	}
	keyPlan, err = restricted.PlanAuthorizedKey([]byte(decl.PublicKey), old)
	if err != nil || keyPlan.ReviewRequired {
		return errors.New("existing authorized keys need administrator review")
	}
	if len(old)+len(keyPlan.AppendLine) > 65536 {
		return errors.New("authorized keys exceed the supported size; administrator review required")
	}
	if err := verifyStandardSyntax(ctx); err != nil {
		return err
	}
	fmt.Fprintf(out, "Standard plan: create account=%t, add password-required sudo membership=%t, authorize public key=%t.\n", plan.Create, !sudo, !keyPlan.AlreadyPresent)
	if dryRun {
		return nil
	}
	if err := os.Mkdir(standardDir, 0700); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, restoreStandard(context.WithoutCancel(ctx), base))
		}
	}()
	if err := saveStandardBaseline(base); err != nil {
		return err
	}
	if plan.Create {
		if err := localCommand(ctx, "/usr/sbin/useradd", "-M", "-U", "-d", "/home/patchdeck", "-s", "/bin/bash", "patchdeck").Run(); err != nil {
			return errors.New("could not create Standard patchdeck account")
		}
		base.NewAccount = true
		base.UID, base.GID, err = accountIDs(ctx)
		if err != nil {
			return err
		}
		if err := saveStandardBaseline(base); err != nil {
			return err
		}
		if err := os.Mkdir("/home/patchdeck", 0700); err != nil {
			return err
		}
		base.HomeCreated = true
		if err := os.Chown("/home/patchdeck", base.UID, base.GID); err != nil {
			return err
		}
		if err := saveStandardBaseline(base); err != nil {
			return err
		}
	}
	if !sshExists {
		if err := os.Mkdir(standardSSHDir, 0700); err != nil {
			return err
		}
		base.SSHCreated = true
		if err := os.Chown(standardSSHDir, base.UID, base.GID); err != nil {
			return err
		}
		if err := saveStandardBaseline(base); err != nil {
			return err
		}
	}
	base.InstalledKey = base.Before
	if !keyPlan.AlreadyPresent {
		base.InstalledKey = &standardKey{Data: append(append([]byte(nil), old...), keyPlan.AppendLine...), UID: base.UID, GID: base.GID, Mode: 0600}
		if base.Before != nil {
			base.InstalledKey.UID, base.InstalledKey.GID, base.InstalledKey.Mode = base.Before.UID, base.Before.GID, base.Before.Mode
		}
		if err := changeStandardKey(base.UID, base.GID, base.Before, base.InstalledKey); err != nil {
			return err
		}
		base.KeyChanged = true
		if err := saveStandardBaseline(base); err != nil {
			return err
		}
	}
	if !sudo {
		if err := localCommand(ctx, "/usr/bin/gpasswd", "-a", "patchdeck", "sudo").Run(); err != nil {
			return errors.New("could not enable the Standard sudo group")
		}
		base.SudoAdded = true
	}
	if err := saveStandardBaseline(base); err != nil {
		return err
	}
	if err := verifyStandard(ctx, base); err != nil {
		return err
	}
	fmt.Fprintln(out, "Standard key and sudo policy configured. Set the account's password locally with passwd patchdeck if it has no password.")
	return nil
}

func verifyStandardSyntax(ctx context.Context) error {
	if err := localCommand(ctx, "/usr/sbin/sshd", "-t").Run(); err != nil {
		return errors.New("SSH configuration needs administrator review")
	}
	if err := localCommand(ctx, "/usr/sbin/visudo", "-c", "-q").Run(); err != nil {
		return errors.New("sudo configuration needs administrator review")
	}
	return nil
}

func verifyStandardSudo(ctx context.Context) error {
	data, err := localCommand(ctx, "/usr/bin/sudo", "-n", "-l", "-U", "patchdeck").Output()
	if err != nil || len(data) > 32768 || !standardSudoPolicy(string(data)) {
		return errors.New("Standard sudo requires the dedicated account's password; review effective sudo policy")
	}
	return nil
}

func standardSudoPolicy(output string) bool {
	if strings.Contains(output, "NOPASSWD") || strings.Contains(output, "!authenticate") {
		return false
	}
	for _, setting := range strings.FieldsFunc(output, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		if setting == "rootpw" || setting == "targetpw" || setting == "runaspw" {
			return false
		}
	}
	_, commands, ok := strings.Cut(output, "User patchdeck may run the following commands on ")
	_, commands, nextLine := strings.Cut(commands, "\n")
	return ok && nextLine && strings.TrimSpace(commands) == "(ALL : ALL) ALL"
}

func verifyStandard(ctx context.Context, base standardBaseline) error {
	uid, gid, err := accountIDs(ctx)
	if err != nil || uid != base.UID || gid != base.GID {
		return errors.New("Standard account identity changed")
	}
	actual, _, err := inspectStandardKey(uid, gid)
	if err != nil || !sameStandardKey(actual, base.InstalledKey) {
		return errors.New("Standard authorized keys changed; administrator review required")
	}
	return errors.Join(verifyStandardSyntax(ctx), verifyStandardSudo(ctx))
}

func readStandardBaseline() (standardBaseline, error) {
	var base standardBaseline
	if err := verifyRootDirectory(standardDir); err != nil {
		return base, err
	}
	name := filepath.Join(standardDir, "baseline.json")
	info, err := os.Lstat(name)
	if err != nil || info.Mode() != 0600 || info.Size() > 262144 {
		return base, errors.New("incomplete Standard journal; administrator review required")
	}
	data, err := os.ReadFile(name)
	if err != nil {
		return base, err
	}
	err = json.Unmarshal(data, &base)
	return base, err
}

func saveStandardBaseline(base standardBaseline) error {
	file, err := os.CreateTemp(standardDir, ".baseline-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := errors.Join(json.NewEncoder(file).Encode(base), file.Sync(), file.Close()); err != nil {
		return err
	}
	return publishBaseline(file.Name(), filepath.Join(standardDir, "baseline.json"))
}
