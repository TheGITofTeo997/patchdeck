package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
	"patchdeck/api/internal/restricted"
)

func sshPolicyAddress(source string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(source)
	if err != nil || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() {
		return netip.Addr{}, errors.New("invalid SSH source address")
	}
	return addr, nil
}

func verifyStagedPolicy(ctx context.Context, base installBaseline) error {
	if err := localCommand(ctx, "/usr/sbin/sshd", "-t").Run(); err != nil {
		return errors.New("staged SSH configuration failed validation")
	}
	if err := localCommand(ctx, "/usr/sbin/visudo", "-c", "-q").Run(); err != nil {
		return errors.New("staged sudo configuration failed validation")
	}
	if err := verifyEffectiveSSH(ctx, base.Source); err != nil {
		return err
	}
	privileges, err := localCommand(ctx, "/usr/bin/sudo", "-n", "-l", "-U", "patchdeck").Output()
	if err != nil {
		return errors.New("could not enumerate effective patchdeck sudo policy")
	}
	if !exactUnitPrivileges(string(privileges)) {
		return errors.New("effective sudo policy does not grant exactly the two Restricted units")
	}
	return nil
}

func exactUnitPrivileges(output string) bool {
	want := map[string]bool{
		"/usr/bin/systemctl start patchdeck-restricted-scan.service":  false,
		"/usr/bin/systemctl start patchdeck-restricted-apply.service": false,
	}
	heading := "User patchdeck may run the following commands on "
	started := false
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !started {
			started = strings.HasPrefix(line, heading)
			continue
		}
		if line == "" {
			continue
		}
		commands, ok := strings.CutPrefix(line, "(root) NOPASSWD: ")
		if !ok {
			return false
		}
		for _, command := range strings.Split(commands, ",") {
			command = strings.TrimSpace(command)
			seen, ok := want[command]
			if !ok || seen {
				return false
			}
			want[command] = true
		}
	}
	for _, seen := range want {
		if !seen {
			return false
		}
	}
	return started
}

func reloadHostPolicy(ctx context.Context) error {
	return reloadPolicy(ctx, false)
}

func reloadRestrictedPolicy(ctx context.Context) error {
	return reloadPolicy(ctx, true)
}

func reloadPolicy(ctx context.Context, restrictedInstalled bool) error {
	if err := localCommand(ctx, "/usr/sbin/sshd", "-t").Run(); err != nil {
		return errors.New("SSH policy validation failed before reload")
	}
	if err := localCommand(ctx, "/usr/bin/systemctl", "daemon-reload").Run(); err != nil {
		return errors.New("systemd daemon-reload failed")
	}
	if restrictedInstalled {
		if err := verifyUnits(ctx); err != nil {
			return err
		}
	}
	if err := localCommand(ctx, "/usr/bin/systemctl", "reload", "ssh").Run(); err != nil {
		return errors.New("SSH reload failed")
	}
	return nil
}

func verifyUnits(ctx context.Context) error {
	for _, verb := range []restricted.Verb{restricted.Scan, restricted.Apply} {
		name := unitName(verb)
		out, err := localCommand(ctx, "/usr/bin/systemctl", "show", "-p", "FragmentPath", "-p", "DropInPaths", name).Output()
		if err != nil || !strings.Contains(string(out), "FragmentPath=/etc/systemd/system/"+name+"\n") ||
			!strings.Contains(string(out), "DropInPaths=\n") {
			return fmt.Errorf("systemd unit has unexpected path or overrides: %s", name)
		}
	}
	return nil
}

func verifyInstallation(ctx context.Context, base installBaseline) error {
	if err := validateRestrictedTrust(ctx, true); err != nil {
		return err
	}
	uid, gid, err := accountIDs(ctx)
	if err != nil || base.UID != uid || base.GID != gid {
		return errors.New("patchdeck identity no longer matches the installation")
	}
	plan, err := inspectLocalAccount(ctx, restricted.RestrictedProfile)
	if err != nil || plan.Create || plan.RemoveSudoGroup || plan.PreviousShell != "" {
		return errors.New("patchdeck account or groups drifted")
	}
	ownedPaths := []struct {
		path string
		mode os.FileMode
		gid  int
	}{
		{spoolDir, os.ModeDir | 0770, base.GID},
		{stateDir, os.ModeDir | os.ModeSetgid | 0750, base.GID},
		{workerLock, 0640, base.GID},
		{dispatchLock, 0640, base.GID},
	}
	for _, item := range ownedPaths {
		info, err := os.Lstat(item.path)
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || int(stat.Gid) != item.gid || info.Mode() != item.mode {
			return fmt.Errorf("owner or mode changed: %s", item.path)
		}
	}
	return errors.Join(verifyStagedPolicy(ctx, base), verifyUnits(ctx))
}

func rollbackInstall(ctx context.Context, root *os.Root, files []restricted.ManagedFile, base installBaseline) error {
	changed, err := restricted.UninstallFiles(root, fileManifest, files, false, nil)
	if err != nil {
		return err
	}
	if changed {
		if err := reloadHostPolicy(ctx); err != nil {
			return err
		}
	}
	return removeOwnedState(ctx, base, false)
}

func uninstallRestricted(ctx context.Context, dryRun, restoreSudo bool, out io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("uninstall requires root")
	}
	installer, err := lockInstaller()
	if err != nil {
		return err
	}
	defer installer.Close()
	base, err := readBaseline()
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(out, "No Restricted installation to remove.")
		return nil
	}
	if err != nil {
		return err
	}
	if base.RemovalStarted {
		if _, err := os.Lstat("/" + fileManifest); errors.Is(err, os.ErrNotExist) {
			return resumeUninstall(ctx, base, dryRun, restoreSudo, out)
		} else if err != nil {
			return err
		}
	}
	if err := verifyInstallation(ctx, base); err != nil {
		return err
	}
	dispatch, err := lock(dispatchLock, unix.LOCK_EX|unix.LOCK_NB)
	if err != nil {
		return errors.New("a Restricted dispatch may still be active")
	}
	defer dispatch.Close()
	worker, err := lock(workerLock, unix.LOCK_EX|unix.LOCK_NB)
	if err != nil {
		return errors.New("a Restricted worker may still be active")
	}
	defer worker.Close()
	pending, err := os.ReadDir(spoolDir)
	if err != nil || len(pending) > 0 {
		return errors.New("the Restricted inbox is not empty")
	}
	if err := checkOwnedState(base); err != nil {
		return err
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return err
	}
	defer root.Close()
	files, err := policyFiles(base.Declaration)
	if err != nil {
		return err
	}
	if base.RemovedSudo {
		fmt.Fprintln(out, "Uninstall would restore broad sudo through the sudo group.")
		if !dryRun && !restoreSudo {
			return errors.New("explicit sudo restoration confirmation required")
		}
	}
	if _, err := restricted.UninstallFiles(root, fileManifest, files, true, nil); err != nil {
		return err
	}
	if dryRun {
		fmt.Fprintln(out, "Dry run passed. No changes.")
		return nil
	}
	base.RemovalStarted = true
	if err := saveBaseline(base); err != nil {
		return err
	}
	if _, err := restricted.UninstallFiles(root, fileManifest, files, false, nil); err != nil {
		return err
	}
	if err := reloadHostPolicy(ctx); err != nil {
		_, restoreErr := restricted.InstallFiles(root, fileManifest, files, false, nil)
		return errors.Join(err, restoreErr, reloadHostPolicy(context.WithoutCancel(ctx)))
	}
	return removeOwnedState(ctx, base, true)
}

func checkOwnedState(base installBaseline) error {
	if base.NewAccount {
		cmd := localCommand(context.Background(), "/usr/bin/ps", "-u", "patchdeck", "-o", "pid=")
		out, err := cmd.Output()
		var exit *exec.ExitError
		if len(strings.TrimSpace(string(out))) != 0 || !errors.As(err, &exit) || exit.ExitCode() != 1 {
			return errors.New("patchdeck still has active sessions or processes")
		}
		entries, err := os.ReadDir("/home/patchdeck")
		if err != nil || len(entries) != 0 {
			return errors.New("created patchdeck home needs review before account removal")
		}
	}
	return nil
}

func removeOwnedState(ctx context.Context, base installBaseline, removeRuns bool) error {
	if base.NewAccount {
		plan, err := inspectLocalAccount(ctx, restricted.RestrictedProfile)
		if err != nil {
			return err
		}
		if !plan.Create {
			if err := checkOwnedState(base); err != nil && removeRuns {
				return err
			}
			uid, gid, err := accountIDs(ctx)
			if err != nil || uid != base.UID || gid != base.GID {
				return errors.New("created account identity requires manual recovery")
			}
			if err := localCommand(ctx, "/usr/sbin/userdel", "patchdeck").Run(); err != nil {
				return errors.New("could not remove created patchdeck account")
			}
		}
	}
	if base.PreviousShell != "" {
		uid, gid, err := accountIDs(ctx)
		if err != nil || uid != base.UID || gid != base.GID || base.PreviousShell != "/bin/bash" {
			return errors.New("account shell baseline requires manual recovery")
		}
		if err := localCommand(ctx, "/usr/sbin/usermod", "-s", base.PreviousShell, "patchdeck").Run(); err != nil {
			return errors.New("could not restore the recorded account shell")
		}
	}

	if base.RemovedSudo {
		if err := localCommand(ctx, "/usr/bin/gpasswd", "-a", "patchdeck", "sudo").Run(); err != nil {
			return errors.New("could not restore recorded sudo membership")
		}
	}
	if removeRuns {
		if err := cleanRunFiles(); err != nil {
			return err
		}
	}
	for _, path := range []string{workerLock, dispatchLock} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for i := len(base.CreatedDirs) - 1; i >= 0; i-- {
		path := base.CreatedDirs[i]
		if path == installDir {
			continue
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("preserved directory needing review: %s: %w", path, err)
		}
	}
	if err := os.Remove(installJournal); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Remove(installDir)
}

func cleanRunFiles() error {
	entries, err := os.ReadDir(stateDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			return errors.New("unexpected runtime file; preserved for review")
		}
		id, found := strings.CutSuffix(name, ".json")
		if !found || len(id) != 32 || strings.Trim(id, "0123456789abcdef") != "" {
			return errors.New("unexpected runtime filename; preserved for review")
		}
	}
	for _, entry := range entries {
		if err := os.Remove(filepath.Join(stateDir, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

// resumeUninstall only continues the journaled cleanup after the installer has
// already removed its policy files. A reappearing file is administrator drift.
func resumeUninstall(ctx context.Context, base installBaseline, dryRun, restoreSudo bool, out io.Writer) error {
	files, err := policyFiles(base.Declaration)
	if err != nil {
		return err
	}
	for _, file := range files {
		if _, err := os.Lstat("/" + file.Path); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("cannot resume removal: unexpected resource %s", file.Path)
		}
	}
	if base.RemovedSudo && !dryRun && !restoreSudo {
		return errors.New("explicit sudo restoration confirmation required")
	}
	fmt.Fprintln(out, "Resuming journaled cleanup after policy removal.")
	if dryRun {
		return nil
	}
	if err := reloadHostPolicy(ctx); err != nil {
		return err
	}
	return removeOwnedState(ctx, base, true)
}
