package main

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
	"patchdeck/api/internal/restricted"
)

//go:embed policy/*
var hostPolicy embed.FS

const (
	installDir     = "/etc/patchdeck-restricted"
	fileManifest   = "etc/patchdeck-restricted/files.json"
	installJournal = installDir + "/baseline.json"
)

type installBaseline struct {
	Declaration    restricted.HostDeclaration
	Source         string
	NewAccount     bool
	RemovedSudo    bool
	CreatedDirs    []string
	UID            int
	GID            int
	RemovalStarted bool
	PreviousShell  string
}

func installRestricted(ctx context.Context, source string, dryRun bool, in io.Reader, out io.Writer) (err error) {
	if os.Geteuid() != 0 {
		return errors.New("installation requires root")
	}
	if err := supportedLinux(); err != nil {
		return err
	}
	decl, err := restricted.ParseHostDeclaration(in)
	if err != nil {
		return err
	}
	if decl.Profile != restricted.RestrictedProfile {
		return errors.New("the Standard profile does not use this Restricted entry point")
	}
	if _, err := sshPolicyAddress(source); err != nil {
		return err
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return err
	}
	defer root.Close()
	files, err := policyFiles(decl)
	if err != nil {
		return err
	}
	// Serialize installers without creating a file during preflight.
	lockDir, err := lockInstaller()
	if err != nil {
		return err
	}
	defer lockDir.Close()
	if baseline, err := readBaseline(); err == nil {
		if baseline.Declaration != decl || baseline.Source != source {
			return errors.New("installation already exists with different inputs")
		}
		changed, err := restricted.InstallFiles(root, fileManifest, files, true, nil)
		if err != nil || changed {
			return errors.Join(errors.New("existing installation requires recovery"), err)
		}
		if err := verifyInstallation(ctx, baseline); err != nil {
			return err
		}
		fmt.Fprintln(out, "Existing installation matches. No changes.")
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := validateRestrictedTrust(ctx, false); err != nil {
		return err
	}
	plan, err := inspectLocalAccount(ctx, decl.Profile)
	if err != nil {
		return err
	}
	if !plan.Create {
		if err := inspectExistingKey(decl); err != nil {
			return err
		}
	}
	if _, err := restricted.InstallFiles(root, fileManifest, files, true, nil); err != nil {
		return err
	}
	dirs := []string{installDir, "/var/lib/patchdeck-restricted", spoolDir, stateDir}
	for _, path := range dirs {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("unmanaged resource or inaccessible path: %s", path)
		}
	}
	for _, path := range []string{"/etc", "/etc/ssh/sshd_config.d", "/etc/sudoers.d", "/etc/systemd/system", "/var/lib", "/usr/local", "/home"} {
		if err := verifyRootDirectory(path); err != nil {
			return err
		}
	}
	libexecMissing := false
	if err := verifyRootDirectory("/usr/local/libexec"); errors.Is(err, os.ErrNotExist) {
		libexecMissing = true
	} else if err != nil {
		return err
	}
	if plan.Create {
		if _, err := os.Lstat("/home/patchdeck"); !errors.Is(err, os.ErrNotExist) {
			return errors.New("unmanaged patchdeck home directory")
		}
	}
	fmt.Fprintf(out, "Restricted plan: create account=%t, remove sudo membership=%t, select fixed shell=%t, fixed policy files=%d.\n",
		plan.Create, plan.RemoveSudoGroup, plan.PreviousShell != "", len(files))
	if dryRun {
		return nil
	}
	base := installBaseline{Declaration: decl, Source: source}
	if err := os.Mkdir(installDir, 0755); err != nil {
		return err
	}
	base.CreatedDirs = append(base.CreatedDirs, installDir)
	// Leave the journal if rollback cannot complete. Subsequent installs must
	// stop for recovery rather than assume partially created resources are new.
	defer func() {
		if err != nil {
			cleanupCtx := context.WithoutCancel(ctx)
			err = errors.Join(err, rollbackInstall(cleanupCtx, root, files, base))
		}
	}()
	if err := os.Chmod(installDir, 0755); err != nil {
		return err
	}
	if err := saveBaseline(base); err != nil {
		return err
	}
	if plan.Create {
		if err := localCommand(ctx, "/usr/sbin/useradd", "-M", "-U", "-d", "/home/patchdeck", "-s", "/bin/sh", "patchdeck").Run(); err != nil {
			return errors.New("could not create patchdeck account")
		}
		base.NewAccount = true
		if err := saveBaseline(base); err != nil {
			return err
		}
	}
	base.UID, base.GID, err = accountIDs(ctx)
	if err != nil {
		return err
	}
	if plan.PreviousShell != "" {
		// Bash can read user startup files on non-interactive SSH sessions.
		// Use the system sh for the fixed command and restore the old shell on removal.
		if err := localCommand(ctx, "/usr/sbin/usermod", "-s", "/bin/sh", "patchdeck").Run(); err != nil {
			return errors.New("could not select the Restricted account shell")
		}
		base.PreviousShell = plan.PreviousShell
		if err := saveBaseline(base); err != nil {
			return err
		}
	}
	if plan.RemoveSudoGroup {
		if err := localCommand(ctx, "/usr/bin/gpasswd", "-d", "patchdeck", "sudo").Run(); err != nil {
			return errors.New("could not remove patchdeck from the sudo group")
		}
		base.RemovedSudo = true
		if err := saveBaseline(base); err != nil {
			return err
		}
	}
	if libexecMissing {
		dirs = append(dirs, "/usr/local/libexec")
	}
	if plan.Create {
		dirs = append(dirs, "/home/patchdeck")
	}
	for _, path := range dirs[1:] {
		if err := os.Mkdir(path, 0755); err != nil {
			return err
		}
		base.CreatedDirs = append(base.CreatedDirs, path)
		if err := os.Chmod(path, 0755); err != nil {
			return err
		}
		if err := saveBaseline(base); err != nil {
			return err
		}
	}
	for _, item := range []struct {
		path  string
		owner int
		mode  os.FileMode
	}{
		{spoolDir, 0, 0770}, {stateDir, 0, os.ModeSetgid | 0750},
	} {
		if err := os.Chown(item.path, item.owner, base.GID); err != nil {
			return err
		}
		if err := os.Chmod(item.path, item.mode); err != nil {
			return err
		}
	}
	// The Restricted home is root-owned. The account can write only its inbox.
	for _, path := range []string{workerLock, dispatchLock} {
		file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0640)
		if err != nil {
			return err
		}
		if err := errors.Join(file.Chown(0, base.GID), file.Chmod(0640), file.Close()); err != nil {
			return err
		}
	}
	if _, err := restricted.InstallFiles(root, fileManifest, files, false, func() error {
		return verifyStagedPolicy(ctx, base)
	}); err != nil {
		return err
	}
	if err := reloadRestrictedPolicy(ctx); err != nil {
		return err
	}
	if err := verifyInstallation(ctx, base); err != nil {
		return err
	}
	fmt.Fprintln(out, "Restricted host policy installed.")
	return nil
}

func policyFiles(decl restricted.HostDeclaration) ([]restricted.ManagedFile, error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	binary, err := os.ReadFile(executable)
	if err != nil {
		return nil, err
	}
	files := []restricted.ManagedFile{
		{Path: "usr/local/libexec/patchdeck-restricted", Data: binary, Mode: 0755},
		{Path: "etc/patchdeck-restricted/helper.sha256", Data: fmt.Appendf(nil, "%x\n", sha256.Sum256(binary)), Mode: 0644},
		{Path: "etc/patchdeck-restricted/authorized_keys", Data: []byte(decl.PublicKey + " patchdeck\n"), Mode: 0644},
	}
	for _, item := range []struct {
		source, target string
		mode           os.FileMode
	}{
		{"sshd.patchdeck.conf", strings.TrimPrefix(managedSSHFile, "/"), 0644},
		{"patchdeck-restricted.sudoers", "etc/sudoers.d/patchdeck-restricted", 0440},
		{"patchdeck-restricted-scan.service", "etc/systemd/system/patchdeck-restricted-scan.service", 0644},
		{"patchdeck-restricted-apply.service", "etc/systemd/system/patchdeck-restricted-apply.service", 0644},
	} {
		data, err := hostPolicy.ReadFile("policy/" + item.source)
		if err != nil {
			return nil, err
		}
		files = append(files, restricted.ManagedFile{Path: item.target, Data: data, Mode: item.mode})
	}
	return files, nil
}

func readBaseline() (installBaseline, error) {
	var baseline installBaseline
	if err := verifyRootDirectory(installDir); err != nil {
		return baseline, err
	}
	info, err := os.Lstat(installJournal)
	if err != nil {
		// Directory present without a journal is incomplete, not absent.
		return baseline, errors.New("installation journal missing in an existing managed directory")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 32768 {
		return baseline, errors.New("installation journal ownership or mode changed")
	}
	data, err := os.ReadFile(installJournal)
	if err != nil {
		return baseline, err
	}
	err = json.Unmarshal(data, &baseline)
	return baseline, err
}

func saveBaseline(base installBaseline) error {
	file, err := os.CreateTemp(installDir, ".baseline-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = errors.Join(json.NewEncoder(file).Encode(base), file.Sync(), file.Close())
	if err != nil {
		return err
	}
	return publishBaseline(file.Name(), installJournal)
}

func publishBaseline(staged, destination string) error {
	if err := os.Rename(staged, destination); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(destination))
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func verifyRootDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("unsafe system directory: %s", path)
	}
	return nil
}

func lockInstaller() (*os.File, error) {
	dir, err := os.Open("/run")
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		dir.Close()
		return nil, errors.New("another installation operation holds the lock")
	}
	return dir, nil
}

func accountIDs(ctx context.Context) (int, int, error) {
	ids := [2]int{}
	for i, option := range []string{"-u", "-g"} {
		data, err := localCommand(ctx, "/usr/bin/id", option, "patchdeck").Output()
		number, parseErr := strconv.Atoi(strings.TrimSpace(string(data)))
		if err != nil || parseErr != nil || number < 1000 || number >= 65534 {
			return 0, 0, errors.New("could not validate patchdeck user and group IDs")
		}
		ids[i] = number
	}
	return ids[0], ids[1], nil
}

func inspectExistingKey(decl restricted.HostDeclaration) error {
	home, err := os.OpenRoot("/home/patchdeck")
	if err != nil {
		return err
	}
	defer home.Close()
	path := filepath.Join(".ssh", "authorized_keys")
	info, err := home.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 65536 {
		return errors.New("existing authorized_keys needs administrator review")
	}
	data, err := home.ReadFile(path)
	if err != nil {
		return err
	}
	plan, err := restricted.PlanAuthorizedKey([]byte(decl.PublicKey), data)
	if err != nil || plan.ReviewRequired {
		return errors.New("existing authorized keys need administrator review")
	}
	return nil
}
