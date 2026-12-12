package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	standardHome   = "/home/patchdeck"
	standardSSHDir = standardHome + "/.ssh"
	standardKeys   = ".ssh/authorized_keys"
)

type standardKey struct {
	Data     []byte
	UID, GID int
	Mode     os.FileMode
}

func inspectStandardKey(uid, gid int) (*standardKey, bool, error) {
	if err := ownedStandardDirectory(standardHome, uid, gid); err != nil {
		return nil, false, err
	}
	if err := ownedStandardDirectory(standardSSHDir, uid, gid); errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	} else if err != nil {
		return nil, false, err
	}
	root, err := os.OpenRoot(standardHome)
	if err != nil {
		return nil, true, err
	}
	defer root.Close()
	key, err := readStandardKey(root, uid, gid)
	return key, true, err
}

func ownedStandardDirectory(path string, uid, gid int) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode().Perm()&0022 != 0 || !standardOwner(stat, uid, gid) {
		return fmt.Errorf("unsafe Standard location needs review: %s", path)
	}
	return nil
}

func standardOwner(stat *syscall.Stat_t, uid, gid int) bool {
	return (stat.Uid == 0 || int(stat.Uid) == uid) && (stat.Gid == 0 || int(stat.Gid) == gid)
}

func readStandardKey(root *os.Root, uid, gid int) (*standardKey, error) {
	info, err := root.Lstat(standardKeys)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode() != info.Mode().Perm() || info.Mode().Perm()&0022 != 0 ||
		info.Size() > 65536 || !standardOwner(stat, uid, gid) {
		return nil, errors.New("Standard authorized_keys ownership or mode needs administrator review")
	}
	data, err := root.ReadFile(standardKeys)
	if err != nil {
		return nil, err
	}
	return &standardKey{Data: data, UID: int(stat.Uid), GID: int(stat.Gid), Mode: info.Mode()}, nil
}

func sameStandardKey(a, b *standardKey) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.UID == b.UID && a.GID == b.GID && a.Mode == b.Mode && bytes.Equal(a.Data, b.Data)
}

func changeStandardKey(uid, gid int, before, next *standardKey) error {
	root, err := os.OpenRoot(standardHome)
	if err != nil {
		return err
	}
	defer root.Close()
	actual, err := readStandardKey(root, uid, gid)
	if err != nil || !sameStandardKey(actual, before) {
		return errors.New("Standard authorized_keys changed during setup; review it before continuing")
	}
	if next == nil {
		return root.Remove(standardKeys)
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	stage := fmt.Sprintf(".ssh/.patchdeck-%x", nonce)
	file, err := root.OpenFile(stage, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(stage)
	_, writeErr := file.Write(next.Data)
	if err := errors.Join(writeErr, file.Chown(next.UID, next.GID), file.Chmod(next.Mode), file.Sync(), file.Close()); err != nil {
		return err
	}
	if before == nil {
		return root.Link(stage, standardKeys)
	}
	last, err := readStandardKey(root, uid, gid)
	if err != nil || !sameStandardKey(last, before) {
		return errors.New("Standard authorized_keys changed during setup; existing data preserved")
	}
	return root.Rename(stage, standardKeys)
}

func uninstallStandard(ctx context.Context, dryRun bool, out io.Writer) error {
	if err := standardPlatform(); err != nil {
		return err
	}
	guard, err := lockInstaller()
	if err != nil {
		return err
	}
	defer guard.Close()
	base, err := readStandardBaseline()
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(out, "No Standard installation to remove.")
		return nil
	}
	if err != nil {
		return err
	}
	if base.Removing {
		fmt.Fprintln(out, "The Standard installation has a pending removal journal.")
		if dryRun {
			return nil
		}
		return restoreStandard(ctx, base)
	}
	if err := verifyStandard(ctx, base); err != nil {
		return err
	}
	if err := checkStandardRemoval(ctx, base); err != nil {
		return err
	}
	fmt.Fprintf(out, "Standard removal plan: remove account=%t, remove added sudo membership=%t, restore prior authorized keys=%t.\n", base.NewAccount, base.SudoAdded, base.KeyChanged)
	if dryRun {
		return nil
	}
	base.Removing = true
	if err := saveStandardBaseline(base); err != nil {
		return err
	}
	return restoreStandard(ctx, base)
}

func checkStandardRemoval(ctx context.Context, base standardBaseline) error {
	if base.NewAccount {
		output, err := localCommand(ctx, "/usr/bin/ps", "-u", "patchdeck", "-o", "pid=").Output()
		var exit *exec.ExitError
		if len(strings.TrimSpace(string(output))) != 0 || !errors.As(err, &exit) || exit.ExitCode() != 1 {
			return errors.New("patchdeck still has active sessions or processes")
		}
	}
	if base.HomeCreated {
		entries, err := os.ReadDir(standardHome)
		if err != nil || len(entries) != 1 || entries[0].Name() != ".ssh" {
			return errors.New("preserved Standard home containing administrator changes")
		}
	}
	if base.SSHCreated {
		entries, err := os.ReadDir(standardSSHDir)
		if err != nil || len(entries) != 1 || entries[0].Name() != "authorized_keys" {
			return errors.New("preserved Standard SSH directory containing administrator changes")
		}
	}
	return nil
}

func restoreStandard(ctx context.Context, base standardBaseline) error {
	if base.KeyChanged {
		actual, _, err := inspectStandardKey(base.UID, base.GID)
		if err != nil {
			return err
		}
		if !sameStandardKey(actual, base.Before) {
			if err := changeStandardKey(base.UID, base.GID, base.InstalledKey, base.Before); err != nil {
				return err
			}
		}
		base.KeyChanged = false
		if err := saveStandardBaseline(base); err != nil {
			return err
		}
	}
	if base.SudoAdded {
		plan, member, err := standardAccount(ctx)
		if err != nil || plan.Create {
			return errors.New("Standard account groups changed during uninstall")
		}
		if member {
			if err := localCommand(ctx, "/usr/bin/gpasswd", "-d", "patchdeck", "sudo").Run(); err != nil {
				return errors.New("could not restore Standard sudo group baseline")
			}
		}
		base.SudoAdded = false
		if err := saveStandardBaseline(base); err != nil {
			return err
		}
	}
	for _, entry := range []struct {
		created *bool
		path    string
	}{{&base.SSHCreated, standardSSHDir}, {&base.HomeCreated, standardHome}} {
		if *entry.created {
			if err := ownedStandardDirectory(entry.path, base.UID, base.GID); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if err := os.Remove(entry.path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("preserved Standard directory requiring review: %s: %w", entry.path, err)
			}
			*entry.created = false
			if err := saveStandardBaseline(base); err != nil {
				return err
			}
		}
	}
	if base.NewAccount {
		plan, _, err := standardAccount(ctx)
		if err != nil {
			return err
		}
		if !plan.Create {
			uid, gid, err := accountIDs(ctx)
			if err != nil || uid != base.UID || gid != base.GID {
				return errors.New("created Standard account needs administrator review")
			}
			if err := localCommand(ctx, "/usr/sbin/userdel", "patchdeck").Run(); err != nil {
				return errors.New("could not remove the created Standard account")
			}
		}
	}
	if err := os.Remove(filepath.Join(standardDir, "baseline.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Remove(standardDir)
}
