package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

const (
	sshConfig      = "/etc/ssh/sshd_config"
	sshConfigGlob  = "/etc/ssh/sshd_config.d/*.conf"
	managedSSHFile = "/etc/ssh/sshd_config.d/99-patchdeck-restricted.conf"
)

var exactSSHUser = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)

func validateRestrictedTrust(ctx context.Context, managed bool) error {
	for _, command := range []string{"/usr/bin/apt-get", "/usr/bin/systemctl", "/usr/bin/sudo", "/usr/sbin/sshd", "/usr/sbin/visudo", "/bin/sh"} {
		if err := verifyTrustedFile(command); err != nil {
			return err
		}
	}
	if err := verifyAPTTrust(); err != nil {
		return err
	}
	if err := verifyExistingSSHConfig(managed); err != nil {
		return err
	}
	return verifyPrivateAccountIdentity(ctx)
}

func verifyAPTTrust() error {
	entries := 0
	if err := filepath.WalkDir("/etc/apt", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		entries++
		if entries > 2048 {
			return errors.New("APT configuration tree is too large to inspect")
		}
		if entry.IsDir() {
			return verifyRootDirectory(path)
		}
		return verifyTrustedFile(path)
	}); err != nil {
		return fmt.Errorf("APT configuration requires administrator review: %w", err)
	}
	return nil
}

func verifyTrustedFile(path string) error {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	for _, filename := range []string{path, resolved} {
		for dir := filepath.Dir(filename); dir != "/"; dir = filepath.Dir(dir) {
			info, err := os.Stat(dir)
			if err != nil || !rootControlled(info) || !info.IsDir() {
				return fmt.Errorf("unsafe system directory: %s", dir)
			}
		}
	}
	info, err := os.Stat(resolved)
	if err != nil || !rootControlled(info) || !info.Mode().IsRegular() {
		return fmt.Errorf("unsafe system file: %s", path)
	}
	return nil
}

func rootControlled(info os.FileInfo) bool {
	if info == nil {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0 && info.Mode().Perm()&0022 == 0
}

func verifyExistingSSHConfig(managed bool) error {
	files, err := filepath.Glob(sshConfigGlob)
	if err != nil {
		return err
	}
	if len(files) > 30 {
		return errors.New("SSH include directory requires administrator review")
	}
	files = append([]string{sshConfig}, files...)
	include := false
	for _, path := range files {
		if managed && path == managedSSHFile {
			if err := verifyTrustedFile(path); err != nil {
				return err
			}
			continue
		}
		if err := verifyTrustedFile(path); err != nil {
			return err
		}
		info, err := os.Stat(path)
		if err != nil || info.Size() > 128*1024 {
			return fmt.Errorf("SSH configuration needs administrator review: %s", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		matched := false
		for _, raw := range strings.Split(string(data), "\n") {
			line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
			fields := strings.Fields(strings.Replace(line, "=", " ", 1))
			if len(fields) == 0 {
				continue
			}
			switch strings.ToLower(fields[0]) {
			case "include":
				if include || matched || path != sshConfig || len(fields) != 2 || strings.Trim(fields[1], `"`) != sshConfigGlob {
					return fmt.Errorf("SSH include needs administrator review: %s", path)
				}
				include = true
			case "match":
				matched = true
				if !matchOtherUsers(fields) {
					return fmt.Errorf("existing SSH Match may affect patchdeck: %s", path)
				}
			}
		}
	}
	if !include {
		return errors.New("SSH configuration does not include its supported drop-in directory")
	}
	return nil
}

func matchOtherUsers(fields []string) bool {
	if len(fields) != 3 || !strings.EqualFold(fields[1], "user") {
		return false
	}
	for _, name := range strings.Split(strings.Trim(fields[2], `"`), ",") {
		if name == "patchdeck" || !exactSSHUser.MatchString(name) {
			return false
		}
	}
	return true
}

func verifyPrivateAccountIdentity(ctx context.Context) error {
	plan, err := inspectLocalAccount(ctx, "restricted")
	if err != nil || plan.Create {
		return err
	}
	uid, gid, err := accountIDs(ctx)
	if err != nil {
		return err
	}
	group, err := localCommand(ctx, "/usr/bin/getent", "group", "patchdeck").Output()
	parts := strings.Split(strings.TrimSpace(string(group)), ":")
	if err != nil || len(parts) != 4 || parts[0] != "patchdeck" || parts[2] != strconv.Itoa(gid) || (parts[3] != "" && parts[3] != "patchdeck") {
		return errors.New("patchdeck primary group is shared or ambiguous")
	}
	passwd, err := os.ReadFile("/etc/passwd")
	if err != nil || len(passwd) > 1024*1024 {
		return errors.New("could not review local account identities")
	}
	for _, record := range strings.Split(string(passwd), "\n") {
		fields := strings.Split(record, ":")
		if len(fields) == 7 && fields[0] != "patchdeck" && (fields[2] == strconv.Itoa(uid) || fields[3] == strconv.Itoa(gid)) {
			return errors.New("another local user shares the patchdeck user or group ID")
		}
	}
	return nil
}
