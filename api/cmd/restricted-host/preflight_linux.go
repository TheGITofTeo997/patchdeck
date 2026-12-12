package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"patchdeck/api/internal/restricted"
)

// preflight is a local, root-only inspection of a proposed installation.
// Policy verification is a separate read-only action after staging sshd files.
func preflight(ctx context.Context, input io.Reader, output io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("preflight requires a local administrator")
	}
	declaration, err := restricted.ParseHostDeclaration(input)
	if err != nil {
		return err
	}
	if err := supportedLinux(); err != nil {
		return err
	}
	for _, path := range []string{
		"/usr/bin/apt-get", "/usr/bin/systemctl", "/usr/bin/sudo", "/usr/sbin/visudo", "/usr/sbin/sshd",
	} {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
			return fmt.Errorf("required executable missing: %s", path)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := localCommand(ctx, "/usr/sbin/sshd", "-t").Run(); err != nil {
		return errors.New("existing SSH configuration failed validation")
	}
	if err := localCommand(ctx, "/usr/sbin/visudo", "-c", "-q").Run(); err != nil {
		return errors.New("existing sudo policy failed validation")
	}
	account, err := inspectLocalAccount(ctx, declaration.Profile)
	if err != nil {
		return err
	}
	fmt.Fprintf(output, "Create account: %t\nRemove broad sudo group membership: %t\n", account.Create, account.RemoveSudoGroup)
	plan, err := restricted.PlanAuthorizedKey([]byte(declaration.PublicKey), nil)
	if err != nil {
		return err
	}
	fmt.Fprintf(output, "Profile: %s\nPublic key fingerprint: %s\n", declaration.Profile, plan.Fingerprint)
	fmt.Fprintln(output, "Platform and baseline syntax checks passed. Account, privilege, and drift review still required.")
	return nil
}

func supportedLinux() error {
	release, err := os.ReadFile("/etc/os-release")
	if err != nil || len(release) > 16*1024 {
		return errors.New("Linux distribution could not be verified")
	}
	if !supportedRelease(release) {
		return errors.New("Restricted setup requires Debian or Ubuntu")
	}
	pid1, err := os.ReadFile("/proc/1/comm")
	if err != nil || strings.TrimSpace(string(pid1)) != "systemd" {
		return errors.New("Restricted setup requires systemd as PID 1")
	}
	return nil
}

func supportedRelease(release []byte) bool {
	id := ""
	for _, line := range strings.Split(string(release), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok && key == "ID" {
			if id != "" {
				return false
			}
			id = strings.Trim(value, "\"'")
		}
	}
	return id == "debian" || id == "ubuntu"
}

func verifyEffectiveSSH(ctx context.Context, sourceAddress string) error {
	if os.Geteuid() != 0 {
		return errors.New("policy inspection requires a local administrator")
	}
	address, err := netip.ParseAddr(sourceAddress)
	if err != nil || address.Zone() != "" || address.IsUnspecified() || address.IsMulticast() {
		return errors.New("invalid SSH source address")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// Use a fixed command with a validated address. Names, routing and Match
	// rules depending on other connection properties still require Linux review.
	cmd := localCommand(ctx, "/usr/sbin/sshd", "-T", "-C", "user=patchdeck,host="+address.String()+",addr="+address.String())
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	data, readErr := io.ReadAll(io.LimitReader(pipe, 128*1024+1))
	if len(data) > 128*1024 {
		cancel()
	}
	if err := errors.Join(readErr, cmd.Wait()); err != nil {
		return errors.New("could not read effective SSH policy")
	}
	return restricted.CheckEffectiveSSH(bytes.NewReader(data))
}

func inspectLocalAccount(ctx context.Context, profile restricted.Profile) (restricted.AccountPlan, error) {
	current, err := localCommand(ctx, "/usr/bin/getent", "passwd", "patchdeck").Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 2 {
			return restricted.PlanPatchdeckAccount(profile, "", "")
		}
		return restricted.AccountPlan{}, errors.New("could not resolve patchdeck account")
	}
	local, err := os.ReadFile("/etc/passwd")
	if err != nil || len(local) > 1024*1024 || len(current) > 4096 {
		return restricted.AccountPlan{}, errors.New("could not inspect local account database")
	}
	matches := 0
	for _, line := range bytes.Split(local, []byte("\n")) {
		if bytes.Equal(line, bytes.TrimSuffix(current, []byte("\n"))) {
			matches++
		}
	}
	if matches != 1 {
		return restricted.AccountPlan{}, errors.New("patchdeck account is not an unambiguous local account")
	}
	groups, err := localCommand(ctx, "/usr/bin/id", "-Gn", "patchdeck").Output()
	if err != nil || len(groups) > 4096 {
		return restricted.AccountPlan{}, errors.New("could not inspect patchdeck group membership")
	}
	return restricted.PlanPatchdeckAccount(profile, string(current), string(groups))
}
