// The Restricted host helper is installed separately from the PatchDeck server.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
	"patchdeck/api/internal/restricted"
)

const (
	spoolDir     = "/var/lib/patchdeck-restricted/inbox"
	stateDir     = "/var/lib/patchdeck-restricted/runs"
	workerLock   = "/var/lib/patchdeck-restricted/worker.lock"
	dispatchLock = "/var/lib/patchdeck-restricted/dispatch.lock"
)

type backend struct {
	restricted.Store
}

func (b backend) Lookup(ctx context.Context, id string, withLog bool) (restricted.Response, error) {
	guard, lockErr := lock(workerLock, unix.LOCK_SH|unix.LOCK_NB)
	if lockErr == nil {
		defer guard.Close()
	} else if !errors.Is(lockErr, unix.EWOULDBLOCK) {
		return restricted.Response{}, lockErr
	}
	res, err := b.Store.Lookup(ctx, id, withLog)
	if err == nil && res.State == restricted.Unknown {
		for _, verb := range []restricted.Verb{restricted.Scan, restricted.Apply} {
			req, readErr := readWorkerRequest(verb)
			if readErr == nil && req.RunID == id {
				return restricted.Response{Version: restricted.Version, RunID: id, Action: verb, State: restricted.Queued}, nil
			}
		}
		// A worker can publish Running between the first lookup and checking its inbox.
		res, err = b.Store.Lookup(ctx, id, withLog)
	}
	if err == nil && lockErr == nil && res.State == restricted.Running {
		// The root worker lost its lock without committing a terminal result.
		// The dispatcher account cannot write the result or replay the job.
		res.State = restricted.Interrupted
	}
	return res, err
}

func lock(path string, flags int) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		file.Close()
		return nil, errors.New("invalid lock file")
	}
	if err := unix.Flock(fd, flags); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func localCommand(ctx context.Context, path string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "HOME=/", "DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l"}
	return cmd
}

func (b backend) Start(ctx context.Context, verb restricted.Verb, id string) (restricted.Response, error) {
	busy := restricted.Response{Version: restricted.Version, RunID: id, Action: verb, State: restricted.Busy}
	dispatch, err := lock(dispatchLock, unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return busy, nil
	}
	if err != nil {
		return restricted.Response{}, err
	}
	defer dispatch.Close()
	previous, err := b.Lookup(ctx, id, false)
	if err != nil || previous.State != restricted.Unknown {
		return previous, err
	}
	worker, err := lock(workerLock, unix.LOCK_SH|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return busy, nil
	}
	if err != nil {
		return restricted.Response{}, err
	}
	defer worker.Close()
	for _, action := range []restricted.Verb{restricted.Scan, restricted.Apply} {
		_, err := os.Lstat(requestPath(action))
		if err == nil {
			return busy, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return restricted.Response{}, err
		}
	}
	temp, err := os.CreateTemp(spoolDir, ".request-*")
	if err != nil {
		return restricted.Response{}, err
	}
	defer os.Remove(temp.Name())
	_, writeErr := fmt.Fprintf(temp, "{\"version\":%d,\"run_id\":%q}\n", restricted.Version, id)
	closeErr := temp.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return restricted.Response{}, err
	}
	if err := os.Link(temp.Name(), requestPath(verb)); err != nil {
		return restricted.Response{}, err
	}
	worker.Close()
	cmd := localCommand(ctx, "/usr/bin/sudo", "-n", "/usr/bin/systemctl", "start", unitName(verb))
	runErr := cmd.Run()
	result, err := b.Lookup(ctx, id, false)
	if err != nil {
		return restricted.Response{}, err
	}
	if result.State == restricted.Unknown {
		// If launch acknowledgement is lost, the slot stays reserved. Never
		// delete a request that systemd may still claim or report an old success.
		return restricted.Response{}, errors.Join(errors.New("worker did not acknowledge the run"), runErr)
	}
	return result, nil
}

func unitName(verb restricted.Verb) string {
	if verb == restricted.Scan {
		return "patchdeck-restricted-scan.service"
	}
	return "patchdeck-restricted-apply.service"
}

func requestPath(verb restricted.Verb) string {
	return filepath.Join(spoolDir, string(verb)+".json")
}

func readWorkerRequest(verb restricted.Verb) (restricted.Request, error) {
	path := requestPath(verb)
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return restricted.Request{}, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.Mode() != 0600 || info.Size() > restricted.MaxRequest {
		return restricted.Request{}, errors.New("invalid request file")
	}
	_, req, err := restricted.ParseRequest(string(verb), file)
	return req, err
}

func runWorker(ctx context.Context, store restricted.Store, verb restricted.Verb) error {
	if os.Geteuid() != 0 {
		return errors.New("worker requires root")
	}
	guard, err := lock(workerLock, unix.LOCK_EX)
	if err != nil {
		return err
	}
	defer guard.Close()
	req, err := readWorkerRequest(verb)
	if err != nil {
		return err
	}
	path := requestPath(verb)
	result, err := store.Execute(ctx, verb, req.RunID, func(ctx context.Context, action restricted.Verb, log io.Writer) (*restricted.ScanReport, error) {
		// Execute persists Running before taking the request out of the inbox.
		if err := os.Remove(path); err != nil {
			return nil, err
		}
		return runAPT(ctx, action, log)
	})
	if err == nil {
		// A repeat systemd start can return an already recorded result without
		// calling the worker. The reservation still owns this exact inbox slot.
		if cleanErr := os.Remove(path); cleanErr != nil && !errors.Is(cleanErr, os.ErrNotExist) {
			return cleanErr
		}
	}
	if err != nil {
		return err
	}
	if result.State != restricted.Succeeded {
		return errors.New("worker did not succeed")
	}
	return nil
}

func runAPT(ctx context.Context, verb restricted.Verb, out io.Writer) (*restricted.ScanReport, error) {
	if err := verifyTrustedFile("/usr/bin/apt-get"); err != nil {
		fmt.Fprintln(out, "APT executable requires administrator review.")
		return nil, err
	}
	if err := verifyAPTTrust(); err != nil {
		fmt.Fprintln(out, "APT configuration requires administrator review.")
		return nil, err
	}
	var args []string
	switch verb {
	case restricted.Scan:
		fmt.Fprintln(out, "Refreshing package indexes.")
		if err := localCommand(ctx, "/usr/bin/apt-get", "-o", "APT::Update::Error-Mode=any", "update").Run(); err != nil {
			fmt.Fprintln(out, "Package index refresh failed. Check local APT logs.")
			return nil, err
		}
		args = []string{"--simulate", "--no-remove", "-o", "APT::Get::Upgrade-Allow-New=false", "upgrade"}
	case restricted.Apply:
		args = []string{"-y", "--no-remove", "-o", "APT::Get::Upgrade-Allow-New=false", "-o", "Dpkg::Options::=--force-confold", "upgrade"}
	default:
		return nil, restricted.ErrProtocol
	}
	cmd := localCommand(ctx, "/usr/bin/apt-get", args...)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	if verb == restricted.Scan {
		report, parseErr := restricted.ParseAPTSimulation(pipe)
		if parseErr != nil {
			// Stop the simulation if its bounded parser can no longer consume output.
			_ = cmd.Process.Kill()
		}
		if err := errors.Join(parseErr, cmd.Wait()); err != nil {
			fmt.Fprintln(out, "APT simulation failed or did not return a complete plan.")
			return nil, err
		}
		if _, err := os.Stat("/run/reboot-required"); err == nil {
			report.NeedsReboot = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		fmt.Fprintln(out, "APT simulation completed.")
		return report, nil
	}
	scanner := bufio.NewScanner(pipe)
	held := false
	for scanner.Scan() {
		line := scanner.Text()
		if line == "The following packages have been kept back:" {
			held = true
			continue
		}
		if !strings.HasPrefix(line, "  ") {
			held = false
		}
		if held {
			for _, name := range strings.Fields(line) {
				if aptPackage.MatchString(name) {
					fmt.Fprintf(out, "Held back: %s\n", name)
				}
			}
		}

	}
	scanErr := scanner.Err()
	if scanErr != nil {
		// Still drain stdout to avoid a pipe deadlock on oversized package output.
		_, _ = io.Copy(io.Discard, pipe)
	}
	if err := errors.Join(scanErr, cmd.Wait()); err != nil {
		fmt.Fprintln(out, "APT operation failed. Check local APT logs.")
		return nil, err
	}
	fmt.Fprintln(out, "APT operation completed.")
	return nil, nil
}

var aptPackage = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,127}(:[a-z0-9-]{1,32})?$`)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	store := restricted.Store{Dir: stateDir}
	var err error
	if len(os.Args) == 1 && os.Geteuid() != 0 {
		err = restricted.Dispatch(ctx, backend{store}, os.Getenv("SSH_ORIGINAL_COMMAND"), os.Stdin, os.Stdout)
	} else if len(os.Args) == 4 && os.Args[1] == "install-restricted" && (os.Args[2] == "--dry-run" || os.Args[2] == "--confirm") {
		err = installRestricted(ctx, os.Args[3], os.Args[2] == "--dry-run", os.Stdin, os.Stdout)
	} else if (len(os.Args) == 3 || len(os.Args) == 4) && os.Args[1] == "uninstall-restricted" && (os.Args[2] == "--dry-run" || os.Args[2] == "--confirm") && (len(os.Args) == 3 || os.Args[3] == "--restore-sudo") {
		err = uninstallRestricted(ctx, os.Args[2] == "--dry-run", len(os.Args) == 4, os.Stdout)
	} else if len(os.Args) == 3 && os.Args[1] == "install-standard" && (os.Args[2] == "--dry-run" || os.Args[2] == "--confirm") {
		err = installStandard(ctx, os.Args[2] == "--dry-run", os.Stdin, os.Stdout)
	} else if len(os.Args) == 3 && os.Args[1] == "uninstall-standard" && (os.Args[2] == "--dry-run" || os.Args[2] == "--confirm") {
		err = uninstallStandard(ctx, os.Args[2] == "--dry-run", os.Stdout)
	} else if len(os.Args) == 2 && os.Args[1] == "preflight" {
		err = preflight(ctx, os.Stdin, os.Stdout)
	} else if len(os.Args) == 3 && os.Args[1] == "verify-ssh-policy" {
		err = verifyEffectiveSSH(ctx, os.Args[2])
	} else if len(os.Args) == 2 && strings.HasPrefix(os.Args[1], "worker-") {
		verb := restricted.Verb(strings.TrimPrefix(os.Args[1], "worker-"))
		if verb == restricted.Scan || verb == restricted.Apply {
			err = runWorker(ctx, store, verb)
		} else {
			err = restricted.ErrProtocol
		}
	} else {
		err = restricted.ErrProtocol
	}
	if err != nil {
		if os.Geteuid() == 0 {
			fmt.Fprintln(os.Stderr, err)
		} else {
			fmt.Fprintln(os.Stderr, "Restricted host request failed.")
		}
		os.Exit(1)
	}
}
