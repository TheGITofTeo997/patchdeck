package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

const readinessFile = installDir + "/helper.sha256"

// Readiness is available only through the installed forced command. The local
// receipt is published by the installer, and sudo enumeration is read-only.
func (b backend) Readiness(ctx context.Context) (string, error) {
	if err := verifyRootDirectory(installDir); err != nil {
		return "", err
	}
	info, err := os.Lstat(readinessFile)
	if err != nil {
		return "", err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || info.Mode() != 0644 || info.Size() != 65 {
		return "", errors.New("Restricted installation receipt is unavailable")
	}
	receipt, err := os.ReadFile(readinessFile)
	if err != nil {
		return "", err
	}
	binary, err := os.Open("/proc/self/exe")
	if err != nil {
		return "", err
	}
	defer binary.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, binary); err != nil {
		return "", err
	}
	if string(receipt) != fmt.Sprintf("%x\n", hash.Sum(nil)) {
		return "", errors.New("Restricted helper does not match the installed receipt")
	}
	privileges, err := localCommand(ctx, "/usr/bin/sudo", "-n", "-l").Output()
	if err != nil || len(privileges) > 32768 || !exactUnitPrivileges(string(privileges)) {
		return "", errors.New("Restricted sudo privileges changed")
	}
	return strings.TrimSpace(string(receipt)), nil
}
