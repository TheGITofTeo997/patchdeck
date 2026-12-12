package restricted

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestLoadInstallerOpenSSH(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("OpenSSH ssh-keygen unavailable")
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "fixture")
	artifact := filepath.Join(dir, "installer.sh")
	signature := artifact + ".sig"
	content := []byte("#!/bin/sh\nexit 0\n")
	write := func(b []byte) {
		t.Helper()
		if err := os.WriteFile(artifact, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	invoke := func(args ...string) {
		t.Helper()
		if output, err := exec.Command(keygen, args...).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen: %v: %s", err, output)
		}
	}
	write(content)
	invoke("-q", "-t", "ed25519", "-N", "", "-f", key)
	invoke("-Y", "sign", "-f", key, "-n", installerNamespace, artifact)
	if installer, err := LoadInstaller(artifact, signature, key+".pub"); err != nil || string(installer.Artifact) != string(content) {
		t.Fatalf("signed fixture not accepted: %v", err)
	}
	write([]byte("#!/bin/sh\nexit 1\n"))
	if _, err := LoadInstaller(artifact, signature, key+".pub"); err == nil {
		t.Fatal("accepted changed installer")
	}
	write(content)
	wrongKey := filepath.Join(dir, "other-fixture")
	invoke("-q", "-t", "ed25519", "-N", "", "-f", wrongKey)
	if _, err := LoadInstaller(artifact, signature, wrongKey+".pub"); err == nil {
		t.Fatal("accepted installer under a different trusted key")
	}
}
