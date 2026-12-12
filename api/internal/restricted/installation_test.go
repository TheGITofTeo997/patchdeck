package restricted

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestInstallerOwnedFileLifecycle(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	files := []ManagedFile{{Path: "scan.service", Mode: 0644, Data: []byte("fixed unit")}, {Path: "apply.service", Mode: 0644, Data: []byte("fixed second unit")}}
	if err := os.WriteFile(filepath.Join(dir, "preexisting"), []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	checks := 0
	changed, err := InstallFiles(root, "manifest", files, true, func() error { checks++; return nil })
	if err != nil || !changed || checks != 0 {
		t.Fatal("dry run wrote or validated staged policy")
	}
	fail := errors.New("validation failed")
	_, err = InstallFiles(root, "manifest", files, false, func() error { return fail })
	if !errors.Is(err, fail) {
		t.Fatal(err)
	}
	if _, err := root.Stat("scan.service"); !os.IsNotExist(err) {
		t.Fatal("validation failure did not roll back")
	}
	changed, err = InstallFiles(root, "manifest", files, false, func() error { checks++; return nil })
	if err != nil || !changed || checks != 1 {
		t.Fatalf("install: changed=%v checks=%d err=%v", changed, checks, err)
	}
	changed, err = InstallFiles(root, "manifest", files, false, func() error { checks++; return nil })
	if err != nil || changed || checks != 1 {
		t.Fatalf("repeat install: changed=%v checks=%d err=%v", changed, checks, err)
	}
	busy := errors.New("active operation")
	if _, err := UninstallFiles(root, "manifest", files, false, func() error { return busy }); !errors.Is(err, busy) {
		t.Fatal("busy installer removed files")
	}
	if err := os.WriteFile(filepath.Join(dir, "scan.service"), []byte("admin change"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := UninstallFiles(root, "manifest", files, false, nil); err == nil {
		t.Fatal("uninstall should reject drift")
	}
	if err := os.WriteFile(filepath.Join(dir, "scan.service"), files[0].Data, 0644); err != nil {
		t.Fatal(err)
	}
	changed, err = UninstallFiles(root, "manifest", files, false, nil)
	if err != nil || !changed {
		t.Fatalf("uninstall: changed=%v err=%v", changed, err)
	}
	changed, err = UninstallFiles(root, "manifest", files, false, nil)
	if err != nil || changed {
		t.Fatal("repeated uninstall is not a no-op")
	}
	if out, err := root.ReadFile("preexisting"); err != nil || string(out) != "keep" {
		t.Fatal("unrelated file changed")
	}
}
