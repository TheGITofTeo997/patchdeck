package restricted

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
)

// ManagedFile is an installer-owned file. Existing resources are conflicts
// unless the manifest records their creation by this installer.
type ManagedFile struct {
	Path string
	Data []byte
	Mode fs.FileMode
}

type InstallManifest struct {
	Version int
	Files   []ManagedFile
}

// InstallFiles handles resources with an absent baseline. Account, directory,
// sshd policy and service lifecycle changes belong to the outer installer.
// The caller must lock the installation and pass only root-owned directories.
func InstallFiles(root *os.Root, manifestPath string, files []ManagedFile, dryRun bool, validate func() error) (bool, error) {
	if err := validateFilePlan(manifestPath, files); err != nil {
		return false, err
	}
	if data, err := root.ReadFile(manifestPath); err == nil {
		var manifest InstallManifest
		if err := json.Unmarshal(data, &manifest); err != nil || manifest.Version != Version ||
			!samePlan(files, manifest.Files) {
			return false, errors.New("installation manifest differs from the requested files")
		}
		return false, matchFiles(root, files)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	for _, file := range files {
		if _, err := root.Lstat(file.Path); !errors.Is(err, fs.ErrNotExist) {
			return false, fmt.Errorf("unmanaged resource or inaccessible path: %s", file.Path)
		}
	}
	if dryRun {
		return true, nil
	}
	created := make([]ManagedFile, 0, len(files))
	rollback := func(cause error) error {
		for i := len(created) - 1; i >= 0; i-- {
			file := created[i]
			err := matchFiles(root, []ManagedFile{file})
			if err == nil {
				err = root.Remove(file.Path)
			}
			cause = errors.Join(cause, err)
		}
		return cause
	}
	for _, file := range files {
		if err := createManagedFile(root, file); err != nil {
			return false, rollback(err)
		}
		created = append(created, file)
	}
	if validate != nil {
		if err := validate(); err != nil {
			return false, rollback(err)
		}
	}
	data, err := json.Marshal(InstallManifest{Version: Version, Files: files})
	if err != nil {
		return false, rollback(err)
	}
	if err := createManagedFile(root, ManagedFile{Path: manifestPath, Mode: 0600, Data: data}); err != nil {
		return false, rollback(err)
	}
	return true, nil
}

// UninstallFiles removes only documented, unchanged files. The expected plan
// comes from the same fixed installer. Any unexpected resource stops removal.
func UninstallFiles(root *os.Root, manifestPath string, expected []ManagedFile, dryRun bool, idle func() error) (bool, error) {
	if err := validateFilePlan(manifestPath, expected); err != nil {
		return false, err
	}
	data, err := root.ReadFile(manifestPath)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var manifest InstallManifest
	if err := json.Unmarshal(data, &manifest); err != nil || manifest.Version != Version ||
		!samePlan(expected, manifest.Files) {
		return false, errors.New("uninstall manifest does not match the fixed file plan")
	}
	if err := matchFiles(root, expected); err != nil {
		return false, err
	}
	if idle != nil {
		if err := idle(); err != nil {
			return false, err
		}
	}
	if dryRun {
		return true, nil
	}
	var removed []ManagedFile
	rollback := func(cause error) error {
		for _, file := range removed {
			cause = errors.Join(cause, createManagedFile(root, file))
		}
		return cause
	}
	for _, file := range expected {
		if err := matchFiles(root, []ManagedFile{file}); err != nil {
			return false, rollback(err)
		}
		if err := root.Remove(file.Path); err != nil {
			return false, rollback(err)
		}
		removed = append(removed, file)
	}
	if err := root.Remove(manifestPath); err != nil {
		return false, rollback(err)
	}
	return true, nil
}

func validateFilePlan(manifestPath string, files []ManagedFile) error {
	validPath := func(path string) bool { return filepath.IsLocal(path) && path != "." && filepath.Clean(path) == path }
	if !validPath(manifestPath) {
		return errors.New("invalid installer manifest path")
	}
	seen := map[string]bool{manifestPath: true}
	for _, file := range files {
		if !validPath(file.Path) || seen[file.Path] || file.Mode != file.Mode.Perm() || file.Mode&0022 != 0 {
			return errors.New("invalid or duplicate installer file path or mode")
		}
		seen[file.Path] = true
	}
	return nil
}

func samePlan(a, b []ManagedFile) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Path != b[i].Path || a[i].Mode != b[i].Mode || !bytes.Equal(a[i].Data, b[i].Data) {
			return false
		}
	}
	return true
}

func matchFiles(root *os.Root, files []ManagedFile) error {
	for _, file := range files {
		info, err := root.Lstat(file.Path)
		if err != nil || !info.Mode().IsRegular() || !modeMatches(info.Mode(), file.Mode) {
			return fmt.Errorf("resource type, path or mode changed: %s", file.Path)
		}
		data, err := root.ReadFile(file.Path)
		if err != nil || !bytes.Equal(data, file.Data) {
			return fmt.Errorf("resource content changed: %s", file.Path)
		}
	}
	return nil
}

func modeMatches(actual, expected fs.FileMode) bool {
	if runtime.GOOS == "windows" {
		// Windows fixtures can compare its writable bit. Linux checks all bits.
		return actual&0200 == expected&0200
	}
	return actual.Perm() == expected
}

func createManagedFile(root *os.Root, file ManagedFile) error {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	staging := filepath.Join(filepath.Dir(file.Path), fmt.Sprintf(".patchdeck-%x", nonce))
	handle, err := root.OpenFile(staging, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(staging)
	_, writeErr := handle.Write(file.Data)
	syncErr := handle.Sync()
	chmodErr := handle.Chmod(file.Mode)
	closeErr := handle.Close()
	if err := errors.Join(writeErr, syncErr, chmodErr, closeErr); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		return root.Link(staging, file.Path)
	}
	// Windows fixture only. The Linux installer uses a same-directory hard
	// link so a completed file is published atomically without overwriting.
	target, err := root.OpenFile(file.Path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, file.Mode)
	if err != nil {
		return err
	}
	_, writeErr = target.Write(file.Data)
	closeErr = target.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return errors.Join(err, root.Remove(file.Path))
	}
	return nil
}
