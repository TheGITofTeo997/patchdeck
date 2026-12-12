package main

import (
	"net/http"

	"patchdeck/api/internal/restricted"
)

func (a *app) downloadHostInstaller(w http.ResponseWriter, r *http.Request) {
	if a.hostInstaller == nil {
		http.NotFound(w, r)
		return
	}
	file := r.URL.Path == "/installers/patchdeck-installer.sh"
	name, data := "patchdeck-installer.sh.sig", a.hostInstaller.Signature
	if file {
		name, data = "patchdeck-installer.sh", a.hostInstaller.Artifact
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(data)
}

func configuredHostInstaller(path, signerPublicKey string) (*restricted.Installer, error) {
	if path == "" && signerPublicKey == "" {
		return nil, nil
	}
	return restricted.LoadInstaller(path, path+".sig", signerPublicKey)
}
