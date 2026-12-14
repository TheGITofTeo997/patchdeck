package main

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"patchdeck/api/internal/db"
	"patchdeck/api/internal/models"
	"patchdeck/api/internal/restricted"
)

func (a *app) nextBeginRestrictedSetup(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if a.hostInstaller == nil || !a.lockHost(w, id, "Starting Restricted setup") {
		if a.hostInstaller == nil {
			http.Error(w, "Restricted setup is unavailable", http.StatusConflict)
		}
		return
	}
	defer a.unlockHost(id)
	h, err := db.GetHost(a.db, id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	keyType := r.FormValue("conversion_key")
	privateKey, passphrase := r.FormValue("private_key_pem"), r.FormValue("passphrase")
	if keyType == "existing" && h.AuthType == "key" {
		stored, err := decodeHostSecrets(a.secrets, h.SecretCipher)
		if err != nil {
			a.restrictedSetupError(w, "The stored SSH key could not be read.")
			return
		}
		keyType, privateKey, passphrase = "key", stored["private_key_pem"], stored["passphrase"]
	}
	if keyType == models.AuthAppKey {
		privateKey, passphrase = "", ""
	}
	if _, err := a.restrictedPublicKey(keyType, privateKey, passphrase); err != nil {
		a.restrictedSetupError(w, err.Error())
		return
	}
	pin := h.HostKeyPinned
	if pin == "" {
		pin = h.HostKeyTrusted
	}
	if pin == "" {
		pin = strings.TrimSpace(r.FormValue("host_key_pinned_fingerprint"))
	}
	if !validRestrictedFingerprint(pin) {
		a.restrictedSetupError(w, "Enter the SSH server key fingerprint verified in your administrator session.")
		return
	}
	keyOnly, _ := json.Marshal(restricted.SSHKeyCredentials{PrivateKeyPEM: privateKey, Passphrase: passphrase})
	ciphertext, err := a.secrets.Encrypt(keyOnly)
	if err != nil {
		a.restrictedSetupError(w, "The Restricted credentials could not be saved.")
		return
	}
	candidate := db.RestrictedCandidate{AuthType: keyType, SecretCipher: ciphertext, HostKeyPinned: pin}
	if err := db.StageRestrictedConversion(r.Context(), a.db, h, candidate); err != nil {
		a.restrictedSetupError(w, "Restricted setup could not start. Check for an existing patchdeck entry or pending host-key review.")
		return
	}
	w.Header().Set("HX-Redirect", "/hosts/"+id)
}

func (a *app) nextVerifyRestrictedSetup(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if a.hostInstaller == nil {
		a.restrictedSetupError(w, "Restricted setup requires a verified installer.")
		return
	}
	if !a.lockHost(w, id, "Verifying Restricted setup") {
		return
	}
	defer a.unlockHost(id)
	h, err := db.GetHost(a.db, id)
	if err != nil || h.SetupMode != models.HostModeRestrictedPending {
		a.restrictedSetupError(w, "This host is no longer waiting for Restricted setup.")
		return
	}
	target, conversion, err := db.RestrictedVerificationTarget(r.Context(), a.db, h)
	if err != nil {
		a.restrictedSetupError(w, "The pending Restricted credentials could not be read.")
		return
	}
	if !validRestrictedFingerprint(target.HostKeyPinned) || target.HostKeyPending != "" {
		a.restrictedSetupError(w, "Approve the SSH host key before verifying this host.")
		return
	}
	if err := a.sshClient.ProbeRestrictedSetup(r.Context(), target, a.secrets, a.hostInstaller); err != nil {
		a.restrictedSetupError(w, err.Error())
		return
	}
	plaintext, err := a.secrets.Decrypt(target.SecretCipher)
	if err != nil {
		a.restrictedSetupError(w, "The stored SSH credentials could not be read.")
		return
	}
	keyOnly, err := restricted.RetainSSHKeyCredentials(plaintext, target.AuthType == "key")
	if err != nil {
		a.restrictedSetupError(w, "The stored SSH credentials could not be read.")
		return
	}
	ciphertext, err := a.secrets.Encrypt(keyOnly)
	if err != nil {
		a.restrictedSetupError(w, "The verified SSH credentials could not be saved.")
		return
	}
	if conversion {
		err = db.CommitRestrictedConversion(r.Context(), a.db, h, target, ciphertext)
	} else {
		err = db.CommitRestrictedVerification(r.Context(), a.db, h, ciphertext)
	}
	if err != nil {
		a.restrictedSetupError(w, "The configuration changed during verification. Review it and try again.")
		return
	}
	_ = db.RecordActivity(a.db, h.ID, h.Name, "restricted_verified", "Restricted host verification completed")
	w.Header().Set("HX-Redirect", "/hosts/"+id)
}

func (a *app) restrictedSetupError(w http.ResponseWriter, message string) {
	a.renderNext(w, "restrictedsetuperror", message)
}
