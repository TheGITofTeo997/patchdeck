package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"golang.org/x/crypto/ssh"

	"patchdeck/api/internal/db"
	"patchdeck/api/internal/models"
	"patchdeck/api/internal/restricted"
	"patchdeck/api/internal/sshx"
)

func (a *app) restrictedPublicKey(authType, privateKey, passphrase string) (string, error) {
	var key []byte
	switch authType {
	case models.AuthAppKey:
		if a.appKeys == nil {
			return "", errors.New("PatchDeck's SSH key is unavailable")
		}
		key = []byte(a.appKeys.Current().AuthorizedKey)
	case "key":
		public, err := sshx.PublicKeyForPrivateKey([]byte(privateKey), passphrase)
		if err != nil {
			return "", errors.New("The SSH private key or passphrase could not be read")
		}
		key = ssh.MarshalAuthorizedKey(public)
	default:
		return "", errors.New("Restricted setup requires SSH key authentication")
	}
	plan, err := restricted.PlanAuthorizedKey(key, nil)
	if err != nil {
		return "", errors.New("The SSH key type is unavailable for Restricted setup")
	}
	return strings.TrimSuffix(strings.TrimSpace(plan.AppendLine), " patchdeck"), nil
}

func (a *app) downloadRestrictedDeclaration(w http.ResponseWriter, r *http.Request) {
	if a.hostInstaller == nil {
		http.NotFound(w, r)
		return
	}
	h, err := db.GetHost(a.db, chi.URLParam(r, "id"))
	if err != nil || h.SetupMode != models.HostModeRestrictedPending {
		http.NotFound(w, r)
		return
	}
	target, _, err := db.RestrictedVerificationTarget(r.Context(), a.db, h)
	if err != nil {
		http.Error(w, "The stored SSH key could not be read", http.StatusConflict)
		return
	}
	stored, err := decodeHostSecrets(a.secrets, target.SecretCipher)
	if err != nil {
		http.Error(w, "The stored SSH key could not be read", http.StatusConflict)
		return
	}
	publicKey, err := a.restrictedPublicKey(target.AuthType, stored["private_key_pem"], stored["passphrase"])
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="patchdeck-host.json"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = json.NewEncoder(w).Encode(restricted.HostDeclaration{
		Version: restricted.Version, Profile: restricted.RestrictedProfile, PublicKey: publicKey,
	})
}
