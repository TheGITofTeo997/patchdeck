package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"

	"github.com/go-chi/chi/v5"
	"patchdeck/api/internal/auth"
	"patchdeck/api/internal/db"
	"patchdeck/api/internal/models"
)

type abortForm struct {
	Token      string
	Conversion bool
	target     models.Host
}

// Bind confirmation to the authenticated session and this exact staged credential.
// A stale tab must not be able to cancel a later attempt for the same host.
func (a *app) restrictedAbortForm(r *http.Request, h models.Host) *abortForm {
	claims, ok := auth.ClaimsFromContext(r.Context())
	cookie, err := r.Cookie(sessionCookieName)
	if !ok || claims.Role != "admin" || err != nil || cookie.Value == "" || h.SetupMode != models.HostModeRestrictedPending {
		return nil
	}
	target, conversion, err := db.RestrictedVerificationTarget(r.Context(), a.db, h)
	if err != nil {
		return nil
	}
	mac := hmac.New(sha256.New, []byte(cookie.Value))
	fmt.Fprintf(mac, "abort-restricted:%q:%t:%q:%q:%q", h.ID, conversion, h.SecretCipher, target.SecretCipher, target.HostKeyPinned)
	return &abortForm{Token: hex.EncodeToString(mac.Sum(nil)), Conversion: conversion, target: target}
}

func (a *app) nextAbortRestrictedSetup(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !a.lockHost(w, id, "Cancelling Restricted setup") {
		return
	}
	defer a.unlockHost(id)
	h, err := db.GetHost(a.db, id)
	if err != nil || h.SetupMode != models.HostModeRestrictedPending {
		a.restrictedSetupError(w, "This host is no longer waiting for Restricted setup. Refresh the page.")
		return
	}
	form := a.restrictedAbortForm(r, h)
	if form == nil || !hmac.Equal([]byte(form.Token), []byte(r.PostFormValue("abort_token"))) {
		http.Error(w, "Invalid or expired confirmation. Refresh the page.", http.StatusForbidden)
		return
	}
	action, redirect, message := "discard", "/", "Discarded new pending host"
	if form.Conversion {
		action, redirect, message = "restore", "/hosts/"+id, "Cancelled Restricted conversion and resumed Standard mode"
	}
	if r.PostFormValue("confirm_abort") != action {
		a.restrictedSetupError(w, "Confirm that the host is ready before cancelling setup.")
		return
	}
	if form.Conversion && h.HostKeyPending != "" {
		a.restrictedSetupError(w, "The SSH host key changed. Review the fingerprint with an administrator before resuming operations.")
		return
	}
	if err := db.AbortRestrictedSetup(r.Context(), a.db, h, form.target, form.Conversion); err != nil {
		a.restrictedSetupError(w, "Setup could not be cancelled. Refresh and check for active operations, existing scans or schedules targeting a new host.")
		return
	}
	_ = db.RecordActivity(a.db, h.ID, h.Name, "restricted_setup_cancelled", message)
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Redirect", redirect)
		return
	}
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}
