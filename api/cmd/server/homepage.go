package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"patchdeck/api/internal/db"
)

// registerHomepageRoutes scopes the dedicated token to exactly this endpoint.
// It does not change session/API-token authentication on any other route.
func (a *app) registerHomepageRoutes(r chi.Router) {
	r.Handle("/api/homepage", http.HandlerFunc(a.homepageSummary))
}

func (a *app) homepageSummary(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Expires", "0")
	w.Header().Set("Vary", "X-Patchdeck-Token")
	if a.cfg.HomepageToken == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	values := r.Header.Values("X-Patchdeck-Token")
	provided := ""
	if len(values) == 1 {
		provided = values[0]
	}
	want := sha256.Sum256([]byte(a.cfg.HomepageToken))
	got := sha256.Sum256([]byte(provided))
	if provided == "" || subtle.ConstantTimeCompare(want[:], got[:]) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	// This is an age limit for stored snapshots, not a polling or scan interval.
	summary, err := db.GetHomepageSummary(ctx, a.db, time.Now(), 24*time.Hour)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "summary unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, summary)
}
