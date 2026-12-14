package main

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"patchdeck/api/internal/db"
	"patchdeck/api/internal/models"
)

func TestAbortRestrictedSetup(t *testing.T) {
	conn, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetMaxOpenConns(1)
	if err := db.Migrate(conn); err != nil {
		t.Fatal(err)
	}
	a := &app{db: conn}
	a.tasks = a.newTaskManager()
	router := chi.NewRouter()
	router.Use(a.nextAuth)
	router.Get("/hosts/{id}", a.nextDetail)
	router.Post("/hosts/{id}/restricted/abort", a.nextAbortRestrictedSetup)
	session := func() string {
		s, err := db.CreateSession(conn, "id", "admin", "admin", sessionTTL)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	cookie := session()
	getToken := func(id, want string) string {
		t.Helper()
		req := httptest.NewRequest("GET", "/hosts/"+id, nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: cookie})
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		page := rec.Body.String()
		mustContain(t, "abort", page, want)
		mustNotContain(t, "abort", page, "fixture-cipher")
		m := regexp.MustCompile(`name="abort_token" value="([a-f0-9]+)"`).FindStringSubmatch(page)
		if len(m) != 2 {
			t.Fatal("missing confirmation form without installer")
		}
		return m[1]
	}
	post := func(id, key, token, action string, status int, redirect string) {
		t.Helper()
		values := url.Values{"abort_token": {token}, "confirm_abort": {action}}
		req := httptest.NewRequest("POST", "/hosts/"+id+"/restricted/abort", strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if status != http.StatusSeeOther {
			req.Header.Set("HX-Request", "true")
		}
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: key})
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if status == http.StatusSeeOther {
			if rec.Code != status || rec.Header().Get("Location") != redirect {
				t.Fatal("missing plain HTML redirect")
			}
			return
		}
		if rec.Code != status || rec.Header().Get("HX-Redirect") != redirect {
			t.Fatalf("abort status %d, redirect %q", rec.Code, rec.Header().Get("HX-Redirect"))
		}
	}
	id, err := db.CreateHost(conn, models.Host{Name: "existing", Address: "example.test", Port: 22, SSHUser: "admin", AuthType: "password", SecretCipher: "fixture-cipher", SkipScheduledApply: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateHostTags(conn, id, []string{"test"}); err != nil {
		t.Fatal(err)
	}
	read := func() models.Host {
		h, err := db.GetHost(conn, id)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	if err := db.UpsertScanResult(conn, id, models.ScanResult{NeedsReboot: true}); err != nil {
		t.Fatal(err)
	}
	original := read()
	stage := func(cipher string) {
		if err := db.StageRestrictedConversion(t.Context(), conn, original, db.RestrictedCandidate{AuthType: "key", SecretCipher: cipher, HostKeyPinned: "SHA256:fixture"}); err != nil {
			t.Fatal(err)
		}
	}
	stage("fixture-cipher-1")
	token := getToken(id, "Cancel and return to Standard")
	post(id, "", token, "restore", 302, "")
	post(id, session(), token, "restore", 403, "")
	post(id, cookie, "", "restore", 403, "")
	post(id, cookie, token, "", 200, "")
	post(id, cookie, token, "discard", 200, "")
	if !a.tasks.TryLock(id, "verification") {
		t.Fatal("lock unavailable")
	}
	post(id, cookie, token, "restore", 409, "")
	a.tasks.Unlock(id)
	stored := read()
	candidate, conversion, err := db.RestrictedVerificationTarget(t.Context(), conn, stored)
	if err != nil || !conversion {
		t.Fatal("failed confirmation lost staged candidate")
	}
	if err := db.SetHostKeyPendingFingerprint(conn, id, "SHA256:unexpected"); err != nil {
		t.Fatal(err)
	}
	if err := db.AbortRestrictedSetup(t.Context(), conn, stored, candidate, true); !errors.Is(err, db.ErrRestrictedSetupChanged) {
		t.Fatal("host-key change during cancellation was ignored")
	}
	if err := db.ClearHostKeyPendingFingerprint(conn, id); err != nil {
		t.Fatal(err)
	}
	stale := stored
	stale.SecretCipher = "changed"
	if err := db.AbortRestrictedSetup(t.Context(), conn, stale, candidate, true); !errors.Is(err, db.ErrRestrictedSetupChanged) {
		t.Fatal("stale host accepted")
	}
	post(id, cookie, token, "restore", 200, "/hosts/"+id)
	if got := read(); !got.AllowsStandardSSH() || got.SecretCipher != original.SecretCipher || got.SSHUser != original.SSHUser || !got.SkipScheduledApply || len(got.Tags) != 1 {
		t.Fatal("original settings not preserved")
	}
	if history, err := db.ListScanHistory(conn, id); err != nil || len(history) != 1 {
		t.Fatal("scan history lost")
	}
	if snap, found, err := db.GetScanSnapshot(conn, id); err != nil || !found || !snap.NeedsReboot {
		t.Fatal("prior snapshot lost")
	}
	if err := db.CommitRestrictedConversion(t.Context(), conn, stored, candidate, "verified"); !errors.Is(err, db.ErrRestrictedSetupChanged) {
		t.Fatal("stale verification succeeded")
	}
	stage("fixture-cipher-2")
	post(id, cookie, token, "restore", 403, "")
	stored = read()
	candidate, _, err = db.RestrictedVerificationTarget(t.Context(), conn, stored)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CommitRestrictedConversion(t.Context(), conn, stored, candidate, "verified"); err != nil {
		t.Fatal(err)
	}
	if err := db.AbortRestrictedSetup(t.Context(), conn, stored, candidate, true); !errors.Is(err, db.ErrRestrictedSetupChanged) {
		t.Fatal("verified host reverted")
	}

	fresh, err := db.CreateHost(conn, models.Host{Name: "new", Address: "other.test", Port: 22, SSHUser: "patchdeck", AuthType: "key", SecretCipher: "fixture-cipher", SetupMode: models.HostModeRestrictedPending, HostKeyRequired: true, HostKeyTrustMode: "pinned", HostKeyPinned: "SHA256:fixture"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetHostKeyPendingFingerprint(conn, fresh, "SHA256:pending"); err != nil {
		t.Fatal(err)
	}
	token = getToken(fresh, "Discard pending host")
	post(fresh, cookie, token, "restore", 200, "")
	if _, err := conn.Exec(`INSERT INTO jobs(id,host_id,cron_expr,host_ids_json) VALUES('job','', 'daily',?)`, `["`+fresh+`"]`); err != nil {
		t.Fatal(err)
	}
	post(fresh, cookie, token, "discard", 200, "")
	if _, err := conn.Exec("DELETE FROM jobs WHERE id='job'"); err != nil {
		t.Fatal(err)
	}
	post(fresh, cookie, token, "discard", http.StatusSeeOther, "/")
	if _, err := db.GetHost(conn, fresh); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("pending host remains")
	}
}
