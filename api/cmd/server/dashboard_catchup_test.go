package main

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"patchdeck/api/internal/db"
	"patchdeck/api/internal/models"
)

func TestFleetCatchUpAfterRestrictedScans(t *testing.T) {
	conn, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetMaxOpenConns(1)
	if err = db.Migrate(conn); err != nil {
		t.Fatal(err)
	}
	a := &app{db: conn} // No SSH transport: catch-up reads persisted state only.
	router := chi.NewRouter()
	router.Use(a.nextAuth)
	router.Get("/hosts/{id}/card", a.nextCard)
	router.Get("/hosts/stamps", a.nextStamps)
	key, err := db.CreateSession(conn, "fixture", "viewer", "viewer", sessionTTL)
	if err != nil {
		t.Fatal(err)
	}
	get := func(path, session string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if session != "" {
			req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session})
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	if rec := get("/hosts/stamps", ""); rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
		t.Fatal("catch-up must require a browser session")
	}
	stamps := func() map[string]hostStamp {
		t.Helper()
		rec := get("/hosts/stamps", key)
		if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected catch-up response: %d %v", rec.Code, rec.Header())
		}
		var out map[string]hostStamp
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"example.test", "fixture-cipher"} {
			mustNotContain(t, "catch-up", rec.Body.String(), secret)
		}
		return out
	}
	save := func(id string, pkgs []models.PackageInfo, at time.Time) {
		t.Helper()
		if err := db.UpsertScanResult(conn, id, models.ScanResult{Packages: pkgs}); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Exec("UPDATE scans SET updated_at=? WHERE host_id=?", at, id); err != nil {
			t.Fatal(err)
		}
	}
	var ids []string
	old := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	for _, name := range []string{"pi", "vps", "unchanged"} {
		id, err := db.CreateHost(conn, models.Host{
			Name: name, Address: name + ".example.test", Port: 22, SSHUser: "patchdeck",
			SetupMode: models.HostModeRestrictedPending, AuthType: "key", SecretCipher: "fixture-cipher",
			HostKeyTrustMode: "pinned", HostKeyTrusted: "fixture-key",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Exec("UPDATE hosts SET setup_mode=? WHERE id=?", models.HostModeRestricted, id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		save(id, []models.PackageInfo{{Name: "curl"}}, old)
	}
	before := stamps()
	for _, id := range ids[:2] {
		save(id, nil, old.Add(time.Minute)) // Fresh snapshots after a simulated bulk apply.
	}
	after := stamps()
	if len(before) != 3 || len(after) != 3 || before[ids[2]] != after[ids[2]] {
		t.Fatal("unaffected host lost or dirtied")
	}
	for _, id := range ids[:2] {
		if before[id].C == after[id].C || before[id].S == after[id].S || after[id].B {
			t.Fatalf("stale or busy status for %s", id)
		}
		card := get("/hosts/"+id+"/card", key)
		if card.Code != http.StatusOK {
			t.Fatalf("card response %d", card.Code)
		}
		for _, want := range []string{"data-stamp=\"" + after[id].C + "\"", "data-updcount=\"0\"", "Restricted mode"} {
			mustContain(t, "refreshed card", card.Body.String(), want)
		}
	}
}
