package main

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"patchdeck/api/internal/db"
	"patchdeck/api/internal/models"
)

const homepageTestToken = "pdh_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func homepageTestApp(t *testing.T) (*app, http.Handler) {
	t.Helper()
	conn, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	conn.SetMaxOpenConns(1)
	t.Cleanup(func() { conn.Close() })
	if err := db.Migrate(conn); err != nil {
		t.Fatal(err)
	}
	a := &app{db: conn} // Deliberately no SSH client, task manager, or scheduler.
	a.cfg.HomepageToken = homepageTestToken
	r := chi.NewRouter()
	a.registerHomepageRoutes(r)
	r.Group(func(protected chi.Router) {
		protected.Use(a.authMiddleware)
		protected.Get("/api/hosts", func(w http.ResponseWriter, r *http.Request) {
			t.Error("widget token authenticated an inventory request")
		})
		protected.Post("/api/hosts/test/apply", func(w http.ResponseWriter, r *http.Request) { t.Error("widget token authenticated an action") })
	})
	return a, r
}

func homepageRequest(router http.Handler, method, path, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	if token != "" {
		r.Header.Set("X-Patchdeck-Token", token)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	return w
}

func TestHomepageAccessIsOptInAndRouteScoped(t *testing.T) {
	a, router := homepageTestApp(t)
	for _, token := range []string{"", "wrong-token", "pd_not-an-admin-token"} {
		w := homepageRequest(router, "GET", "/api/homepage", token)
		if w.Code != 401 {
			t.Fatalf("missing/wrong token status = %d", w.Code)
		}
		if !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
			t.Fatal("errors must not be cached")
		}
	}
	if w := homepageRequest(router, "GET", "/api/homepage?token="+homepageTestToken, ""); w.Code != 401 {
		t.Fatal("query string authorized request")
	}
	request := httptest.NewRequest("GET", "/api/homepage", nil)
	request.Header.Set("Authorization", "Bearer "+homepageTestToken)
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "not-a-real-session"})
	w := httptest.NewRecorder()
	router.ServeHTTP(w, request)
	if w.Code != 401 {
		t.Fatal("other authentication replaced the dedicated header")
	}
	for _, method := range []string{"POST", "PUT", "DELETE", "PATCH", "HEAD"} {
		w := homepageRequest(router, method, "/api/homepage", homepageTestToken)
		if w.Code != 405 || w.Header().Get("Allow") != "GET" {
			t.Fatalf("%s must not be supported", method)
		}
	}
	for _, target := range []struct{ method, path string }{{"GET", "/api/hosts"}, {"POST", "/api/hosts/test/apply"}} {
		request := httptest.NewRequest(target.method, target.path, nil)
		request.Header.Set("X-Patchdeck-Token", homepageTestToken)
		request.Header.Set("Authorization", "Bearer "+homepageTestToken)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, request)
		if w.Code != 401 {
			t.Fatalf("widget token escaped its scope: %s %d", target.path, w.Code)
		}
	}
	a.cfg.HomepageToken = ""
	a.db.Close() // Disabled requests must not consult the DB.
	if w := homepageRequest(router, "GET", "/api/homepage", homepageTestToken); w.Code != 404 {
		t.Fatal("endpoint not disabled")
	}
}

func TestHomepageEmptyFleetAndDatabaseError(t *testing.T) {
	a, router := homepageTestApp(t)
	w := homepageRequest(router, "GET", "/api/homepage", homepageTestToken)
	if w.Code != 200 {
		t.Fatalf("empty fleet: %d %s", w.Code, w.Body.String())
	}
	var summary db.HomepageSummary
	if err := json.Unmarshal(w.Body.Bytes(), &summary); err != nil {
		t.Fatal(err)
	}
	if summary.HostsTotal != 0 || summary.HostsNeedingReview != 0 || summary.OldestSnapshotAt != nil || summary.LatestSnapshotAt != nil {
		t.Fatalf("invalid empty summary: %+v", summary)
	}
	if summary.GeneratedAt.IsZero() {
		t.Fatal("missing generation timestamp")
	}
	a.db.Close()
	w = homepageRequest(router, "GET", "/api/homepage", homepageTestToken)
	if w.Code != 503 || strings.Contains(w.Body.String(), "hosts_total") || strings.Contains(w.Body.String(), "database") {
		t.Fatal("DB error must not become healthy zero counts or expose internals")
	}
}

func addHomepageFixture(t *testing.T, a *app, snapshot *models.ScanResult, at time.Time) string {
	t.Helper()
	id, err := db.CreateHost(a.db, models.Host{Name: "PRIVATE_HOST_NAME", Address: "192.0.2.99", SSHUser: "secret-user", AuthType: "key", SecretCipher: "PRIVATE_CREDENTIAL"})
	if err != nil {
		t.Fatal(err)
	}
	// Unique host endpoints are required by the existing duplicate check.
	if _, err := a.db.Exec(`UPDATE hosts SET address=? WHERE id=?`, id+".example.test", id); err != nil {
		t.Fatal(err)
	}
	if snapshot != nil {
		if err := db.UpsertScanResult(a.db, id, *snapshot); err != nil {
			t.Fatal(err)
		}
		if _, err := a.db.Exec(`UPDATE scans SET updated_at=? WHERE host_id=?`, at, id); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

func TestHomepageMixedFleetDoesNotHideUnknownOrFailedScans(t *testing.T) {
	a, router := homepageTestApp(t)
	now := time.Now().UTC().Add(-time.Minute)
	addHomepageFixture(t, a, &models.ScanResult{}, now)
	addHomepageFixture(t, a, &models.ScanResult{Packages: []models.PackageInfo{{Name: "private-package"}}, NeedsReboot: true}, now)
	failed := addHomepageFixture(t, a, &models.ScanResult{Packages: []models.PackageInfo{{Name: "private-package"}}}, now)
	if _, err := a.db.Exec(`INSERT INTO activity_log(host_id,host_name,event_type,summary,created_at) VALUES(?,?,?,?,?)`, failed, "PRIVATE_HOST_NAME", "scan_fail", "PRIVATE_ERROR", now); err != nil {
		t.Fatal(err)
	}
	addHomepageFixture(t, a, nil, now)
	addHomepageFixture(t, a, &models.ScanResult{}, now.Add(-25*time.Hour))
	addHomepageFixture(t, a, &models.ScanResult{RawOutput: "__APT_UPDATE_FAILED__\nPRIVATE_OUTPUT"}, now)
	learned := addHomepageFixture(t, a, &models.ScanResult{}, now)
	if _, err := a.db.Exec(`UPDATE scans SET reboot_services_json='["private-service"]' WHERE host_id=?`, learned); err != nil {
		t.Fatal(err)
	}
	corrupt := addHomepageFixture(t, a, &models.ScanResult{}, now)
	if _, err := a.db.Exec(`UPDATE scans SET packages_json='invalid' WHERE host_id=?`, corrupt); err != nil {
		t.Fatal(err)
	}
	w := homepageRequest(router, "GET", "/api/homepage", homepageTestToken)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var summary db.HomepageSummary
	if err := json.Unmarshal(w.Body.Bytes(), &summary); err != nil {
		t.Fatal(err)
	}
	if summary.HostsTotal != 8 || summary.HostsNeedingPatches != 2 || summary.HostsNeedingReboot != 2 || summary.HostsNeedingReview != 5 {
		t.Fatalf("wrong mixed counts: %+v", summary)
	}
	for _, forbidden := range []string{"PRIVATE_", "private-package", "private-service", "192.0.2.99", "secret-user", failed, learned, homepageTestToken, "healthy"} {
		if strings.Contains(w.Body.String(), forbidden) {
			t.Fatalf("sensitive or misleading field leaked: %s", forbidden)
		}
	}
	var fields map[string]any
	json.Unmarshal(w.Body.Bytes(), &fields)
	if len(fields) != 7 {
		t.Fatalf("unexpected response schema: %v", fields)
	}
	if summary.OldestSnapshotAt == nil || summary.LatestSnapshotAt == nil {
		t.Fatal("missing snapshot age information")
	}
	// A read-only connection proves polling cannot mutate application state.
	if _, err := a.db.Exec(`PRAGMA query_only=ON`); err != nil {
		t.Fatal(err)
	}
	if w := homepageRequest(router, "GET", "/api/homepage", homepageTestToken); w.Code != 200 {
		t.Fatal("poll attempted a write")
	}
}

func TestHomepageLatestEventAndFreshSnapshotRecovery(t *testing.T) {
	a, router := homepageTestApp(t)
	now := time.Now().UTC().Add(-time.Hour)
	id := addHomepageFixture(t, a, &models.ScanResult{}, now)
	for _, event := range []string{"scan_fail", "scan_ok"} {
		if _, err := a.db.Exec(`INSERT INTO activity_log(host_id,event_type,created_at) VALUES(?,?,?)`, id, event, now); err != nil {
			t.Fatal(err)
		}
	}
	readReview := func() int {
		w := homepageRequest(router, "GET", "/api/homepage", homepageTestToken)
		if w.Code != 200 {
			t.Fatal(w.Body.String())
		}
		var summary db.HomepageSummary
		json.Unmarshal(w.Body.Bytes(), &summary)
		return summary.HostsNeedingReview
	}
	if readReview() != 0 {
		t.Fatal("same-timestamp events must use insertion order")
	}
	if _, err := a.db.Exec(`INSERT INTO activity_log(host_id,event_type,created_at) VALUES(?,?,?)`, id, "scan_fail", now); err != nil {
		t.Fatal(err)
	}
	if readReview() != 1 {
		t.Fatal("latest failure was hidden")
	}
	if _, err := a.db.Exec(`UPDATE scans SET updated_at=? WHERE host_id=?`, now.Add(time.Minute), id); err != nil {
		t.Fatal(err)
	}
	if readReview() != 0 {
		t.Fatal("newer successful snapshot did not supersede the failure")
	}
	if _, err := a.db.Exec(`DELETE FROM hosts WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	w := homepageRequest(router, "GET", "/api/homepage", homepageTestToken)
	var summary db.HomepageSummary
	json.Unmarshal(w.Body.Bytes(), &summary)
	if summary.HostsTotal != 0 {
		t.Fatal("deleted host still counted")
	}
}
