package main

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"patchdeck/api/internal/crypto"
	"patchdeck/api/internal/db"
	"patchdeck/api/internal/models"
)

func TestHostIconEditPersistence(t *testing.T) {
	conn, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetMaxOpenConns(1)
	if err := db.Migrate(conn); err != nil {
		t.Fatal(err)
	}
	seal, err := crypto.NewSealBox(strings.Repeat("x", 32))
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := seal.Encrypt([]byte(`{"password":"fixture-password"}`))
	if err != nil {
		t.Fatal(err)
	}
	a := &app{db: conn, secrets: seal}
	router := chi.NewRouter()
	router.Get("/hosts/{id}/edit", a.nextHostEdit)
	router.Post("/hosts/{id}/edit", a.nextHostUpdate)
	for _, mode := range []string{models.HostModeStandard, models.HostModeRestrictedPending, models.HostModeRestricted} {
		t.Run(mode, func(t *testing.T) {
			seed := mode
			if mode == models.HostModeRestricted {
				seed = models.HostModeRestrictedPending
			}
			id, err := db.CreateHost(conn, models.Host{Name: mode, Address: mode + ".example.test", Port: 22, SSHUser: "patchdeck", AuthType: "password", SecretCipher: cipher, SetupMode: seed})
			if err != nil {
				t.Fatal(err)
			}
			if mode == models.HostModeRestricted {
				if _, err := conn.Exec("UPDATE hosts SET setup_mode=? WHERE id=?", mode, id); err != nil {
					t.Fatal(err)
				}
			}
			path := "/hosts/" + id + "/edit"
			get := func() string {
				w := httptest.NewRecorder()
				router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
				if w.Code != http.StatusOK {
					t.Fatalf("GET edit: %d", w.Code)
				}
				return w.Body.String()
			}
			save := func(icon *string) *httptest.ResponseRecorder {
				values := url.Values{"name": {mode}, "checks_enabled": {"1"}}
				if icon != nil {
					values.Set("host_icon", *icon)
				}
				req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				w := httptest.NewRecorder()
				router.ServeHTTP(w, req)
				return w
			}
			assertIcon := func(want string) {
				h, err := db.GetHost(conn, id)
				if err != nil || h.Icon != want || h.SetupMode != mode || h.SSHUser != "patchdeck" {
					t.Fatalf("host metadata: %q, %q, %v", h.Icon, h.SetupMode, err)
				}
				all, err := db.ListHosts(conn)
				if err != nil {
					t.Fatal(err)
				}
				for _, listed := range all {
					if listed.ID == id {
						if listed.Icon != want {
							t.Fatalf("listed icon = %q; want %q", listed.Icon, want)
						}
						return
					}
				}
				t.Fatal("host missing from list")
			}
			assertIcon("")
			mustContain(t, "edit", get(), `value="" selected>No icon`)
			chosen := "raspberry"
			if w := save(&chosen); w.Header().Get("HX-Redirect") != "/hosts/"+id {
				t.Fatal(w.Body.String())
			}
			assertIcon(chosen)
			mustContain(t, "edit", get(), `value="raspberry" selected`)
			card := exec(t, "card", nextHostView{ID: id, Name: mode, Icon: chosen})
			mustContain(t, "card", card, `class="host-marker" aria-hidden="true">🥧`)
			if w := save(nil); w.Header().Get("HX-Redirect") == "" {
				t.Fatal(w.Body.String())
			}
			assertIcon(chosen)
			bad := "<svg>"
			if w := save(&bad); w.Code != http.StatusBadRequest {
				t.Fatalf("bad icon: %d", w.Code)
			}
			assertIcon(chosen)
			empty := ""
			if w := save(&empty); w.Header().Get("HX-Redirect") == "" {
				t.Fatal(w.Body.String())
			}
			assertIcon("")
		})
	}
}
