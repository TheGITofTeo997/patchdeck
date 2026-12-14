package main

import (
	"bytes"
	"database/sql"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"patchdeck/api/internal/auth"
	"patchdeck/api/internal/db"
	"patchdeck/api/internal/models"
)

func TestCustomIconUploadLifecycle(t *testing.T) {
	conn, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetMaxOpenConns(1)
	if err := db.Migrate(conn); err != nil {
		t.Fatal(err)
	}
	id, err := db.CreateHost(conn, models.Host{Name: "Pi", Address: "pi.example.test", Port: 22, SSHUser: "patchdeck", AuthType: "key", SetupMode: models.HostModeRestrictedPending})
	if err != nil {
		t.Fatal(err)
	}
	a := &app{db: conn}
	router := chi.NewRouter()
	router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(auth.WithClaims(r.Context(), &auth.Claims{Role: r.Header.Get("Fixture-Role")})))
		})
	})
	router.Get("/hosts/{id}/icon.png", a.nextHostIconPNG)
	router.Post("/hosts/{id}/icon/upload", a.nextHostIconUpload)
	router.Post("/hosts/{id}/icon/remove", a.nextHostIconRemove)
	prefix := "/hosts/" + id + "/icon"
	cookie := &http.Cookie{Name: sessionCookieName, Value: "fixture-session"}
	sample := image.NewNRGBA(image.Rect(0, 0, 96, 48))
	sample.SetNRGBA(0, 0, color.NRGBA{B: 255, A: 128})
	var raw bytes.Buffer
	if err := png.Encode(&raw, sample); err != nil {
		t.Fatal(err)
	}
	tokenReq := httptest.NewRequest(http.MethodPost, prefix+"/upload", nil)
	tokenReq.AddCookie(cookie)
	token := hostIconToken(tokenReq.WithContext(auth.WithClaims(tokenReq.Context(), &auth.Claims{Role: "admin"})), id)
	upload := func(role, csrf string, payload []byte) *httptest.ResponseRecorder {
		var body bytes.Buffer
		form := multipart.NewWriter(&body)
		if err := form.WriteField("icon_token", csrf); err != nil {
			t.Fatal(err)
		}
		f, err := form.CreateFormFile("image", "anything.bin")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.Write(payload); err != nil {
			t.Fatal(err)
		}
		if err = form.Close(); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, prefix+"/upload", &body)
		r.Header.Set("Content-Type", form.FormDataContentType())
		r.Header.Set("HX-Request", "true")
		r.Header.Set("Fixture-Role", role)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	if w := upload("viewer", token, raw.Bytes()); w.Code != 403 {
		t.Fatalf("viewer upload = %d", w.Code)
	}
	if w := upload("admin", "invalid", raw.Bytes()); w.Code != 403 {
		t.Fatalf("invalid token = %d", w.Code)
	}
	if w := upload("admin", token, raw.Bytes()); w.Code != 200 || !strings.Contains(w.Body.String(), "Custom icon saved.") {
		t.Fatalf("upload = %d: %s", w.Code, w.Body.String())
	}
	host, err := db.GetHost(conn, id)
	if err != nil || !host.HasCustomIcon || host.SetupMode != models.HostModeRestrictedPending {
		t.Fatalf("host metadata: %v", err)
	}
	assertFetch := func(etag string, want int) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, prefix+".png", nil)
		if etag != "" {
			r.Header.Set("If-None-Match", etag)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("GET = %d want %d", w.Code, want)
		}
		return w
	}
	get := assertFetch("", 200)
	cfg, err := png.DecodeConfig(get.Body)
	if err != nil || cfg.Width != 64 || cfg.Height != 32 || get.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("output config %+v %v", cfg, err)
	}
	etag := get.Header().Get("ETag")
	if etag == "" {
		t.Fatal("missing ETag")
	}
	if w := upload("admin", token, []byte("not an image")); !strings.Contains(w.Body.String(), "valid PNG or JPEG") {
		t.Fatal("invalid image accepted")
	}
	assertFetch(etag, 304)
	var jpg bytes.Buffer
	if err := jpeg.Encode(&jpg, image.NewRGBA(image.Rect(0, 0, 20, 20)), nil); err != nil {
		t.Fatal(err)
	}
	if w := upload("admin", token, jpg.Bytes()); w.Code != 200 || !strings.Contains(w.Body.String(), "Custom icon saved.") {
		t.Fatal("JPEG replacement failed")
	}
	if w := assertFetch(etag, 200); w.Header().Get("ETag") == etag {
		t.Fatal("replacement ETag unchanged")
	}
	rm := httptest.NewRequest(http.MethodPost, prefix+"/remove", strings.NewReader(url.Values{"icon_token": {token}}.Encode()))
	rm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rm.Header.Set("HX-Request", "true")
	rm.Header.Set("Fixture-Role", "admin")
	rm.AddCookie(cookie)
	removed := httptest.NewRecorder()
	router.ServeHTTP(removed, rm)
	if removed.Code != 200 || !strings.Contains(removed.Body.String(), "Custom icon removed.") {
		t.Fatal("remove failed")
	}
	assertFetch("", 404)
}

func TestCustomIconBounds(t *testing.T) {
	if _, err := normalizeHostIcon(make([]byte, iconInputLimit+1)); err == nil {
		t.Fatal("oversized file accepted")
	}
	var raw bytes.Buffer
	if err := png.Encode(&raw, image.NewRGBA(image.Rect(0, 0, 1025, 1))); err != nil {
		t.Fatal(err)
	}
	if _, err := normalizeHostIcon(raw.Bytes()); err == nil {
		t.Fatal("oversized dimensions accepted")
	}
}
