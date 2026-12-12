package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"golang.org/x/crypto/ssh"

	"patchdeck/api/internal/crypto"
	"patchdeck/api/internal/db"
	"patchdeck/api/internal/models"
	"patchdeck/api/internal/restricted"
)

func TestAddRestrictedHostStoresPendingWithoutPasswords(t *testing.T) {
	conn, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	conn.SetMaxOpenConns(1)
	if err := db.Migrate(conn); err != nil {
		t.Fatal(err)
	}
	seal, err := crypto.NewSealBox(strings.Repeat("k", 32))
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyBlock, err := ssh.MarshalPrivateKeyWithPassphrase(private, "fixture", []byte("fixture-passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	key := string(pem.EncodeToMemory(keyBlock))
	a := &app{db: conn, secrets: seal}
	fingerprint := "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	values := url.Values{"setup_mode": {"restricted"}, "name": {"test"}, "address": {"example.test"},
		"port": {"22"}, "ssh_user": {"root"}, "auth_type": {"key"}, "private_key_pem": {key},
		"passphrase": {"fixture-passphrase"}, "checks_enabled": {"1"}, "host_key_pinned_fingerprint": {fingerprint}}
	post := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/hosts", strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		recorder := httptest.NewRecorder()
		a.nextHostCreate(recorder, req)
		return recorder
	}
	if got := post(); got.Code != http.StatusConflict {
		t.Fatalf("setup without verified artifact = %d", got.Code)
	}
	a.hostInstaller = &restricted.Installer{}
	rec := httptest.NewRecorder()
	a.nextHostNew(rec, httptest.NewRequest(http.MethodGet, "/add?mode=restricted", nil))
	for _, want := range []string{"Download installer", `name="setup_mode" value="restricted"`, `name="passphrase"`} {
		mustContain(t, "Restricted Add Host", rec.Body.String(), want)
	}
	for _, hidden := range []string{`name="sudo_password"`, `name="password"`, `id="sshpaste"`} {
		mustNotContain(t, "Restricted Add Host", rec.Body.String(), hidden)
	}
	values.Set("sudo_password", "fixture-sudo-secret")
	if got := post(); got.Header().Get("HX-Redirect") != "" || strings.Contains(got.Body.String(), "fixture-sudo-secret") {
		t.Fatal("Restricted save accepted or echoed a prohibited credential")
	}
	values.Del("sudo_password")
	result := post()
	id := strings.TrimPrefix(result.Header().Get("HX-Redirect"), "/hosts/")
	if id == "" {
		t.Fatal("pending host was not saved")
	}
	h, err := db.GetHost(conn, id)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := decodeHostSecrets(seal, h.SecretCipher)
	if err != nil || h.SetupMode != models.HostModeRestrictedPending || h.AllowsStandardSSH() ||
		h.SSHUser != "patchdeck" || h.HostKeyPinned != fingerprint || stored["sudo_password"] != "" ||
		stored["password"] != "" || stored["passphrase"] != "fixture-passphrase" {
		t.Fatal("stored pending host did not enforce key-only setup")
	}
	router := chi.NewRouter()
	router.Get("/hosts/{id}/restricted-declaration.json", a.downloadRestrictedDeclaration)
	declarationResponse := httptest.NewRecorder()
	router.ServeHTTP(declarationResponse, httptest.NewRequest(http.MethodGet, "/hosts/"+id+"/restricted-declaration.json", nil))
	declaration, err := restricted.ParseHostDeclaration(declarationResponse.Body)
	wantKey, keyErr := ssh.NewPublicKey(private.Public())
	if err != nil || keyErr != nil || declaration.Profile != restricted.RestrictedProfile ||
		declaration.PublicKey != strings.TrimSpace(string(ssh.MarshalAuthorizedKey(wantKey))) {
		t.Fatal("download did not contain exactly the expected public declaration")
	}
}
