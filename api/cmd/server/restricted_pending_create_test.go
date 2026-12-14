package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/pem"
	"errors"
	"html"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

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
	_, serverKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := ssh.FingerprintSHA256(signer.PublicKey())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	serverResult := make(chan error, 1)
	authAttempted := make(chan struct{}, 1)
	go func() {
		c, err := listener.Accept()
		if err != nil {
			serverResult <- err
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		config := &ssh.ServerConfig{NoClientAuth: true, NoClientAuthCallback: func(ssh.ConnMetadata) (*ssh.Permissions, error) {
			authAttempted <- struct{}{}
			return nil, errors.New("unexpected authentication request during fingerprint discovery")
		}}
		config.AddHostKey(signer)
		transport, _, _, err := ssh.NewServerConn(c, config)
		if transport != nil {
			_ = transport.Close()
		}
		serverResult <- err
	}()
	values := url.Values{"setup_mode": {"restricted"}, "name": {"test"}, "address": {"127.0.0.1"},
		"port": {strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)}, "ssh_user": {"root"}, "auth_type": {"key"}, "private_key_pem": {key},
		"passphrase": {"fixture-passphrase"}, "checks_enabled": {"1"}, "host_key_pinned_fingerprint": {"SHA256:must-not-be-trusted-from-form"}}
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
	for _, want := range []string{"Download installer", "Download host JSON", "Save this host first", "optional manual verification", `name="setup_mode" value="restricted"`, `name="passphrase"`} {
		mustContain(t, "Restricted Add Host", rec.Body.String(), want)
	}
	for _, hidden := range []string{`name="sudo_password"`, `name="password"`, `id="sshpaste"`, `name="host_key_pinned_fingerprint"`} {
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
		h.SSHUser != "patchdeck" || h.HostKeyPinned != "" || h.HostKeyTrusted != "" || h.HostKeyPending != fingerprint || h.HostKeyTrustMode != "pinned" || stored["sudo_password"] != "" ||
		stored["password"] != "" || stored["passphrase"] != "fixture-passphrase" {
		t.Fatal("stored pending host did not enforce key-only setup")
	}
	select {
	case err := <-serverResult:
		if err == nil {
			t.Fatalf("SSH discovery did not disconnect before authentication: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SSH discovery did not terminate")
	}
	select {
	case <-authAttempted:
		t.Fatal("host-key discovery attempted SSH authentication")
	default:
	}
	router := chi.NewRouter()
	router.Get("/hosts/{id}", a.nextDetail)
	router.Post("/hosts/{id}/restricted/verify", a.nextVerifyRestrictedSetup)
	router.Post("/hosts/{id}/host-key/accept", a.nextHostKeyAccept)
	router.Get("/hosts/{id}/restricted-declaration.json", a.downloadRestrictedDeclaration)
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/hosts/"+id+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	page := html.UnescapeString(request("GET", "", "").Body.String())
	for _, want := range []string{"Awaiting host-key approval", fingerprint, "Download host JSON", "Show commands to run on the host"} {
		mustContain(t, "Pending key", page, want)
	}
	mustNotContain(t, "Pending key", page, "/restricted/verify")
	mustContain(t, "Verify before approval", request("POST", "/restricted/verify", "").Body.String(), "Approve the SSH host key")
	if stale := request("POST", "/host-key/accept", "fingerprint=SHA256%3Astale"); stale.Code != http.StatusConflict {
		t.Fatalf("stale approval status = %d", stale.Code)
	}
	if approved := request("POST", "/host-key/accept", url.Values{"fingerprint": {fingerprint}}.Encode()); approved.Header().Get("HX-Redirect") != "/hosts/"+id {
		t.Fatal("approval did not redirect to details")
	}
	approved, err := db.GetHost(conn, id)
	if err != nil || approved.SetupMode != models.HostModeRestrictedPending || approved.HostKeyPending != "" ||
		approved.HostKeyPinned != fingerprint || approved.HostKeyTrusted != fingerprint {
		t.Fatalf("approval must pin the presented key without enabling operations: %v", err)
	}
	mustContain(t, "Approved key", request("GET", "", "").Body.String(), "/restricted/verify")
	declarationResponse := httptest.NewRecorder()
	router.ServeHTTP(declarationResponse, httptest.NewRequest(http.MethodGet, "/hosts/"+id+"/restricted-declaration.json", nil))
	declaration, err := restricted.ParseHostDeclaration(declarationResponse.Body)
	wantKey, keyErr := ssh.NewPublicKey(private.Public())
	if err != nil || keyErr != nil || declaration.Profile != restricted.RestrictedProfile ||
		declaration.PublicKey != strings.TrimSpace(string(ssh.MarshalAuthorizedKey(wantKey))) {
		t.Fatal("download did not contain exactly the expected public declaration")
	}
}
