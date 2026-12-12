package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAddHostDefaultsToStandard(t *testing.T) {
	a := &app{}
	rec := httptest.NewRecorder()
	a.nextHostNew(rec, httptest.NewRequest(http.MethodGet, "/add", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	page := rec.Body.String()
	modeAt := strings.Index(page, `class="host-mode"`)
	formAt := strings.Index(page, `<form class="form"`)
	if modeAt < 0 || formAt < modeAt {
		t.Fatal("mode selector must appear before, outside the host form")
	}
	for _, want := range []string{
		`aria-pressed="true">Standard</button>`, `disabled aria-describedby="restricted-status">Restricted</button>`, `hx-post="/hosts"`, `name="ssh_user"`,
		`value="key" selected`, `name="private_key_pem"`, `name="passphrase"`,
		`name="sudo_password"`, `name="password"`, `name="checks_enabled" value="1" checked`,
		`name="skip_scheduled_apply"`, `name="tags"`, `id="wg-hint"`,
	} {
		mustContain(t, "add host", page, want)
	}
	mustNotContain(t, "add host", page, "Set up a PatchDeck SSH user")
	if count := strings.Count(page, `<form `); count != 1 {
		t.Fatalf("got %d forms, want one", count)
	}
}

func TestHostFormDoesNotEchoSubmittedCredentials(t *testing.T) {
	values := url.Values{
		"name": {`<script>alert("host")</script>`}, "address": {"host.example.test"}, "port": {"22"},
		"ssh_user": {"patchdeck"}, "auth_type": {"key"},
		"password": {"SSH_SECRET_SENTINEL"}, "private_key_pem": {"PRIVATE_KEY_SENTINEL"},
		"passphrase": {"PASSPHRASE_SENTINEL"}, "sudo_password": {"SUDO_SECRET_SENTINEL"},
		"checks_enabled": {"1"}, "skip_scheduled_apply": {"1"}, "tags": {"test, demo"},
	}
	req := httptest.NewRequest(http.MethodPost, "/hosts", strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := req.ParseForm(); err != nil {
		t.Fatal(err)
	}
	parsed := formHostReq(req)
	if parsed.PrivateKeyPEM != "PRIVATE_KEY_SENTINEL" || parsed.SudoPassword != "SUDO_SECRET_SENTINEL" || parsed.Passphrase != "PASSPHRASE_SENTINEL" {
		t.Fatal("existing request parsing changed")
	}
	view := formViewFromReq("new", "", parsed, formChecks(req), formSkip(req), "Validation error")
	rec := httptest.NewRecorder()
	(&app{}).renderHostForm(rec, view)
	page := rec.Body.String()
	for _, secret := range []string{"SSH_SECRET_SENTINEL", "PRIVATE_KEY_SENTINEL", "PASSPHRASE_SENTINEL", "SUDO_SECRET_SENTINEL"} {
		mustNotContain(t, "validation rerender", page, secret)
	}
	mustNotContain(t, "escaped host name", page, `<script>alert("host")</script>`)
	for _, want := range []string{`name="skip_scheduled_apply" value="1" checked`, `value="test, demo"`, "Validation error"} {
		mustContain(t, "existing form values", page, want)
	}
}

func TestEditHostPreservesExistingFields(t *testing.T) {
	page := exec(t, "hostform.html", hostFormView{Mode: "edit", ID: "existing", AuthType: "key", Port: 22, HasKey: true, HasPassword: true, HasSudo: true})
	mustNotContain(t, "edit host", page, `class="host-mode"`)
	for _, want := range []string{`hx-post="/hosts/existing/edit"`, `name="clear_private_key"`, `name="clear_password"`, `name="clear_sudo_password"`, "Save changes"} {
		mustContain(t, "edit host", page, want)
	}
}
