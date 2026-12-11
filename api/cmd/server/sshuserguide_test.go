package main

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func TestAddHostIncludesStaticSSHUserGuide(t *testing.T) {
	a := &app{}
	rec := httptest.NewRecorder()
	a.nextHostNew(rec, httptest.NewRequest(http.MethodGet, "/add", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	page := rec.Body.String()
	guideAt := strings.Index(page, `id="ssh-user-setup"`)
	formAt := strings.Index(page, `<form class="form"`)
	if guideAt < 0 || formAt < guideAt {
		t.Fatal("guide must appear before, outside the host form")
	}
	for _, want := range []string{
		"Set up a PatchDeck SSH user", `hx-post="/hosts"`, `name="ssh_user"`,
		`value="key" selected`, `name="private_key_pem"`, `name="passphrase"`,
		`name="sudo_password"`, `name="password"`, `name="checks_enabled" value="1" checked`,
		`name="skip_scheduled_apply"`, `name="tags"`, `id="wg-hint"`,
	} {
		mustContain(t, "add host", page, want)
	}
	if count := strings.Count(page, `<form `); count != 1 {
		t.Fatalf("got %d forms, want one", count)
	}
}

func TestSSHUserGuideCommandsAndCopyTargets(t *testing.T) {
	guide := html.UnescapeString(exec(t, "sshuserguide", nil))
	if strings.Count(guide, `<details class="sshguide-step">`) != 6 {
		t.Fatal("expected six collapsible steps")
	}
	for _, forbidden := range []string{`<input`, `<textarea`, `<form`, `<script`, `fetch(`, `hx-post`, `sudo passwd root`, `NOPASSWD:`} {
		mustNotContain(t, "static guide", guide, forbidden)
	}
	codes := map[string]string{}
	for _, match := range regexp.MustCompile(`(?s)<code id="(sshguide-[^"]+)">(.*?)</code>`).FindAllStringSubmatch(guide, -1) {
		if _, exists := codes[match[1]]; exists {
			t.Fatal("duplicate code ID")
		}
		codes[match[1]] = match[2]
	}
	buttons := regexp.MustCompile(`<button type="button"[^>]+onclick="pdCopy\('(sshguide-[^']+)',this\)"`).FindAllStringSubmatch(guide, -1)
	if len(buttons) != len(codes) || len(codes) < 10 {
		t.Fatal("each static snippet must have a non-submitting copy button")
	}
	for _, button := range buttons {
		if _, exists := codes[button[1]]; !exists {
			t.Fatal("copy target missing")
		}
	}
	checks := map[string]string{
		"sshguide-check-user":       "getent passwd patchdeck",
		"sshguide-create-user":      "sudo useradd -m -d /home/patchdeck -U -s /bin/bash patchdeck",
		"sshguide-rootpw-exception": "Defaults:patchdeck !rootpw, timestamp_timeout=0",
		"sshguide-sshd":             "Match User patchdeck\n    AuthenticationMethods publickey\n    PasswordAuthentication no\n    KbdInteractiveAuthentication no\n    DisableForwarding yes",
		"sshguide-reload":           "sudo /usr/sbin/sshd -t && sudo systemctl reload ssh",
		"sshguide-test-sudo":        "whoami\nsudo -k -n /usr/bin/id -u\nsudo /usr/bin/id -u",
	}
	for id, want := range checks {
		if codes[id] != want {
			t.Errorf("%s: got %q, want %q", id, codes[id], want)
		}
	}
	mustContain(t, "append key", codes["sshguide-authorize"], `printf '%s\n' 'PUBLIC_KEY_LINE' | sudo tee -a`)
	mustContain(t, "public key only", codes["sshguide-key-windows"], `Get-Content "$env:USERPROFILE\.ssh\patchdeck_HOST_LABEL.pub"`)
	mustContain(t, "public key only", codes["sshguide-key-posix"], `cat "$HOME/.ssh/patchdeck_HOST_LABEL.pub"`)
	for _, want := range []string{"only if the host uses defaults rootpw", "must fail", "not the root password", "not recreate", "source ip", "do not base this restriction on the pc test alone"} {
		mustContain(t, "guide instructions", strings.ToLower(guide), want)
	}
}

func TestHostGuideDoesNotEchoSubmittedCredentials(t *testing.T) {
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
	start := strings.Index(page, `<details id="ssh-user-setup"`)
	end := strings.Index(page, `<form class="form"`)
	if start < 0 || end <= start {
		t.Fatal("missing static guide")
	}
	mustNotContain(t, "guide context", page[start:end], "host.example.test")
	for _, want := range []string{`name="skip_scheduled_apply" value="1" checked`, `value="test, demo"`, "Validation error"} {
		mustContain(t, "existing form values", page, want)
	}
}

func TestEditHostDoesNotIncludeAddOnlyGuide(t *testing.T) {
	page := exec(t, "hostform.html", hostFormView{Mode: "edit", ID: "existing", AuthType: "key", Port: 22, HasKey: true, HasPassword: true, HasSudo: true})
	mustNotContain(t, "edit host", page, `id="ssh-user-setup"`)
	for _, want := range []string{`hx-post="/hosts/existing/edit"`, `name="clear_private_key"`, `name="clear_password"`, `name="clear_sudo_password"`, "Save changes"} {
		mustContain(t, "edit host", page, want)
	}
}
