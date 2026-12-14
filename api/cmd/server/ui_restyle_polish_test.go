package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"patchdeck/api/internal/restricted"
)

func TestRestyleAddHostInstallerLinksOnlyInRestricted(t *testing.T) {
	for _, tc := range []struct {
		name, path      string
		available, show bool
	}{
		{"standard available", "/add", true, false},
		{"restricted available", "/add?mode=restricted", true, true},
		{"standard unavailable", "/add", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &app{}
			if tc.available {
				a.hostInstaller = &restricted.Installer{}
			}
			w := httptest.NewRecorder()
			a.nextHostNew(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
			if w.Code != http.StatusOK {
				t.Fatalf("Add Host = %d", w.Code)
			}
			for _, phrase := range []string{"Download installer", "Download signature", "Verify the signature", "patchdeck-installer.sh"} {
				if tc.show {
					mustContain(t, "Add Host", w.Body.String(), phrase)
				} else {
					mustNotContain(t, "Add Host", w.Body.String(), phrase)
				}
			}
			if !tc.show {
				mustContain(t, "Standard Add Host", w.Body.String(), `id="sshpaste"`)
			}
		})
	}
}

func TestRestyleCardUsesClosedAddressDisclosure(t *testing.T) {
	card := nextHostView{ID: "test", Name: "Lab router", Address: "192.0.2.5"}
	var out bytes.Buffer
	if err := nextTmpl.ExecuteTemplate(&out, "card", card); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`<details class="os host-address">`, `<summary><span class="host-address-label">Host address for Lab router</span>`, `class="host-address-value">192.0.2.5</span>`, `data-addr="192.0.2.5"`} {
		mustContain(t, "host card", out.String(), want)
	}
	card.OSShort = "Debian"
	out.Reset()
	if err := nextTmpl.ExecuteTemplate(&out, "card", card); err != nil {
		t.Fatal(err)
	}
	mustContain(t, "OS card", out.String(), `<span class="os">Debian</span>`)
	mustNotContain(t, "OS card", out.String(), `class="host-address-value"`)
}
