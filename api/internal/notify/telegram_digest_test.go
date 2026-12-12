package notify

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"unicode/utf16"

	"patchdeck/api/internal/models"
)

func TestTelegramCombinedDigest(t *testing.T) {
	d := Digest{Scheduled: true, Job: "Nightly"}
	h := models.Host{ID: "first", Name: "alpha\n<b>&"}
	res := models.ScanResult{Packages: []models.PackageInfo{{Name: "zlib"}, {Name: "apt"}}, NeedsReboot: true}
	d.RecordScan(h, res, true)
	d.RecordScan(h, res, false)
	d.RecordScan(models.Host{ID: "second", Name: "beta"}, models.ScanResult{Packages: []models.PackageInfo{{Name: "openssl"}}}, false)
	if !d.Notable() || len(d.Pending) != 2 {
		t.Fatal("lost new flag or duplicated a repeated scan")
	}
	parts := d.telegramParts()
	if len(parts) != 1 {
		t.Fatalf("expected one digest: %q", parts)
	}
	for _, s := range []string{"Nightly", "3 updates on 2 hosts", "alpha <b>&", "apt, zlib", "beta", "openssl", "Reboot needed"} {
		if strings.Count(parts[0], s) != 1 {
			t.Errorf("want %q exactly once: %q", s, parts)
		}
	}
}

func TestTelegramDigestDelivery(t *testing.T) {
	var pkgs []models.PackageInfo
	for i := 0; i < 270; i++ {
		pkgs = append(pkgs, models.PackageInfo{Name: fmt.Sprintf("libpackage-%04d-\U0001f600", i)})
	}
	var dg Digest
	dg.RecordScan(models.Host{ID: "h", Name: "nova"}, models.ScanResult{Packages: pkgs}, true)
	d := NewDispatcher(0)
	var got []string
	d.client.Transport = telegramTestTransport(func(r *http.Request) (*http.Response, error) {
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		if payload["parse_mode"] != nil || payload["message_thread_id"] != float64(42) || payload["chat_id"] != "987" {
			t.Fatal("unsafe markup or invalid destination")
		}
		text := payload["text"].(string)
		if len(utf16.Encode([]rune(text))) > 4096 || !strings.Contains(text, "nova") || !strings.Contains(text, fmt.Sprintf("(%d/2)", len(got)+1)) {
			t.Fatal("bad continuation")
		}
		got = append(got, text)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{\"ok\":true}"))}, nil
	})
	if err := d.SendDigest("telegram://123:token/987?message_thread_id=42", dg); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d parts", len(got))
	}
	text := strings.Join(got, "\n")
	for _, pkg := range pkgs {
		if strings.Count(text, pkg.Name) != 1 {
			t.Fatalf("lost or repeated %s", pkg.Name)
		}
	}
}
