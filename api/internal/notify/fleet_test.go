package notify

import (
	"database/sql"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
	"patchdeck/api/internal/db"
	"patchdeck/api/internal/models"
)

func TestTelegramFleetContext(t *testing.T) {
	conn, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetMaxOpenConns(1)
	if err := db.Migrate(conn); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertNotificationSettings(conn, models.NotificationSettings{UpdatesAvailable: true, Delivery: models.DeliveryDigest}); err != nil {
		t.Fatal(err)
	}
	var dg Digest
	for _, name := range []string{"trigger", "cached", "muted", "pending", "failed"} {
		h := models.Host{Name: name, Address: name, Port: 22, SSHUser: "test", AuthType: "password", SecretCipher: "fake"}
		if name == "pending" {
			h.SetupMode = models.HostModeRestrictedPending
		}
		h.ID, err = db.CreateHost(conn, h)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.UpsertScanResult(conn, h.ID, models.ScanResult{Packages: []models.PackageInfo{{Name: "pkg-" + name}}, DeferredPackages: []models.PackageInfo{{Name: "held"}}}); err != nil {
			t.Fatal(err)
		}
		switch name {
		case "trigger":
			dg.RecordScan(h, models.ScanResult{Packages: []models.PackageInfo{{Name: "current"}}}, true)
		case "muted":
			if err := db.UpsertHostNotificationPrefs(conn, h.ID, models.HostNotificationPrefs{}); err != nil {
				t.Fatal(err)
			}
		case "failed":
			dg.Failed = append(dg.Failed, FailedHost{Name: h.Name, Phase: "scan"})
		}
	}
	dg.addFleetContext(conn)
	text := strings.Join(dg.telegramParts(), "\n")
	if len(dg.Pending) != 2 || !strings.Contains(text, "pkg-cached") || !strings.Contains(text, "Last scan:") || !strings.Contains(text, "current") || strings.Contains(text, "held") {
		t.Fatalf("incorrect fleet context: %q", text)
	}
	for _, name := range []string{"trigger", "muted", "pending", "failed"} {
		if strings.Contains(text, "pkg-"+name) {
			t.Fatalf("unexpected snapshot: %s", name)
		}
	}
}
