package config

import (
	"strings"
	"testing"
)

func TestHomepageTokenConfiguration(t *testing.T) {
	t.Setenv("PATCHDECK_MASTER_KEY", strings.Repeat("m", 64))
	for _, value := range []string{"", "pdh_" + strings.Repeat("a", 64)} {
		t.Setenv("PATCHDECK_HOMEPAGE_TOKEN", value)
		cfg, err := Load()
		if err != nil || cfg.HomepageToken != value {
			t.Fatalf("valid configuration rejected: %v", err)
		}
	}
	for _, value := range []string{"short-secret", "pd_" + strings.Repeat("a", 64), "pdh_" + strings.Repeat("z", 64), "pdh_" + strings.Repeat("a", 63), "pdh_" + strings.Repeat("a", 64) + "\n"} {
		t.Setenv("PATCHDECK_HOMEPAGE_TOKEN", value)
		_, err := Load()
		if err == nil {
			t.Fatal("malformed token accepted")
		}
		if strings.Contains(err.Error(), value) {
			t.Fatal("token leaked in validation error")
		}
	}
}
