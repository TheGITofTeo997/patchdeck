package restricted

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestDeclarationAcceptsOnlyPublicProfileData(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	canonical := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	for _, profile := range []Profile{StandardProfile, RestrictedProfile} {
		input, err := json.Marshal(HostDeclaration{Version: Version, Profile: profile, PublicKey: canonical + " REMOVED_COMMENT"})
		if err != nil {
			t.Fatal(err)
		}
		got, err := ParseHostDeclaration(strings.NewReader(string(input)))
		if err != nil || got.Profile != profile || got.PublicKey != canonical {
			t.Fatalf("profile declaration failed or did not discard comments: %v", err)
		}
	}
	for _, invalid := range []string{
		`{"version":1,"profile":"restricted","sudo_password":"PRIVATE_SENTINEL"}`,
		`{"version":1,"profile":"restricted","path":"/tmp/elsewhere"}`,
		`{"version":1,"profile":"restricted","profile":"standard"}`,
		`{"version":1,"profile":"restricted","public_key":"-----BEGIN OPENSSH PRIVATE KEY-----"}`,
		`{"version":1,"profile":"automatic","public_key":""}`,
	} {
		if _, err := ParseHostDeclaration(strings.NewReader(invalid)); err == nil || strings.Contains(err.Error(), "PRIVATE_SENTINEL") {
			t.Fatal("invalid declaration accepted or private input exposed")
		}
	}
}
