package restricted

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestPlanAuthorizedKeyReusesKeyMaterial(t *testing.T) {
	ed, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := []any{ed}
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384()} {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, &key.PublicKey)
	}
	for _, raw := range keys {
		pub, err := ssh.NewPublicKey(raw)
		if err != nil {
			t.Fatal(err)
		}
		key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
		t.Run(pub.Type(), func(t *testing.T) {
			declared := []byte(key + " new-comment")
			plan, err := PlanAuthorizedKey(declared, []byte("# existing file without final newline"))
			if err != nil || plan.AlreadyPresent || plan.ReviewRequired || plan.AppendLine != "\n"+key+" patchdeck\n" {
				t.Fatalf("new key plan = %+v, %v", plan, err)
			}
			plan, err = PlanAuthorizedKey(declared, []byte(key+" existing-comment\n"))
			if err != nil || !plan.AlreadyPresent || plan.ReviewRequired || plan.AppendLine != "" {
				t.Fatalf("matching key plan = %+v, %v", plan, err)
			}
			for _, existing := range []string{
				key + "\n" + key + "\n",
				`from="192.0.2.1" ` + key,
				key + "\ninvalid existing entry",
			} {
				plan, err := PlanAuthorizedKey(declared, []byte(existing))
				if err != nil || !plan.ReviewRequired || plan.AppendLine != "" {
					t.Fatal("ambiguous existing entry did not require review")
				}
			}
			if _, err := PlanAuthorizedKey([]byte(key+"\n"+key), nil); err == nil {
				t.Fatal("multiple public key lines accepted")
			}
			if _, err := PlanAuthorizedKey([]byte("-----BEGIN OPENSSH PRIVATE KEY-----"), nil); err == nil {
				t.Fatal("private key input accepted")
			}
		})
	}
	latest, err := ssh.NewPublicKey(keys[2])
	if err != nil {
		t.Fatal(err)
	}
	older, err := ssh.NewPublicKey(keys[0])
	if err != nil {
		t.Fatal(err)
	}
	plan, err := PlanAuthorizedKey(ssh.MarshalAuthorizedKey(latest), ssh.MarshalAuthorizedKey(older))
	if err != nil || !plan.ReviewRequired || plan.AppendLine != "" {
		t.Fatal("additional key should block automatic changes")
	}
}
