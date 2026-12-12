package restricted

import (
	"encoding/json"
	"testing"
)

func TestRetainSSHKeyCredentialsNeverCopiesPasswords(t *testing.T) {
	before := []byte(`{"private_key_pem":"fixture-key","passphrase":"fixture-passphrase","password":"ignore","sudo_password":"ignore","extra":"ignore"}`)
	for _, imported := range []bool{false, true} {
		after, err := RetainSSHKeyCredentials(before, imported)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]string
		if err := json.Unmarshal(after, &fields); err != nil {
			t.Fatal(err)
		}
		if imported {
			if len(fields) != 2 || fields["private_key_pem"] != "fixture-key" || fields["passphrase"] != "fixture-passphrase" {
				t.Fatal("imported key or passphrase was lost, or non-key credentials were retained")
			}
		} else if len(fields) != 0 {
			t.Fatal("managed key credentials were copied into the host record")
		}
	}
	if _, err := RetainSSHKeyCredentials([]byte(`{"sudo_password":"ignore"}`), true); err == nil {
		t.Fatal("an imported-key host without a key was accepted")
	}
}
