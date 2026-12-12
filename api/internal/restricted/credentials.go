package restricted

import (
	"encoding/json"
	"errors"
)

// SSHKeyCredentials is the only credential set allowed after Restricted setup.
// It contains no host login password or sudo/root password.
type SSHKeyCredentials struct {
	PrivateKeyPEM string `json:"private_key_pem,omitempty"`
	Passphrase    string `json:"passphrase,omitempty"`
}

func RetainSSHKeyCredentials(data []byte, importedKey bool) ([]byte, error) {
	var out SSHKeyCredentials
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, errors.New("invalid host credentials")
	}
	if importedKey && out.PrivateKeyPEM == "" {
		return nil, errors.New("Restricted setup requires the imported SSH key")
	}
	if !importedKey {
		out = SSHKeyCredentials{}
	}
	return json.Marshal(out)
}
