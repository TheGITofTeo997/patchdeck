package restricted

import (
	"bytes"
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"
)

const maxAuthorizedKeys = 64 * 1024

// AuthorizedKeyPlan describes a local change. Computing the plan writes nothing.
// ReviewRequired prevents automatic application when an existing file contains
// unmanaged keys, duplicate matching keys, or options needing manual review.
type AuthorizedKeyPlan struct {
	Fingerprint    string
	AlreadyPresent bool
	ReviewRequired bool
	AppendLine     string
}

// PlanAuthorizedKey expects the single public key from a .pub file. It compares
// parsed key bytes, keeps existing entries untouched, and proposes a canonical
// append only when there are no other active entries.
func PlanAuthorizedKey(publicKey, existing []byte) (AuthorizedKeyPlan, error) {
	if len(publicKey) > MaxLog || len(existing) > maxAuthorizedKeys {
		return AuthorizedKeyPlan{}, errors.New("SSH public key input exceeds limit")
	}
	line := bytes.Trim(publicKey, " \t\r\n")
	if bytes.ContainsAny(line, "\r\n\x00") || !supportedKeyType(string(bytes.SplitN(line, []byte(" "), 2)[0])) {
		return AuthorizedKeyPlan{}, errors.New("expected a single supported SSH public key")
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey(line)
	if err != nil || len(rest) != 0 || len(options) != 0 || !supportedKeyType(key.Type()) {
		return AuthorizedKeyPlan{}, errors.New("expected a single supported SSH public key without options")
	}
	plan := AuthorizedKeyPlan{Fingerprint: ssh.FingerprintSHA256(key)}
	for _, entry := range bytes.Split(existing, []byte("\n")) {
		entry = bytes.TrimSpace(entry)
		if len(entry) == 0 || entry[0] == '#' {
			continue
		}
		candidate, _, entryOptions, remainder, err := ssh.ParseAuthorizedKey(entry)
		if err != nil || len(remainder) != 0 || !bytes.Equal(key.Marshal(), candidate.Marshal()) {
			plan.ReviewRequired = true
			continue
		}
		if plan.AlreadyPresent || len(entryOptions) != 0 {
			plan.ReviewRequired = true
		}
		plan.AlreadyPresent = true
	}
	if !plan.AlreadyPresent && !plan.ReviewRequired {
		prefix := ""
		if len(existing) > 0 && existing[len(existing)-1] != '\n' {
			prefix = "\n"
		}
		plan.AppendLine = prefix + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) + " patchdeck\n"
	}
	return plan, nil
}

func supportedKeyType(s string) bool {
	switch s {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
		ssh.KeyAlgoRSA, ssh.KeyAlgoSKECDSA256, ssh.KeyAlgoSKED25519:
		return true
	default:
		return false
	}
}
