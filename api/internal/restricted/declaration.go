package restricted

import (
	"errors"
	"io"
	"strings"
)

type Profile string

const (
	StandardProfile   Profile = "standard"
	RestrictedProfile Profile = "restricted"
	maxDeclaration            = 12 * 1024
)

// HostDeclaration contains only the version, a fixed profile and a public key.
// No value becomes a command, shell fragment, username or path.
type HostDeclaration struct {
	Version   int     `json:"version"`
	Profile   Profile `json:"profile"`
	PublicKey string  `json:"public_key"`
}

func ParseHostDeclaration(input io.Reader) (HostDeclaration, error) {
	var declaration HostDeclaration
	if err := decodeObject(input, maxDeclaration, &declaration); err != nil {
		return HostDeclaration{}, errors.New("invalid host declaration")
	}
	if declaration.Version != Version ||
		(declaration.Profile != StandardProfile && declaration.Profile != RestrictedProfile) {
		return HostDeclaration{}, errors.New("unsupported installation profile or declaration version")
	}
	plan, err := PlanAuthorizedKey([]byte(declaration.PublicKey), nil)
	if err != nil {
		return HostDeclaration{}, err
	}
	// Discard caller-supplied comments before persisting or displaying any plan.
	declaration.PublicKey = strings.TrimSuffix(strings.TrimSpace(plan.AppendLine), " patchdeck")
	return declaration, nil
}
