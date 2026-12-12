package restricted

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
)

// CheckEffectiveSSH validates the effective sshd -T output for one connection
// context. The caller must obtain it for the actual patchdeck user and trusted
// source address, and check all other source-conditional rules separately.
func CheckEffectiveSSH(input io.Reader) error {
	required := map[string]string{
		"authenticationmethods":        "publickey",
		"pubkeyauthentication":         "yes",
		"passwordauthentication":       "no",
		"kbdinteractiveauthentication": "no",
		"disableforwarding":            "yes",
		"permittty":                    "no",
		"permituserrc":                 "no",
		"permitemptypasswords":         "no",
		"permittunnel":                 "no",
		"permituserenvironment":        "no",
		"authorizedkeysfile":           "/etc/patchdeck-restricted/authorized_keys",
		"authorizedkeyscommand":        "none",
		"trustedusercakeys":            "none",
		"forcecommand":                 "/usr/local/libexec/patchdeck-restricted",
		"chrootdirectory":              "none",
	}
	found := map[string]bool{}
	input = io.LimitReader(input, 128*1024+1)
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 4096), 16*1024)
	read := 0
	for scanner.Scan() {
		read += len(scanner.Bytes()) + 1
		if read > 128*1024 {
			return errors.New("effective SSH policy exceeded size limit")
		}
		key, value, ok := strings.Cut(scanner.Text(), " ")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if want, check := required[key]; check {
			if found[key] || value != want {
				return fmt.Errorf("effective SSH policy does not match Restricted requirements for %s", key)
			}
			found[key] = true
		}
		switch key {
		case "acceptenv":
			for _, name := range strings.Fields(value) {
				if name != "LANG" && name != "LC_*" && name != "COLORTERM" && name != "NO_COLOR" {
					return errors.New("effective SSH policy permits unapproved client environment")
				}
			}
		case "setenv":
			if value != "" && value != "none" {
				return errors.New("effective SSH policy sets environment for the forced command")
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return errors.New("effective SSH policy could not be read")
	}
	for _, field := range []string{
		"authenticationmethods", "pubkeyauthentication", "passwordauthentication",
		"kbdinteractiveauthentication", "disableforwarding", "permittty", "permituserrc",
		"permitemptypasswords", "permittunnel", "permituserenvironment", "authorizedkeysfile",
		"authorizedkeyscommand", "trustedusercakeys", "forcecommand", "chrootdirectory",
	} {
		if !found[field] {
			return fmt.Errorf("effective SSH policy is missing %s", field)
		}
	}
	return nil
}
