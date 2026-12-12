package restricted

import (
	"strings"
	"testing"
)

func TestEffectiveSSHRequiresConfinementAndRejectsOverrides(t *testing.T) {
	fixture := `authenticationmethods publickey
pubkeyauthentication yes
passwordauthentication no
kbdinteractiveauthentication no
disableforwarding yes
permittty no
permituserrc no
permitemptypasswords no
permittunnel no
permituserenvironment no
authorizedkeysfile /etc/patchdeck-restricted/authorized_keys
authorizedkeyscommand none
trustedusercakeys none
forcecommand /usr/local/libexec/patchdeck-restricted
chrootdirectory none
acceptenv LANG LC_*
`
	if err := CheckEffectiveSSH(strings.NewReader(fixture)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(fixture, "disableforwarding yes", "disableforwarding no", 1),
		strings.Replace(fixture, "authorizedkeyscommand none", "authorizedkeyscommand /test", 1),
		strings.Replace(fixture, "permituserenvironment no", "", 1),
		strings.Replace(fixture, "forcecommand ", "forcecommand wrong ", 1),
		fixture + "acceptenv BASH_ENV\n",
		fixture + "setenv PATH=/test\n",
		fixture + "authenticationmethods publickey\n",
	} {
		if err := CheckEffectiveSSH(strings.NewReader(bad)); err == nil {
			t.Fatal("inconsistent effective policy passed")
		}
	}
}
