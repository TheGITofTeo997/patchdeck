package restricted

import (
	"strings"
	"testing"
)

func TestAPTSimulationPreservesHeldBackAndRejectsIncompletePlans(t *testing.T) {
	const held = "The following packages have been kept back:\n  kernel linux-image\n"
	const summary = "1 upgraded, 0 newly installed, 0 to remove and 2 not upgraded.\n"
	const update = "Inst openssl:amd64 [3.0.1] (3.0.2 Debian:12 [amd64])\n"
	got, err := ParseAPTSimulation(strings.NewReader(held + summary + update))
	if err != nil || len(got.Upgradable) != 1 || got.Upgradable[0] != "openssl:amd64" || len(got.HeldBack) != 2 {
		t.Fatalf("scan = %+v, %v", got, err)
	}
	zero, err := ParseAPTSimulation(strings.NewReader("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"))
	if err != nil || zero.Upgradable == nil || zero.HeldBack == nil {
		t.Fatal("explicit empty result was not retained")
	}
	for _, input := range []string{
		"", update, summary, held + summary, summary + update,
		held + summary + update + update,
		held + summary + "Inst openssl (3.0.2 Debian:12 [amd64])\n",
		held + summary + update + "Remv openssl [3.0.1]\n",
		"0 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.\n",
	} {
		if _, err := ParseAPTSimulation(strings.NewReader(input)); err == nil {
			t.Fatal("incomplete or non-conservative plan was accepted")
		}
	}
}
