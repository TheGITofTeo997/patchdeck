package main

import (
	"strings"
	"testing"
)

func TestRestyleHostIconUsesDedicatedSlot(t *testing.T) {
	card := nextHostView{ID: "router", Name: "Router", HasCustomIcon: true}
	got := exec(t, "card", card)
	for _, want := range []string{`class="card calm has-host-icon"`, `class="host-art" aria-hidden="true"`, `src="/hosts/router/icon.png"`, `width="52" height="52"`} {
		mustContain(t, "custom icon", got, want)
	}
	if strings.Index(got, `class="host-art"`) >= strings.Index(got, `class="c-top"`) {
		t.Fatal("icon must be a separate leading grid slot")
	}
	card.HasCustomIcon = false
	mustNotContain(t, "no icon", exec(t, "card", card), `has-host-icon`)
}
