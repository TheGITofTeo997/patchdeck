package main

import (
	"fmt"
	"net/url"
)

type hostIconOption struct{ ID, Glyph, Label string }

var hostIconOptions = []hostIconOption{
	{"server", "🖥️", "Server"},
	{"raspberry", "🥧", "Raspberry Pi"},
	{"cloud", "☁️", "Cloud / VPS"},
	{"storage", "🗄️", "Storage / NAS"},
	{"network", "🌐", "Network"},
	{"home", "🏠", "Home"},
	{"lion", "🦁", "Lion"},
	{"gaming", "🎮", "Gaming"},
	{"shield", "🛡️", "Security"},
	{"container", "📦", "Container"},
}

func hostIconGlyph(id string) string {
	for _, icon := range hostIconOptions {
		if icon.ID == id {
			return icon.Glyph
		}
	}
	return ""
}

// Absence preserves the icon for older forms; an empty selection removes it.
func submittedHostIcon(form url.Values) (*string, error) {
	values, present := form["host_icon"]
	if !present {
		return nil, nil
	}
	if len(values) != 1 || (values[0] != "" && hostIconGlyph(values[0]) == "") {
		return nil, fmt.Errorf("unknown host icon")
	}
	return &values[0], nil
}
