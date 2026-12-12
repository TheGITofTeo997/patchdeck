package notify

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"

	"patchdeck/api/internal/models"
	"patchdeck/api/internal/restartpolicy"
)

func IsTelegram(target string) bool {
	s := SchemeOf(strings.TrimSpace(target))
	return s == "telegram" || s == "tgram"
}

// RecordScan retains only the actionable package names, never the SSH
// configuration, held-back packages or raw scanner output. A second scan
// of the same host within a batch replaces the old result, not its new flag.
func (d *Digest) RecordScan(h models.Host, res models.ScanResult, fresh bool) {
	if h.ID != "" {
		for i, prev := range d.Pending {
			if prev.HostID == h.ID {
				fresh = fresh || prev.New
				d.Pending = append(d.Pending[:i], d.Pending[i+1:]...)
				break
			}
		}
		if d.current[h.ID] {
			d.UpToDate--
			delete(d.current, h.ID)
		}
	}
	if len(res.Packages) == 0 {
		if h.ID != "" {
			if d.current == nil {
				d.current = make(map[string]bool)
			}
			d.current[h.ID] = true
		}
		d.UpToDate++
		return
	}
	p := PendingHost{HostID: h.ID, Name: h.Name, Packages: len(res.Packages), Security: models.SecurityCount(res.Packages), New: fresh, Reboot: res.NeedsReboot, Restarts: restartpolicy.CountLive(res.NeedsRestart)}
	for _, pkg := range res.Packages {
		p.PackageNames = append(p.PackageNames, pkg.Name)
	}
	sort.Strings(p.PackageNames)
	d.Pending = append(d.Pending, p)
}

// Plain text, with no Telegram parse_mode. User data cannot inject tags,
// Markdown, headings via line breaks, or bidirectional formatting overrides.
func tgField(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

func tgLen(s string) int {
	n := 0
	for _, r := range s {
		n += utf16.RuneLen(r)
	}
	return n
}

// Split only between complete fields where possible. Count UTF-16 units
// conservatively, reserving room for the title and continuation numbers.
type telegramPages struct {
	parts []string
	buf   strings.Builder
	used  int
}

func (p *telegramPages) flush() {
	if p.used > 0 {
		p.parts = append(p.parts, p.buf.String())
		p.buf.Reset()
		p.used = 0
	}
}

const tgBudget = 4050

func (p *telegramPages) add(sep, text string) {
	if p.used+tgLen(sep)+tgLen(text) > tgBudget {
		p.flush()
	}
	if p.used > 0 {
		p.buf.WriteString(sep)
		p.used += tgLen(sep)
	}
	for _, r := range text {
		n := utf16.RuneLen(r)
		if p.used+n > tgBudget {
			p.flush()
		}
		p.buf.WriteRune(r)
		p.used += n
	}
}

func (d Digest) telegramParts() []string {
	var pages telegramPages
	if d.Scheduled && d.Job != "" {
		pages.add("", "\U0001f552 "+tgField(d.Job))
	}
	if len(d.Pending) > 0 {
		total, sec := 0, 0
		for _, h := range d.Pending {
			total += h.Packages
			sec += h.Security
		}
		summary := fmt.Sprintf("\U0001f4e6 %s on %s", plural(total, "update", "updates"), plural(len(d.Pending), "host", "hosts"))
		if sec > 0 {
			summary += fmt.Sprintf("\n\U0001f6e1 %d security", sec)
		}
		pages.add("\n", summary)
	}
	if d.UpToDate > 0 {
		pages.add("\n", "\u2705 "+plural(d.UpToDate, "host", "hosts")+" up to date")
	}
	for _, f := range d.Failed {
		line := "\u26a0\ufe0f " + tgField(f.Name)
		if f.Phase != "services" {
			line += " \u00b7 " + tgField(f.Phase) + " failed"
		}
		if e := tgField(shortErr(f.Err)); e != "" {
			line += "\n" + e
		}
		pages.add("\n\n", line)
	}
	for _, a := range d.Applied {
		line := "\u2705 " + tgField(a.Name) + " \u00b7 " + plural(a.Changed, "package", "packages") + " updated"
		if a.Interrupted {
			line = "\u26a0\ufe0f " + tgField(a.Name) + " \u00b7 connection lost during apply"
		}
		if a.Reboot {
			line += "\n\U0001f504 Reboot needed"
		}
		pages.add("\n\n", line)
	}
	pending := append([]PendingHost(nil), d.Pending...)
	sort.SliceStable(pending, func(i, j int) bool { return pending[i].Name < pending[j].Name })
	for _, h := range pending {
		host := "\U0001f5a5\ufe0f " + tgField(h.Name)
		line := host + " \u00b7 " + plural(h.Packages, "update", "updates")
		if h.Security > 0 {
			line += fmt.Sprintf(" \u00b7 %d security", h.Security)
		}
		if !h.SnapshotAt.IsZero() {
			line += "\nLast scan: " + h.SnapshotAt.UTC().Format("02 Jan 2006 15:04 UTC")
		}
		if h.New && d.Scheduled {
			line += " \u00b7 new"
		}
		if h.Reboot {
			line += "\n\U0001f504 Reboot needed"
		} else if h.Restarts > 0 {
			line += "\n\U0001f504 " + plural(h.Restarts, "service", "services") + " to restart"
		}
		if len(h.PackageNames) > 0 && pages.used+tgLen(line)+tgLen(h.PackageNames[0])+3 > tgBudget {
			pages.flush()
		}
		pages.add("\n\n", line)
		sep := "\n"
		for _, name := range h.PackageNames {
			name = tgField(name)
			if pages.used+tgLen(sep)+tgLen(name) > tgBudget {
				pages.flush()
				pages.add("", host+" (cont.)")
				sep = "\n"
			}
			pages.add(sep, name)
			sep = ", "
		}
	}
	pages.flush()
	for i, part := range pages.parts {
		title := "\U0001f4cb PatchDeck"
		if len(pages.parts) > 1 {
			title += fmt.Sprintf(" (%d/%d)", i+1, len(pages.parts))
		}
		pages.parts[i] = title + "\n" + part
	}
	return pages.parts
}

func (d *Dispatcher) sendTelegramDigest(target string, dg Digest) error {
	parts := dg.telegramParts()
	for i, part := range parts {
		if i > 0 {
			time.Sleep(time.Second)
		} // avoid a burst into a single chat
		if err := d.SendTitled(target, part, ""); err != nil {
			return fmt.Errorf("Telegram digest part %d/%d: %w", i+1, len(parts), err)
		}
	}
	return nil
}
