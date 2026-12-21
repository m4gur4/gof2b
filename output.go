// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/rivo/tview"

	"github.com/m4gur4/gof2b/internal/f2b"
)

const timeFormat = "2006-01-02 15:04:05"

// markup is how the same text is styled for a plain terminal and for the TUI.
type markup struct {
	head, note, bar, off string // style switches; off resets
	barChar              string
	esc                  func(string) string // protects text from being read as style tags
}

var (
	plainMarkup = markup{barChar: "#", esc: func(s string) string { return s }}
	tuiMarkup   = markup{head: "[yellow::b]", note: "[red]", bar: "[green]", off: "[-:-:-]", barChar: "█", esc: tview.Escape}
)

func (m markup) heading(w io.Writer, format string, args ...any) {
	fmt.Fprintf(w, "%s%s%s\n\n", m.head, m.esc(fmt.Sprintf(format, args...)), m.off)
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// writeTable prints tab-separated rows as aligned columns under a header.
func writeTable(w io.Writer, m markup, header string, rows []string) {
	var buf bytes.Buffer
	tw := tabwriter.NewWriter(&buf, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, header)
	for _, r := range rows {
		fmt.Fprintln(tw, r)
	}
	tw.Flush()
	for i, line := range strings.Split(strings.TrimRight(buf.String(), "\n"), "\n") {
		line = m.esc(strings.TrimRight(line, " "))
		if i == 0 {
			line = m.head + line + m.off
		}
		fmt.Fprintln(w, line)
	}
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format(timeFormat)
}

// fmtDuration renders a duration with its two largest units: 2d03h, 5h12m.
func fmtDuration(d time.Duration) string {
	d = d.Round(time.Second)
	days := d / (24 * time.Hour)
	d -= days * 24 * time.Hour
	h := d / time.Hour
	d -= h * time.Hour
	m := d / time.Minute
	s := (d - m*time.Minute) / time.Second
	switch {
	case days > 0:
		return fmt.Sprintf("%dd%02dh", days, h)
	case h > 0:
		return fmt.Sprintf("%dh%02dm", h, m)
	case m > 0:
		return fmt.Sprintf("%dm%02ds", m, s)
	default:
		return fmt.Sprintf("%ds", s)
	}
}

// fmtExpiry tells how long a ban still lasts.
func fmtExpiry(b f2b.Ban, now time.Time) string {
	if b.BanTime < 0 {
		return "permanent"
	}
	end, ok := b.Expires()
	switch {
	case !ok:
		return "-"
	case !end.After(now):
		return "expired"
	default:
		return "in " + fmtDuration(end.Sub(now))
	}
}

// writeBans prints bans that are in force. A country column follows the IP
// when the countries are known.
func writeBans(w io.Writer, m markup, bans []f2b.Ban, now time.Time) {
	geo, counted := hasCountry(bans), hasCount(bans)
	rows := make([]string, len(bans))
	for i, b := range bans {
		ip := b.IP
		if geo {
			ip += "\t" + orDash(b.Country)
		}
		if counted {
			ip += "\t" + fmtCount(b.Count)
		}
		rows[i] = fmt.Sprintf("%s\t%s\t%s\t%s", fmtTime(b.Time), b.Jail, ip, fmtExpiry(b, now))
	}
	header := "BANNED AT\tJAIL\tIP"
	if geo {
		header += "\tCC"
	}
	if counted {
		header += "\tBAN#"
	}
	writeTable(w, m, header+"\tEXPIRES", rows)
}

// hasCount reports whether any of the bans knows which ban of its address it
// is, which decides whether tables get a BAN# column.
func hasCount(bans []f2b.Ban) bool {
	for _, b := range bans {
		if b.Count > 0 {
			return true
		}
	}
	return false
}

// fmtCount shows which ban of the address this is; "-" if unknown.
func fmtCount(n int) string {
	if n <= 0 {
		return "-"
	}
	return fmt.Sprint(n)
}

// writeHistory prints past ban events.
func writeHistory(w io.Writer, m markup, bans []f2b.Ban) {
	geo := hasCountry(bans)
	rows := make([]string, len(bans))
	for i, b := range bans {
		rows[i] = fmt.Sprintf("%s\t%s\t%s", fmtTime(b.Time), b.Jail, b.IP)
		if geo {
			rows[i] += "\t" + orDash(b.Country)
		}
	}
	header := "BANNED AT\tJAIL\tIP"
	if geo {
		header += "\tCC"
	}
	writeTable(w, m, header, rows)
}
