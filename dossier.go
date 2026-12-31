// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/m4gur4/gof2b/internal/f2b"
)

const (
	evidenceLines   = 10   // log lines shown per jail
	evidenceWidth   = 1000 // characters of a log line shown
	dossierEvents   = 30   // log events shown
	dossierNearby   = 8    // neighbouring addresses listed
	eventLabelFound = "attempt"
)

// lookup is everything gof2b knows about one address: its bans in force, the
// log lines that caused them, what the fail2ban log says about it, and its
// banned neighbours.
type lookup struct {
	Target      string `json:"ip"`
	Country     string `json:"country,omitempty"`
	CountryName string `json:"country_name,omitempty"`

	Exact   []f2b.Ban `json:"banned"`            // its own bans in force
	Covered []f2b.Ban `json:"covered_by_subnet"` // banned subnets that contain it

	// Evidence is, per jail, the last ban the database remembers with the
	// log lines that caused it.
	Evidence []f2b.Evidence `json:"evidence"`

	History      []f2b.Ban   `json:"history"` // its bans in the log, newest first
	HistorySince *time.Time  `json:"history_since,omitempty"`
	Events       []f2b.Event `json:"events"` // all the log says about it, newest first
	Attempts     int         `json:"attempts"`
	FirstSeen    *time.Time  `json:"first_seen,omitempty"`
	LastSeen     *time.Time  `json:"last_seen,omitempty"`

	Subnet     string   `json:"subnet,omitempty"`     // its /24
	Neighbours []string `json:"neighbours,omitempty"` // other banned addresses of the /24

	hasLog      bool
	historyErr  error
	evidenceErr error
}

func lookUp(be f2b.Backend, t target, jail string) (*lookup, error) {
	active, err := be.Active()
	if err != nil {
		return nil, err
	}
	return buildLookup(be, active, nil, t, jail), nil
}

// buildLookup gathers what is known about the target from the given bans in
// force and the backend. events is the whole fail2ban log if the caller has
// it at hand; nil makes buildLookup read it.
func buildLookup(be f2b.Backend, active []f2b.Ban, events []f2b.Event, t target, jail string) *lookup {
	res := &lookup{
		Target: t.text, Country: countryOf(be, t.text), hasLog: be.HasLog(),
		Exact: []f2b.Ban{}, Covered: []f2b.Ban{}, Evidence: []f2b.Evidence{}, History: []f2b.Ban{}, Events: []f2b.Event{},
	}
	if db := geoOf(be); db != nil {
		res.CountryName = db.Name(res.Country)
	}

	// Bans in force, and the banned neighbours of an IPv4 address.
	var subnet netip.Prefix
	if t.addr.IsValid() && t.addr.Is4() {
		subnet, _ = t.addr.Prefix(24)
		res.Subnet = subnet.String()
	}
	near := map[string]bool{}
	for _, b := range active {
		if subnet.IsValid() {
			if a, err := netip.ParseAddr(b.IP); err == nil && a.Unmap() != t.addr && subnet.Contains(a.Unmap()) {
				near[b.IP] = true
			}
		}
		if jail != "" && b.Jail != jail {
			continue
		}
		switch exact, covered := t.match(b.IP); {
		case exact:
			res.Exact = append(res.Exact, b)
		case covered:
			res.Covered = append(res.Covered, b)
		}
	}
	byTimeDesc(res.Exact)
	byTimeDesc(res.Covered)
	for ip := range near {
		res.Neighbours = append(res.Neighbours, ip)
	}
	sort.Slice(res.Neighbours, func(i, j int) bool {
		a, _ := netip.ParseAddr(res.Neighbours[i])
		b, _ := netip.ParseAddr(res.Neighbours[j])
		return a.Less(b)
	})

	// Why: the log lines the database kept.
	if evidence, err := be.Evidence(t.text); err != nil {
		res.evidenceErr = err
	} else {
		for _, e := range evidence {
			if jail == "" || e.Jail == jail {
				res.Evidence = append(res.Evidence, e)
			}
		}
	}

	// The fail2ban log.
	if events == nil {
		var err error
		if events, err = be.Events(time.Time{}); err != nil {
			res.historyErr = err
			return res
		}
	}
	for i := len(events) - 1; i >= 0; i-- {
		e := events[i]
		if e.IP == "" || (jail != "" && e.Jail != jail) {
			continue
		}
		if exact, covered := t.match(e.IP); !exact && !covered {
			continue
		}
		res.Events = append(res.Events, e)
		at := e.Time
		if res.LastSeen == nil {
			res.LastSeen = &at
		}
		res.FirstSeen = &at
		switch e.Kind {
		case f2b.Found:
			res.Attempts++
		case f2b.Banned:
			res.History = append(res.History, f2b.Ban{Jail: e.Jail, IP: e.IP, Time: e.Time, Country: e.Country})
		}
	}
	if start, ok := be.HistoryStart(); ok {
		res.HistorySince = &start
	}
	return res
}

// eventLabel says in words what a log event is.
func eventLabel(e f2b.Event) string {
	switch e.Kind {
	case f2b.Found:
		return eventLabelFound
	case f2b.Banned:
		return "BAN"
	case f2b.Unbanned:
		return "unban"
	case f2b.Restored:
		return "ban restored"
	case f2b.Increased:
		return strings.TrimSpace("ban extended " + e.Text)
	case f2b.AlreadyBanned:
		return "attempt while banned"
	case f2b.Rollover:
		return "log rotated"
	case f2b.TimingWarning:
		return "warning: " + e.Text
	case f2b.LogError:
		return "ERROR: " + e.Text
	}
	return string(e.Kind)
}

// render writes the lookup as text. A width above 0 wraps the long lines to it,
// for the TUI; 0 leaves the wrapping to the terminal.
func (l *lookup) render(w io.Writer, m markup, now time.Time, width int) {
	// heading and para write a heading or a plain line, wrapped to the width.
	heading := func(format string, args ...any) {
		text := fmt.Sprintf(format, args...)
		if width <= 0 {
			m.heading(w, "%s", text)
			return
		}
		for _, line := range wrap(text, width) {
			fmt.Fprintf(w, "%s%s%s\n", m.head, m.esc(line), m.off)
		}
		fmt.Fprintln(w)
	}
	para := func(text string) {
		lines := []string{text}
		if width > 0 {
			lines = wrap(text, width)
		}
		for _, line := range lines {
			fmt.Fprintln(w, m.esc(line))
		}
	}

	who := l.Target
	switch {
	case l.Country != "" && l.CountryName != "":
		who = fmt.Sprintf("%s (%s, %s)", l.Target, l.Country, l.CountryName)
	case l.Country != "":
		who = withCountry(l.Target, l.Country)
	}
	if len(l.Exact) == 0 {
		para(who + " is not banned in any jail.")
	} else {
		heading("%s is banned in %d jail(s):", who, len(l.Exact))
		writeBans(w, m, l.Exact, now)
	}
	if len(l.Covered) > 0 {
		fmt.Fprintln(w)
		heading("%s is inside %d banned subnet(s):", l.Target, len(l.Covered))
		writeBans(w, m, l.Covered, now)
	}

	// Why it was banned.
	for _, e := range l.Evidence {
		fmt.Fprintln(w)
		what := fmt.Sprintf("Why %s banned it on %s", e.Jail, fmtTime(e.Time))
		var facts []string
		if e.Count > 0 {
			facts = append(facts, fmt.Sprintf("ban #%d", e.Count))
		}
		switch {
		case e.BanTime < 0:
			facts = append(facts, "permanent")
		case e.BanTime > 0:
			facts = append(facts, "for "+fmtDuration(time.Duration(e.BanTime)*time.Second))
		}
		if e.Failures > 0 {
			facts = append(facts, fmt.Sprintf("%d failures", e.Failures))
		}
		if len(facts) > 0 {
			what += " (" + strings.Join(facts, ", ") + ")"
		}
		heading("%s:", what)
		if len(e.Lines) == 0 {
			fmt.Fprintln(w, "  the database kept no log lines for this ban")
		}
		for i, line := range e.Lines {
			if i == evidenceLines {
				fmt.Fprintf(w, "  ... and %d more line(s)\n", len(e.Lines)-i)
				break
			}
			line = cut(strings.TrimSpace(line), evidenceWidth)
			if width <= 0 {
				fmt.Fprintf(w, "  %s\n", m.esc(line))
				continue
			}
			// A wrapped log line keeps its continuation indented under it.
			for _, part := range wrapIndent(line, width, 2, 4) {
				fmt.Fprintln(w, m.esc(part))
			}
		}
	}
	if l.evidenceErr != nil {
		fmt.Fprintf(w, "\n%sThe reason of the ban is not available: %s%s\n", m.note, m.esc(l.evidenceErr.Error()), m.off)
	}

	// What the log says.
	since := ""
	if l.HistorySince != nil {
		since = " since " + l.HistorySince.Local().Format("2006-01-02 15:04")
	}
	fmt.Fprintln(w)
	switch {
	case l.historyErr != nil:
		fmt.Fprintf(w, "%sNo history: %s%s\n", m.note, m.esc(l.historyErr.Error()), m.off)
	case len(l.Events) == 0:
		para(fmt.Sprintf("Nothing about %s in the fail2ban log%s.", l.Target, since))
	case !l.hasLog:
		heading("Ban history%s, %d ban(s):", since, len(l.History))
		writeHistory(w, m, l.History)
	default:
		heading("In the fail2ban log%s: %d attempt(s), %d ban(s), first seen %s, last seen %s",
			since, l.Attempts, len(l.History), fmtTime(*l.FirstSeen), fmtTime(*l.LastSeen))
		var rows []string
		for i, e := range l.Events {
			if i == dossierEvents {
				break
			}
			rows = append(rows, fmt.Sprintf("%s\t%s\t%s", fmtTime(e.Time), e.Jail, eventLabel(e)))
		}
		writeTable(w, m, "TIME\tJAIL\tEVENT", rows)
		if n := len(l.Events) - dossierEvents; n > 0 {
			fmt.Fprintf(w, "... and %d earlier event(s)\n", n)
		}
	}

	if len(l.Neighbours) > 0 {
		fmt.Fprintln(w)
		heading("%d other banned address(es) in %s:", len(l.Neighbours), l.Subnet)
		shown := l.Neighbours
		rest := ""
		if len(shown) > dossierNearby {
			rest = fmt.Sprintf(" ... and %d more", len(shown)-dossierNearby)
			shown = shown[:dossierNearby]
		}
		para(strings.Join(shown, "  ") + rest)
	}
}
