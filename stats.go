// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/m4gur4/gof2b/internal/f2b"
)

// periods are the look-back windows of the statistics, shortest first.
var periods = []struct {
	Label string
	Span  time.Duration
}{
	{"1h", time.Hour},
	{"2h", 2 * time.Hour},
	{"6h", 6 * time.Hour},
	{"24h", 24 * time.Hour},
	{"48h", 48 * time.Hour},
}

const (
	hourlyBuckets = 48 // hours kept in the report
	textHours     = 24 // hours drawn in the terminal
	topIPCount    = 10
	barWidth      = 40
)

type jailStats struct {
	Jail string         `json:"jail"`
	Bans map[string]int `json:"bans"` // by period label
}

type hourStats struct {
	Start time.Time      `json:"start"`
	Bans  int            `json:"bans"`
	Jails map[string]int `json:"jails,omitempty"` // bans by jail
}

type ipStats struct {
	IP      string    `json:"ip"`
	Country string    `json:"country,omitempty"`
	Bans    int       `json:"bans"`
	Jails   []string  `json:"jails"`
	LastBan time.Time `json:"last_ban"`
}

// report is the statistics of the bans of the longest period. The TUI and the
// HTML report can be built on the same structure.
type report struct {
	Generated    time.Time      `json:"generated"`
	Source       string         `json:"source"`
	GeoIP        string         `json:"geoip,omitempty"` // the country database
	HistoryStart *time.Time     `json:"history_start,omitempty"`
	Periods      []string       `json:"periods"`
	Jails        []jailStats    `json:"jails"`
	Total        map[string]int `json:"total"`
	UniqueIPs    map[string]int `json:"unique_ips"`
	Hourly       []hourStats    `json:"hourly"`
	TopIPs       []ipStats      `json:"top_ips"`
	// Countries are the bans by country, most bans first; only with a GeoIP
	// database.
	Countries []countryStats `json:"countries,omitempty"`
}

func buildReport(be f2b.Backend, now time.Time) (*report, error) {
	longest := periods[len(periods)-1]
	history, err := be.History(now.Add(-longest.Span))
	if err != nil {
		return nil, err
	}
	rep := &report{Generated: now, Source: be.Source(), GeoIP: geoNote(be), Total: map[string]int{}, UniqueIPs: map[string]int{}}
	if start, ok := be.HistoryStart(); ok {
		rep.HistoryStart = &start
	}
	for _, p := range periods {
		rep.Periods = append(rep.Periods, p.Label)
		rep.Total[p.Label] = 0
		rep.UniqueIPs[p.Label] = 0
	}

	perJail := map[string]map[string]int{}
	addJail := func(name string) {
		if perJail[name] == nil {
			perJail[name] = map[string]int{}
			for _, p := range periods {
				perJail[name][p.Label] = 0
			}
		}
	}
	if jails, err := be.Jails(); err == nil {
		for _, j := range jails {
			addJail(j)
		}
	}

	// Hour buckets are aligned to the clock; the last one is the hour in progress.
	firstHour := now.Truncate(time.Hour).Add(-(hourlyBuckets - 1) * time.Hour)
	rep.Hourly = make([]hourStats, hourlyBuckets)
	for i := range rep.Hourly {
		rep.Hourly[i].Start = firstHour.Add(time.Duration(i) * time.Hour)
	}

	uniq := map[string]map[string]bool{}
	for _, p := range periods {
		uniq[p.Label] = map[string]bool{}
	}
	type ipAgg struct {
		bans    int
		country string
		jails   map[string]bool
		last    time.Time
	}
	ips := map[string]*ipAgg{}
	countries := newCountryAgg(geoOf(be))

	for _, b := range history {
		if b.Time.After(now) {
			continue
		}
		age := now.Sub(b.Time)
		addJail(b.Jail)
		for _, p := range periods {
			if age <= p.Span {
				perJail[b.Jail][p.Label]++
				rep.Total[p.Label]++
				uniq[p.Label][b.IP] = true
			}
		}
		if i := int(b.Time.Sub(firstHour) / time.Hour); !b.Time.Before(firstHour) && i < hourlyBuckets {
			h := &rep.Hourly[i]
			h.Bans++
			if h.Jails == nil {
				h.Jails = map[string]int{}
			}
			h.Jails[b.Jail]++
		}
		countries.add(b, age)
		a := ips[b.IP]
		if a == nil {
			a = &ipAgg{jails: map[string]bool{}}
			ips[b.IP] = a
		}
		a.bans++
		a.country = b.Country
		a.jails[b.Jail] = true
		if b.Time.After(a.last) {
			a.last = b.Time
		}
	}

	for _, p := range periods {
		rep.UniqueIPs[p.Label] = len(uniq[p.Label])
	}
	for name, bans := range perJail {
		rep.Jails = append(rep.Jails, jailStats{Jail: name, Bans: bans})
	}
	sort.Slice(rep.Jails, func(i, j int) bool {
		a, b := rep.Jails[i], rep.Jails[j]
		if a.Bans[longest.Label] != b.Bans[longest.Label] {
			return a.Bans[longest.Label] > b.Bans[longest.Label]
		}
		return a.Jail < b.Jail
	})

	rep.Countries = countries.result()
	rep.TopIPs = []ipStats{}
	for ip, a := range ips {
		if a.bans < 2 {
			continue // an IP banned once is not a repeat offender
		}
		jails := make([]string, 0, len(a.jails))
		for j := range a.jails {
			jails = append(jails, j)
		}
		sort.Strings(jails)
		rep.TopIPs = append(rep.TopIPs, ipStats{IP: ip, Country: a.country, Bans: a.bans, Jails: jails, LastBan: a.last})
	}
	sort.Slice(rep.TopIPs, func(i, j int) bool {
		a, b := rep.TopIPs[i], rep.TopIPs[j]
		if a.Bans != b.Bans {
			return a.Bans > b.Bans
		}
		if !a.LastBan.Equal(b.LastBan) {
			return a.LastBan.After(b.LastBan)
		}
		return a.IP < b.IP
	})
	if len(rep.TopIPs) > topIPCount {
		rep.TopIPs = rep.TopIPs[:topIPCount]
	}
	return rep, nil
}

// render writes the whole report as text.
func (rep *report) render(w io.Writer, m markup) {
	rep.renderPeriods(w, m)
	fmt.Fprintln(w)
	if rep.renderCountries(w, m) {
		fmt.Fprintln(w)
	}
	rep.renderHourly(w, m)
	fmt.Fprintln(w)
	rep.renderRepeated(w, m)
}

// renderPeriods writes where the data comes from and the bans per period.
func (rep *report) renderPeriods(w io.Writer, m markup) {
	longest := periods[len(periods)-1]
	fmt.Fprintf(w, "fail2ban bans as of %s\n", fmtTime(rep.Generated))
	fmt.Fprintf(w, "source: %s\n", m.esc(rep.Source))
	if rep.GeoIP != "" {
		fmt.Fprintf(w, "countries: %s\n", m.esc(rep.GeoIP))
	}
	if s := rep.HistoryStart; s != nil && s.After(rep.Generated.Add(-longest.Span)) {
		fmt.Fprintf(w, "%sNOTE: the history only goes back to %s, longer periods are incomplete%s\n", m.note, fmtTime(*s), m.off)
	}

	fmt.Fprintln(w)
	m.heading(w, "BANS PER PERIOD")
	row := func(name string, counts map[string]int) numRow {
		r := numRow{name: name}
		for _, p := range periods {
			r.cells = append(r.cells, fmt.Sprint(counts[p.Label]))
		}
		return r
	}
	var rows []numRow
	for _, j := range rep.Jails {
		rows = append(rows, row(j.Jail, j.Bans))
	}
	rows = append(rows, row("TOTAL", rep.Total), row("unique IPs", rep.UniqueIPs))
	writeNumTable(w, m, append([]string{"JAIL"}, rep.Periods...), rows)
}

// renderHourly writes the bar chart of the bans per hour.
func (rep *report) renderHourly(w io.Writer, m markup) {
	hours := rep.Hourly
	if len(hours) > textHours {
		hours = hours[len(hours)-textHours:]
	}
	m.heading(w, "BANS PER HOUR, LAST %d HOURS", len(hours))
	peak := 0
	for _, h := range hours {
		if h.Bans > peak {
			peak = h.Bans
		}
	}
	for _, h := range hours {
		bar := 0
		if peak > 0 {
			bar = h.Bans * barWidth / peak
			if bar == 0 && h.Bans > 0 {
				bar = 1
			}
		}
		fmt.Fprintf(w, "%s  %s%s%s%s %d\n", h.Start.Local().Format("Jan 02 15:04"),
			m.bar, strings.Repeat(m.barChar, bar), m.off, strings.Repeat(" ", barWidth-bar), h.Bans)
	}
}

// renderRepeated writes the addresses banned more than once.
func (rep *report) renderRepeated(w io.Writer, m markup) {
	m.heading(w, "REPEATEDLY BANNED IPs, LAST %s", strings.ToUpper(periods[len(periods)-1].Label))
	if len(rep.TopIPs) == 0 {
		fmt.Fprintln(w, "none")
		return
	}
	geo := false
	for _, ip := range rep.TopIPs {
		geo = geo || ip.Country != ""
	}
	rows := make([]string, len(rep.TopIPs))
	for i, ip := range rep.TopIPs {
		addr := ip.IP
		if geo {
			addr += "\t" + orDash(ip.Country)
		}
		rows[i] = fmt.Sprintf("%s\t%d\t%s\t%s", addr, ip.Bans, fmtTime(ip.LastBan), strings.Join(ip.Jails, ", "))
	}
	header := "IP\tBANS\tLAST BAN\tJAILS"
	if geo {
		header = "IP\tCC\tBANS\tLAST BAN\tJAILS"
	}
	writeTable(w, m, header, rows)
}

func cmdStats(args []string) error {
	var o opts
	fs := newFlags("stats", &o)
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return fmt.Errorf("%w: stats takes no arguments, got %q", errUsage, rest[0])
	}
	be, clock, err := o.open(warnToStderr)
	if err != nil {
		return err
	}
	defer be.Close()
	rep, err := buildReport(be, clock())
	if err != nil {
		return err
	}
	if o.json {
		return printJSON(rep)
	}
	rep.render(os.Stdout, plainMarkup)
	return nil
}
