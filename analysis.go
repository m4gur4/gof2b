// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/m4gur4/gof2b/internal/f2b"
)

const (
	banGrace       = time.Minute // attempts this soon after a ban were already on their way
	topAttackers   = 10
	topOffenders   = 10
	topSubnets     = 15
	subnetMinAddrs = 4 // banned addresses that make a /24 worth showing
)

// analysis is the deeper statistics: attempts, how well the bans work,
// repeat offenders, subnets.
type analysis struct {
	Generated time.Time  `json:"generated"`
	Since     *time.Time `json:"since,omitempty"` // start of the log analysed
	HasLog    bool       `json:"has_log"`
	// Reread counts the attempts left out as old log lines that a jail read
	// again at log rotation.
	Reread int     `json:"reread_attempts,omitempty"`
	Tables []table `json:"tables"`
}

// loadAnalysis reads everything the analysis needs from the backend.
func loadAnalysis(be f2b.Backend, now time.Time) (*analysis, error) {
	active, err := be.Active()
	if err != nil {
		return nil, err
	}
	events, err := be.Events(time.Time{})
	if err != nil {
		return nil, err
	}
	return buildAnalysis(events, active, be.HasLog(), now), nil
}

func buildAnalysis(events []f2b.Event, active []f2b.Ban, hasLog bool, now time.Time) *analysis {
	a := &analysis{Generated: now, HasLog: hasLog}
	if len(events) > 0 {
		a.Since = &events[0].Time
	}
	if hasLog {
		events, a.Reread = withoutBursts(events, findBursts(events))
		a.Tables = append(a.Tables, attemptTables(events, active, now)...)
		a.Tables = append(a.Tables, effectivenessTable(events))
	} else {
		a.Tables = append(a.Tables, table{
			Title: "Attempts and ban effectiveness",
			Empty: "Not available: this needs the fail2ban log, and fail2ban does not write one gof2b can read.",
		})
	}
	a.Tables = append(a.Tables, offenderTables(active, now)...)
	a.Tables = append(a.Tables, subnetTable(active))
	return a
}

func (a *analysis) render(w io.Writer, m markup) {
	fmt.Fprintf(w, "fail2ban analysis as of %s\n", fmtTime(a.Generated))
	if a.Since != nil && a.HasLog {
		fmt.Fprintf(w, "log analysed since %s (%s)\n", fmtTime(*a.Since), fmtDuration(a.Generated.Sub(*a.Since)))
	}
	if a.Reread > 0 {
		fmt.Fprintf(w, "%sNOTE: %d attempts logged right after log rotation are left out: old lines read again, see gof2b doctor%s\n", m.note, a.Reread, m.off)
	}
	fmt.Fprintln(w)
	renderTables(w, m, a.Tables)
}

type jailIP struct{ jail, ip string }

// attemptTables counts the failures the filters found: per jail, and the
// busiest addresses that are not banned yet.
func attemptTables(events []f2b.Event, active []f2b.Ban, now time.Time) []table {
	spans := []struct {
		label string
		d     time.Duration
	}{{"1h", time.Hour}, {"24h", 24 * time.Hour}, {"48h", 48 * time.Hour}}

	type jailAgg struct {
		attempts []int // by span, then the whole log
		bans     int
		ips      map[string]bool
	}
	jails := map[string]*jailAgg{}
	get := func(name string) *jailAgg {
		j := jails[name]
		if j == nil {
			j = &jailAgg{attempts: make([]int, len(spans)+1), ips: map[string]bool{}}
			jails[name] = j
		}
		return j
	}
	type ipAgg struct {
		n       int
		last    time.Time
		country string
	}
	recent := map[jailIP]*ipAgg{} // attempts of the last 24 hours

	for _, e := range events {
		switch e.Kind {
		case f2b.Found:
			j := get(e.Jail)
			age := now.Sub(e.Time)
			for i, s := range spans {
				if age <= s.d {
					j.attempts[i]++
				}
			}
			j.attempts[len(spans)]++
			j.ips[e.IP] = true
			if age <= 24*time.Hour {
				k := jailIP{e.Jail, e.IP}
				a := recent[k]
				if a == nil {
					a = &ipAgg{country: e.Country}
					recent[k] = a
				}
				a.n++
				a.last = e.Time
			}
		case f2b.Banned:
			get(e.Jail).bans++
		}
	}

	names := make([]string, 0, len(jails))
	for n := range jails {
		names = append(names, n)
	}
	sort.Slice(names, func(i, k int) bool {
		a, b := jails[names[i]], jails[names[k]]
		if a.attempts[len(spans)] != b.attempts[len(spans)] {
			return a.attempts[len(spans)] > b.attempts[len(spans)]
		}
		return names[i] < names[k]
	})
	perJail := table{
		Title: "Attempts by jail",
		Note:  "An attempt is one failure a jail's filter found in its log. TOTAL covers the whole log.",
		Cols:  []column{col("JAIL")},
		Empty: "No attempts in the log.",
	}
	for _, s := range spans {
		perJail.Cols = append(perJail.Cols, num(s.label))
	}
	perJail.Cols = append(perJail.Cols, num("TOTAL"), num("ADDRESSES"), num("BANS"), num("ATTEMPTS PER BAN"))
	for _, n := range names {
		j := jails[n]
		row := []string{n}
		for _, c := range j.attempts {
			row = append(row, fmt.Sprint(c))
		}
		perBan := "-"
		if j.bans > 0 {
			perBan = fmt.Sprintf("%.1f", float64(j.attempts[len(spans)])/float64(j.bans))
		}
		perJail.Rows = append(perJail.Rows, append(row, fmt.Sprint(len(j.ips)), fmt.Sprint(j.bans), perBan))
	}

	// The busiest addresses of the last day that no jail holds banned.
	banned := map[jailIP]bool{}
	for _, b := range active {
		banned[jailIP{b.Jail, b.IP}] = true
	}
	type attacker struct {
		jailIP
		*ipAgg
	}
	var list []attacker
	geo := false
	for k, a := range recent {
		if a.n >= 2 && !banned[k] {
			list = append(list, attacker{k, a})
			geo = geo || a.country != ""
		}
	}
	sort.Slice(list, func(i, k int) bool {
		if list[i].n != list[k].n {
			return list[i].n > list[k].n
		}
		if !list[i].last.Equal(list[k].last) {
			return list[i].last.After(list[k].last)
		}
		return list[i].ip < list[k].ip
	})
	free := table{
		Title: "Most attempts, not banned",
		Note:  "Addresses with the most attempts in the last 24 hours that are not banned in that jail now.",
		Cols:  []column{col("IP")},
		Empty: "None: every address with repeated attempts in the last 24 hours is banned.",
	}
	if geo {
		free.Cols = append(free.Cols, col("CC"))
	}
	free.Cols = append(free.Cols, col("JAIL"), num("ATTEMPTS"), col("LAST ATTEMPT"))
	for i, a := range list {
		if i == topAttackers {
			break
		}
		row := []string{a.ip}
		if geo {
			row = append(row, orDash(a.country))
		}
		free.Rows = append(free.Rows, append(row, a.jail, fmt.Sprint(a.n), fmtTime(a.last)))
	}
	return []table{perJail, free}
}

// effectivenessTable tells, for the bans in the log, what the address did
// next: kept producing failures while banned, came back after the ban ended,
// or was not seen again.
func effectivenessTable(events []f2b.Event) table {
	type ban struct {
		start  time.Time
		ended  bool
		during int // failures while banned
		after  int // failures after the ban ended
	}
	type state struct {
		bans []*ban
	}
	states := map[jailIP]*state{}
	for _, e := range events {
		if e.IP == "" {
			continue
		}
		k := jailIP{e.Jail, e.IP}
		s := states[k]
		switch e.Kind {
		case f2b.Banned:
			if s == nil {
				s = &state{}
				states[k] = s
			}
			if n := len(s.bans); n > 0 {
				s.bans[n-1].ended = true // a new ban: the previous one is over
			}
			s.bans = append(s.bans, &ban{start: e.Time})
		case f2b.Unbanned:
			if s != nil && len(s.bans) > 0 {
				s.bans[len(s.bans)-1].ended = true
			}
		case f2b.Found, f2b.AlreadyBanned:
			if s == nil || len(s.bans) == 0 {
				continue
			}
			b := s.bans[len(s.bans)-1]
			switch {
			case b.ended:
				b.after++
			case e.Time.Sub(b.start) > banGrace:
				b.during++
			}
		}
	}

	type agg struct{ bans, during, after, gone int }
	jails := map[string]*agg{}
	total := &agg{}
	for k, s := range states {
		j := jails[k.jail]
		if j == nil {
			j = &agg{}
			jails[k.jail] = j
		}
		for _, b := range s.bans {
			for _, a := range []*agg{j, total} {
				a.bans++
				switch {
				case b.during > 0:
					a.during++
				case b.after > 0:
					a.after++
				default:
					a.gone++
				}
			}
		}
	}
	names := make([]string, 0, len(jails))
	for n := range jails {
		names = append(names, n)
	}
	sort.Slice(names, func(i, k int) bool {
		if jails[names[i]].bans != jails[names[k]].bans {
			return jails[names[i]].bans > jails[names[k]].bans
		}
		return names[i] < names[k]
	})
	t := table{
		Title: "What bans achieve",
		Note: "For every ban in the log: KEPT TRYING - failures were logged more than a minute into the ban, so it did not block the address; " +
			"CAME BACK - new failures after the ban ended; NOT SEEN AGAIN - nothing more from the address.",
		Cols:  []column{col("JAIL"), num("BANS"), num("KEPT TRYING"), num("CAME BACK"), num("NOT SEEN AGAIN")},
		Empty: "No bans in the log.",
	}
	row := func(name string, a *agg) []string {
		return []string{name, fmt.Sprint(a.bans), countShare(a.during, a.bans), countShare(a.after, a.bans), countShare(a.gone, a.bans)}
	}
	for _, n := range names {
		t.Rows = append(t.Rows, row(n, jails[n]))
	}
	if len(names) > 1 {
		t.Rows = append(t.Rows, row("all jails", total))
		t.Foot = 1
	}
	return t
}

// offenderTables show how many of the banned addresses are repeat offenders,
// and the ones banned most often.
func offenderTables(active []f2b.Ban, now time.Time) []table {
	buckets := []struct {
		label    string
		from, to int
	}{{"1 (first ban)", 1, 1}, {"2", 2, 2}, {"3", 3, 3}, {"4", 4, 4}, {"5 or more", 5, 1 << 30}, {"unknown", 0, 0}}
	counts := make([]int, len(buckets))
	known := false
	for _, b := range active {
		for i, k := range buckets {
			if b.Count >= k.from && b.Count <= k.to {
				counts[i]++
			}
		}
		known = known || b.Count > 0
	}
	dist := table{
		Title: "Bans in force by number of bans",
		Note:  "How many times fail2ban has banned each address that is banned now. Longer bans for repeat offenders need bantime.increment.",
		Cols:  []column{col("TIMES BANNED"), num("BANS IN FORCE"), num("SHARE")},
		Empty: "Nothing is banned.",
	}
	if len(active) > 0 && !known {
		dist.Empty = "Unknown: the fail2ban database does not record how many times an address was banned."
	} else {
		for i, k := range buckets {
			if counts[i] > 0 || k.from > 0 && k.from < 5 {
				dist.Rows = append(dist.Rows, []string{k.label, fmt.Sprint(counts[i]), share(counts[i], len(active))})
			}
		}
		if len(active) == 0 {
			dist.Rows = nil
		}
	}

	repeat := make([]f2b.Ban, 0)
	geo := false
	for _, b := range active {
		if b.Count >= 2 {
			repeat = append(repeat, b)
			geo = geo || b.Country != ""
		}
	}
	sort.SliceStable(repeat, func(i, k int) bool {
		if repeat[i].Count != repeat[k].Count {
			return repeat[i].Count > repeat[k].Count
		}
		return repeat[i].Time.After(repeat[k].Time)
	})
	top := table{
		Title: "Most often banned",
		Note:  "The addresses banned now that have been banned the most times.",
		Cols:  []column{col("IP")},
		Empty: "None of the banned addresses has been banned before.",
	}
	if geo {
		top.Cols = append(top.Cols, col("CC"))
	}
	top.Cols = append(top.Cols, col("JAIL"), num("TIMES BANNED"), col("BANNED AT"), num("LENGTH"), col("EXPIRES"))
	for i, b := range repeat {
		if i == topOffenders {
			break
		}
		row := []string{b.IP}
		if geo {
			row = append(row, orDash(b.Country))
		}
		length := "-"
		switch {
		case b.BanTime < 0:
			length = "permanent"
		case b.BanTime > 0:
			length = fmtDuration(time.Duration(b.BanTime) * time.Second)
		}
		top.Rows = append(top.Rows, append(row, b.Jail, fmt.Sprint(b.Count), fmtTime(b.Time), length, fmtExpiry(b, now)))
	}
	return []table{dist, top}
}

// subnetTable groups the banned IPv4 addresses by /24: many addresses of one
// subnet usually belong to one operator and can be banned as one entry.
func subnetTable(active []f2b.Ban) table {
	type agg struct {
		ips     map[string]bool
		jails   map[string]bool
		country string
		whole   map[string]bool // jails that ban the subnet as a whole
	}
	subnets := map[netip.Prefix]*agg{}
	get := func(p netip.Prefix) *agg {
		a := subnets[p]
		if a == nil {
			a = &agg{ips: map[string]bool{}, jails: map[string]bool{}, whole: map[string]bool{}}
			subnets[p] = a
		}
		return a
	}
	for _, b := range active {
		if addr, err := netip.ParseAddr(b.IP); err == nil {
			if addr = addr.Unmap(); !addr.Is4() {
				continue
			}
			p, _ := addr.Prefix(24)
			a := get(p)
			a.ips[b.IP] = true
			a.jails[b.Jail] = true
			if a.country == "" {
				a.country = b.Country
			}
		} else if p, err := netip.ParsePrefix(b.IP); err == nil && p.Addr().Is4() && p.Bits() <= 24 {
			// A subnet banned as a whole covers its /24 blocks; mark the
			// one it starts at, which is the block itself for a /24.
			if p.Bits() == 24 {
				get(p.Masked()).whole[b.Jail] = true
			}
		}
	}
	var list []netip.Prefix
	geo := false
	for p, a := range subnets {
		if len(a.ips) >= subnetMinAddrs {
			list = append(list, p)
			geo = geo || a.country != ""
		}
	}
	sort.Slice(list, func(i, k int) bool {
		a, b := subnets[list[i]], subnets[list[k]]
		if len(a.ips) != len(b.ips) {
			return len(a.ips) > len(b.ips)
		}
		return list[i].Addr().Less(list[k].Addr())
	})
	t := table{
		Title: "Banned addresses by subnet",
		Note: fmt.Sprintf("/24 subnets with %d or more banned addresses. A whole subnet can be banned as one entry: "+
			"fail2ban-client set <jail> banip <subnet>.", subnetMinAddrs),
		Cols:  []column{col("SUBNET")},
		Empty: fmt.Sprintf("No /24 subnet has %d or more banned addresses.", subnetMinAddrs),
	}
	if geo {
		t.Cols = append(t.Cols, col("CC"))
	}
	t.Cols = append(t.Cols, num("BANNED"), num("OF 256"), col("JAILS"))
	for i, p := range list {
		if i == topSubnets {
			t.Note += fmt.Sprintf(" Showing %d of %d.", topSubnets, len(list))
			break
		}
		a := subnets[p]
		jails := make([]string, 0, len(a.jails))
		for j := range a.jails {
			jails = append(jails, j)
		}
		sort.Strings(jails)
		where := strings.Join(jails, ", ")
		if len(a.whole) > 0 {
			whole := make([]string, 0, len(a.whole))
			for j := range a.whole {
				whole = append(whole, j)
			}
			sort.Strings(whole)
			where += "; whole subnet banned in " + strings.Join(whole, ", ")
		}
		row := []string{p.String()}
		if geo {
			row = append(row, orDash(a.country))
		}
		t.Rows = append(t.Rows, append(row, fmt.Sprint(len(a.ips)), share(len(a.ips), 256), where))
	}
	return t
}

func cmdAnalyze(args []string) error {
	var o opts
	fs := newFlags("analyze", &o)
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return fmt.Errorf("%w: analyze takes no arguments, got %q", errUsage, rest[0])
	}
	be, clock, err := o.open(warnToStderr)
	if err != nil {
		return err
	}
	defer be.Close()
	a, err := loadAnalysis(be, clock())
	if err != nil {
		return err
	}
	if o.json {
		return printJSON(a)
	}
	a.render(os.Stdout, plainMarkup)
	return nil
}
