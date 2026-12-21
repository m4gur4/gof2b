// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/m4gur4/gof2b/internal/f2b"
	"github.com/m4gur4/gof2b/internal/geo"
)

const (
	tableCountries  = 15 // countries listed by name; the rest are summed up
	matrixCountries = 8  // countries given a column in the jail table
	nameWidthMax    = 22 // country names are cut to this
)

// countryStats is the bans of one country. Country is "" for the addresses
// the database does not know.
type countryStats struct {
	Country   string         `json:"country"`
	Name      string         `json:"name,omitempty"`
	Bans      map[string]int `json:"bans"`       // by period label
	UniqueIPs int            `json:"unique_ips"` // in the longest period
	Jails     map[string]int `json:"jails"`      // bans in the longest period, by jail
}

// countryAgg counts the bans by country while the report is built.
type countryAgg struct {
	db  *geo.DB
	by  map[string]*countryStats
	ips map[string]map[string]bool
}

func newCountryAgg(db *geo.DB) *countryAgg {
	return &countryAgg{db: db, by: map[string]*countryStats{}, ips: map[string]map[string]bool{}}
}

// add counts one ban, age old. Without a database it does nothing.
func (c *countryAgg) add(b f2b.Ban, age time.Duration) {
	if c.db == nil {
		return
	}
	s := c.by[b.Country]
	if s == nil {
		s = &countryStats{Country: b.Country, Bans: map[string]int{}, Jails: map[string]int{}}
		for _, p := range periods {
			s.Bans[p.Label] = 0
		}
		c.by[b.Country] = s
		c.ips[b.Country] = map[string]bool{}
	}
	for _, p := range periods {
		if age <= p.Span {
			s.Bans[p.Label]++
		}
	}
	s.Jails[b.Jail]++
	c.ips[b.Country][b.IP] = true
}

// result lists the countries, most bans in the longest period first. It is nil
// without a database, and empty when nothing was banned.
func (c *countryAgg) result() []countryStats {
	if c.db == nil {
		return nil
	}
	longest := periods[len(periods)-1].Label
	out := []countryStats{}
	for code, s := range c.by {
		s.UniqueIPs = len(c.ips[code])
		if code != "" {
			s.Name = c.db.Name(code)
		}
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Bans[longest] != b.Bans[longest] {
			return a.Bans[longest] > b.Bans[longest]
		}
		return a.Country < b.Country
	})
	return out
}

// countryView is the country statistics laid out for display, shared by the
// terminal and the HTML report.
type countryView struct {
	Rows []countryRow // the top countries, then the rest summed, then the unknown

	// The jail table: a row per jail, a column per top country, then the
	// others, the unknown and the total.
	Columns   []string // headings: country codes, "other", "??"
	Titles    []string // what each heading means, for the HTML title
	JailRows  []matrixRow
	ColTotals []int
	Total     int
}

type countryRow struct {
	Code, Name string
	Counts     []int // by period
	Share      string
	Kind       string // "", "other" or "unknown"
}

type matrixRow struct {
	Jail   string
	Counts []int
	Total  int
}

// share writes n as a percentage of total: "12%", "<1%".
func share(n, total int) string {
	switch {
	case total == 0 || n == 0:
		return "0%"
	case n*100 < total:
		return "<1%"
	}
	return fmt.Sprintf("%d%%", (n*100+total/2)/total)
}

func cutName(s string) string {
	if r := []rune(s); len(r) > nameWidthMax {
		return string(r[:nameWidthMax-1]) + "…"
	}
	return s
}

// countryView lays out the country statistics; ok is false without a
// database.
func (rep *report) countryView() (v countryView, ok bool) {
	if rep.Countries == nil {
		return v, false
	}
	longest := periods[len(periods)-1].Label
	total := rep.Total[longest]
	counts := func(s countryStats) []int {
		var c []int
		for _, p := range periods {
			c = append(c, s.Bans[p.Label])
		}
		return c
	}

	var known []countryStats
	var unknown *countryStats
	for i := range rep.Countries {
		if rep.Countries[i].Country == "" {
			unknown = &rep.Countries[i]
		} else {
			known = append(known, rep.Countries[i])
		}
	}

	for i, s := range known {
		if i == tableCountries {
			rest := countryRow{Kind: "other", Counts: make([]int, len(periods))}
			for _, o := range known[i:] {
				for k, n := range counts(o) {
					rest.Counts[k] += n
				}
			}
			rest.Name = fmt.Sprintf("%d other countries", len(known)-i)
			rest.Share = share(rest.Counts[len(periods)-1], total)
			v.Rows = append(v.Rows, rest)
			break
		}
		v.Rows = append(v.Rows, countryRow{Code: s.Country, Name: s.Name, Counts: counts(s), Share: share(s.Bans[longest], total)})
	}
	if unknown != nil {
		v.Rows = append(v.Rows, countryRow{Kind: "unknown", Name: "unknown", Counts: counts(*unknown), Share: share(unknown.Bans[longest], total)})
	}

	// The jail table.
	top := known
	if len(top) > matrixCountries {
		top = top[:matrixCountries]
	}
	for _, s := range top {
		v.Columns = append(v.Columns, s.Country)
		v.Titles = append(v.Titles, orDash(s.Name))
	}
	others := len(known) > len(top)
	if others {
		v.Columns = append(v.Columns, "other")
		v.Titles = append(v.Titles, fmt.Sprintf("%d other countries", len(known)-len(top)))
	}
	if unknown != nil {
		v.Columns = append(v.Columns, "??")
		v.Titles = append(v.Titles, "country unknown")
	}
	v.ColTotals = make([]int, len(v.Columns))
	for _, j := range rep.Jails {
		if j.Bans[longest] == 0 {
			continue
		}
		row := matrixRow{Jail: j.Jail, Counts: make([]int, len(v.Columns))}
		for _, s := range rep.Countries {
			n := s.Jails[j.Jail]
			if n == 0 {
				continue
			}
			col := -1
			switch {
			case s.Country == "":
				col = len(v.Columns) - 1
			default:
				for k, t := range top {
					if t.Country == s.Country {
						col = k
					}
				}
				if col < 0 {
					col = len(top) // "other"
				}
			}
			row.Counts[col] += n
			row.Total += n
			v.ColTotals[col] += n
		}
		v.JailRows = append(v.JailRows, row)
		v.Total += row.Total
	}
	return v, true
}

// renderCountries writes the bans by country and the bans by jail and
// country. It writes nothing and returns false without a database.
func (rep *report) renderCountries(w io.Writer, m markup) bool {
	v, ok := rep.countryView()
	if !ok {
		return false
	}
	longest := strings.ToUpper(periods[len(periods)-1].Label)
	m.heading(w, "BANS BY COUNTRY")
	if len(v.Rows) == 0 {
		fmt.Fprintln(w, "none")
		return true
	}
	var rows []numRow
	for _, r := range v.Rows {
		name := r.Name
		if r.Code != "" {
			name = strings.TrimSpace(r.Code + "  " + cutName(r.Name))
		}
		var cells []string
		for _, n := range r.Counts {
			cells = append(cells, fmt.Sprint(n))
		}
		rows = append(rows, numRow{name: name, cells: append(cells, r.Share)})
	}
	writeNumTable(w, m, append(append([]string{"COUNTRY"}, rep.Periods...), "SHARE"), rows)

	fmt.Fprintln(w)
	m.heading(w, "BANS BY JAIL AND COUNTRY, LAST %s", longest)
	if len(v.JailRows) == 0 {
		fmt.Fprintln(w, "none")
		return true
	}
	cell := func(n int) string {
		if n == 0 {
			return "."
		}
		return fmt.Sprint(n)
	}
	rows = nil
	for _, j := range v.JailRows {
		var cells []string
		for _, n := range j.Counts {
			cells = append(cells, cell(n))
		}
		rows = append(rows, numRow{name: j.Jail, cells: append(cells, fmt.Sprint(j.Total))})
	}
	var cells []string
	for _, n := range v.ColTotals {
		cells = append(cells, cell(n))
	}
	rows = append(rows, numRow{name: "all jails", cells: append(cells, fmt.Sprint(v.Total))})
	writeNumTable(w, m, append(append([]string{"JAIL"}, v.Columns...), "TOTAL"), rows)
	return true
}

// numRow is a row of writeNumTable: a name, then numbers or short texts.
type numRow struct {
	name  string
	cells []string
}

// writeNumTable writes names to the left and numbers to the right, each
// column as wide as its widest entry. tabwriter cannot mix the two.
func writeNumTable(w io.Writer, m markup, header []string, rows []numRow) {
	width := make([]int, len(header))
	measure := func(i int, s string) {
		if n := len([]rune(s)); n > width[i] {
			width[i] = n
		}
	}
	for i, h := range header {
		measure(i, h)
	}
	for _, r := range rows {
		measure(0, r.name)
		for i, c := range r.cells {
			measure(i+1, c)
		}
	}
	pad := func(s string, n int, left bool) string {
		gap := strings.Repeat(" ", n-len([]rune(s)))
		if left {
			return s + gap
		}
		return gap + s
	}
	line := pad(header[0], width[0], true)
	for i, h := range header[1:] {
		line += "  " + pad(h, width[i+1], false)
	}
	fmt.Fprintf(w, "%s%s%s\n", m.head, m.esc(strings.TrimRight(line, " ")), m.off)
	for _, r := range rows {
		line := pad(r.name, width[0], true)
		for i, c := range r.cells {
			line += "  " + pad(c, width[i+1], false)
		}
		fmt.Fprintln(w, m.esc(strings.TrimRight(line, " ")))
	}
}
