// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	_ "embed"
	"encoding/hex"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/m4gur4/gof2b/internal/f2b"
)

//go:embed report.html
var reportHTML string

var reportTemplate = template.Must(template.New("report").
	Funcs(template.FuncMap{"num": groupDigits, "heading": columnHeading, "lower": strings.ToLower}).
	Parse(reportHTML))

const (
	defaultReportFile = "gof2b-report.html"
	tooltipJails      = 6 // jails listed in a chart tooltip before the rest is folded

	// noEnd sorts permanent bans after all others; it is exact in JavaScript.
	noEnd = int64(1)<<53 - 1
)

// columnHeading turns a terminal column name into one for the page: JAIL to
// Jail, ATTEMPTS PER BAN to Attempts per ban. Short names and ones with
// digits, such as IP, CC, 24h or OF 256, stay as they are.
func columnHeading(name string) string {
	if len(name) <= 3 || strings.ContainsAny(name, "0123456789#") {
		return name
	}
	return name[:1] + strings.ToLower(name[1:])
}

// groupDigits writes 12345 as 12,345.
func groupDigits(n int) string {
	s := strconv.Itoa(n)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	if neg {
		s = "-" + s
	}
	return s
}

type htmlTile struct{ Label, Value, Extra string }

type htmlHourRow struct {
	Label string
	Bans  int
}

type htmlJail struct {
	Name   string
	Counts []int // by period
}

type htmlBar struct {
	Name     string
	Value    int
	Fraction string // of the longest bar, 0..1
}

type htmlTop struct {
	IP, Country string
	Bans        int
	Last, Jails string
}

type htmlBan struct {
	At, Jail, IP, Length, Expires string
	Country                       string
	Key                           string // sorts addresses numerically
	Start, Seconds, End           int64  // sort keys
}

// chartHour is one bar of the hourly chart, as the page's script reads it.
type chartHour struct {
	Label   string   `json:"l"` // "Dec 21, 00:00 - 01:00"
	Tick    string   `json:"t"` // "00:00"
	Day     string   `json:"d"` // "Dec 21"
	Hour    int      `json:"h"`
	Bans    int      `json:"n"`
	Partial bool     `json:"p"` // the hour in progress
	Jails   [][2]any `json:"j"` // name and bans, most bans first
}

type htmlChart struct {
	Hourly []chartHour `json:"hourly"`
}

// htmlReport is everything the HTML page shows, ready to print.
type htmlReport struct {
	Title, Host, Generated, Source, Note string
	Version                              string // versionLine()
	GeoIP                                string // the country database; empty without one
	Offline                              bool
	Tiles                                []htmlTile
	Chart                                htmlChart
	HourRows                             []htmlHourRow
	Periods                              []string
	Jails                                []htmlJail
	Total, Unique                        []int
	ActiveBars                           []htmlBar
	ActiveTotal, ActiveJails             int
	Top                                  []htmlTop
	TopSpan                              string
	Bans                                 []htmlBan
	JailNames                            []string
	Countries                            *htmlCountries // nil without a GeoIP database
	Analysis                             *analysis      // attempts, what bans achieve, repeat offenders, subnets
	Doctor                               []finding      // the check-up of the setup
	DoctorSummary                        string
	DoctorTrouble                        bool // it found problems or warnings
}

// htmlCountries is the country part of the report.
type htmlCountries struct {
	Rows       []countryRow
	ActiveBars []htmlBar
	Columns    []htmlColumn
	JailRows   []matrixRow
	ColTotals  []int
	Total      int
}

type htmlColumn struct{ Code, Title string }

func buildHTMLReport(be f2b.Backend, now time.Time, offline bool) (*htmlReport, error) {
	active, err := be.Active()
	if err != nil {
		return nil, err
	}
	rep, err := buildReport(be, now)
	if err != nil {
		return nil, err
	}
	longest := periods[len(periods)-1]

	h := &htmlReport{
		Title:     "fail2ban report, " + now.Local().Format("2006-01-02 15:04"),
		Version:   versionLine(),
		Generated: fmtTime(now),
		Source:    rep.Source,
		GeoIP:     rep.GeoIP,
		Offline:   offline,
		Periods:   rep.Periods,
		TopSpan:   longest.Label,
	}
	if !offline {
		h.Host, _ = os.Hostname()
		h.Title = h.Host + ": " + h.Title
	}
	complete := rep.HistoryStart == nil || !rep.HistoryStart.After(now.Add(-longest.Span))
	if !complete {
		h.Note = fmt.Sprintf("The ban history only goes back to %s, so the figures for longer periods are too low.", fmtTime(*rep.HistoryStart))
	}

	// Bans in force.
	byJail := map[string]int{}
	for _, b := range active {
		byJail[b.Jail]++
	}
	h.ActiveTotal, h.ActiveJails = len(active), len(byJail)
	for name := range byJail {
		h.JailNames = append(h.JailNames, name)
	}
	sort.Slice(h.JailNames, func(i, j int) bool {
		a, b := h.JailNames[i], h.JailNames[j]
		if byJail[a] != byJail[b] {
			return byJail[a] > byJail[b]
		}
		return a < b
	})
	for _, name := range h.JailNames {
		h.ActiveBars = append(h.ActiveBars, htmlBar{
			Name:     name,
			Value:    byJail[name],
			Fraction: strconv.FormatFloat(float64(byJail[name])/float64(byJail[h.JailNames[0]]), 'f', 4, 64),
		})
	}
	if v, ok := rep.countryView(); ok {
		h.Countries = countriesForHTML(v, active, geoOf(be))
	}

	// The deeper analysis and the check-up read the whole log.
	if events, err := be.Events(time.Time{}); err == nil {
		h.Analysis = buildAnalysis(events, active, be.HasLog(), now)
		if jails, err := be.JailInfo(); err == nil {
			in := doctorInput{Now: now, Events: events, Active: active, Jails: jails, Info: be.Info(), HasLog: be.HasLog()}
			if db := geoOf(be); db != nil {
				in.GeoBuilt = db.Built()
			}
			h.Doctor = runDoctor(in)
			h.DoctorSummary = doctorSummary(h.Doctor)
			problems, warnings := doctorCounts(h.Doctor)
			h.DoctorTrouble = problems+warnings > 0
		}
	}

	byTimeDesc(active)
	for _, b := range active {
		row := htmlBan{At: fmtTime(b.Time), Jail: b.Jail, IP: b.IP, Country: b.Country, Length: "-", Expires: "-", Key: b.IP}
		if !b.Time.IsZero() {
			row.Start = b.Time.Unix()
		}
		if a, ok := banAddr(b.IP); ok {
			raw := a.As16()
			row.Key = hex.EncodeToString(raw[:])
		}
		switch end, ok := b.Expires(); {
		case b.BanTime < 0:
			row.Length, row.Expires = "permanent", "never"
			row.Seconds, row.End = noEnd, noEnd
		case ok:
			row.Length, row.Expires = fmtDuration(time.Duration(b.BanTime)*time.Second), fmtTime(end)
			row.Seconds, row.End = b.BanTime, end.Unix()
		}
		h.Bans = append(h.Bans, row)
	}

	// Headline numbers.
	total := func(label string) int { return rep.Total[label] }
	last24 := htmlTile{Label: "Bans, last 24 hours", Value: groupDigits(total("24h"))}
	if before := total("48h") - total("24h"); complete && before > 0 {
		switch change := (total("24h") - before) * 100 / before; {
		case change > 0:
			last24.Extra = fmt.Sprintf("%d%% more than the 24 hours before", change)
		case change < 0:
			last24.Extra = fmt.Sprintf("%d%% fewer than the 24 hours before", -change)
		default:
			last24.Extra = "the same as the 24 hours before"
		}
	}
	h.Tiles = []htmlTile{
		{Label: "Banned now", Value: groupDigits(h.ActiveTotal), Extra: fmt.Sprintf("in %d jail(s)", h.ActiveJails)},
		{Label: "Bans, last hour", Value: groupDigits(total("1h"))},
		last24,
		{Label: "Bans, last 48 hours", Value: groupDigits(total("48h"))},
		{Label: "Unique IPs, last 48 hours", Value: groupDigits(rep.UniqueIPs["48h"])},
	}

	// Bans per period.
	for _, j := range rep.Jails {
		row := htmlJail{Name: j.Jail}
		for _, p := range periods {
			row.Counts = append(row.Counts, j.Bans[p.Label])
		}
		h.Jails = append(h.Jails, row)
	}
	for _, p := range periods {
		h.Total = append(h.Total, rep.Total[p.Label])
		h.Unique = append(h.Unique, rep.UniqueIPs[p.Label])
	}

	// Bans per hour.
	for i, hour := range rep.Hourly {
		start := hour.Start.Local()
		c := chartHour{
			Label:   start.Format("Jan 02, 15:04") + " - " + start.Add(time.Hour).Format("15:04"),
			Tick:    start.Format("15:04"),
			Day:     start.Format("Jan 02"),
			Hour:    start.Hour(),
			Bans:    hour.Bans,
			Partial: i == len(rep.Hourly)-1,
			Jails:   [][2]any{},
		}
		names := make([]string, 0, len(hour.Jails))
		for name := range hour.Jails {
			names = append(names, name)
		}
		sort.Slice(names, func(a, b int) bool {
			if hour.Jails[names[a]] != hour.Jails[names[b]] {
				return hour.Jails[names[a]] > hour.Jails[names[b]]
			}
			return names[a] < names[b]
		})
		rest := 0
		for k, name := range names {
			if k < tooltipJails || len(names) == tooltipJails+1 {
				c.Jails = append(c.Jails, [2]any{name, hour.Jails[name]})
			} else {
				rest += hour.Jails[name]
			}
		}
		if rest > 0 {
			c.Jails = append(c.Jails, [2]any{"other jails", rest})
		}
		h.Chart.Hourly = append(h.Chart.Hourly, c)
		h.HourRows = append(h.HourRows, htmlHourRow{Label: start.Format("Jan 02 15:04"), Bans: hour.Bans})
	}

	for _, ip := range rep.TopIPs {
		h.Top = append(h.Top, htmlTop{IP: ip.IP, Country: ip.Country, Bans: ip.Bans, Last: fmtTime(ip.LastBan), Jails: strings.Join(ip.Jails, ", ")})
	}
	return h, nil
}

// countriesForHTML adds to the country statistics the bans in force by country.
func countriesForHTML(v countryView, active []f2b.Ban, db interface{ Name(string) string }) *htmlCountries {
	c := &htmlCountries{Rows: v.Rows, JailRows: v.JailRows, ColTotals: v.ColTotals, Total: v.Total}
	for i, code := range v.Columns {
		c.Columns = append(c.Columns, htmlColumn{Code: code, Title: v.Titles[i]})
	}

	by := map[string]int{}
	for _, b := range active {
		by[b.Country]++
	}
	codes := make([]string, 0, len(by))
	for code := range by {
		if code != "" {
			codes = append(codes, code)
		}
	}
	sort.Slice(codes, func(i, j int) bool {
		if by[codes[i]] != by[codes[j]] {
			return by[codes[i]] > by[codes[j]]
		}
		return codes[i] < codes[j]
	})
	type entry struct {
		name string
		n    int
	}
	var list []entry
	for i, code := range codes {
		if i == tableCountries {
			rest := 0
			for _, other := range codes[i:] {
				rest += by[other]
			}
			list = append(list, entry{fmt.Sprintf("%d other countries", len(codes)-i), rest})
			break
		}
		name := code
		if n := db.Name(code); n != "" {
			name += " " + cutName(n)
		}
		list = append(list, entry{name, by[code]})
	}
	if n := by[""]; n > 0 {
		list = append(list, entry{"unknown", n})
	}
	peak := 0
	for _, e := range list {
		peak = max(peak, e.n)
	}
	for _, e := range list {
		c.ActiveBars = append(c.ActiveBars, htmlBar{Name: e.name, Value: e.n, Fraction: strconv.FormatFloat(float64(e.n)/float64(peak), 'f', 4, 64)})
	}
	return c
}

func (h *htmlReport) write(w io.Writer) error {
	return reportTemplate.Execute(w, h)
}

// replaceFile writes the file under a temporary name and renames it into
// place, so that a reader - a web server, say - never sees half a report.
func replaceFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".gof2b-report-*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Chmod(0o644)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

func cmdReport(args []string) error {
	var o opts
	fs := newFlags("report", &o)
	out := fs.String("output", defaultReportFile, "")
	fs.StringVar(out, "o", defaultReportFile, "")
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return fmt.Errorf("%w: report takes no arguments, got %q; name the file with -o", errUsage, rest[0])
	}
	be, clock, err := o.open(warnToStderr)
	if err != nil {
		return err
	}
	defer be.Close()
	h, err := buildHTMLReport(be, clock(), o.db != "")
	if err != nil {
		return err
	}
	// Render fully before touching the file: a failure must not leave half a page.
	var page bytes.Buffer
	if err := h.write(&page); err != nil {
		return err
	}
	if *out == "-" {
		_, err := os.Stdout.Write(page.Bytes())
		return err
	}
	if err := replaceFile(*out, page.Bytes()); err != nil {
		return err
	}
	fmt.Printf("report written to %s: %d bans in force, %d bans in the last %s\n",
		*out, h.ActiveTotal, h.Total[len(h.Total)-1], h.TopSpan)
	return nil
}
