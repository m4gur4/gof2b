// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"github.com/m4gur4/gof2b/internal/f2b"
	"github.com/m4gur4/gof2b/internal/geo"
	"github.com/m4gur4/gof2b/internal/geo/geotest"
)

func geoFixture(t *testing.T) (f2b.Backend, time.Time) {
	t.Helper()
	path := geotest.WriteDB(t, map[string]string{
		"145.223.128.0/18": "SG",
		"203.0.113.0/24":   "CN",
		"192.0.2.0/24":     "RU",
	})
	db, err := geo.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 21, 15, 35, 0, 0, time.Local)
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	be := &fakeBackend{
		jails: []string{"modsecure", "sshd"},
		active: []f2b.Ban{
			{Jail: "modsecure", IP: "145.223.149.35", Time: ago(5 * time.Minute), BanTime: 86400},
			{Jail: "sshd", IP: "203.0.113.5", Time: ago(10 * time.Minute), BanTime: 3600},
			{Jail: "sshd", IP: "192.0.2.0/24", Time: ago(48 * time.Hour), BanTime: -1},
			{Jail: "sshd", IP: "198.51.100.7", Time: ago(20 * time.Minute), BanTime: 3600}, // not in the database
		},
		history: []f2b.Ban{
			{Jail: "modsecure", IP: "145.223.149.35", Time: ago(5 * time.Minute)},
			{Jail: "modsecure", IP: "145.223.149.35", Time: ago(30 * time.Hour)},
			{Jail: "sshd", IP: "203.0.113.5", Time: ago(10 * time.Minute)},
		},
	}
	t.Cleanup(func() { db.Close() })
	return &geoBackend{Backend: be, db: db}, now
}

func TestOpenGeo(t *testing.T) {
	for _, off := range []string{"off", "OFF", " none "} {
		if db, err := openGeo(off); db != nil || err != nil {
			t.Errorf("openGeo(%q) = %v, %v; want no database", off, db, err)
		}
	}
	if _, err := openGeo(filepath.Join(t.TempDir(), "missing.mmdb")); err == nil {
		t.Error("a missing database named on the command line is not an error")
	}
}

func TestCountriesInOutput(t *testing.T) {
	be, now := geoFixture(t)

	active, err := be.Active()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"145.223.149.35": "SG", "203.0.113.5": "CN", "192.0.2.0/24": "RU", "198.51.100.7": ""}
	for _, b := range active {
		if b.Country != want[b.IP] {
			t.Errorf("country of %s = %q, want %q", b.IP, b.Country, want[b.IP])
		}
	}

	var out bytes.Buffer
	writeBans(&out, plainMarkup, active, now)
	text := out.String()
	for _, s := range []string{"CC", "145.223.149.35  SG", "198.51.100.7    -"} {
		if !strings.Contains(text, s) {
			t.Errorf("list output lacks %q:\n%s", s, text)
		}
	}

	target, _ := parseTarget("145.223.149.35")
	out.Reset()
	buildLookup(be, active, nil, target, "").render(&out, plainMarkup, now, 0)
	if !strings.Contains(out.String(), "145.223.149.35 (SG, Singapore) is banned in 1 jail(s)") {
		t.Errorf("find output:\n%s", out.String())
	}
	other, _ := parseTarget("203.0.113.99")
	out.Reset()
	buildLookup(be, active, nil, other, "").render(&out, plainMarkup, now, 0)
	if !strings.Contains(out.String(), "203.0.113.99 (CN, China) is not banned") {
		t.Errorf("find output for an address that is not banned:\n%s", out.String())
	}

	rep, err := buildReport(be, now)
	if err != nil {
		t.Fatal(err)
	}
	if rep.GeoIP == "" || len(rep.TopIPs) != 1 || rep.TopIPs[0].Country != "SG" {
		t.Errorf("stats: geoip %q, top IPs %+v", rep.GeoIP, rep.TopIPs)
	}
	out.Reset()
	rep.render(&out, plainMarkup)
	for _, s := range []string{"countries: GeoLite2-Country of ", "IP              CC  BANS"} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("stats output lacks %q:\n%s", s, out.String())
		}
	}

	h, err := buildHTMLReport(be, now, true)
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := h.write(&out); err != nil {
		t.Fatal(err)
	}
	page := out.String()
	if dir := os.Getenv("GOF2B_DUMP"); dir != "" {
		os.WriteFile(filepath.Join(dir, "geo-report.html"), out.Bytes(), 0o644)
	}
	for _, s := range []string{"countries: GeoLite2-Country of", `data-key="c">Country`, `data-c="SG"`, "<td>SG</td>", "<td>-</td>"} {
		if !strings.Contains(page, s) {
			t.Errorf("HTML report lacks %q", s)
		}
	}
}

// Without a database nothing changes: no column, no "countries" line.
func TestNoCountriesWithoutDatabase(t *testing.T) {
	be := &fakeBackend{active: []f2b.Ban{{Jail: "sshd", IP: "203.0.113.5", Time: time.Now(), BanTime: 60}}}
	active, _ := be.Active()
	var out bytes.Buffer
	writeBans(&out, plainMarkup, active, time.Now())
	if strings.Contains(out.String(), "CC") {
		t.Errorf("a country column without a database:\n%s", out.String())
	}
	h, err := buildHTMLReport(be, time.Now(), true)
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	h.write(&out)
	if strings.Contains(out.String(), "countries:") || strings.Contains(out.String(), `data-key="c"`) {
		t.Error("the HTML report shows countries without a database")
	}
}

func TestTUICountries(t *testing.T) {
	be, now := geoFixture(t)
	term := startTUI(t, newTUI(be, func() time.Time { return now }, false, 0, &warnSink{}), 120, 30)
	term.waitFor("Banned IPs: 4 ", " CC ", "145.223.149.35", " SG ")
	term.dump("geo-1-bans")

	// The filter matches a country code exactly.
	term.typeText("/sg")
	term.waitFor("Banned IPs: 1 of 4", "145.223.149.35")
	term.key(tcell.KeyEnter)
	term.key(tcell.KeyEscape)
	term.waitFor("Banned IPs: 4 ")

	// Sorting by country: CN, RU, SG, then the unknown one.
	for i := 0; i < 5; i++ {
		term.typeText("s")
	}
	term.waitFor("sort: country")
	screen := term.text()
	order := []string{"203.0.113.5", "192.0.2.0/24", "145.223.149.35", "198.51.100.7"}
	last := -1
	for _, ip := range order {
		i := strings.Index(screen, ip)
		if i < last {
			t.Errorf("sorted by country, %s is out of place:\n%s", ip, screen)
		}
		last = i
	}
	term.typeText("s")
	term.waitFor("sort: newest first")

	term.key(tcell.KeyEnter)
	term.waitFor("145.223.149.35 (SG, Singapore) is banned in 1 jail(s)")
	term.key(tcell.KeyEscape)
	term.quit()
}

// Without a database the country sort order is skipped.
func TestTUINoCountrySortWithoutDatabase(t *testing.T) {
	be := &fakeBackend{active: []f2b.Ban{{Jail: "sshd", IP: "203.0.113.5", Time: time.Now(), BanTime: 60}}}
	term := startTUI(t, newTUI(be, time.Now, false, 0, &warnSink{}), 120, 30)
	term.waitFor("Banned IPs: 1 ")
	if strings.Contains(term.text(), " CC ") {
		t.Error("a country column without a database")
	}
	for i := 0; i < 5; i++ {
		term.typeText("s")
	}
	term.waitFor("sort: newest first")
	term.quit()
}
