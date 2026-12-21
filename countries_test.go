// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/m4gur4/gof2b/internal/f2b"
	"github.com/m4gur4/gof2b/internal/geo"
	"github.com/m4gur4/gof2b/internal/geo/geotest"
)

// countryFixture bans addresses from 20 countries: country k (C01..C20) has
// 21-k bans, all in sshd except one in web; 198.51.100.x is not in the
// database.
func countryFixture(t *testing.T) (f2b.Backend, time.Time) {
	t.Helper()
	nets := map[string]string{"145.223.128.0/18": "SG", "203.0.113.0/24": "CN"}
	now := time.Date(2026, 12, 21, 15, 35, 0, 0, time.Local)
	be := &fakeBackend{jails: []string{"sshd", "web", "quiet"}}
	for k := 1; k <= 20; k++ {
		code := fmt.Sprintf("C%02d", k)
		nets[fmt.Sprintf("10.%d.0.0/16", k)] = code
		for i := 0; i < 21-k; i++ {
			jail := "sshd"
			if i == 0 {
				jail = "web"
			}
			be.history = append(be.history, f2b.Ban{Jail: jail, IP: fmt.Sprintf("10.%d.0.%d", k, i), Time: now.Add(-time.Duration(i+1) * time.Hour)})
		}
	}
	for i := 0; i < 3; i++ {
		be.history = append(be.history, f2b.Ban{Jail: "sshd", IP: fmt.Sprintf("198.51.100.%d", i), Time: now.Add(-30 * time.Minute)})
	}
	be.active = []f2b.Ban{
		{Jail: "sshd", IP: "10.1.0.1", Time: now, BanTime: 60},
		{Jail: "sshd", IP: "10.1.0.2", Time: now, BanTime: 60},
		{Jail: "web", IP: "10.2.0.1", Time: now, BanTime: 60},
		{Jail: "sshd", IP: "198.51.100.9", Time: now, BanTime: 60},
	}
	db, err := geo.Open(geotest.WriteDB(t, nets))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return &geoBackend{Backend: be, db: db}, now
}

func TestCountryStats(t *testing.T) {
	be, now := countryFixture(t)
	rep, err := buildReport(be, now)
	if err != nil {
		t.Fatal(err)
	}

	// All countries in the JSON, most bans first, the unknown ones included.
	if len(rep.Countries) != 21 {
		t.Fatalf("%d countries, want 20 and the unknown", len(rep.Countries))
	}
	c01 := rep.Countries[0]
	if c01.Country != "C01" || c01.Bans["48h"] != 20 || c01.Bans["1h"] != 1 || c01.UniqueIPs != 20 || c01.Jails["sshd"] != 19 || c01.Jails["web"] != 1 {
		t.Errorf("first country %+v", c01)
	}
	var unknown *countryStats
	for i := range rep.Countries {
		if rep.Countries[i].Country == "" {
			unknown = &rep.Countries[i]
		}
	}
	if unknown == nil || unknown.Bans["1h"] != 3 {
		t.Errorf("unknown addresses: %+v", unknown)
	}

	v, ok := rep.countryView()
	if !ok {
		t.Fatal("no country view with a database")
	}
	// 15 countries by name, the other 5 summed (6+5+4+3+2+1... = C16..C20: 5+4+3+2+1), then the unknown.
	if len(v.Rows) != 17 || v.Rows[15].Kind != "other" || v.Rows[15].Name != "5 other countries" || v.Rows[15].Counts[4] != 15 || v.Rows[16].Kind != "unknown" {
		t.Errorf("rows: %d, other %+v, last %+v", len(v.Rows), v.Rows[15], v.Rows[len(v.Rows)-1])
	}
	// Columns: 8 countries, other, unknown.
	if got := strings.Join(v.Columns, ","); got != "C01,C02,C03,C04,C05,C06,C07,C08,other,??" {
		t.Errorf("columns %s", got)
	}
	// Jails with bans only: sshd then web; quiet has none. Totals add up.
	if len(v.JailRows) != 2 || v.JailRows[0].Jail != "sshd" || v.JailRows[1].Jail != "web" {
		t.Fatalf("jail rows %+v", v.JailRows)
	}
	if v.JailRows[1].Total != 20 || v.JailRows[1].Counts[0] != 1 || v.JailRows[1].Counts[8] != 12 {
		t.Errorf("web row %+v", v.JailRows[1])
	}
	if v.Total != rep.Total["48h"] || v.ColTotals[9] != 3 {
		t.Errorf("total %d, want %d; unknown column %d", v.Total, rep.Total["48h"], v.ColTotals[9])
	}

	var out bytes.Buffer
	rep.render(&out, plainMarkup)
	text := out.String()
	for _, s := range []string{"BANS BY COUNTRY", "COUNTRY", "SHARE", "5 other countries", "unknown", "BANS BY JAIL AND COUNTRY, LAST 48H", "all jails"} {
		if !strings.Contains(text, s) {
			t.Errorf("stats output lacks %q", s)
		}
	}
	if dir := os.Getenv("GOF2B_DUMP"); dir != "" {
		os.WriteFile(filepath.Join(dir, "countries-stats.txt"), out.Bytes(), 0o644)
	}

	data, _ := json.Marshal(rep)
	if !bytes.Contains(data, []byte(`"countries":[{"country":"C01"`)) {
		t.Errorf("JSON lacks the countries: %.300s", data)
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
	for _, s := range []string{"Bans by country", "Banned now, by country", "Bans by jail and country", `<span class="cc">C01</span>`, `title="country unknown">??`, "5 other countries", "&middot;"} {
		if !strings.Contains(page, s) {
			t.Errorf("HTML report lacks %q", s)
		}
	}
	if h.Countries == nil || len(h.Countries.ActiveBars) != 3 || h.Countries.ActiveBars[0].Value != 2 || h.Countries.ActiveBars[2].Name != "unknown" {
		t.Errorf("bans in force by country: %+v", h.Countries)
	}
}

// Country names come from the database.
func TestCountryNames(t *testing.T) {
	be, now := geoFixture(t)
	rep, err := buildReport(be, now)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	rep.renderCountries(&out, plainMarkup)
	for _, s := range []string{"SG  Singapore", "CN  China"} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("country table lacks %q:\n%s", s, out.String())
		}
	}
}

// Without a database there is no country section anywhere.
func TestNoCountryStatsWithoutDatabase(t *testing.T) {
	be := &fakeBackend{history: []f2b.Ban{{Jail: "sshd", IP: "203.0.113.5", Time: time.Now().Add(-time.Minute)}}}
	rep, err := buildReport(be, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Countries != nil {
		t.Error("countries without a database")
	}
	var out bytes.Buffer
	rep.render(&out, plainMarkup)
	if strings.Contains(out.String(), "COUNTRY") {
		t.Error("a country section without a database")
	}
	data, _ := json.Marshal(rep)
	if bytes.Contains(data, []byte(`"countries"`)) {
		t.Error("countries in the JSON without a database")
	}
}

func TestShare(t *testing.T) {
	for _, c := range []struct {
		n, total int
		want     string
	}{{0, 10, "0%"}, {5, 0, "0%"}, {1, 200, "<1%"}, {1, 3, "33%"}, {2, 3, "67%"}, {10, 10, "100%"}} {
		if got := share(c.n, c.total); got != c.want {
			t.Errorf("share(%d, %d) = %q, want %q", c.n, c.total, got, c.want)
		}
	}
}
