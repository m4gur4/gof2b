// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/m4gur4/gof2b/internal/f2b"
	"github.com/m4gur4/gof2b/internal/geo"
)

// openGeo opens the GeoIP database the --geoip flag names: "" looks in the
// default places and goes without when there is none, "off" goes without.
func openGeo(spec string) (*geo.DB, error) {
	switch strings.ToLower(strings.TrimSpace(spec)) {
	case "off", "none", "no":
		return nil, nil
	case "":
		db, err := geo.Find()
		if errors.Is(err, geo.ErrNotFound) {
			return nil, nil
		}
		return db, err
	}
	return geo.Open(spec)
}

// geoBackend adds the country to every ban the backend returns.
type geoBackend struct {
	f2b.Backend
	db *geo.DB
}

func (g *geoBackend) fill(bans []f2b.Ban) []f2b.Ban {
	for i := range bans {
		bans[i].Country = g.db.Country(bans[i].IP)
	}
	return bans
}

func (g *geoBackend) Active() ([]f2b.Ban, error) {
	bans, err := g.Backend.Active()
	return g.fill(bans), err
}

func (g *geoBackend) History(since time.Time) ([]f2b.Ban, error) {
	bans, err := g.Backend.History(since)
	return g.fill(bans), err
}

func (g *geoBackend) Events(since time.Time) ([]f2b.Event, error) {
	events, err := g.Backend.Events(since)
	for i := range events {
		if events[i].IP != "" {
			events[i].Country = g.db.Country(events[i].IP)
		}
	}
	return events, err
}

func (g *geoBackend) Close() error {
	err := g.Backend.Close()
	if cerr := g.db.Close(); err == nil {
		err = cerr
	}
	return err
}

// geoOf returns the GeoIP database behind a backend, or nil.
func geoOf(be f2b.Backend) *geo.DB {
	if g, ok := be.(*geoBackend); ok {
		return g.db
	}
	return nil
}

// countryOf looks up one address, for addresses that are not bans.
func countryOf(be f2b.Backend, ip string) string {
	if db := geoOf(be); db != nil {
		return db.Country(ip)
	}
	return ""
}

// geoNote names the GeoIP database for report headers, or says there is none.
func geoNote(be f2b.Backend) string {
	if db := geoOf(be); db != nil {
		return db.Describe()
	}
	return ""
}

// withCountry writes an address with its country: "203.0.113.5 (SG)".
func withCountry(ip, cc string) string {
	if cc == "" {
		return ip
	}
	return fmt.Sprintf("%s (%s)", ip, cc)
}

// hasCountry reports whether any of the bans has a country, which decides
// whether tables get a country column.
func hasCountry(bans []f2b.Ban) bool {
	for _, b := range bans {
		if b.Country != "" {
			return true
		}
	}
	return false
}

// orDash shows a missing value as "-".
func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
