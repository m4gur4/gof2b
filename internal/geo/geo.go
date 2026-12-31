// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

// Package geo finds the country of IP addresses in a MaxMind database file
// (.mmdb), such as GeoLite2-Country or GeoLite2-City.
package geo

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// DefaultPaths are where geoipupdate and the distributions put the GeoLite2
// databases, most likely first. The City database holds the country too.
var DefaultPaths = []string{
	"/usr/share/GeoIP/GeoLite2-Country.mmdb",
	"/var/lib/GeoIP/GeoLite2-Country.mmdb",
	"/usr/local/share/GeoIP/GeoLite2-Country.mmdb",
	"/opt/geoip/GeoLite2-Country.mmdb",
	"/usr/share/GeoIP/GeoLite2-City.mmdb",
	"/var/lib/GeoIP/GeoLite2-City.mmdb",
	"/usr/local/share/GeoIP/GeoLite2-City.mmdb",
	"/opt/geoip/GeoLite2-City.mmdb",
}

// DB looks up countries. It is safe for concurrent use.
type DB struct {
	path  string
	r     *maxminddb.Reader
	mu    sync.Mutex
	cache map[string]string // address -> country code
	names map[string]string // country code -> English name
}

// record is the part of a GeoLite2 entry gof2b reads. registered_country is
// where the network is registered; it stands in when an entry has no country.
type record struct {
	Country           country `maxminddb:"country"`
	RegisteredCountry country `maxminddb:"registered_country"`
}

type country struct {
	ISOCode string            `maxminddb:"iso_code"`
	Names   map[string]string `maxminddb:"names"`
}

// Open opens a database file.
func Open(path string) (*DB, error) {
	r, err := maxminddb.Open(path)
	if err != nil {
		return nil, fmt.Errorf("geoip database %s: %w", path, err)
	}
	return &DB{path: path, r: r, cache: map[string]string{}, names: map[string]string{}}, nil
}

// ErrNotFound means no database is in any of the default places.
var ErrNotFound = errors.New("no GeoLite2 database found")

// Find opens the first database found in the default places.
func Find() (*DB, error) {
	for _, p := range DefaultPaths {
		if _, err := os.Stat(p); err == nil {
			return Open(p)
		}
	}
	return nil, ErrNotFound
}

func (d *DB) Close() error { return d.r.Close() }

// Path is the database file.
func (d *DB) Path() string { return d.path }

// Built is when the database was made.
func (d *DB) Built() time.Time { return time.Unix(int64(d.r.Metadata.BuildEpoch), 0) }

// Describe names the database for report headers: "GeoLite2-Country of 2026-12-16".
func (d *DB) Describe() string {
	name := d.r.Metadata.DatabaseType
	if name == "" {
		name = strings.TrimSuffix(filepath.Base(d.path), filepath.Ext(d.path))
	}
	return name + " of " + d.Built().Local().Format("2006-01-02")
}

// Country returns the two-letter ISO code of the country of an address, or
// of the first address of a subnet such as 192.0.2.0/24. It returns "" when
// the database does not know the address, or for anything that is not an
// address.
func (d *DB) Country(ip string) string {
	d.mu.Lock()
	cc, ok := d.cache[ip]
	d.mu.Unlock()
	if ok {
		return cc
	}
	c := d.lookup(ip)
	d.mu.Lock()
	d.cache[ip] = c.ISOCode
	if name := c.Names["en"]; name != "" && c.ISOCode != "" {
		d.names[c.ISOCode] = name
	}
	d.mu.Unlock()
	return c.ISOCode
}

// Name returns the English name of a country seen in an earlier lookup, or
// "" when the database gives none.
func (d *DB) Name(code string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.names[code]
}

// Share is the part of a range of addresses that belongs to one country.
type Share struct {
	Code     string  `json:"country"` // "" for the part the database does not know
	Name     string  `json:"name,omitempty"`
	Fraction float64 `json:"fraction"` // of the range, 0..1
}

// Breakdown tells which countries the addresses of a prefix belong to, the
// largest share first. A prefix inside one network of the database gets that
// network's country whole.
func (d *DB) Breakdown(p netip.Prefix) []Share {
	p = p.Masked()
	if p.Addr().Is4In6() {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	by := map[string]float64{}
	names := map[string]string{}
	for res := range d.r.NetworksWithin(p) {
		if res.Err() != nil {
			continue
		}
		var rec record
		if res.Decode(&rec) != nil {
			continue
		}
		c := rec.Country
		if c.ISOCode == "" {
			c = rec.RegisteredCountry
		}
		// A network as large as the prefix or larger covers it whole.
		frac := 1.0
		if n := res.Prefix(); n.Bits() > p.Bits() {
			frac = math.Ldexp(1, p.Bits()-n.Bits())
		}
		by[c.ISOCode] += frac
		if name := c.Names["en"]; name != "" {
			names[c.ISOCode] = name
		}
	}
	known := 0.0
	for code, f := range by {
		if code != "" {
			known += f
		}
	}
	if rest := 1 - known; rest > 1e-9 {
		by[""] = rest // networks without data, and records without a country
	} else {
		delete(by, "")
	}
	out := make([]Share, 0, len(by))
	d.mu.Lock()
	for code, f := range by {
		if names[code] != "" {
			d.names[code] = names[code]
		}
		out = append(out, Share{Code: code, Name: names[code], Fraction: math.Min(f, 1)})
	}
	d.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Fraction != out[j].Fraction {
			return out[i].Fraction > out[j].Fraction
		}
		if (out[i].Code == "") != (out[j].Code == "") {
			return out[j].Code == "" // the unknown part after the countries
		}
		return out[i].Code < out[j].Code
	})
	return out
}

func (d *DB) lookup(ip string) country {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		p, perr := netip.ParsePrefix(ip)
		if perr != nil {
			return country{}
		}
		addr = p.Masked().Addr()
	}
	var rec record
	res := d.r.Lookup(addr.Unmap())
	if !res.Found() || res.Decode(&rec) != nil {
		return country{}
	}
	if rec.Country.ISOCode != "" {
		return rec.Country
	}
	return rec.RegisteredCountry
}
