// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package geo_test

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/m4gur4/gof2b/internal/geo"
	"github.com/m4gur4/gof2b/internal/geo/geotest"
)

func TestCountry(t *testing.T) {
	path := geotest.WriteDB(t, map[string]string{
		"145.223.128.0/18": "SG",
		"198.51.100.0/24":  "RU",
		"2001:db8::/32":    "DE",
		"104.28.0.0/16":    "reg:US",
	})
	db, err := geo.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	for ip, want := range map[string]string{
		"145.223.149.35":        "SG",
		"198.51.100.0/24":       "RU", // a subnet: its first address
		"198.51.100.7/24":       "RU", // a subnet written with host bits
		"2001:db8::1":           "DE",
		"::ffff:145.223.149.35": "SG", // IPv4-mapped IPv6
		"104.28.166.72":         "US", // only a registered country
		"8.8.8.8":               "",   // not in the database
		"not an address":        "",
	} {
		if got := db.Country(ip); got != want {
			t.Errorf("Country(%q) = %q, want %q", ip, got, want)
		}
	}
	if got := db.Name("SG"); got != "Singapore" {
		t.Errorf("Name(SG) = %q, want Singapore", got)
	}
	if got := db.Name("XX"); got != "" {
		t.Errorf("Name(XX) = %q, want nothing", got)
	}
	if got := db.Describe(); !strings.HasPrefix(got, "GeoLite2-Country of ") {
		t.Errorf("Describe() = %q", got)
	}

	// Lookups run from several goroutines in the TUI.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if db.Country("145.223.149.35") != "SG" {
					t.Error("wrong country under concurrency")
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestOpenErrors(t *testing.T) {
	if _, err := geo.Open(filepath.Join(t.TempDir(), "missing.mmdb")); err == nil {
		t.Error("a missing file opened")
	}
	bad := filepath.Join(t.TempDir(), "bad.mmdb")
	os.WriteFile(bad, []byte("not a database"), 0o644)
	if _, err := geo.Open(bad); err == nil {
		t.Error("a file that is not a database opened")
	}
}
