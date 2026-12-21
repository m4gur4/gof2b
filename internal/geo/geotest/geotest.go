// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

// Package geotest writes small GeoLite2-style databases for tests. Only tests
// import it, so the database writer stays out of the gof2b binary.
package geotest

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
)

// Names are the English country names WriteDB stores with the codes.
var Names = map[string]string{"SG": "Singapore", "CN": "China", "RU": "Russia", "US": "United States", "DE": "Germany"}

// WriteDB writes a database in which every network maps to its country. A
// code written as "reg:US" is stored as the registered country only, the way
// anycast networks appear in GeoLite2.
func WriteDB(t testing.TB, networks map[string]string) string {
	t.Helper()
	// Reserved networks allowed: tests use the documentation ranges.
	tree, err := mmdbwriter.New(mmdbwriter.Options{DatabaseType: "GeoLite2-Country", RecordSize: 24, IncludeReservedNetworks: true})
	if err != nil {
		t.Fatal(err)
	}
	for cidr, cc := range networks {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		key := "country"
		if strings.HasPrefix(cc, "reg:") {
			key, cc = "registered_country", strings.TrimPrefix(cc, "reg:")
		}
		entry := mmdbtype.Map{"iso_code": mmdbtype.String(cc)}
		if name, ok := Names[cc]; ok {
			entry["names"] = mmdbtype.Map{"en": mmdbtype.String(name), "de": mmdbtype.String(name + " (de)")}
		}
		value := mmdbtype.Map{mmdbtype.String(key): entry}
		if err := tree.Insert(network, value); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), "GeoLite2-Country.mmdb")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tree.WriteTo(f); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}
