// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/m4gur4/gof2b/internal/f2b"
)

func TestHTMLReport(t *testing.T) {
	now := time.Date(2026, 12, 21, 15, 35, 0, 0, time.Local)
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	// Jail names and addresses come from configuration and logs: the page
	// must show them as text, never run them.
	const evil = `<script>alert("x")</script>`
	be := &fakeBackend{
		jails: []string{"sshd", "quiet", evil},
		active: []f2b.Ban{
			{Jail: "sshd", IP: "203.0.113.5", Time: ago(5 * time.Minute), BanTime: 3600},
			{Jail: "sshd", IP: "2001:db8::1", Time: ago(2 * time.Hour), BanTime: -1},
			{Jail: evil, IP: `"><img src=x onerror=alert(1)>`, Time: ago(time.Hour), BanTime: 86400},
		},
		history: []f2b.Ban{
			{Jail: "sshd", IP: "203.0.113.5", Time: ago(5 * time.Minute)},
			{Jail: evil, IP: "203.0.113.5", Time: ago(3 * time.Hour)},
			{Jail: "sshd", IP: "198.51.100.7", Time: ago(30 * time.Hour)},
		},
	}
	for i := 0; i < 1500; i++ {
		be.history = append(be.history, f2b.Ban{Jail: "sshd", IP: "198.51.100.9", Time: ago(26 * time.Hour)})
	}

	h, err := buildHTMLReport(be, now, true)
	if err != nil {
		t.Fatal(err)
	}
	var page bytes.Buffer
	if err := h.write(&page); err != nil {
		t.Fatal(err)
	}
	html := page.String()

	for _, want := range []string{
		"<title>fail2ban report, 2026-12-21 15:35</title>",
		"from an offline copy of the data",
		`<div class="value">3</div>`,     // banned now
		`<div class="value">1,503</div>`, // bans in 48 hours, digits grouped
		"203.0.113.5",
		"2001:db8::1",
		"permanent",
		"Dec 21 15:00",        // the hour in progress, in the table view
		`style="--f: 1.0000"`, // the longest bar
		`"hourly":[`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("the report lacks %q", want)
		}
	}
	for _, bad := range []string{evil, "<img src=x", "ZgotmplZ"} {
		if strings.Contains(html, bad) {
			t.Errorf("the report contains %q unescaped", bad)
		}
	}
	if len(h.Chart.Hourly) != hourlyBuckets || !h.Chart.Hourly[hourlyBuckets-1].Partial {
		t.Errorf("hourly chart: %d bars, want %d ending in the hour in progress", len(h.Chart.Hourly), hourlyBuckets)
	}
	if got := h.Tiles[2].Extra; got != "99% fewer than the 24 hours before" {
		t.Errorf("24-hour tile says %q", got)
	}
}

func TestGroupDigits(t *testing.T) {
	for n, want := range map[int]string{0: "0", 999: "999", 1000: "1,000", 1234567: "1,234,567", -1500: "-1,500"} {
		if got := groupDigits(n); got != want {
			t.Errorf("groupDigits(%d) = %q, want %q", n, got, want)
		}
	}
}
