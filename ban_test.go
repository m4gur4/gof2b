// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"math"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"github.com/m4gur4/gof2b/internal/f2b"
	"github.com/m4gur4/gof2b/internal/geo"
	"github.com/m4gur4/gof2b/internal/geo/geotest"
)

func prefixStrings(ps []netip.Prefix) string {
	var s []string
	for _, p := range ps {
		s = append(s, entry(p))
	}
	return strings.Join(s, " ")
}

func TestParseBanTarget(t *testing.T) {
	for _, c := range []struct {
		in, want, shown string
		masked          bool
	}{
		{"203.0.113.7", "203.0.113.7", "203.0.113.7", false},
		{" 203.0.113.0/24 ", "203.0.113.0/24", "203.0.113.0/24", false},
		{"203.0.113.77/24", "203.0.113.0/24", "203.0.113.0/24", true},
		{"::ffff:203.0.113.7", "203.0.113.7", "203.0.113.7", false},
		{"2001:db8::1", "2001:db8::1", "2001:db8::1", false},
		{"203.0.113.10-203.0.113.40", "203.0.113.10/31 203.0.113.12/30 203.0.113.16/28 203.0.113.32/29 203.0.113.40", "203.0.113.10-203.0.113.40", false},
		{"203.0.113.40 - 203.0.113.10", "203.0.113.10/31 203.0.113.12/30 203.0.113.16/28 203.0.113.32/29 203.0.113.40", "203.0.113.10-203.0.113.40", false},
		{"203.0.113.0-203.0.113.255", "203.0.113.0/24", "203.0.113.0/24", false},
		{"203.0.113.5-203.0.113.5", "203.0.113.5", "203.0.113.5", false},
	} {
		got, err := parseBanTarget(c.in)
		if err != nil {
			t.Errorf("parseBanTarget(%q): %v", c.in, err)
			continue
		}
		if s := prefixStrings(got.Prefixes); s != c.want || got.String() != c.shown || got.Masked != c.masked {
			t.Errorf("parseBanTarget(%q) = %s shown %q masked %v; want %s shown %q masked %v", c.in, s, got.String(), got.Masked, c.want, c.shown, c.masked)
		}
	}
	for _, bad := range []string{"", "nonsense", "203.0.113.1-2001:db8::1", "203.0.113.1-x", "203.0.113.0/33"} {
		if _, err := parseBanTarget(bad); err == nil {
			t.Errorf("parseBanTarget(%q) accepted", bad)
		}
	}
	// A range that splits into too many subnets suggests one subnet instead.
	if _, err := parseBanTarget("1.0.0.1-1.255.255.254"); err == nil || !strings.Contains(err.Error(), "1.0.0.0/8") {
		t.Errorf("a ragged range: %v", err)
	}
}

// The prefixes of a range cover exactly the range: no gap, no overlap.
func TestRangeToPrefixes(t *testing.T) {
	for _, r := range [][2]string{
		{"203.0.113.10", "203.0.113.40"}, {"0.0.0.0", "0.0.0.255"}, {"198.51.100.1", "198.51.100.254"},
		{"255.255.255.0", "255.255.255.255"}, {"2001:db8::5", "2001:db8::104"},
	} {
		from, to := netip.MustParseAddr(r[0]), netip.MustParseAddr(r[1])
		ps, ok := rangeToPrefixes(from, to, 64)
		if !ok {
			t.Fatalf("%s-%s: too many prefixes", r[0], r[1])
		}
		next := from
		for _, p := range ps {
			if p.Addr() != next {
				t.Errorf("%s-%s: %s does not start at %s", r[0], r[1], p, next)
			}
			next = lastAddr(p).Next()
		}
		if last := lastAddr(ps[len(ps)-1]); last != to {
			t.Errorf("%s-%s: ends at %s", r[0], r[1], last)
		}
	}
	if got := addressCount([]netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}); got != "256 addresses" {
		t.Errorf("address count %q", got)
	}
	if got := addressCount([]netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}); got != "about 2^96 addresses" {
		t.Errorf("address count %q", got)
	}
}

func banGeoDB(t *testing.T) *geo.DB {
	t.Helper()
	db, err := geo.Open(geotest.WriteDB(t, map[string]string{
		"203.0.113.0/25":   "CN",
		"203.0.113.128/26": "RU",
		"198.51.100.0/24":  "SG",
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestBreakdown(t *testing.T) {
	db := banGeoDB(t)
	got := db.Breakdown(netip.MustParsePrefix("203.0.113.0/24"))
	want := []geo.Share{{Code: "CN", Name: "China", Fraction: 0.5}, {Code: "RU", Name: "Russia", Fraction: 0.25}, {Code: "", Fraction: 0.25}}
	if len(got) != len(want) {
		t.Fatalf("breakdown %+v", got)
	}
	for i := range want {
		if got[i].Code != want[i].Code || got[i].Name != want[i].Name || math.Abs(got[i].Fraction-want[i].Fraction) > 1e-9 {
			t.Errorf("share %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	// A prefix inside one network gets its country whole.
	if got := db.Breakdown(netip.MustParsePrefix("203.0.113.16/28")); len(got) != 1 || got[0].Code != "CN" || got[0].Fraction != 1 {
		t.Errorf("inside one network: %+v", got)
	}
	// A prefix the database does not know at all.
	if got := db.Breakdown(netip.MustParsePrefix("192.0.2.0/24")); len(got) != 1 || got[0].Code != "" || got[0].Fraction != 1 {
		t.Errorf("unknown: %+v", got)
	}
}

func TestGatherBanInfo(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.Local)
	db := banGeoDB(t)
	active := []f2b.Ban{
		{Jail: "sshd", IP: "203.0.113.7", Time: now.Add(-time.Hour), BanTime: 86400},
		{Jail: "blacklist", IP: "203.0.113.0/24", Time: now.Add(-48 * time.Hour), BanTime: -1},
		{Jail: "web", IP: "203.0.113.200", Time: now, BanTime: 600},
	}
	events := []f2b.Event{
		{Kind: f2b.Found, Time: now.Add(-3 * time.Hour), Jail: "web", IP: "203.0.113.150"},
		{Kind: f2b.Found, Time: now.Add(-2 * time.Hour), Jail: "web", IP: "203.0.113.150"},
		{Kind: f2b.Banned, Time: now.Add(-2 * time.Hour), Jail: "web", IP: "203.0.113.150"},
		{Kind: f2b.Found, Time: now, Jail: "web", IP: "192.0.2.1"}, // outside
	}
	jails := []f2b.JailInfo{{Name: "blacklist", BanTime: -1}, {Name: "sshd", BanTime: 86400}, {Name: "web", BanTime: 600}}

	// A single address, banned in sshd, inside the blacklisted /24.
	in := gatherBanInfo(mustTarget(t, "203.0.113.7"), active, events, jails, db, banContext{})
	if len(in.BannedIn) != 1 || in.BannedIn[0].Jail != "sshd" || len(in.Covering) != 1 || in.Covering[0].Jail != "blacklist" || len(in.Inside) != 0 {
		t.Errorf("banned in %+v, covering %+v, inside %+v", in.BannedIn, in.Covering, in.Inside)
	}
	if got := jailNames(in.freeJails()); got != "blacklist web" {
		t.Errorf("free jails %q", got)
	}
	if in.Refusal != "" || len(in.Warnings) != 0 {
		t.Errorf("refusal %q, warnings %q", in.Refusal, in.Warnings)
	}
	if len(in.Countries) != 1 || in.Countries[0].Code != "CN" {
		t.Errorf("countries %+v", in.Countries)
	}

	// The upper half of the /24: two countries, two bans inside, the log.
	in = gatherBanInfo(mustTarget(t, "203.0.113.128/25"), active, events, jails, db, banContext{})
	if len(in.Inside) != 1 || in.Inside[0].IP != "203.0.113.200" || in.Attempts != 2 || in.Bans != 1 {
		t.Errorf("inside %+v, attempts %d, bans %d", in.Inside, in.Attempts, in.Bans)
	}
	var out bytes.Buffer
	in.render(&out, plainMarkup, now, 0)
	for _, s := range []string{"203.0.113.128/25: 128 addresses", "Countries: RU Russia 50%, unknown 50%", "Inside a banned subnet: 203.0.113.0/24 in blacklist",
		"Banned now inside it: 1 entry in web", "In the fail2ban log: 2 attempt(s), 1 ban(s)"} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("render lacks %q:\n%s", s, out.String())
		}
	}

	// Refused.
	for _, s := range []string{"127.0.0.1", "0.0.0.0/0", "10.0.0.0/7", "224.0.0.1", "::1", "fe80::1", "255.255.255.255"} {
		if in := gatherBanInfo(mustTarget(t, s), nil, nil, jails, nil, banContext{}); in.Refusal == "" {
			t.Errorf("%s is not refused", s)
		}
	}
	// Allowed, with warnings.
	ctx := banContext{SSHClient: netip.MustParseAddr("198.51.100.4"), Own: []netip.Addr{netip.MustParseAddr("192.0.2.10")}}
	for s, want := range map[string]string{
		"198.51.100.0/24":  "the address of your SSH session",
		"192.0.2.0/28":     "an address of this server",
		"10.1.2.3":         "private network",
		"100.0.0.0/12":     "is a large range: 1,048,576 addresses",
		"203.0.113.130/25": "has host bits set; the subnet is 203.0.113.128/25",
	} {
		in := gatherBanInfo(mustTarget(t, s), nil, nil, jails, nil, ctx)
		if in.Refusal != "" || !strings.Contains(strings.Join(in.Warnings, "\n"), want) {
			t.Errorf("%s: refusal %q, warnings %q; want a warning with %q", s, in.Refusal, in.Warnings, want)
		}
	}
}

func mustTarget(t *testing.T, s string) banTarget {
	t.Helper()
	b, err := parseBanTarget(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func jailNames(js []f2b.JailInfo) string {
	var s []string
	for _, j := range js {
		s = append(s, j.Name)
	}
	return strings.Join(s, " ")
}

func TestTUIBan(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.Local)
	fake := &fakeBackend{
		jails:    []string{"blacklist", "sshd", "web"},
		jailInfo: []f2b.JailInfo{{Name: "blacklist", BanTime: -1}, {Name: "sshd", BanTime: 86400}, {Name: "web", BanTime: 600}},
		active:   []f2b.Ban{{Jail: "sshd", IP: "203.0.113.7", Time: now.Add(-time.Hour), BanTime: 86400}},
		events:   []f2b.Event{{Kind: f2b.Found, Time: now.Add(-time.Hour), Jail: "web", IP: "203.0.113.150"}},
	}
	be := &geoBackend{Backend: fake, db: banGeoDB(t)}
	term := startTUI(t, newTUI(be, func() time.Time { return now }, false, 0, &warnSink{}), 120, 36)
	term.waitFor("Banned IPs: 1 ", "b ban")

	// A range: its countries, then the jails to choose from.
	term.typeText("b")
	term.waitFor("ban IP, subnet or range:")
	term.typeText("203.0.113.100-203.0.113.200")
	term.key(tcell.KeyEnter)
	term.waitFor("203.0.113.100-203.0.113.200: 101 addresses, banned as", "Countries: RU Russia", "CN China", "Ban it in which jail?", "blacklist", "bans for ever, 0 banned now", "bans for 1d00h, 1 banned now")
	term.dump("ban-1-dialog")

	// Choose web; Enter alone on the confirmation cancels.
	term.key(tcell.KeyDown)
	term.key(tcell.KeyDown)
	term.key(tcell.KeyEnter)
	term.waitFor("Ban 203.0.113.100-203.0.113.200 (101 addresses) in web for 10m00s?", "Cancel")
	term.dump("ban-2-confirm")
	term.key(tcell.KeyEnter)
	term.waitFor("Banned IPs: 1 ")
	if len(fake.banned) != 0 {
		t.Fatalf("Enter on the confirmation banned %v", fake.banned)
	}

	// Again, and confirm: every subnet of the range is banned in web.
	term.typeText("b")
	term.typeText("203.0.113.100-203.0.113.200")
	term.key(tcell.KeyEnter)
	term.waitFor("Ban it in which jail?")
	term.key(tcell.KeyDown)
	term.key(tcell.KeyDown)
	term.key(tcell.KeyEnter)
	term.waitFor("in web for 10m00s?")
	term.key(tcell.KeyTab)
	term.key(tcell.KeyEnter)
	term.waitFor("banned 203.0.113.100-203.0.113.200 in web")
	want := "web 203.0.113.100/30 web 203.0.113.104/29 web 203.0.113.112/28 web 203.0.113.128/26 web 203.0.113.192/29 web 203.0.113.200"
	if got := strings.Join(fake.banned, " "); got != want {
		t.Errorf("banned %q\nwant   %q", got, want)
	}

	// An address banned in sshd already: sshd is not offered.
	term.typeText("b")
	term.typeText("203.0.113.7")
	term.key(tcell.KeyEnter)
	term.waitFor("Already banned: 203.0.113.7 in sshd", "Ban it in which jail?")
	if strings.Contains(term.text(), " sshd   bans") {
		t.Error("sshd is offered although the address is banned there")
	}
	term.key(tcell.KeyEscape)

	// Refused: no jail is offered at all.
	term.typeText("b")
	term.typeText("127.0.0.1")
	term.key(tcell.KeyEnter)
	term.waitFor("NOT BANNED: it contains loopback addresses", "OK")
	if strings.Contains(term.text(), "Ban it in which jail?") {
		t.Error("a jail is offered for a refused address")
	}
	term.key(tcell.KeyEnter)

	// Nonsense is refused in the bottom line.
	term.typeText("b")
	term.typeText("nonsense")
	term.key(tcell.KeyEnter)
	term.waitFor("is not an IP address, a subnet")

	// From the details of an address, b offers that address.
	term.typeText("f")
	term.typeText("203.0.113.150")
	term.key(tcell.KeyEnter)
	// It lies in a subnet of the range banned above.
	term.waitFor("203.0.113.150 (RU, Russia) is not banned", "is inside 1 banned subnet(s)", "203.0.113.128/26", "b ban")
	term.typeText("b")
	term.waitFor("ban IP, subnet or range: 203.0.113.150")
	term.key(tcell.KeyEscape)
	term.key(tcell.KeyEscape)
	term.quit()
}
