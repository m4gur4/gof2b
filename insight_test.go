// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"github.com/m4gur4/gof2b/internal/f2b"
)

var insightNow = time.Date(2026, 12, 21, 15, 35, 0, 0, time.Local)

// eventLog builds a fail2ban log for tests, in time order.
type eventLog struct {
	events []f2b.Event
}

func (l *eventLog) add(ago time.Duration, kind f2b.EventKind, jail, ip string) {
	l.events = append(l.events, f2b.Event{Kind: kind, Time: insightNow.Add(-ago), Jail: jail, IP: ip})
}

func (l *eventLog) sorted() []f2b.Event {
	out := append([]f2b.Event(nil), l.events...)
	for i := 1; i < len(out); i++ { // insertion sort keeps equal times in order
		for j := i; j > 0 && out[j].Time.Before(out[j-1].Time); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func tableByTitle(t *testing.T, tables []table, title string) table {
	t.Helper()
	for _, tb := range tables {
		if tb.Title == title {
			return tb
		}
	}
	t.Fatalf("no table %q", title)
	return table{}
}

func rowOf(t *testing.T, tb table, first string) []string {
	t.Helper()
	for _, r := range tb.Rows {
		if r[0] == first {
			return r
		}
	}
	t.Fatalf("table %q has no row %q; rows: %v", tb.Title, first, tb.Rows)
	return nil
}

func TestAnalysis(t *testing.T) {
	var l eventLog
	h := time.Hour
	// A: banned, and a failure long into the ban: the ban did not block it.
	l.add(30*h, f2b.Found, "sshd", "192.0.2.1")
	l.add(30*h, f2b.Banned, "sshd", "192.0.2.1")
	l.add(30*h-10*time.Second, f2b.Found, "sshd", "192.0.2.1") // on its way already: does not count
	l.add(29*h, f2b.Found, "sshd", "192.0.2.1")
	// B: banned, unbanned, then back.
	l.add(20*h, f2b.Banned, "sshd", "192.0.2.2")
	l.add(19*h, f2b.Unbanned, "sshd", "192.0.2.2")
	l.add(18*h, f2b.Found, "sshd", "192.0.2.2")
	// C: banned and gone, in another jail.
	l.add(10*h, f2b.Found, "web", "192.0.2.3")
	l.add(10*h, f2b.Banned, "web", "192.0.2.3")
	l.add(9*h, f2b.Unbanned, "web", "192.0.2.3")
	// D: fails now and then, not banned.
	l.add(3*h, f2b.Found, "web", "192.0.2.4")
	l.add(30*time.Minute, f2b.Found, "web", "192.0.2.4")

	active := []f2b.Ban{
		{Jail: "sshd", IP: "192.0.2.1", Time: insightNow.Add(-30 * h), BanTime: 7 * 86400, Count: 3},
		{Jail: "web", IP: "198.51.100.9", Time: insightNow.Add(-h), BanTime: 3600, Count: 1},
	}
	// Five addresses of one /24 banned, and the /24 itself in another jail.
	for i := 1; i <= 5; i++ {
		active = append(active, f2b.Ban{Jail: "web", IP: fmt.Sprintf("203.0.113.%d", i), Time: insightNow, BanTime: 60, Count: 2})
	}
	active = append(active, f2b.Ban{Jail: "blacklist", IP: "203.0.113.0/24", Time: insightNow, BanTime: -1})

	a := buildAnalysis(l.sorted(), active, true, insightNow)

	attempts := tableByTitle(t, a.Tables, "Attempts by jail")
	// 1h, 24h, 48h, total, addresses, bans, attempts per ban.
	if got := strings.Join(rowOf(t, attempts, "sshd")[1:], " "); got != "0 1 4 4 2 2 2.0" {
		t.Errorf("sshd attempts: %s", got)
	}
	if got := strings.Join(rowOf(t, attempts, "web")[1:], " "); got != "1 3 3 3 2 1 3.0" {
		t.Errorf("web attempts: %s", got)
	}

	free := tableByTitle(t, a.Tables, "Most attempts, not banned")
	if len(free.Rows) != 1 || free.Rows[0][0] != "192.0.2.4" || free.Rows[0][2] != "2" {
		t.Errorf("not banned: %v", free.Rows)
	}

	eff := tableByTitle(t, a.Tables, "What bans achieve")
	// bans, kept trying, came back, not seen again.
	if got := strings.Join(rowOf(t, eff, "sshd")[1:], " | "); got != "2 | 1 (50%) | 1 (50%) | 0 (0%)" {
		t.Errorf("sshd: %s", got)
	}
	if got := strings.Join(rowOf(t, eff, "web")[1:], " | "); got != "1 | 0 (0%) | 0 (0%) | 1 (100%)" {
		t.Errorf("web: %s", got)
	}
	if got := strings.Join(rowOf(t, eff, "all jails")[1:], " | "); got != "3 | 1 (33%) | 1 (33%) | 1 (33%)" || eff.Foot != 1 {
		t.Errorf("all jails: %s, foot %d", got, eff.Foot)
	}

	dist := tableByTitle(t, a.Tables, "Bans in force by number of bans")
	if rowOf(t, dist, "1 (first ban)")[1] != "1" || rowOf(t, dist, "2")[1] != "5" || rowOf(t, dist, "3")[1] != "1" || rowOf(t, dist, "unknown")[1] != "1" {
		t.Errorf("distribution: %v", dist.Rows)
	}
	top := tableByTitle(t, a.Tables, "Most often banned")
	if len(top.Rows) != 6 || top.Rows[0][0] != "192.0.2.1" || top.Rows[0][2] != "3" {
		t.Errorf("most often banned: %v", top.Rows)
	}

	subnets := tableByTitle(t, a.Tables, "Banned addresses by subnet")
	if len(subnets.Rows) != 1 {
		t.Fatalf("subnets: %v", subnets.Rows)
	}
	if got := strings.Join(subnets.Rows[0], " | "); got != "203.0.113.0/24 | 5 | 2% | web; whole subnet banned in blacklist" {
		t.Errorf("subnet row: %s", got)
	}

	var out bytes.Buffer
	a.render(&out, plainMarkup)
	for _, s := range []string{"ATTEMPTS BY JAIL", "WHAT BANS ACHIEVE", "BANNED ADDRESSES BY SUBNET", "log analysed since"} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("analysis output lacks %q", s)
		}
	}

	// Without the log only what the bans in force tell is left.
	bare := buildAnalysis(nil, active, false, insightNow)
	if tb := tableByTitle(t, bare.Tables, "Attempts and ban effectiveness"); len(tb.Rows) != 0 || !strings.Contains(tb.Empty, "needs the fail2ban log") {
		t.Errorf("without a log: %+v", tb)
	}
	tableByTitle(t, bare.Tables, "Banned addresses by subnet")
}

// burstLog is a log in which the jail "web" reads its old log again at every
// rotation, as a jail watching rotated copies does.
func burstLog(days int) []f2b.Event {
	var l eventLog
	for d := 0; d < days; d++ {
		day := time.Duration(d) * 24 * time.Hour
		// Ordinary traffic: an attempt every 20 minutes, never at the
		// minute of the rotation.
		for m := 0; m < 72; m++ {
			l.add(day+time.Duration(m)*20*time.Minute+7*time.Minute, f2b.Found, "web", fmt.Sprintf("198.51.100.%d", m))
		}
		l.add(day+2*time.Hour, f2b.Banned, "web", "198.51.100.200")
		// Rotation: 150 old lines at once, 10 bans.
		at := day + 15*time.Hour
		l.add(at, f2b.Rollover, "", "")
		for i := 0; i < 150; i++ {
			l.add(at-time.Duration(i/50+1)*time.Second, f2b.Found, "web", fmt.Sprintf("203.0.113.%d", i%250))
		}
		for i := 0; i < 10; i++ {
			l.add(at-3*time.Second, f2b.Banned, "web", fmt.Sprintf("203.0.113.%d", i))
			l.add(at-4*time.Second, f2b.AlreadyBanned, "web", fmt.Sprintf("203.0.113.%d", 100+i))
		}
		// Another jail stays calm.
		l.add(day+16*time.Hour, f2b.Found, "sshd", "192.0.2.50")
	}
	return l.sorted()
}

func TestBursts(t *testing.T) {
	events := burstLog(3)
	bursts := findBursts(events)
	if len(bursts) != 3 {
		t.Fatalf("%d bursts, want one a day: %+v", len(bursts), bursts)
	}
	for _, b := range bursts {
		if b.Jail != "web" || b.Attempts != 150 || b.Bans != 10 {
			t.Errorf("burst %+v", b)
		}
	}
	kept, dropped := withoutBursts(events, bursts)
	if dropped != 3*(150+10) {
		t.Errorf("dropped %d attempts, want %d", dropped, 3*160)
	}
	bans := 0
	for _, e := range kept {
		if e.Kind == f2b.Banned {
			bans++
		}
	}
	if bans != 3*11 {
		t.Errorf("%d bans kept, want all %d: the bans did happen", bans, 33)
	}

	// A quiet rotation is no burst.
	var l eventLog
	l.add(2*time.Hour, f2b.Found, "web", "192.0.2.1")
	l.add(time.Hour, f2b.Rollover, "", "")
	l.add(time.Hour-time.Second, f2b.Found, "web", "192.0.2.2")
	if b := findBursts(l.sorted()); len(b) != 0 {
		t.Errorf("a quiet rotation taken for a burst: %+v", b)
	}

	a := buildAnalysis(events, nil, true, insightNow)
	if a.Reread != 480 {
		t.Errorf("analysis left out %d attempts, want 480", a.Reread)
	}
	var out bytes.Buffer
	a.render(&out, plainMarkup)
	if !strings.Contains(out.String(), "NOTE: 480 attempts logged right after log rotation are left out") {
		t.Errorf("no note about the attempts left out:\n%.400s", out.String())
	}
}

func levels(findings []finding) string {
	var s []string
	for _, f := range findings {
		s = append(s, f.Level+": "+f.Title)
	}
	return strings.Join(s, "\n")
}

func TestDoctor(t *testing.T) {
	events := burstLog(3)
	events = append(events,
		f2b.Event{Kind: f2b.TimingWarning, Time: insightNow, Jail: "web", Text: "Detected a log entry 1d 1m before the current time in operation mode. This looks like a timezone problem."},
		f2b.Event{Kind: f2b.LogError, Time: insightNow, Text: "Failed to execute ban jail 'web' action 'iptables' error"},
	)
	in := doctorInput{
		Now:    insightNow,
		Events: events,
		Active: []f2b.Ban{{Jail: "web", IP: "203.0.113.1", Time: insightNow, BanTime: 30 * 86400}},
		Jails: []f2b.JailInfo{
			{Name: "web", Files: []string{"/var/log/apache2/error.log", "/var/log/apache2/old/error.log.1"}, Counters: true, TotalFailed: 500},
			{Name: "sshd", Files: []string{"journal: _SYSTEMD_UNIT=ssh.service"}, Counters: true, TotalFailed: 3},
			{Name: "sleepy", Files: []string{"/var/log/app.log"}, Counters: true},
		},
		Info:     f2b.Info{PurgeAge: 24 * time.Hour, LogFiles: []string{"/var/log/fail2ban.log"}},
		HasLog:   true,
		GeoBuilt: insightNow.Add(-90 * 24 * time.Hour),
	}
	findings := runDoctor(in)
	got := levels(findings)
	for _, want := range []string{
		"PROBLEM: Jails read rotated copies of their logs",
		"PROBLEM: Bursts of old log lines right after log rotation",
		"PROBLEM: fail2ban logged 1 error(s)",
		"WARNING: fail2ban met log entries dated far from the current time",
		"INFO: 1 jail(s) saw no failures at all",
		"INFO: The fail2ban database keeps bans for less time than the longest ban lasts",
		"INFO: The GeoIP database is old",
		"OK: The fail2ban log is readable",
		"OK: Bans block: banned addresses do not keep failing",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no finding %q; got:\n%s", want, got)
		}
	}
	// Worst first.
	if findings[0].Level != levelProblem || findings[len(findings)-1].Level != levelOK {
		t.Errorf("findings not sorted by severity:\n%s", got)
	}
	if s := doctorSummary(findings); s != "3 problem(s), 1 warning(s)" {
		t.Errorf("summary %q", s)
	}
	var out bytes.Buffer
	renderDoctor(&out, plainMarkup, findings, insightNow)
	for _, s := range []string{"web: 1 of its 2 log files are rotated copies, e.g. /var/log/apache2/old/error.log.1", "What to do:", "sleepy", "on 3 day(s), 450 old log lines read again, 30 of the jail's 33 bans (91%)"} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("doctor output lacks %q:\n%s", s, out.String())
		}
	}

	// The bursts carry the date of the last one.
	dated := false
	for _, f := range findings {
		dated = dated || strings.Contains(strings.Join(f.Detail, "\n"), "; the last on 2026-12-21 00:35")
	}
	if !dated {
		t.Errorf("the bursts are not dated:\n%s", out.String())
	}
	// No line of the check-up is wider than the wrapping width plus its indent.
	for _, line := range strings.Split(out.String(), "\n") {
		if len([]rune(line)) > textWidth+9 {
			t.Errorf("a line of %d characters was not wrapped: %s", len([]rune(line)), line)
		}
	}

	// The logpath has just been fixed: no rotated log is watched any more,
	// but no rotation has happened since. The bursts in the log are then a
	// warning, with advice that says so, not a problem laid on a cause that
	// is gone.
	fixed := in
	fixed.Jails = []f2b.JailInfo{{Name: "web", Files: []string{"/var/log/apache2/error.log"}, Counters: true, TotalFailed: 500}}
	var burstsNow finding
	for _, f := range runDoctor(fixed) {
		if strings.HasPrefix(f.Title, "Bursts of old log lines") {
			burstsNow = f
		}
		if f.Title == "Jails read rotated copies of their logs" {
			t.Error("rotated copies reported after the logpath was fixed")
		}
	}
	if burstsNow.Level != levelWarning || !strings.Contains(burstsNow.Fix, "the next log rotation without a burst confirms it") {
		t.Errorf("after the fix, before a rotation: %+v", burstsNow)
	}

	// The next rotation passes without a burst: the trouble is over, and the
	// past bursts are only information.
	fixed.Events = append(append([]f2b.Event(nil), in.Events...), f2b.Event{Kind: f2b.Rollover, Time: insightNow.Add(time.Minute)})
	var after finding
	for _, f := range runDoctor(fixed) {
		if strings.HasPrefix(f.Title, "Bursts of old log lines") {
			after = f
		}
	}
	if after.Level != levelInfo || after.Title != "Bursts of old log lines after log rotation have stopped" ||
		!strings.Contains(strings.Join(after.Detail, "\n"), "none at the 1 rotation(s) since") {
		t.Errorf("after a clean rotation: %+v", after)
	}

	// A healthy setup: nothing but OK.
	var l eventLog
	l.add(2*time.Hour, f2b.Found, "sshd", "192.0.2.1")
	l.add(2*time.Hour, f2b.Banned, "sshd", "192.0.2.1")
	l.add(time.Hour, f2b.Rollover, "", "")
	healthy := runDoctor(doctorInput{
		Now: insightNow, Events: l.sorted(), HasLog: true,
		Jails: []f2b.JailInfo{{Name: "sshd", Files: []string{"/var/log/auth.log"}, Counters: true, TotalFailed: 9}},
		Info:  f2b.Info{LogFiles: []string{"/var/log/fail2ban.log"}},
	})
	for _, f := range healthy {
		if f.Level != levelOK {
			t.Errorf("a healthy setup got %s: %s", f.Level, f.Title)
		}
	}
	if s := doctorSummary(healthy); s != "no problems found" {
		t.Errorf("summary of a healthy setup: %q", s)
	}

	// Rotated names, and names that only look like them.
	for name, want := range map[string]bool{
		"error.log.1": true, "error.log.2.gz": true, "error.log-20261220": true, "error.log-20261220.gz": true, "access.log.gz": true,
		"error.log": false, "app.v2.log": false, "web2.error.log": false, "auth.log": false,
	} {
		if got := rotatedName.MatchString(name); got != want {
			t.Errorf("rotatedName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestDossier(t *testing.T) {
	var l eventLog
	l.add(30*time.Hour, f2b.Found, "modsecure", "203.0.113.5")
	l.add(30*time.Hour, f2b.Found, "modsecure", "203.0.113.5")
	l.add(20*time.Hour, f2b.Banned, "modsecure", "203.0.113.5")
	l.add(19*time.Hour, f2b.Increased, "modsecure", "203.0.113.5")
	l.add(time.Hour, f2b.Found, "sshd", "198.51.100.1") // another address
	be := &fakeBackend{
		jails:  []string{"modsecure", "sshd"},
		events: l.sorted(),
		active: []f2b.Ban{
			{Jail: "modsecure", IP: "203.0.113.5", Time: insightNow.Add(-20 * time.Hour), BanTime: 2 * 86400, Count: 2},
			{Jail: "modsecure", IP: "203.0.113.77", Time: insightNow, BanTime: 60, Count: 1},
			{Jail: "sshd", IP: "203.0.113.9", Time: insightNow, BanTime: 60},
			{Jail: "sshd", IP: "198.51.100.1", Time: insightNow, BanTime: 60},
		},
		evidence: map[string][]f2b.Evidence{"203.0.113.5": {{
			Jail: "modsecure", Time: insightNow.Add(-20 * time.Hour), BanTime: 2 * 86400, Count: 2, Failures: 3,
			Lines: []string{"[Sun Dec 20 10:04:34 2026] [client 203.0.113.5:1] ModSecurity: Access denied with code 403", strings.Repeat("x", 1500)},
		}}},
	}
	target, _ := parseTarget("203.0.113.5")
	active, _ := be.Active()
	res := buildLookup(be, active, nil, target, "")
	if res.Attempts != 2 || len(res.History) != 1 || len(res.Events) != 4 || res.Subnet != "203.0.113.0/24" {
		t.Errorf("lookup: attempts %d, bans %d, events %d, subnet %q", res.Attempts, len(res.History), len(res.Events), res.Subnet)
	}
	if got := strings.Join(res.Neighbours, ","); got != "203.0.113.9,203.0.113.77" {
		t.Errorf("neighbours %q", got)
	}
	var out bytes.Buffer
	res.render(&out, plainMarkup, insightNow, 0)
	text := out.String()
	for _, s := range []string{
		"203.0.113.5 is banned in 1 jail(s):",
		"BAN#",
		"Why modsecure banned it on 2026-12-20 19:35:00 (ban #2, for 2d00h, 3 failures):",
		"ModSecurity: Access denied with code 403",
		"In the fail2ban log: 2 attempt(s), 1 ban(s), first seen 2026-12-20 09:35:00, last seen 2026-12-20 20:35:00",
		"ban extended",
		"2 other banned address(es) in 203.0.113.0/24:",
	} {
		if !strings.Contains(text, s) {
			t.Errorf("dossier lacks %q:\n%s", s, text)
		}
	}
	// A very long log line is cut, not dumped whole.
	if strings.Contains(text, strings.Repeat("x", 1000)) || !strings.Contains(text, strings.Repeat("x", 999)+"…") {
		t.Error("a 1500-character log line was not cut at 1000")
	}

	// Wrapped to a width: no line is wider, a log line keeps its continuation
	// indented under it, and no word is lost.
	out.Reset()
	res.render(&out, plainMarkup, insightNow, 60)
	var evidence []string
	inEvidence := false
	for _, line := range strings.Split(out.String(), "\n") {
		if n := len([]rune(line)); n > 60 {
			t.Errorf("a line of %d characters at width 60: %q", n, line)
		}
		switch {
		case strings.HasPrefix(line, "Why modsecure banned it"):
			inEvidence = true
		case inEvidence && strings.HasPrefix(line, "  "):
			evidence = append(evidence, line)
		case inEvidence && line == "" && len(evidence) > 0:
			inEvidence = false
		}
	}
	if len(evidence) < 3 || !strings.HasPrefix(evidence[0], "  [Sun Dec 20") || !strings.HasPrefix(evidence[1], "    ") {
		t.Fatalf("evidence not wrapped with an indent:\n%s", strings.Join(evidence, "\n"))
	}
	var words []string
	for _, line := range evidence {
		words = append(words, strings.Fields(line)...)
	}
	if got := strings.Join(words, " "); !strings.HasPrefix(got, "[Sun Dec 20 10:04:34 2026] [client 203.0.113.5:1] ModSecurity: Access denied with code 403") {
		t.Errorf("words lost in wrapping: %q", got)
	}

	// An address nobody has seen.
	nobody, _ := parseTarget("192.0.2.200")
	out.Reset()
	buildLookup(be, active, nil, nobody, "").render(&out, plainMarkup, insightNow, 0)
	for _, s := range []string{"192.0.2.200 is not banned in any jail.", "Nothing about 192.0.2.200 in the fail2ban log."} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("dossier of an unknown address lacks %q:\n%s", s, out.String())
		}
	}
}

func TestColumnHeading(t *testing.T) {
	for in, want := range map[string]string{"JAIL": "Jail", "ATTEMPTS PER BAN": "Attempts per ban", "IP": "IP", "CC": "CC", "24h": "24h", "OF 256": "OF 256", "BAN#": "BAN#"} {
		if got := columnHeading(in); got != want {
			t.Errorf("columnHeading(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHTMLReportInsights(t *testing.T) {
	be := &fakeBackend{
		jails:    []string{"web", "sshd"},
		events:   burstLog(3),
		active:   []f2b.Ban{{Jail: "web", IP: "203.0.113.1", Time: insightNow, BanTime: 3600, Count: 2}},
		jailInfo: []f2b.JailInfo{{Name: "web", Files: []string{"/var/log/apache2/old/error.log.1"}}, {Name: "sshd"}},
	}
	for _, e := range be.events {
		if e.Kind == f2b.Banned {
			be.history = append(be.history, f2b.Ban{Jail: e.Jail, IP: e.IP, Time: e.Time})
		}
	}
	h, err := buildHTMLReport(be, insightNow, true)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := h.write(&out); err != nil {
		t.Fatal(err)
	}
	page := out.String()
	for _, s := range []string{
		`id="checkup"`, "Check-up: 2 problem(s), 0 warning(s).", `class="f-problem"`, "Jails read rotated copies of their logs",
		"<h2>Attempts by jail</h2>", "<h2>What bans achieve</h2>", "<th class=\"num\">Attempts per ban</th>", "<h2>Banned addresses by subnet</h2>",
		"480 attempts logged right after log rotation are left out",
	} {
		if !strings.Contains(page, s) {
			t.Errorf("HTML report lacks %q", s)
		}
	}
	if dir := os.Getenv("GOF2B_DUMP"); dir != "" {
		os.WriteFile(filepath.Join(dir, "insight-report.html"), out.Bytes(), 0o644)
	}
}

func TestTUIInsightTabs(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "fail2ban.log")
	stamp := func(sec int) string { return fmt.Sprintf("2026-12-21 15:34:%02d,000 ", sec) }
	if err := os.WriteFile(logPath, []byte(stamp(1)+"fail2ban.actions        [1]: NOTICE  [sshd] Ban 192.0.2.10\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	be := &fakeBackend{
		jails:    []string{"web", "sshd"},
		events:   burstLog(3),
		active:   []f2b.Ban{{Jail: "web", IP: "203.0.113.1", Time: insightNow, BanTime: 3600, Count: 4}},
		jailInfo: []f2b.JailInfo{{Name: "web", Files: []string{"/var/log/apache2/old/error.log.1"}}, {Name: "sshd"}},
		logPath:  logPath,
		evidence: map[string][]f2b.Evidence{"203.0.113.1": {{Jail: "web", Time: insightNow, BanTime: 3600, Count: 4, Lines: []string{"GET /wp-login.php 403"}}}},
	}
	ui := newTUI(be, func() time.Time { return insightNow }, false, 0, &warnSink{})
	ui.liveEvery = 20 * time.Millisecond
	term := startTUI(t, ui, 150, 40)

	// The bans, with the ban number; the check-up ran and flags trouble.
	term.waitFor("Banned IPs: 1 ", "BAN#", "203.0.113.1", "Doctor 2!")

	term.typeText("3")
	term.waitFor("ATTEMPTS BY JAIL", "WHAT BANS ACHIEVE", "NOTE: 480 attempts")
	term.dump("insight-3-analysis")

	term.typeText("5")
	term.waitFor("fail2ban check-up", "2 problem(s), 0 warning(s)", "PROBLEM  Jails read rotated copies of their logs", "What to do:")
	term.dump("insight-5-doctor")

	// Live: what is in the log already, then what gets appended.
	term.typeText("4")
	term.waitFor("following "+logPath, "192.0.2.10", "BAN")
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(stamp(30) + "fail2ban.filter         [1]: INFO    [sshd] Found 192.0.2.11 - 2026-12-21 15:34:30\n")
	f.WriteString(stamp(31) + "fail2ban.actions        [1]: NOTICE  [sshd] Unban 192.0.2.12\n")
	f.Close()
	term.waitFor("192.0.2.11", "attempt", "192.0.2.12", "unban", "attempts shown")
	term.dump("insight-4-live")
	term.typeText("a")
	term.waitFor("attempts hidden")
	if strings.Contains(term.text(), "192.0.2.11") {
		t.Error("an attempt is shown with attempts hidden")
	}

	// Find an address from anywhere: banned or not, with the reason.
	term.typeText("f")
	term.waitFor("find IP:")
	term.typeText("203.0.113.1")
	term.key(tcell.KeyEnter)
	term.waitFor("203.0.113.1 is banned in 1 jail(s)", "Why web banned it", "GET /wp-login.php 403", "In the fail2ban log")
	term.dump("insight-find")

	// ... and unban it right there.
	term.typeText("u")
	term.waitFor("Unban 203.0.113.1?")
	term.key(tcell.KeyTab)
	term.key(tcell.KeyEnter)
	term.waitFor("unbanned 203.0.113.1 from web")
	if got := strings.Join(be.unbanned, ","); got != "web 203.0.113.1" {
		t.Errorf("unbanned %q", got)
	}

	// An address that is not banned is found too; Esc goes back to where find was called.
	term.typeText("4")
	term.typeText("f")
	term.typeText("198.51.100.3")
	term.key(tcell.KeyEnter)
	term.waitFor("198.51.100.3 is not banned in any jail.", "In the fail2ban log")
	term.key(tcell.KeyEscape)
	term.waitFor("following " + logPath)

	// Nonsense is refused with a message.
	term.typeText("f")
	term.typeText("not-an-ip")
	term.key(tcell.KeyEnter)
	term.waitFor("not-an-ip is not an IP address or subnet")

	// Esc leaves the input without doing anything.
	term.typeText("f")
	term.waitFor("find IP:")
	term.key(tcell.KeyEscape)
	term.typeText("1")
	term.waitFor("Banned IPs: 0")
	term.quit()
}
