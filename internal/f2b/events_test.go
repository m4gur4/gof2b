// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package f2b

import (
	"database/sql"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Lines of a real fail2ban 1.1.0 log, addresses replaced.
const eventLog = `2026-12-21 00:31:41,858 fail2ban.filter         [5821]: INFO    [apache-client-denied] Found 192.0.2.9 - 2026-12-21 00:31:41
2026-12-21 00:31:41,858 fail2ban.observer       [5821]: INFO    [apache-client-denied] Found 192.0.2.9, bad - 2026-12-21 00:31:41, 1 # -> 2.0
2026-12-21 00:31:41,858 fail2ban.server         [5821]: INFO    rollover performed on /var/log/fail2ban.log
2026-12-21 00:31:42,067 fail2ban.actions        [5821]: NOTICE  [apache-client-denied] Ban 192.0.2.9
2026-12-21 00:31:42,095 fail2ban.actions        [5821]: WARNING [apache-client-denied] 192.0.2.10 already banned
2026-12-21 00:49:03,850 fail2ban.filter         [5821]: WARNING [modsecure] Detected a log entry 1d 1m before the current time in operation mode. This looks like a timezone problem. Treating such entries as if they just happened.
2026-12-21 00:49:03,850 fail2ban.filter         [5821]: WARNING [modsecure] Please check a jail for a timing issue. Line with odd timestamp: [Sat Dec 19 00:48:26.539489 2026] [authz_core:error] denied
2026-12-21 00:49:09,866 fail2ban.observer       [5821]: NOTICE  [modsecure] Increase Ban 192.0.2.12 (2 # 2d -> 2026-12-22 00:49:04)
2026-12-21 00:49:10,000 fail2ban.observer       [5821]: INFO    [modsecure] IP 192.0.2.12 is bad: 1 # last 2026-12-17 00:21:28 - incr 1d to 2d
2026-12-21 00:52:03,407 fail2ban.actions        [5821]: NOTICE  [sshd] Unban 192.0.2.13
2026-12-21 00:53:00,000 fail2ban.actions        [5821]: NOTICE  [sshd] Restore Ban 192.0.2.14
2026-12-21 00:54:00,000 fail2ban.actions        [5821]: ERROR   Failed to execute ban jail 'sshd' action 'iptables-multiport' info 'ActionInfo' error
2026-12-21 01:40:15,545 fail2ban.actions        [5821]: NOTICE  [sshd] Ban 2001:db8::5
not a log line at all
`

func TestParseEvents(t *testing.T) {
	type short struct {
		Kind     EventKind
		Jail, IP string
	}
	var got []short
	var texts []string
	for _, line := range strings.Split(eventLog, "\n") {
		if ev, ok := parseEvent(line, time.UTC, nil); ok {
			got = append(got, short{ev.Kind, ev.Jail, ev.IP})
			if ev.Text != "" {
				texts = append(texts, string(ev.Kind)+": "+ev.Text)
			}
			if ev.Time.Year() != 2026 || ev.Time.Month() != 12 || ev.Time.Day() != 21 {
				t.Errorf("time of %q = %v", line, ev.Time)
			}
		}
	}
	want := []short{
		{Found, "apache-client-denied", "192.0.2.9"},
		{Rollover, "", ""},
		{Banned, "apache-client-denied", "192.0.2.9"},
		{AlreadyBanned, "apache-client-denied", "192.0.2.10"},
		{TimingWarning, "modsecure", ""},
		{Increased, "modsecure", "192.0.2.12"},
		{Unbanned, "sshd", "192.0.2.13"},
		{Restored, "sshd", "192.0.2.14"},
		{LogError, "", ""},
		{Banned, "sshd", "2001:db8::5"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("events:\n got %v\nwant %v", got, want)
	}
	wantTexts := []string{
		"timing: Detected a log entry 1d 1m before the current time in operation mode. This looks like a timezone problem. Treating such entries as if they just happened.",
		"increase: (2 # 2d -> 2026-12-22 00:49:04)",
		"error: Failed to execute ban jail 'sshd' action 'iptables-multiport' info 'ActionInfo' error",
	}
	if !reflect.DeepEqual(texts, wantTexts) {
		t.Errorf("texts:\n got %q\nwant %q", texts, wantTexts)
	}

	// A filter of kinds drops the rest.
	onlyBans := func(k EventKind) bool { return k == Banned }
	n := 0
	for _, line := range strings.Split(eventLog, "\n") {
		if _, ok := parseEvent(line, time.UTC, onlyBans); ok {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d bans, want 2", n)
	}
}

func TestEventsFromLogs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fail2ban.log")
	if err := os.WriteFile(path, []byte(eventLog), 0o644); err != nil {
		t.Fatal(err)
	}
	r := &Real{logSpecs: []string{dir}, now: time.Now, warn: func(string) {}}
	if !r.HasLog() || r.LogPath() != path {
		t.Errorf("HasLog %v, LogPath %q", r.HasLog(), r.LogPath())
	}
	events, err := r.Events(time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 10 || events[0].Kind != Found || events[9].IP != "2001:db8::5" {
		t.Errorf("%d events, first %+v, last %+v", len(events), events[0], events[len(events)-1])
	}
	for i := 1; i < len(events); i++ {
		if events[i].Time.Before(events[i-1].Time) {
			t.Errorf("events out of order at %d", i)
		}
	}
	info := r.Info()
	if !info.Offline || len(info.LogFiles) != 1 {
		t.Errorf("info %+v", info)
	}
}

func TestTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fail2ban.log")
	line := func(sec, what string) string {
		return "2026-12-21 10:00:" + sec + ",000 fail2ban.actions        [1]: NOTICE  [sshd] " + what + "\n"
	}
	write := func(s string, flag int) {
		f, err := os.OpenFile(path, flag|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(s)
		f.Close()
	}
	ips := func(events []Event) string {
		var s []string
		for _, e := range events {
			s = append(s, e.IP)
		}
		return strings.Join(s, ",")
	}
	read := func(tail *Tail) string {
		t.Helper()
		events, err := tail.Read()
		if err != nil {
			t.Fatal(err)
		}
		return ips(events)
	}

	old := line("01", "Ban 192.0.2.1") + line("02", "Ban 192.0.2.2") + line("03", "Ban 192.0.2.3")
	write(old, os.O_TRUNC)
	// A backlog that starts inside the second line: only the third is whole.
	tail := NewTail(path, int64(len(line("03", "Ban 192.0.2.3"))+10))
	defer tail.Close()
	if got := read(tail); got != "192.0.2.3" {
		t.Errorf("backlog = %q, want the last whole line", got)
	}
	if got := read(tail); got != "" {
		t.Errorf("nothing appended, got %q", got)
	}

	// A line arriving in two pieces is reported once, when complete.
	whole := line("04", "Ban 192.0.2.4")
	write(whole[:30], os.O_APPEND)
	if got := read(tail); got != "" {
		t.Errorf("half a line gave %q", got)
	}
	write(whole[30:]+line("05", "Unban 192.0.2.5"), os.O_APPEND)
	if got := read(tail); got != "192.0.2.4,192.0.2.5" {
		t.Errorf("appended = %q", got)
	}

	// Rotation: the file starts anew, shorter than what was read.
	write(line("06", "Ban 192.0.2.6"), os.O_TRUNC)
	if got := read(tail); got != "192.0.2.6" {
		t.Errorf("after rotation = %q", got)
	}

	// A small file is read whole.
	all := NewTail(path, 1<<20)
	defer all.Close()
	if got := read(all); got != "192.0.2.6" {
		t.Errorf("whole file = %q", got)
	}
}

func TestEvidenceAndJailInfo(t *testing.T) {
	path := makeDB(t,
		`CREATE TABLE jails(name TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1)`,
		`CREATE TABLE logs(jail TEXT NOT NULL, path TEXT, firstlinemd5 TEXT, lastfilepos INTEGER DEFAULT 0)`,
		`CREATE TABLE bans(jail TEXT NOT NULL, ip TEXT, timeofban INTEGER NOT NULL, bantime INTEGER NOT NULL, bancount INTEGER NOT NULL default 1, data JSON)`,
		`CREATE TABLE bips(ip TEXT NOT NULL, jail TEXT NOT NULL, timeofban INTEGER NOT NULL, bantime INTEGER NOT NULL, bancount INTEGER NOT NULL default 1, data JSON, PRIMARY KEY(ip, jail))`,
		`INSERT INTO jails(name) VALUES ('modsecure'), ('sshd')`,
		`INSERT INTO logs(jail, path) VALUES ('modsecure', '/var/log/apache2/error.log'), ('modsecure', '/var/log/apache2/old/error.log.1'), ('sshd', 'systemd-journal')`,
	)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	// fail2ban stores a matched line as its pieces, or as one string.
	pieces := `{"matches": [["[", "Sun Dec 20 10:04:34 2026", "] [client 192.0.2.7:1] ModSecurity: denied"], "plain line"], "failures": 3}`
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{"INSERT INTO bips(ip, jail, timeofban, bantime, bancount, data) VALUES (?, 'modsecure', 2000, 86400, 2, ?)", []any{"192.0.2.7", pieces}},
		{"INSERT INTO bans(ip, jail, timeofban, bantime, bancount, data) VALUES (?, 'modsecure', 1000, 3600, 1, '{}')", []any{"192.0.2.7"}},
		{"INSERT INTO bans(ip, jail, timeofban, bantime, bancount, data) VALUES (?, 'sshd', 3000, -1, 1, 'not json')", []any{"192.0.2.7"}},
		{"INSERT INTO bips(ip, jail, timeofban, bantime, bancount, data) VALUES (?, 'sshd', 5000, 60, 4, '{}')", []any{"192.0.2.8"}},
	} {
		if _, err := db.Exec(q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	r, err := Open(Options{DBPath: path, Now: func() time.Time { return time.Unix(5030, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	ev, err := r.Evidence("192.0.2.7")
	if err != nil {
		t.Fatal(err)
	}
	// One record per jail, the newest of each, newest first.
	if len(ev) != 2 || ev[0].Jail != "sshd" || ev[0].BanTime != -1 || ev[1].Jail != "modsecure" || ev[1].Count != 2 || ev[1].Failures != 3 {
		t.Fatalf("evidence %+v", ev)
	}
	wantLines := []string{"[Sun Dec 20 10:04:34 2026] [client 192.0.2.7:1] ModSecurity: denied", "plain line"}
	if !reflect.DeepEqual(ev[1].Lines, wantLines) {
		t.Errorf("lines %q, want %q", ev[1].Lines, wantLines)
	}
	if none, err := r.Evidence("203.0.113.1"); err != nil || len(none) != 0 {
		t.Errorf("evidence of an unknown address: %v, %v", none, err)
	}

	jails, err := r.JailInfo()
	if err != nil {
		t.Fatal(err)
	}
	if len(jails) != 2 || jails[0].Name != "modsecure" || len(jails[0].Files) != 2 || jails[0].Counters {
		t.Errorf("jail info %+v", jails)
	}

	// The ban count of bans in force comes from the database.
	active, err := r.Active()
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 2 || active[0].IP != "192.0.2.8" || active[0].Count != 4 || active[1].IP != "192.0.2.7" || active[1].Count != 2 {
		t.Errorf("active %+v", active)
	}
}
