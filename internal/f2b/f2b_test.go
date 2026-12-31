// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package f2b

import (
	"compress/gzip"
	"database/sql"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// Output of fail2ban-client 1.1.0.
const statusOut = "Status\n|- Number of jail:\t3\n`- Jail list:\tapache-auth, ip-blacklist, sshd\n"

const jailStatusOut = `Status for the jail: sshd
|- Filter
|  |- Currently failed:	59
|  |- Total failed:	5327
|  ` + "`" + `- Journal matches:	_SYSTEMD_UNIT=ssh.service + _COMM=sshd
` + "`" + `- Actions
   |- Currently banned:	2
   |- Total banned:	1381
   ` + "`" + `- Banned IP list:	192.0.2.7 198.51.100.0/24
`

const banIPOut = "192.0.2.7 \t2026-12-20 17:23:29 + 86400 = 2026-12-21 17:23:29\n" +
	"198.51.100.0/24 \t2026-10-31 20:34:38 + 31536000 = 2027-10-31 20:34:38\n" +
	"2001:db8::1 \t2026-12-21 02:18:48 + -1 = 9999-12-31 23:59:59\n"

func TestParseClientOutput(t *testing.T) {
	if got, want := parseJailList(statusOut), []string{"apache-auth", "ip-blacklist", "sshd"}; !reflect.DeepEqual(got, want) {
		t.Errorf("jail list = %q, want %q", got, want)
	}
	if got, want := parseStatusBanned(jailStatusOut), []string{"192.0.2.7", "198.51.100.0/24"}; !reflect.DeepEqual(got, want) {
		t.Errorf("banned IPs = %q, want %q", got, want)
	}
	if got := parseGetValue("Current database file is:\n`- /var/lib/fail2ban/fail2ban.sqlite3\n"); got != "/var/lib/fail2ban/fail2ban.sqlite3" {
		t.Errorf("dbfile = %q", got)
	}
	ignored := "These IP addresses/networks are ignored:\n|- 127.0.0.0/8\n|- ::1\n|- 192.0.2.0/24\n`- admin.example.com\n"
	if got, want := parseIgnoreList(ignored), []string{"127.0.0.0/8", "::1", "192.0.2.0/24", "admin.example.com"}; !reflect.DeepEqual(got, want) {
		t.Errorf("ignoreip = %q, want %q", got, want)
	}
	if got := parseIgnoreList("No IP address/network is ignored\n"); len(got) != 0 {
		t.Errorf("empty ignoreip = %q", got)
	}
	if got, ok := parseSeconds("Current database purge age is:\n`- 86400seconds\n"); !ok || got != 24*time.Hour {
		t.Errorf("purge age = %v, %v", got, ok)
	}

	bans, ok := parseBanIPWithTime("sshd", banIPOut, time.UTC)
	if !ok {
		t.Fatal("banip --with-time output not recognised")
	}
	want := []Ban{
		{Jail: "sshd", IP: "192.0.2.7", Time: time.Date(2026, 12, 20, 17, 23, 29, 0, time.UTC), BanTime: 86400},
		{Jail: "sshd", IP: "198.51.100.0/24", Time: time.Date(2026, 10, 31, 20, 34, 38, 0, time.UTC), BanTime: 31536000},
		{Jail: "sshd", IP: "2001:db8::1", Time: time.Date(2026, 12, 21, 2, 18, 48, 0, time.UTC), BanTime: -1},
	}
	if !reflect.DeepEqual(bans, want) {
		t.Errorf("bans = %+v\nwant   %+v", bans, want)
	}

	// A fail2ban without --with-time prints bare addresses: must be refused
	// so that the caller falls back to `status <jail>`.
	if _, ok := parseBanIPWithTime("sshd", "192.0.2.7 192.0.2.8", time.UTC); ok {
		t.Error("bare address list accepted as --with-time output")
	}
	if bans, ok := parseBanIPWithTime("sshd", "", time.UTC); !ok || len(bans) != 0 {
		t.Errorf("empty output = %v, %v, want no bans and ok", bans, ok)
	}
}

const logText = `2026-12-21 00:31:41,858 fail2ban.filter         [5821]: INFO    [apache-client-denied] Found 192.0.2.9 - 2026-12-21 00:31:41
2026-12-21 00:31:42,067 fail2ban.actions        [5821]: NOTICE  [apache-client-denied] Ban 192.0.2.9
2026-12-21 00:31:42,095 fail2ban.actions        [5821]: WARNING [apache-client-denied] 192.0.2.10 already banned
2026-12-21 00:31:42,107 fail2ban.observer       [5821]: INFO    [apache-client-denied] Found 192.0.2.11, bad - 2026-12-21 00:31:41, 5 # -> 3, Ban
2026-12-21 00:49:09,866 fail2ban.observer       [5821]: NOTICE  [modsecure] Increase Ban 192.0.2.12 (2 # 2d -> 2026-12-22 00:49:04)
2026-12-21 00:52:03,407 fail2ban.actions        [5821]: NOTICE  [sshd] Unban 192.0.2.13
2026-12-21 00:53:00,000 fail2ban.actions        [5821]: NOTICE  [sshd] Restore Ban 192.0.2.14
2026-12-21 01:40:15,545 fail2ban.actions        [5821]: NOTICE  [sshd] Ban 2001:db8::5
`

func TestLogHistory(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "old")
	if err := os.Mkdir(old, 0o755); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(dir, "fail2ban.log")
	if err := os.WriteFile(current, []byte(logText), 0o644); err != nil {
		t.Fatal(err)
	}
	// A rotated, compressed file in logrotate's olddir, with an older ban.
	rotated := filepath.Join(old, "fail2ban.log.2.gz")
	f, err := os.Create(rotated)
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	zw.Write([]byte("2026-12-19 10:00:00,000 fail2ban.actions        [5821]: NOTICE  [sshd] Ban 192.0.2.20\n"))
	zw.Close()
	f.Close()
	at := func(s string) time.Time {
		tm, err := time.ParseInLocation(timeLayout, s, time.Local)
		if err != nil {
			t.Fatal(err)
		}
		return tm
	}
	os.Chtimes(current, at("2026-12-21 02:00:00"), at("2026-12-21 02:00:00"))
	os.Chtimes(rotated, at("2026-12-19 23:59:00"), at("2026-12-19 23:59:00"))

	r := &Real{logSpecs: []string{dir}, now: time.Now, warn: func(msg string) { t.Error("warning:", msg) }}

	all, err := r.History(time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	want := []Ban{
		{Jail: "sshd", IP: "2001:db8::5", Time: at("2026-12-21 01:40:15")},
		{Jail: "apache-client-denied", IP: "192.0.2.9", Time: at("2026-12-21 00:31:42")},
		{Jail: "sshd", IP: "192.0.2.20", Time: at("2026-12-19 10:00:00")},
	}
	if !reflect.DeepEqual(all, want) {
		t.Errorf("history = %+v\nwant      %+v", all, want)
	}

	recent, err := r.History(at("2026-12-21 01:00:00"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(recent, want[:1]) {
		t.Errorf("history since 01:00 = %+v\nwant %+v", recent, want[:1])
	}
	if start, ok := r.HistoryStart(); !ok || !start.Equal(at("2026-12-19 10:00:00")) {
		t.Errorf("history start = %v, %v", start, ok)
	}
}

func makeDB(t *testing.T, statements ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fail2ban.sqlite3")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, s := range statements {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	return path
}

func TestOfflineDatabase(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	ago := func(d time.Duration) int64 { return now.Add(-d).Unix() }
	// Schema of fail2ban 1.1.0.
	path := makeDB(t,
		`CREATE TABLE jails(name TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1)`,
		`CREATE TABLE bans(jail TEXT NOT NULL, ip TEXT, timeofban INTEGER NOT NULL, bantime INTEGER NOT NULL, bancount INTEGER NOT NULL default 1, data JSON)`,
		`CREATE TABLE bips(ip TEXT NOT NULL, jail TEXT NOT NULL, timeofban INTEGER NOT NULL, bantime INTEGER NOT NULL, bancount INTEGER NOT NULL default 1, data JSON, PRIMARY KEY(ip, jail))`,
		`INSERT INTO jails(name, enabled) VALUES ('sshd', 1), ('web', 1), ('gone', 0)`,
	)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		table, jail, ip string
		at, secs        int64
	}{
		{"bips", "sshd", "192.0.2.1", ago(30 * time.Minute), 3600},   // in force
		{"bips", "sshd", "192.0.2.2", ago(2 * time.Hour), 3600},      // expired
		{"bips", "web", "198.51.100.0/24", ago(100 * time.Hour), -1}, // permanent
		{"bans", "sshd", "192.0.2.1", ago(30 * time.Minute), 3600},
		{"bans", "sshd", "192.0.2.2", ago(2 * time.Hour), 3600},
	} {
		if _, err := db.Exec("INSERT INTO "+row.table+"(jail, ip, timeofban, bantime) VALUES (?, ?, ?, ?)", row.jail, row.ip, row.at, row.secs); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	r, err := Open(Options{DBPath: path, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	if jails, err := r.Jails(); err != nil || !reflect.DeepEqual(jails, []string{"sshd", "web"}) {
		t.Errorf("jails = %q, %v", jails, err)
	}
	active, err := r.Active()
	if err != nil {
		t.Fatal(err)
	}
	want := []Ban{
		{Jail: "sshd", IP: "192.0.2.1", Time: time.Unix(ago(30*time.Minute), 0), BanTime: 3600, Count: 1},
		{Jail: "web", IP: "198.51.100.0/24", Time: time.Unix(ago(100*time.Hour), 0), BanTime: -1, Count: 1},
	}
	if !reflect.DeepEqual(active, want) {
		t.Errorf("active = %+v\nwant     %+v", active, want)
	}
	history, err := r.History(now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 || history[0].IP != "192.0.2.1" {
		t.Errorf("history of the last hour = %+v, want only 192.0.2.1", history)
	}
	if err := r.Unban("sshd", "192.0.2.1"); err == nil {
		t.Error("unban succeeded in offline mode")
	}
}

// The database of fail2ban 0.10 has no bantime column and no bips table.
func TestOldDatabase(t *testing.T) {
	path := makeDB(t,
		`CREATE TABLE bans(jail TEXT NOT NULL, ip TEXT, timeofban INTEGER NOT NULL, data JSON)`,
		`INSERT INTO bans(jail, ip, timeofban) VALUES ('sshd', '192.0.2.1', 1800000000)`,
	)
	r, err := Open(Options{DBPath: path})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	history, err := r.History(time.Time{})
	if err != nil || len(history) != 1 || history[0].BanTime != 0 {
		t.Errorf("history = %+v, %v", history, err)
	}
	if _, err := r.Active(); err == nil {
		t.Error("active bans reported from a database that cannot tell them")
	}
}
