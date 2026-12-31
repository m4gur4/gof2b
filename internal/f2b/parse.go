// Copyright (C) 2026 Sandy
// SPDX-License-Identifier: GPL-3.0-or-later

package f2b

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

const timeLayout = "2006-01-02 15:04:05"

// parseJailList extracts the jail names from `fail2ban-client status`:
//
//	Status
//	|- Number of jail:	2
//	`- Jail list:	sshd, nginx-http-auth
func parseJailList(out string) []string {
	var jails []string
	for _, line := range strings.Split(out, "\n") {
		_, rest, found := strings.Cut(line, "Jail list:")
		if !found {
			continue
		}
		for _, j := range strings.Split(rest, ",") {
			if j = strings.TrimSpace(j); j != "" {
				jails = append(jails, j)
			}
		}
	}
	return jails
}

// parseStatusBanned extracts the IPs from the "Banned IP list:" line of
// `fail2ban-client status <jail>`.
func parseStatusBanned(out string) []string {
	for _, line := range strings.Split(out, "\n") {
		if _, rest, found := strings.Cut(line, "Banned IP list:"); found {
			return strings.Fields(rest)
		}
	}
	return nil
}

// One line of `fail2ban-client get <jail> banip --with-time`:
//
//	192.0.2.7 	2026-12-21 10:15:00 + 3600 = 2026-12-21 11:15:00
var banIPLine = regexp.MustCompile(`^(\S+)\s+(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) \+ (-?\d+) = `)

// parseBanIPWithTime parses the output of `get <jail> banip --with-time`.
// Times are in the server's local time zone, given as loc. ok is false if any
// line does not have the expected shape, which is how a fail2ban too old for
// --with-time shows up.
func parseBanIPWithTime(jail, out string, loc *time.Location) (bans []Ban, ok bool) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		m := banIPLine.FindStringSubmatch(line)
		if m == nil {
			return nil, false
		}
		t, err := time.ParseInLocation(timeLayout, m[2], loc)
		if err != nil {
			return nil, false
		}
		secs, err := strconv.ParseInt(m[3], 10, 64)
		if err != nil {
			return nil, false
		}
		if secs < 0 {
			secs = -1
		}
		bans = append(bans, Ban{Jail: jail, IP: m[1], Time: t, BanTime: secs})
	}
	return bans, true
}

// parseGetValue returns the value from the two-line answer of
// `fail2ban-client get <option>`:
//
//	Current database file is:
//	`- /var/lib/fail2ban/fail2ban.sqlite3
func parseGetValue(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	return strings.TrimSpace(strings.TrimPrefix(last, "`-"))
}

var leadingInt = regexp.MustCompile(`^-?\d+`)

// parseSeconds reads the answer of `get dbpurgeage`, such as "86400seconds".
func parseSeconds(out string) (time.Duration, bool) {
	n, err := strconv.ParseInt(leadingInt.FindString(parseGetValue(out)), 10, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	return time.Duration(n) * time.Second, true
}

// parseIgnoreList reads the answer of ail2ban-client get <jail> ignoreip:
//
//	These IP addresses/networks are ignored:
//	|- 127.0.0.0/8
//	|- ::1
//	`- admin.example.com
//
// or "No IP address/network is ignored" for an empty list.
func parseIgnoreList(out string) []string {
	var list []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		for _, mark := range []string{"|-", "`-"} {
			if rest, ok := strings.CutPrefix(line, mark); ok {
				if entry := strings.TrimSpace(rest); entry != "" {
					list = append(list, entry)
				}
			}
		}
	}
	return list
}

// parseLogTime reads the timestamp that starts a log line.
func parseLogTime(line string, loc *time.Location) (time.Time, bool) {
	if len(line) < len(timeLayout) {
		return time.Time{}, false
	}
	t, err := time.ParseInLocation(timeLayout, line[:len(timeLayout)], loc)
	return t, err == nil
}
